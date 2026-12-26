import assert from "node:assert/strict";
import { execFile } from "node:child_process";
import { createVerify, generateKeyPairSync, type KeyObject } from "node:crypto";
import { mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import {
  createServer,
  type IncomingMessage,
  type Server,
  type ServerResponse,
} from "node:http";
import type { AddressInfo } from "node:net";
import { tmpdir } from "node:os";
import path from "node:path";
import { after, before, describe, it } from "node:test";
import { promisify } from "node:util";
import { base64UrlEncode } from "../src/azure.ts";
import { StageError } from "../src/errors.ts";
import { runMain } from "../src/main.ts";
import { runPost } from "../src/post-runner.ts";

const execFileAsync = promisify(execFile);

const SENTINELS = {
  oidcRequestToken: "SENTINEL_OIDC_REQUEST_TOKEN_9991",
  oidcAssertion: "SENTINEL_OIDC_ASSERTION_JWT_9992",
  entraAccessToken: "SENTINEL_ENTRA_ACCESS_TOKEN_9993",
  inspectionToken: "ghs_SENTINEL_INSPECTION_TOKEN_9994",
  installationToken: "ghs_SENTINEL_INSTALLATION_TOKEN_9995",
};

interface MockState {
  privateKey: KeyObject;
  publicKey: KeyObject;
  oidcStatus: number;
  entraStatus: number;
  entraErrorBody: string;
  kvStatus: number;
  kvErrorBody: string;
  kvSignPaths: string[];
  installationLookupMode: "repo" | "org" | "user-fallback" | "404";
  installationSelection: "selected" | "all";
  installationReposPages: string[][];
  tokenRequestStatus: number;
  tokenRequestBody: Record<string, unknown> | undefined;
  revokeStatus: number;
  activeTokens: Set<string>;
  revokedTokens: string[];
  verifiedAppJwt:
    | { header: Record<string, unknown>; payload: Record<string, unknown> }
    | undefined;
  lastKvSignature: string;
}

function readBody(req: IncomingMessage): Promise<string> {
  return new Promise((resolve, reject) => {
    const chunks: Buffer[] = [];
    req.on("data", (chunk: Buffer) => chunks.push(chunk));
    req.on("end", () => resolve(Buffer.concat(chunks).toString("utf8")));
    req.on("error", reject);
  });
}

function verifyAppJwt(
  authHeader: string | undefined,
  publicKey: KeyObject,
): { header: Record<string, unknown>; payload: Record<string, unknown> } {
  assert.ok(
    typeof authHeader === "string" && authHeader.startsWith("Bearer "),
    "expected Bearer App JWT",
  );
  const jwt = authHeader.slice("Bearer ".length);
  const parts = jwt.split(".");
  assert.equal(parts.length, 3, "App JWT must have 3 segments");
  const [headerB64, payloadB64, sigB64] = parts as [string, string, string];
  assert.ok(!sigB64.includes("="), "signature must be unpadded base64url");

  const verifier = createVerify("RSA-SHA256");
  verifier.update(`${headerB64}.${payloadB64}`, "utf8");
  const sigBuf = Buffer.from(sigB64, "base64url");
  assert.equal(
    verifier.verify(publicKey, sigBuf),
    true,
    "App JWT RS256 signature must verify against Key Vault RSA public key",
  );

  const header = JSON.parse(
    Buffer.from(headerB64, "base64url").toString("utf8"),
  ) as Record<string, unknown>;
  const payload = JSON.parse(
    Buffer.from(payloadB64, "base64url").toString("utf8"),
  ) as Record<string, unknown>;
  return { header, payload };
}

function parseFileCommands(content: string): Record<string, string> {
  const result: Record<string, string> = {};
  const lines = content.split("\n");
  let i = 0;
  while (i < lines.length) {
    const line = lines[i] ?? "";
    const idx = line.indexOf("<<");
    if (idx === -1) {
      i += 1;
      continue;
    }
    const name = line.slice(0, idx);
    const delimiter = line.slice(idx + 2);
    const valueLines: string[] = [];
    i += 1;
    while (i < lines.length && lines[i] !== delimiter) {
      valueLines.push(lines[i] ?? "");
      i += 1;
    }
    result[name] = valueLines.join("\n");
    i += 1;
  }
  return result;
}

function assertNoSecretLeakage(
  text: string,
  extraSecrets: string[] = [],
): void {
  for (const secret of [...Object.values(SENTINELS), ...extraSecrets]) {
    if (!secret) continue;
    assert.equal(
      text.includes(secret),
      false,
      `secret leaked into output/error: ${secret}`,
    );
  }
}

describe("azure-key-vault-github-app-token integration", () => {
  let server: Server;
  let baseUrl: string;
  let state: MockState;
  const { privateKey, publicKey } = generateKeyPairSync("rsa", {
    modulusLength: 2048,
  });

  function resetState(): void {
    state = {
      privateKey,
      publicKey,
      oidcStatus: 200,
      entraStatus: 200,
      entraErrorBody: JSON.stringify({
        error: "invalid_client",
        error_description: `leaked ${SENTINELS.oidcAssertion}`,
      }),
      kvStatus: 200,
      kvErrorBody: JSON.stringify({
        error: {
          code: "KeyNotFound",
          message: `leaked ${SENTINELS.entraAccessToken}`,
        },
      }),
      kvSignPaths: [],
      installationLookupMode: "repo",
      installationSelection: "selected",
      installationReposPages: [
        ["wyrd-company/repo-a"],
        ["wyrd-company/repo-b"],
      ],
      tokenRequestStatus: 201,
      tokenRequestBody: undefined,
      revokeStatus: 204,
      activeTokens: new Set<string>(),
      revokedTokens: [],
      verifiedAppJwt: undefined,
      lastKvSignature: "",
    };
  }

  before(async () => {
    resetState();
    server = createServer(async (req: IncomingMessage, res: ServerResponse) => {
      const url = new URL(req.url ?? "/", "http://127.0.0.1");
      const body = await readBody(req);

      // 1. Mock GitHub Actions OIDC endpoint
      if (url.pathname === "/oidc") {
        assert.equal(
          url.searchParams.get("audience"),
          "api://AzureADTokenExchange",
        );
        assert.equal(
          req.headers.authorization,
          `Bearer ${SENTINELS.oidcRequestToken}`,
        );
        if (state.oidcStatus !== 200) {
          res.writeHead(state.oidcStatus, {
            "Content-Type": "application/json",
          });
          res.end(
            JSON.stringify({
              error: "oidc_unavailable",
              secret: SENTINELS.oidcRequestToken,
            }),
          );
          return;
        }
        res.writeHead(200, { "Content-Type": "application/json" });
        res.end(JSON.stringify({ value: SENTINELS.oidcAssertion }));
        return;
      }

      // 2. Mock Microsoft Entra ID token exchange
      if (url.pathname.endsWith("/oauth2/v2.0/token")) {
        const form = new URLSearchParams(body);
        assert.equal(form.get("grant_type"), "client_credentials");
        assert.equal(
          form.get("client_assertion_type"),
          "urn:ietf:params:oauth:client-assertion-type:jwt-bearer",
        );
        assert.equal(form.get("client_assertion"), SENTINELS.oidcAssertion);
        assert.equal(form.get("scope"), "https://vault.azure.net/.default");
        if (state.entraStatus !== 200) {
          res.writeHead(state.entraStatus, {
            "Content-Type": "application/json",
          });
          res.end(state.entraErrorBody);
          return;
        }
        res.writeHead(200, { "Content-Type": "application/json" });
        res.end(JSON.stringify({ access_token: SENTINELS.entraAccessToken }));
        return;
      }

      // 4. Mock GitHub installation lookup
      if (
        url.pathname.startsWith("/repos/") &&
        url.pathname.endsWith("/installation")
      ) {
        state.verifiedAppJwt = verifyAppJwt(
          req.headers.authorization,
          state.publicKey,
        );
        if (state.installationLookupMode === "404") {
          res.writeHead(404, { "Content-Type": "application/json" });
          res.end(
            JSON.stringify({
              message: `Not Found ${SENTINELS.installationToken}`,
              code: "not_found",
            }),
          );
          return;
        }
        res.writeHead(200, { "Content-Type": "application/json" });
        res.end(
          JSON.stringify({
            id: 777001,
            app_slug: "wyrd-release-app",
            repository_selection: state.installationSelection,
          }),
        );
        return;
      }

      if (
        url.pathname.startsWith("/orgs/") &&
        url.pathname.endsWith("/installation")
      ) {
        state.verifiedAppJwt = verifyAppJwt(
          req.headers.authorization,
          state.publicKey,
        );
        if (
          state.installationLookupMode === "user-fallback" ||
          state.installationLookupMode === "404"
        ) {
          res.writeHead(404, { "Content-Type": "application/json" });
          res.end(JSON.stringify({ message: "Not Found" }));
          return;
        }
        res.writeHead(200, { "Content-Type": "application/json" });
        res.end(
          JSON.stringify({
            id: 777002,
            app_slug: "wyrd-release-app",
            repository_selection: state.installationSelection,
          }),
        );
        return;
      }

      if (
        url.pathname.startsWith("/users/") &&
        url.pathname.endsWith("/installation")
      ) {
        state.verifiedAppJwt = verifyAppJwt(
          req.headers.authorization,
          state.publicKey,
        );
        if (state.installationLookupMode === "404") {
          res.writeHead(404, { "Content-Type": "application/json" });
          res.end(JSON.stringify({ message: "Not Found" }));
          return;
        }
        res.writeHead(200, { "Content-Type": "application/json" });
        res.end(
          JSON.stringify({
            id: 777003,
            app_slug: "wyrd-user-app",
            repository_selection: state.installationSelection,
          }),
        );
        return;
      }

      // 5. Mock GitHub access_tokens creation
      if (url.pathname.endsWith("/access_tokens") && req.method === "POST") {
        state.verifiedAppJwt = verifyAppJwt(
          req.headers.authorization,
          state.publicKey,
        );
        const parsed = JSON.parse(body) as Record<string, unknown>;
        const perms = parsed.permissions as Record<string, string> | undefined;
        const isInspection =
          parsed.repositories === undefined &&
          perms !== undefined &&
          Object.keys(perms).length === 1 &&
          perms.metadata === "read";

        if (isInspection) {
          state.activeTokens.add(SENTINELS.inspectionToken);
          res.writeHead(201, { "Content-Type": "application/json" });
          res.end(
            JSON.stringify({
              token: SENTINELS.inspectionToken,
              expires_at: "2026-12-26T19:00:00Z",
            }),
          );
          return;
        }

        state.tokenRequestBody = parsed;
        if (state.tokenRequestStatus !== 201) {
          res.writeHead(state.tokenRequestStatus, {
            "Content-Type": "application/json",
          });
          res.end(
            JSON.stringify({
              message: `Validation failed ${SENTINELS.oidcAssertion}`,
              errors: [{ code: "unprocessable" }],
            }),
          );
          return;
        }

        state.activeTokens.add(SENTINELS.installationToken);
        res.writeHead(201, { "Content-Type": "application/json" });
        res.end(
          JSON.stringify({
            token: SENTINELS.installationToken,
            expires_at: "2026-12-26T19:30:00Z",
          }),
        );
        return;
      }

      // 6. Mock GitHub GET /installation/repositories (paginated)
      if (
        url.pathname === "/installation/repositories" &&
        req.method === "GET"
      ) {
        assert.equal(
          req.headers.authorization,
          `Bearer ${SENTINELS.inspectionToken}`,
        );
        const page = Number(url.searchParams.get("page") ?? "1");
        const repos = state.installationReposPages[page - 1] ?? [];
        const headers: Record<string, string> = {
          "Content-Type": "application/json",
        };
        if (page < state.installationReposPages.length) {
          headers.Link = `<${baseUrl}/installation/repositories?per_page=100&page=${page + 1}>; rel="next"`;
        }
        res.writeHead(200, headers);
        res.end(
          JSON.stringify({
            total_count: state.installationReposPages.flat().length,
            repositories: repos.map((full_name) => ({ full_name })),
          }),
        );
        return;
      }

      // 7. Mock GitHub DELETE /installation/token
      if (url.pathname === "/installation/token" && req.method === "DELETE") {
        const token = req.headers.authorization?.replace(/^Bearer /, "") ?? "";
        if (state.revokeStatus !== 204) {
          res.writeHead(state.revokeStatus, {
            "Content-Type": "application/json",
          });
          res.end(
            JSON.stringify({
              message: `revoke failed for ${token}`,
              code: "revoke_failed",
            }),
          );
          return;
        }
        state.activeTokens.delete(token);
        state.revokedTokens.push(token);
        res.writeHead(204);
        res.end();
        return;
      }

      // 8. Mock protected endpoint to prove post-revocation 401
      if (
        url.pathname === "/repos/wyrd-company/repo-a" &&
        req.method === "GET"
      ) {
        const token = req.headers.authorization?.replace(/^Bearer /, "") ?? "";
        if (!state.activeTokens.has(token)) {
          res.writeHead(401, { "Content-Type": "application/json" });
          res.end(JSON.stringify({ message: "Bad credentials" }));
          return;
        }
        res.writeHead(200, { "Content-Type": "application/json" });
        res.end(JSON.stringify({ full_name: "wyrd-company/repo-a" }));
        return;
      }

      res.writeHead(404);
      res.end("unhandled mock route");
    });

    await new Promise<void>((resolve) => {
      server.listen(0, "127.0.0.1", () => resolve());
    });
    const addr = server.address() as AddressInfo;
    baseUrl = `http://127.0.0.1:${addr.port}`;
  });

  after(async () => {
    await new Promise<void>((resolve, reject) => {
      server.close((err) => (err ? reject(err) : resolve()));
    });
  });

  /**
   * Intercepts HTTPS Key Vault requests and routes them to the local RSA signer
   * while forwarding all other requests to the local HTTP mock server.
   */
  function createMockFetch(): typeof fetch {
    return async (input, init) => {
      const urlStr = typeof input === "string" ? input : input.toString();
      const parsed = new URL(urlStr);
      if (parsed.hostname === "example-vault.vault.azure.net") {
        // Verify Key Vault path and sign with real RSA-SHA256 DigestInfo
        const auth =
          init?.headers &&
          typeof init.headers === "object" &&
          !Array.isArray(init.headers)
            ? (init.headers as Record<string, string>).Authorization
            : undefined;
        assert.equal(auth, `Bearer ${SENTINELS.entraAccessToken}`);
        assert.equal(parsed.searchParams.get("api-version"), "7.4");
        state.kvSignPaths.push(parsed.pathname);

        if (state.kvStatus !== 200) {
          return new Response(state.kvErrorBody, {
            status: state.kvStatus,
            headers: { "Content-Type": "application/json" },
          });
        }

        const payload = JSON.parse(String(init?.body ?? "{}")) as {
          alg: string;
          value: string;
        };
        assert.equal(payload.alg, "RS256");
        const digest = Buffer.from(payload.value, "base64url");
        // Standard PKCS#1 v1.5 DigestInfo for SHA-256
        const { privateEncrypt, constants } = await import("node:crypto");
        const digestInfo = Buffer.concat([
          Buffer.from("3031300d060960864801650304020105000420", "hex"),
          digest,
        ]);
        const rawSig = privateEncrypt(
          { key: state.privateKey, padding: constants.RSA_PKCS1_PADDING },
          digestInfo,
        );
        const sigB64Url = base64UrlEncode(rawSig);
        state.lastKvSignature = sigB64Url;
        return new Response(JSON.stringify({ value: sigB64Url }), {
          status: 200,
          headers: { "Content-Type": "application/json" },
        });
      }
      return fetch(input, init);
    };
  }

  function makeTempFiles(): {
    dir: string;
    outputFile: string;
    stateFile: string;
  } {
    const dir = mkdtempSync(path.join(tmpdir(), "akv-token-test-"));
    const outputFile = path.join(dir, "github_output");
    const stateFile = path.join(dir, "github_state");
    writeFileSync(outputFile, "", "utf8");
    writeFileSync(stateFile, "", "utf8");
    return { dir, outputFile, stateFile };
  }

  function baseEnv(
    outputFile: string,
    stateFile: string,
    overrides: Record<string, string | undefined> = {},
  ): Record<string, string | undefined> {
    return {
      "INPUT_APP-ID": "987654",
      "INPUT_VAULT-URL": "https://example-vault.vault.azure.net",
      "INPUT_KEY-NAME": "wyrd-release-app",
      "INPUT_AZURE-TENANT-ID": "tenant-1234",
      "INPUT_AZURE-CLIENT-ID": "client-5678",
      "INPUT_GITHUB-API-URL": baseUrl,
      GITHUB_REPOSITORY: "wyrd-company/repo-a",
      GITHUB_OUTPUT: outputFile,
      GITHUB_STATE: stateFile,
      ACTIONS_ID_TOKEN_REQUEST_URL: `${baseUrl}/oidc`,
      ACTIONS_ID_TOKEN_REQUEST_TOKEN: SENTINELS.oidcRequestToken,
      ...overrides,
    };
  }

  it("mints a scoped token, verifies RS256 JWT, masks before output, and revokes in post step", async () => {
    resetState();
    const { dir, outputFile, stateFile } = makeTempFiles();
    const events: string[] = [];
    const fixedNowMs = 1_766_770_000_000;

    try {
      const stdout = {
        write(chunk: string) {
          events.push(`stdout:${chunk.trim()}`);
          // Verify GITHUB_OUTPUT is still empty when ::add-mask:: is emitted
          if (chunk.startsWith("::add-mask::")) {
            assert.equal(
              readFileSync(outputFile, "utf8"),
              "",
              "token must be masked BEFORE writing GITHUB_OUTPUT",
            );
          }
        },
      };

      const result = await runMain(
        baseEnv(outputFile, stateFile, {
          "INPUT_PERMISSION-CONTENTS": "read",
          "INPUT_PERMISSION-PULL-REQUESTS": "write",
        }),
        {
          fetch: createMockFetch(),
          entraBaseUrl: baseUrl,
          now: () => fixedNowMs,
          stdout,
        },
      );

      assert.equal(result.token, SENTINELS.installationToken);
      assert.equal(result.installationId, 777001);
      assert.equal(result.appSlug, "wyrd-release-app");
      assert.equal(result.expiresAt, "2026-12-26T19:30:00Z");

      // Empty version segment when key-version is omitted
      assert.deepEqual(state.kvSignPaths, ["/keys/wyrd-release-app//sign"]);

      // Verify RS256 JWT header and claims
      assert.deepEqual(state.verifiedAppJwt?.header, {
        alg: "RS256",
        typ: "JWT",
      });
      const nowSec = Math.floor(fixedNowMs / 1000);
      assert.deepEqual(state.verifiedAppJwt?.payload, {
        iat: nowSec - 60,
        exp: nowSec + 540,
        iss: "987654",
      });

      // Verify scoped token request payload
      assert.deepEqual(state.tokenRequestBody, {
        repositories: ["repo-a"],
        permissions: { contents: "read", pull_requests: "write" },
      });

      // Verify outputs and masking
      assert.ok(
        events.includes(`stdout:::add-mask::${SENTINELS.installationToken}`),
      );
      const outputs = parseFileCommands(readFileSync(outputFile, "utf8"));
      assert.equal(outputs.token, SENTINELS.installationToken);
      assert.equal(outputs["installation-id"], "777001");
      assert.equal(outputs["app-slug"], "wyrd-release-app");
      assert.equal(outputs["expires-at"], "2026-12-26T19:30:00Z");

      // Token works before post step
      const beforeRevoke = await fetch(`${baseUrl}/repos/wyrd-company/repo-a`, {
        headers: { Authorization: `Bearer ${outputs.token}` },
      });
      assert.equal(beforeRevoke.status, 200);

      // Post step revokes the token
      const savedState = parseFileCommands(readFileSync(stateFile, "utf8"));
      const postEnv: Record<string, string> = {};
      for (const [k, v] of Object.entries(savedState)) {
        postEnv[`STATE_${k}`] = v;
      }
      const revoked = await runPost(postEnv, {
        fetch: createMockFetch(),
        stdout: { write: () => {} },
      });
      assert.equal(revoked, true);
      assert.deepEqual(state.revokedTokens, [SENTINELS.installationToken]);

      // Token is refused with 401 after post step
      const afterRevoke = await fetch(`${baseUrl}/repos/wyrd-company/repo-a`, {
        headers: { Authorization: `Bearer ${outputs.token}` },
      });
      assert.equal(afterRevoke.status, 401);
    } finally {
      rmSync(dir, { recursive: true, force: true });
    }
  });

  it("supports explicit key-version, owner-only lookup with org->user fallback, and skip-token-revoke", async () => {
    resetState();
    state.installationLookupMode = "user-fallback";
    const { dir, outputFile, stateFile } = makeTempFiles();

    try {
      const result = await runMain(
        baseEnv(outputFile, stateFile, {
          "INPUT_KEY-VERSION": "v20261226",
          INPUT_OWNER: "boblangley",
          "INPUT_SKIP-TOKEN-REVOKE": "true",
        }),
        {
          fetch: createMockFetch(),
          entraBaseUrl: baseUrl,
          stdout: { write: () => {} },
        },
      );

      assert.equal(result.installationId, 777003);
      assert.equal(result.appSlug, "wyrd-user-app");
      assert.deepEqual(state.kvSignPaths, [
        "/keys/wyrd-release-app/v20261226/sign",
      ]);
      // Owner alone omits repositories so token covers every repository of the installation
      assert.deepEqual(state.tokenRequestBody, {});

      const savedState = parseFileCommands(readFileSync(stateFile, "utf8"));
      const postEnv: Record<string, string> = {};
      for (const [k, v] of Object.entries(savedState)) {
        postEnv[`STATE_${k}`] = v;
      }
      const revoked = await runPost(postEnv, {
        fetch: createMockFetch(),
        stdout: { write: () => {} },
      });
      assert.equal(revoked, false);
      assert.deepEqual(state.revokedTokens, []);
    } finally {
      rmSync(dir, { recursive: true, force: true });
    }
  });

  it("verifies installation-repositories across pages and revokes temporary inspection token", async () => {
    resetState();
    const { dir, outputFile, stateFile } = makeTempFiles();

    try {
      // Case-insensitive match, and extra repo in installation-repositories is NOT a failure
      await runMain(
        baseEnv(outputFile, stateFile, {
          "INPUT_INSTALLATION-REPOSITORIES":
            "WYRD-COMPANY/REPO-A, wyrd-company/repo-b, wyrd-company/extra-not-installed",
        }),
        {
          fetch: createMockFetch(),
          entraBaseUrl: baseUrl,
          stdout: { write: () => {} },
        },
      );
      assert.deepEqual(state.revokedTokens, [SENTINELS.inspectionToken]);

      // Fails naming unexpected repo and STILL revokes the temporary inspection token
      state.revokedTokens = [];
      await assert.rejects(
        () =>
          runMain(
            baseEnv(outputFile, stateFile, {
              "INPUT_INSTALLATION-REPOSITORIES": "wyrd-company/repo-a",
            }),
            {
              fetch: createMockFetch(),
              entraBaseUrl: baseUrl,
              stdout: { write: () => {} },
            },
          ),
        (err: unknown) => {
          assert.ok(err instanceof StageError);
          assert.equal(err.stage, "installation-scope");
          assert.ok(err.message.includes("wyrd-company/repo-b"));
          assertNoSecretLeakage(err.message, [state.lastKvSignature]);
          return true;
        },
      );
      assert.deepEqual(state.revokedTokens, [SENTINELS.inspectionToken]);
    } finally {
      rmSync(dir, { recursive: true, force: true });
    }
  });

  it("enforces repository_selection 'all' against '<owner>/*'", async () => {
    resetState();
    state.installationSelection = "all";
    const { dir, outputFile, stateFile } = makeTempFiles();

    try {
      await assert.rejects(
        () =>
          runMain(
            baseEnv(outputFile, stateFile, {
              "INPUT_INSTALLATION-REPOSITORIES": "wyrd-company/repo-a",
            }),
            {
              fetch: createMockFetch(),
              entraBaseUrl: baseUrl,
              stdout: { write: () => {} },
            },
          ),
        (err: unknown) => {
          assert.ok(err instanceof StageError);
          assert.equal(err.stage, "installation-scope");
          assert.ok(err.message.includes("'all'"));
          return true;
        },
      );

      // Passes with <owner>/*
      await runMain(
        baseEnv(outputFile, stateFile, {
          "INPUT_INSTALLATION-REPOSITORIES": "Wyrd-Company/*",
        }),
        {
          fetch: createMockFetch(),
          entraBaseUrl: baseUrl,
          stdout: { write: () => {} },
        },
      );
    } finally {
      rmSync(dir, { recursive: true, force: true });
    }
  });

  it("reports stage-named errors with HTTP status and code without leaking secrets", async () => {
    const { dir, outputFile, stateFile } = makeTempFiles();

    try {
      // 1. azure-sign-in (Entra 401 invalid_client)
      resetState();
      state.entraStatus = 401;
      await assert.rejects(
        () =>
          runMain(baseEnv(outputFile, stateFile), {
            fetch: createMockFetch(),
            entraBaseUrl: baseUrl,
            stdout: { write: () => {} },
          }),
        (err: unknown) => {
          assert.ok(err instanceof StageError);
          assert.equal(err.stage, "azure-sign-in");
          assert.equal(err.status, 401);
          assert.equal(err.code, "invalid_client");
          assert.ok(err.message.includes("HTTP 401"));
          assert.ok(err.message.includes("code=invalid_client"));
          assertNoSecretLeakage(err.message);
          return true;
        },
      );

      // 2. key-vault-sign (404 KeyNotFound)
      resetState();
      state.kvStatus = 404;
      await assert.rejects(
        () =>
          runMain(baseEnv(outputFile, stateFile), {
            fetch: createMockFetch(),
            entraBaseUrl: baseUrl,
            stdout: { write: () => {} },
          }),
        (err: unknown) => {
          assert.ok(err instanceof StageError);
          assert.equal(err.stage, "key-vault-sign");
          assert.equal(err.status, 404);
          assert.equal(err.code, "KeyNotFound");
          assert.ok(err.message.includes("HTTP 404"));
          assert.ok(err.message.includes("code=KeyNotFound"));
          assertNoSecretLeakage(err.message);
          return true;
        },
      );

      // 3. installation-lookup (404)
      resetState();
      state.installationLookupMode = "404";
      await assert.rejects(
        () =>
          runMain(baseEnv(outputFile, stateFile), {
            fetch: createMockFetch(),
            entraBaseUrl: baseUrl,
            stdout: { write: () => {} },
          }),
        (err: unknown) => {
          assert.ok(err instanceof StageError);
          assert.equal(err.stage, "installation-lookup");
          assert.equal(err.status, 404);
          assertNoSecretLeakage(err.message, [state.lastKvSignature]);
          return true;
        },
      );

      // 4. token-request (422 unprocessable)
      resetState();
      state.tokenRequestStatus = 422;
      await assert.rejects(
        () =>
          runMain(baseEnv(outputFile, stateFile), {
            fetch: createMockFetch(),
            entraBaseUrl: baseUrl,
            stdout: { write: () => {} },
          }),
        (err: unknown) => {
          assert.ok(err instanceof StageError);
          assert.equal(err.stage, "token-request");
          assert.equal(err.status, 422);
          assert.equal(err.code, "unprocessable");
          assertNoSecretLeakage(err.message, [state.lastKvSignature]);
          return true;
        },
      );

      // 5. token-revoke (500)
      resetState();
      state.revokeStatus = 500;
      await assert.rejects(
        () =>
          runPost(
            {
              STATE_token: SENTINELS.installationToken,
              "STATE_github-api-url": baseUrl,
              "STATE_skip-token-revoke": "false",
            },
            {
              fetch: createMockFetch(),
              stdout: { write: () => {} },
            },
          ),
        (err: unknown) => {
          assert.ok(err instanceof StageError);
          assert.equal(err.stage, "token-revoke");
          assert.equal(err.status, 500);
          assert.equal(err.code, undefined);
          assertNoSecretLeakage(err.message);
          return true;
        },
      );

      // 6. Unrecognized / credential-shaped service error codes are dropped (retaining HTTP status)
      resetState();
      state.entraStatus = 401;
      state.entraErrorBody = JSON.stringify({
        error: SENTINELS.installationToken,
      });
      await assert.rejects(
        () =>
          runMain(baseEnv(outputFile, stateFile), {
            fetch: createMockFetch(),
            entraBaseUrl: baseUrl,
            stdout: { write: () => {} },
          }),
        (err: unknown) => {
          assert.ok(err instanceof StageError);
          assert.equal(err.stage, "azure-sign-in");
          assert.equal(err.status, 401);
          assert.equal(err.code, undefined);
          assert.ok(err.message.includes("HTTP 401"));
          assert.equal(err.message.includes("code="), false);
          assertNoSecretLeakage(err.message);
          return true;
        },
      );

      resetState();
      state.kvStatus = 403;
      state.kvErrorBody = JSON.stringify({
        error: { code: SENTINELS.entraAccessToken },
      });
      await assert.rejects(
        () =>
          runMain(baseEnv(outputFile, stateFile), {
            fetch: createMockFetch(),
            entraBaseUrl: baseUrl,
            stdout: { write: () => {} },
          }),
        (err: unknown) => {
          assert.ok(err instanceof StageError);
          assert.equal(err.stage, "key-vault-sign");
          assert.equal(err.status, 403);
          assert.equal(err.code, undefined);
          assert.ok(err.message.includes("HTTP 403"));
          assertNoSecretLeakage(err.message);
          return true;
        },
      );

      // 7. Malformed repository full_name from GitHub is redacted in installation-scope diagnostics
      resetState();
      state.installationReposPages = [
        ["wyrd-company/repo-a", `invalid ${SENTINELS.installationToken}`],
      ];
      await assert.rejects(
        () =>
          runMain(
            baseEnv(outputFile, stateFile, {
              "INPUT_INSTALLATION-REPOSITORIES": "wyrd-company/repo-a",
            }),
            {
              fetch: createMockFetch(),
              entraBaseUrl: baseUrl,
              stdout: { write: () => {} },
            },
          ),
        (err: unknown) => {
          assert.ok(err instanceof StageError);
          assert.equal(err.stage, "installation-scope");
          assert.ok(err.message.includes("<invalid-repository-name>"));
          assertNoSecretLeakage(err.message, [state.lastKvSignature]);
          return true;
        },
      );
    } finally {
      rmSync(dir, { recursive: true, force: true });
    }
  });

  it("declares the full set of GitHub App permission inputs in action.yml", () => {
    const repoRoot = path.resolve(import.meta.dirname, "..");
    const manifest = readFileSync(path.join(repoRoot, "action.yml"), "utf8");
    for (const requiredPermission of [
      "permission-actions:",
      "permission-artifact-metadata:",
      "permission-attestations:",
      "permission-code-quality:",
      "permission-contents:",
      "permission-custom-properties-for-organizations:",
      "permission-discussions:",
      "permission-enterprise-custom-properties-for-organizations:",
      "permission-merge-queues:",
      "permission-organization-copilot-agent-settings:",
      "permission-organization-external-properties-for-repos:",
      "permission-pull-requests:",
      "permission-workflows:",
    ]) {
      assert.ok(
        manifest.includes(`  ${requiredPermission}`),
        `action.yml must declare ${requiredPermission}`,
      );
    }
  });

  it("executes bundled dist/index.js and dist/post.js cleanly as Node processes", async () => {
    resetState();
    const repoRoot = path.resolve(import.meta.dirname, "..");

    // 1. dist/post.js revokes token against live local mock server
    state.activeTokens.add(SENTINELS.installationToken);
    const postResult = await execFileAsync(
      process.execPath,
      [path.join(repoRoot, "dist/post.js")],
      {
        env: {
          ...process.env,
          STATE_token: SENTINELS.installationToken,
          "STATE_github-api-url": baseUrl,
          "STATE_skip-token-revoke": "false",
        },
      },
    );
    assert.ok(
      postResult.stdout.includes(`::add-mask::${SENTINELS.installationToken}`),
    );
    assert.deepEqual(state.revokedTokens, [SENTINELS.installationToken]);

    // 2. dist/index.js fails cleanly with stage-named ::error:: when OIDC env is missing
    let failed = false;
    try {
      await execFileAsync(
        process.execPath,
        [path.join(repoRoot, "dist/index.js")],
        {
          env: {
            PATH: process.env.PATH,
            "INPUT_APP-ID": "12345",
            "INPUT_VAULT-URL": "https://example-vault.vault.azure.net",
            "INPUT_KEY-NAME": "my-key",
            "INPUT_AZURE-TENANT-ID": "tenant-id",
            "INPUT_AZURE-CLIENT-ID": "client-id",
            GITHUB_REPOSITORY: "wyrd-company/repo-a",
          },
        },
      );
    } catch (err) {
      failed = true;
      const execErr = err as {
        code?: number;
        stdout?: string;
        stderr?: string;
      };
      assert.equal(execErr.code, 1);
      assert.ok(execErr.stdout?.includes("::error::azure-sign-in:"));
      assertNoSecretLeakage(`${execErr.stdout ?? ""}${execErr.stderr ?? ""}`);
    }
    assert.equal(failed, true);
  });
});
