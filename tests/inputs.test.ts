import assert from "node:assert/strict";
import { describe, it } from "node:test";
import { StageError } from "../src/errors.ts";
import { parseMainInputs } from "../src/inputs.ts";

function baseEnv(
  overrides: Record<string, string | undefined> = {},
): Record<string, string | undefined> {
  return {
    "INPUT_APP-ID": "123456",
    "INPUT_VAULT-URL": "https://example-vault.vault.azure.net",
    "INPUT_KEY-NAME": "my-github-app",
    "INPUT_AZURE-TENANT-ID": "00000000-0000-0000-0000-000000000001",
    "INPUT_AZURE-CLIENT-ID": "00000000-0000-0000-0000-000000000002",
    GITHUB_REPOSITORY: "wyrd-company/example-repo",
    GITHUB_API_URL: "https://api.github.com",
    ...overrides,
  };
}

describe("parseMainInputs", () => {
  it("defaults owner and repositories to the calling repository", () => {
    const config = parseMainInputs(baseEnv());
    assert.equal(config.appId, "123456");
    assert.equal(config.vaultUrl, "https://example-vault.vault.azure.net");
    assert.equal(config.keyName, "my-github-app");
    assert.equal(config.keyVersion, undefined);
    assert.equal(config.owner, "wyrd-company");
    assert.deepEqual(config.repositories, ["example-repo"]);
    assert.equal(config.permissions, undefined);
    assert.equal(config.installationRepositories, undefined);
    assert.equal(config.skipTokenRevoke, false);
    assert.equal(config.githubApiUrl, "https://api.github.com");
  });

  it("handles owner/repositories 4-case matrix", () => {
    const reposOnly = parseMainInputs(
      baseEnv({ INPUT_REPOSITORIES: "alpha, beta\ngamma" }),
    );
    assert.equal(reposOnly.owner, "wyrd-company");
    assert.deepEqual(reposOnly.repositories, ["alpha", "beta", "gamma"]);

    const ownerOnly = parseMainInputs(baseEnv({ INPUT_OWNER: "other-org" }));
    assert.equal(ownerOnly.owner, "other-org");
    assert.equal(ownerOnly.repositories, undefined);

    const both = parseMainInputs(
      baseEnv({ INPUT_OWNER: "other-org", INPUT_REPOSITORIES: "repo-a" }),
    );
    assert.equal(both.owner, "other-org");
    assert.deepEqual(both.repositories, ["repo-a"]);
  });

  it("validates vault-url strictly (https, host only, no path)", () => {
    const withSlash = parseMainInputs(
      baseEnv({ "INPUT_VAULT-URL": "https://example-vault.vault.azure.net/" }),
    );
    assert.equal(withSlash.vaultUrl, "https://example-vault.vault.azure.net");

    for (const bad of [
      "http://example-vault.vault.azure.net",
      "https://example-vault.vault.azure.net/keys",
      "https://example-vault.vault.azure.net?foo=bar",
      "https://user:pass@example-vault.vault.azure.net",
      "not-a-url",
    ]) {
      assert.throws(
        () => parseMainInputs(baseEnv({ "INPUT_VAULT-URL": bad })),
        (err: unknown) =>
          err instanceof StageError && err.stage === "key-vault-sign",
      );
    }
  });

  it("validates key-name and key-version", () => {
    const withVersion = parseMainInputs(
      baseEnv({ "INPUT_KEY-VERSION": "abc123def456" }),
    );
    assert.equal(withVersion.keyVersion, "abc123def456");

    assert.throws(
      () => parseMainInputs(baseEnv({ "INPUT_KEY-NAME": "bad_key_name" })),
      (err: unknown) =>
        err instanceof StageError && err.stage === "key-vault-sign",
    );

    assert.throws(
      () => parseMainInputs(baseEnv({ "INPUT_KEY-NAME": "a".repeat(128) })),
      (err: unknown) =>
        err instanceof StageError && err.stage === "key-vault-sign",
    );

    assert.throws(
      () => parseMainInputs(baseEnv({ "INPUT_KEY-VERSION": "../other" })),
      (err: unknown) =>
        err instanceof StageError && err.stage === "key-vault-sign",
    );
  });

  it("maps permission-* inputs from dashes to underscores", () => {
    const config = parseMainInputs(
      baseEnv({
        "INPUT_PERMISSION-CONTENTS": "read",
        "INPUT_PERMISSION-PULL-REQUESTS": "write",
        "INPUT_PERMISSION-ADMINISTRATION": "admin",
        "INPUT_PERMISSION-ISSUES": "   ",
      }),
    );
    assert.deepEqual(config.permissions, {
      contents: "read",
      pull_requests: "write",
      administration: "admin",
    });

    assert.throws(
      () =>
        parseMainInputs(baseEnv({ "INPUT_PERMISSION-CONTENTS": "superadmin" })),
      (err: unknown) =>
        err instanceof StageError && err.stage === "token-request",
    );
  });

  it("parses installation-repositories exact lists, wildcards, and rejects invalid wildcards", () => {
    const empty = parseMainInputs(
      baseEnv({ "INPUT_INSTALLATION-REPOSITORIES": "  \n ,  " }),
    );
    assert.equal(empty.installationRepositories, undefined);

    const exact = parseMainInputs(
      baseEnv({
        "INPUT_INSTALLATION-REPOSITORIES":
          "Wyrd-Company/Repo-A,\nwyrd-company/repo-b",
      }),
    );
    assert.equal(exact.installationRepositories?.kind, "exact");
    if (exact.installationRepositories?.kind === "exact") {
      assert.deepEqual([...exact.installationRepositories.reposLower].sort(), [
        "wyrd-company/repo-a",
        "wyrd-company/repo-b",
      ]);
    }

    const wildcard = parseMainInputs(
      baseEnv({ "INPUT_INSTALLATION-REPOSITORIES": "Wyrd-Company/*" }),
    );
    assert.deepEqual(wildcard.installationRepositories, {
      kind: "wildcard",
      ownerLower: "wyrd-company",
      raw: "Wyrd-Company/*",
    });

    for (const bad of [
      "wyrd-company/*,wyrd-company/repo-a",
      "*/repo-a",
      "wyrd-company/repo-*",
      "just-a-repo",
    ]) {
      assert.throws(
        () =>
          parseMainInputs(baseEnv({ "INPUT_INSTALLATION-REPOSITORIES": bad })),
        (err: unknown) =>
          err instanceof StageError && err.stage === "installation-scope",
      );
    }
  });

  it("never echoes rejected input values in error diagnostics", () => {
    const sentinel = "ghs_SECRET_REJECTED_INPUT_VALUE";
    assert.throws(
      () => parseMainInputs(baseEnv({ INPUT_REPOSITORIES: `org/${sentinel}` })),
      (err: unknown) => {
        assert.ok(err instanceof StageError);
        assert.equal(err.message.includes(sentinel), false);
        return true;
      },
    );

    assert.throws(
      () =>
        parseMainInputs(
          baseEnv({ "INPUT_INSTALLATION-REPOSITORIES": sentinel }),
        ),
      (err: unknown) => {
        assert.ok(err instanceof StageError);
        assert.equal(err.message.includes(sentinel), false);
        return true;
      },
    );

    assert.throws(
      () =>
        parseMainInputs(baseEnv({ [`INPUT_PERMISSION-${sentinel}!`]: "read" })),
      (err: unknown) => {
        assert.ok(err instanceof StageError);
        assert.equal(err.message.includes(sentinel), false);
        return true;
      },
    );
  });
});
