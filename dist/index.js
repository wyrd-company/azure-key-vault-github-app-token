// src/actions.ts
import { randomBytes } from "node:crypto";
import { appendFileSync } from "node:fs";
function escapeCommandValue(value) {
  return value.replace(/%/g, "%25").replace(/\r/g, "%0D").replace(/\n/g, "%0A");
}
function appendFileCommand(filePath, name, value) {
  const delimiter = `ghadelimiter_${randomBytes(16).toString("hex")}`;
  const payload = `${name}<<${delimiter}
${value}
${delimiter}
`;
  appendFileSync(filePath, payload, { encoding: "utf8" });
}
function getInput(name, env = process.env) {
  const key = `INPUT_${name.replace(/ /g, "_").toUpperCase()}`;
  const raw = env[key];
  return raw === void 0 ? "" : raw.trim();
}
function maskValue(value, stdout = process.stdout) {
  if (!value) {
    return;
  }
  stdout.write(`::add-mask::${escapeCommandValue(value)}
`);
}
function writeError(message, stdout = process.stdout) {
  stdout.write(`::error::${escapeCommandValue(message)}
`);
}
function setOutput(name, value, env = process.env) {
  const filePath = env.GITHUB_OUTPUT;
  if (!filePath) {
    throw new Error("GITHUB_OUTPUT environment variable is not set");
  }
  appendFileCommand(filePath, name, value);
}
function saveState(name, value, env = process.env) {
  const filePath = env.GITHUB_STATE;
  if (!filePath) {
    throw new Error("GITHUB_STATE environment variable is not set");
  }
  appendFileCommand(filePath, name, value);
}

// src/errors.ts
var ENTRA_ERROR_CODES = /* @__PURE__ */ new Set([
  "access_denied",
  "consent_required",
  "interaction_required",
  "invalid_client",
  "invalid_grant",
  "invalid_request",
  "invalid_resource",
  "invalid_scope",
  "login_required",
  "server_error",
  "temporarily_unavailable",
  "unauthorized_client",
  "unsupported_grant_type"
]);
var KEY_VAULT_ERROR_CODES = /* @__PURE__ */ new Set([
  "BadParameter",
  "Conflict",
  "Forbidden",
  "InternalError",
  "KeyDisabled",
  "KeyExpired",
  "KeyNotFound",
  "KeyNotYetValid",
  "KeyOperationNotAllowed",
  "MethodNotAllowed",
  "ServiceUnavailable",
  "Throttled",
  "Unauthorized",
  "VaultNotFound"
]);
var GITHUB_ERROR_CODES = /* @__PURE__ */ new Set([
  "already_exists",
  "custom",
  "forbidden",
  "invalid",
  "missing",
  "missing_field",
  "not_found",
  "unauthorized",
  "unprocessable"
]);
var ALL_RECOGNIZED_CODES = /* @__PURE__ */ new Set([
  ...ENTRA_ERROR_CODES,
  ...KEY_VAULT_ERROR_CODES,
  ...GITHUB_ERROR_CODES
]);
var StageError = class extends Error {
  stage;
  status;
  code;
  constructor(stage, detail, details = {}) {
    const parts = [];
    if (details.status !== void 0) {
      parts.push(`HTTP ${details.status}`);
    }
    const recognizedCode = details.code !== void 0 && ALL_RECOGNIZED_CODES.has(details.code) ? details.code : void 0;
    if (recognizedCode !== void 0) {
      parts.push(`code=${recognizedCode}`);
    }
    const suffix = parts.length > 0 ? ` (${parts.join(", ")})` : "";
    super(`${stage}: ${detail}${suffix}`);
    this.name = "StageError";
    this.stage = stage;
    this.status = details.status;
    this.code = recognizedCode;
  }
};
function allowedCode(value, allowlist) {
  if (typeof value !== "string") {
    return void 0;
  }
  const trimmed = value.trim();
  return allowlist.has(trimmed) ? trimmed : void 0;
}
function extractServiceErrorCode(bodyText, kind) {
  if (!bodyText) {
    return void 0;
  }
  let parsed;
  try {
    parsed = JSON.parse(bodyText);
  } catch {
    return void 0;
  }
  if (!parsed || typeof parsed !== "object") {
    return void 0;
  }
  const record = parsed;
  if (kind === "entra") {
    return allowedCode(record.error, ENTRA_ERROR_CODES);
  }
  if (kind === "key-vault") {
    const errObj = record.error;
    if (errObj && typeof errObj === "object") {
      return allowedCode(
        errObj.code,
        KEY_VAULT_ERROR_CODES
      );
    }
    return void 0;
  }
  if (Array.isArray(record.errors) && record.errors.length > 0) {
    const first = record.errors[0];
    if (first && typeof first === "object") {
      const code = allowedCode(
        first.code,
        GITHUB_ERROR_CODES
      );
      if (code) {
        return code;
      }
    }
  }
  return allowedCode(record.code, GITHUB_ERROR_CODES);
}

// src/azure.ts
import { createHash } from "node:crypto";
var OIDC_AUDIENCE = "api://AzureADTokenExchange";
var KEY_VAULT_SCOPE = "https://vault.azure.net/.default";
var KEY_VAULT_API_VERSION = "7.4";
var DEFAULT_ENTRA_BASE_URL = "https://login.microsoftonline.com";
function base64UrlEncode(input) {
  const buf = typeof input === "string" ? Buffer.from(input, "utf8") : input;
  return buf.toString("base64").replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/g, "");
}
function stripBase64UrlPadding(value) {
  return value.replace(/=+$/g, "");
}
async function requestActionsOidcToken(env, fetchImpl = fetch) {
  const requestUrlRaw = env.ACTIONS_ID_TOKEN_REQUEST_URL?.trim();
  const requestToken = env.ACTIONS_ID_TOKEN_REQUEST_TOKEN?.trim();
  if (!requestUrlRaw || !requestToken) {
    throw new StageError(
      "azure-sign-in",
      "GitHub Actions OIDC environment is unavailable; ensure the job grants 'id-token: write'"
    );
  }
  let requestUrl;
  try {
    requestUrl = new URL(requestUrlRaw);
  } catch {
    throw new StageError(
      "azure-sign-in",
      "ACTIONS_ID_TOKEN_REQUEST_URL is not a valid URL"
    );
  }
  requestUrl.searchParams.set("audience", OIDC_AUDIENCE);
  let response;
  try {
    response = await fetchImpl(requestUrl.toString(), {
      method: "GET",
      headers: {
        Authorization: `Bearer ${requestToken}`,
        Accept: "application/json"
      }
    });
  } catch {
    throw new StageError(
      "azure-sign-in",
      "network error while requesting GitHub Actions OIDC token"
    );
  }
  const bodyText = await response.text().catch(() => "");
  if (!response.ok) {
    throw new StageError(
      "azure-sign-in",
      "failed to obtain GitHub Actions OIDC token",
      {
        status: response.status,
        code: extractServiceErrorCode(bodyText, "entra")
      }
    );
  }
  let parsed;
  try {
    parsed = JSON.parse(bodyText);
  } catch {
    throw new StageError(
      "azure-sign-in",
      "GitHub Actions OIDC endpoint returned invalid JSON",
      { status: response.status }
    );
  }
  const oidcToken = parsed && typeof parsed === "object" ? parsed.value : void 0;
  if (typeof oidcToken !== "string" || oidcToken.length === 0) {
    throw new StageError(
      "azure-sign-in",
      "GitHub Actions OIDC response did not contain a token",
      { status: response.status }
    );
  }
  return oidcToken;
}
async function exchangeEntraAccessToken(tenantId, clientId, oidcToken, fetchImpl = fetch, entraBaseUrl = DEFAULT_ENTRA_BASE_URL) {
  const base = entraBaseUrl.replace(/\/+$/, "");
  const tokenUrl = `${base}/${encodeURIComponent(tenantId)}/oauth2/v2.0/token`;
  const form = new URLSearchParams({
    grant_type: "client_credentials",
    client_id: clientId,
    client_assertion_type: "urn:ietf:params:oauth:client-assertion-type:jwt-bearer",
    client_assertion: oidcToken,
    scope: KEY_VAULT_SCOPE
  });
  let response;
  try {
    response = await fetchImpl(tokenUrl, {
      method: "POST",
      headers: {
        "Content-Type": "application/x-www-form-urlencoded",
        Accept: "application/json"
      },
      body: form.toString()
    });
  } catch {
    throw new StageError(
      "azure-sign-in",
      "network error while exchanging OIDC token with Microsoft Entra ID"
    );
  }
  const bodyText = await response.text().catch(() => "");
  if (!response.ok) {
    throw new StageError(
      "azure-sign-in",
      "Microsoft Entra ID token exchange failed",
      {
        status: response.status,
        code: extractServiceErrorCode(bodyText, "entra")
      }
    );
  }
  let parsed;
  try {
    parsed = JSON.parse(bodyText);
  } catch {
    throw new StageError(
      "azure-sign-in",
      "Microsoft Entra ID returned invalid JSON",
      { status: response.status }
    );
  }
  const accessToken = parsed && typeof parsed === "object" ? parsed.access_token : void 0;
  if (typeof accessToken !== "string" || accessToken.length === 0) {
    throw new StageError(
      "azure-sign-in",
      "Microsoft Entra ID response did not contain an access token",
      { status: response.status }
    );
  }
  return accessToken;
}
function buildAppJwtSigningInput(appId, nowMs = Date.now()) {
  const nowSec = Math.floor(nowMs / 1e3);
  const header = { alg: "RS256", typ: "JWT" };
  const payload = {
    iat: nowSec - 60,
    exp: nowSec + 540,
    iss: String(appId)
  };
  const signingInput = `${base64UrlEncode(JSON.stringify(header))}.${base64UrlEncode(JSON.stringify(payload))}`;
  const digest = createHash("sha256").update(signingInput, "utf8").digest();
  return {
    signingInput,
    digestBase64Url: base64UrlEncode(digest)
  };
}
async function signDigestWithKeyVault(vaultUrl, keyName, keyVersion, vaultAccessToken, digestBase64Url, fetchImpl = fetch) {
  const versionSegment = keyVersion ? encodeURIComponent(keyVersion) : "";
  const signUrl = `${vaultUrl}/keys/${encodeURIComponent(keyName)}/${versionSegment}/sign?api-version=${KEY_VAULT_API_VERSION}`;
  let response;
  try {
    response = await fetchImpl(signUrl, {
      method: "POST",
      headers: {
        Authorization: `Bearer ${vaultAccessToken}`,
        "Content-Type": "application/json",
        Accept: "application/json"
      },
      body: JSON.stringify({
        alg: "RS256",
        value: digestBase64Url
      })
    });
  } catch {
    throw new StageError(
      "key-vault-sign",
      "network error while calling Azure Key Vault sign endpoint"
    );
  }
  const bodyText = await response.text().catch(() => "");
  if (!response.ok) {
    throw new StageError(
      "key-vault-sign",
      "Azure Key Vault sign request failed",
      {
        status: response.status,
        code: extractServiceErrorCode(bodyText, "key-vault")
      }
    );
  }
  let parsed;
  try {
    parsed = JSON.parse(bodyText);
  } catch {
    throw new StageError(
      "key-vault-sign",
      "Azure Key Vault returned invalid JSON",
      { status: response.status }
    );
  }
  const signature = parsed && typeof parsed === "object" ? parsed.value : void 0;
  if (typeof signature !== "string" || signature.length === 0) {
    throw new StageError(
      "key-vault-sign",
      "Azure Key Vault sign response did not contain a signature",
      { status: response.status }
    );
  }
  return stripBase64UrlPadding(signature);
}

// src/github.ts
var GITHUB_API_VERSION = "2022-11-28";
var USER_AGENT = "wyrd-company-azure-key-vault-github-app-token";
var MAX_SCOPE_PAGES = 500;
var SAFE_REPO_FULL_NAME = /^[A-Za-z0-9._-]+\/[A-Za-z0-9._-]+$/;
function githubHeaders(bearerToken) {
  return {
    Authorization: `Bearer ${bearerToken}`,
    Accept: "application/vnd.github+json",
    "X-GitHub-Api-Version": GITHUB_API_VERSION,
    "User-Agent": USER_AGENT
  };
}
function parseInstallationPayload(bodyText, status) {
  let parsed;
  try {
    parsed = JSON.parse(bodyText);
  } catch {
    throw new StageError(
      "installation-lookup",
      "GitHub returned invalid JSON for installation lookup",
      { status }
    );
  }
  if (!parsed || typeof parsed !== "object") {
    throw new StageError(
      "installation-lookup",
      "GitHub returned an unexpected installation payload",
      { status }
    );
  }
  const record = parsed;
  const id = record.id;
  const appSlug = record.app_slug;
  const repositorySelection = record.repository_selection;
  if (typeof id !== "number" || !Number.isInteger(id) || id <= 0 || typeof appSlug !== "string" || appSlug.length === 0 || typeof repositorySelection !== "string") {
    throw new StageError(
      "installation-lookup",
      "GitHub installation response is missing required fields",
      { status }
    );
  }
  return { id, appSlug, repositorySelection };
}
async function lookupInstallation(githubApiUrl, appJwt, owner, repositories, fetchImpl = fetch) {
  const encodedOwner = encodeURIComponent(owner);
  if (repositories && repositories.length === 1) {
    const repo = repositories[0];
    const url = `${githubApiUrl}/repos/${encodedOwner}/${encodeURIComponent(repo)}/installation`;
    let response;
    try {
      response = await fetchImpl(url, {
        method: "GET",
        headers: githubHeaders(appJwt)
      });
    } catch {
      throw new StageError(
        "installation-lookup",
        "network error while looking up repository installation"
      );
    }
    const bodyText = await response.text().catch(() => "");
    if (!response.ok) {
      throw new StageError(
        "installation-lookup",
        "failed to look up GitHub App installation for repository",
        {
          status: response.status,
          code: extractServiceErrorCode(bodyText, "github")
        }
      );
    }
    return parseInstallationPayload(bodyText, response.status);
  }
  const orgUrl = `${githubApiUrl}/orgs/${encodedOwner}/installation`;
  let orgResponse;
  try {
    orgResponse = await fetchImpl(orgUrl, {
      method: "GET",
      headers: githubHeaders(appJwt)
    });
  } catch {
    throw new StageError(
      "installation-lookup",
      "network error while looking up organization installation"
    );
  }
  const orgBody = await orgResponse.text().catch(() => "");
  if (orgResponse.ok) {
    return parseInstallationPayload(orgBody, orgResponse.status);
  }
  if (orgResponse.status !== 404) {
    throw new StageError(
      "installation-lookup",
      "failed to look up GitHub App installation for organization",
      {
        status: orgResponse.status,
        code: extractServiceErrorCode(orgBody, "github")
      }
    );
  }
  const userUrl = `${githubApiUrl}/users/${encodedOwner}/installation`;
  let userResponse;
  try {
    userResponse = await fetchImpl(userUrl, {
      method: "GET",
      headers: githubHeaders(appJwt)
    });
  } catch {
    throw new StageError(
      "installation-lookup",
      "network error while looking up user installation"
    );
  }
  const userBody = await userResponse.text().catch(() => "");
  if (!userResponse.ok) {
    throw new StageError(
      "installation-lookup",
      "failed to look up GitHub App installation for owner",
      {
        status: userResponse.status,
        code: extractServiceErrorCode(userBody, "github")
      }
    );
  }
  return parseInstallationPayload(userBody, userResponse.status);
}
function parseNextLink(linkHeader, expectedOrigin) {
  if (!linkHeader) {
    return void 0;
  }
  const segments = linkHeader.split(",");
  for (const segment of segments) {
    const match = segment.match(/<([^>]+)>\s*;\s*rel="next"/i);
    if (match?.[1]) {
      let nextUrl;
      try {
        nextUrl = new URL(match[1]);
      } catch {
        throw new StageError(
          "installation-scope",
          "GitHub pagination Link header contained an invalid URL"
        );
      }
      if (nextUrl.origin !== expectedOrigin) {
        throw new StageError(
          "installation-scope",
          "GitHub pagination Link header pointed to a different origin"
        );
      }
      return nextUrl.toString();
    }
  }
  return void 0;
}
async function createInstallationToken(githubApiUrl, appJwt, installationId, repositories, permissions, fetchImpl = fetch, errorStage = "token-request") {
  const url = `${githubApiUrl}/app/installations/${installationId}/access_tokens`;
  const payload = {};
  if (repositories !== void 0) {
    payload.repositories = repositories;
  }
  if (permissions !== void 0) {
    payload.permissions = permissions;
  }
  let response;
  try {
    response = await fetchImpl(url, {
      method: "POST",
      headers: {
        ...githubHeaders(appJwt),
        "Content-Type": "application/json"
      },
      body: JSON.stringify(payload)
    });
  } catch {
    throw new StageError(
      errorStage,
      "network error while requesting GitHub App installation token"
    );
  }
  const bodyText = await response.text().catch(() => "");
  if (!response.ok) {
    throw new StageError(
      errorStage,
      "GitHub App installation token request failed",
      {
        status: response.status,
        code: extractServiceErrorCode(bodyText, "github")
      }
    );
  }
  let parsed;
  try {
    parsed = JSON.parse(bodyText);
  } catch {
    throw new StageError(
      errorStage,
      "GitHub returned invalid JSON for installation token",
      { status: response.status }
    );
  }
  if (!parsed || typeof parsed !== "object") {
    throw new StageError(
      errorStage,
      "GitHub returned an unexpected installation token payload",
      { status: response.status }
    );
  }
  const record = parsed;
  const token = record.token;
  const expiresAt = record.expires_at;
  if (typeof token !== "string" || token.length === 0 || typeof expiresAt !== "string" || expiresAt.length === 0) {
    throw new StageError(
      errorStage,
      "GitHub installation token response is missing required fields",
      { status: response.status }
    );
  }
  return { token, expiresAt };
}
async function revokeInstallationToken(githubApiUrl, token, fetchImpl = fetch) {
  const url = `${githubApiUrl}/installation/token`;
  let response;
  try {
    response = await fetchImpl(url, {
      method: "DELETE",
      headers: githubHeaders(token)
    });
  } catch {
    throw new StageError(
      "token-revoke",
      "network error while revoking GitHub App installation token"
    );
  }
  const bodyText = await response.text().catch(() => "");
  if (!response.ok) {
    throw new StageError(
      "token-revoke",
      "failed to revoke GitHub App installation token",
      {
        status: response.status,
        code: extractServiceErrorCode(bodyText, "github")
      }
    );
  }
}
async function verifyInstallationScope(githubApiUrl, appJwt, installation, owner, policy, fetchImpl = fetch) {
  if (installation.repositorySelection === "all") {
    if (policy.kind === "wildcard" && policy.ownerLower === owner.toLowerCase()) {
      return;
    }
    throw new StageError(
      "installation-scope",
      `installation has repository_selection 'all', which is only permitted when 'installation-repositories' is '${owner}/*'`
    );
  }
  const inspection = await createInstallationToken(
    githubApiUrl,
    appJwt,
    installation.id,
    void 0,
    { metadata: "read" },
    fetchImpl,
    "installation-scope"
  );
  const expectedOrigin = new URL(githubApiUrl).origin;
  const unexpected = [];
  let primaryError;
  let revokeError;
  try {
    let nextUrl = `${githubApiUrl}/installation/repositories?per_page=100`;
    let pageCount = 0;
    while (nextUrl) {
      pageCount += 1;
      if (pageCount > MAX_SCOPE_PAGES) {
        throw new StageError(
          "installation-scope",
          `exceeded maximum pagination depth (${MAX_SCOPE_PAGES}) while listing installation repositories`
        );
      }
      let response;
      try {
        response = await fetchImpl(nextUrl, {
          method: "GET",
          headers: githubHeaders(inspection.token)
        });
      } catch {
        throw new StageError(
          "installation-scope",
          "network error while listing installation repositories"
        );
      }
      const bodyText = await response.text().catch(() => "");
      if (!response.ok) {
        throw new StageError(
          "installation-scope",
          "failed to list installation repositories",
          {
            status: response.status,
            code: extractServiceErrorCode(bodyText, "github")
          }
        );
      }
      let parsed;
      try {
        parsed = JSON.parse(bodyText);
      } catch {
        throw new StageError(
          "installation-scope",
          "GitHub returned invalid JSON while listing installation repositories",
          { status: response.status }
        );
      }
      const repos = parsed && typeof parsed === "object" ? parsed.repositories : void 0;
      if (!Array.isArray(repos)) {
        throw new StageError(
          "installation-scope",
          "GitHub installation repositories response did not contain a repositories array",
          { status: response.status }
        );
      }
      for (const item of repos) {
        const fullName = item && typeof item === "object" ? item.full_name : void 0;
        if (typeof fullName !== "string" || fullName.length === 0) {
          continue;
        }
        const lower = fullName.toLowerCase();
        const allowed = policy.kind === "wildcard" ? lower.startsWith(`${policy.ownerLower}/`) : policy.reposLower.has(lower);
        if (!allowed) {
          unexpected.push(
            SAFE_REPO_FULL_NAME.test(fullName) ? fullName : "<invalid-repository-name>"
          );
        }
      }
      nextUrl = parseNextLink(response.headers.get("link"), expectedOrigin);
    }
    if (unexpected.length > 0) {
      throw new StageError(
        "installation-scope",
        `installation reaches repositories outside 'installation-repositories': ${unexpected.join(", ")}`
      );
    }
  } catch (error) {
    primaryError = error;
  } finally {
    try {
      await revokeInstallationToken(githubApiUrl, inspection.token, fetchImpl);
    } catch (error) {
      revokeError = error;
    }
  }
  if (primaryError !== void 0) {
    throw primaryError;
  }
  if (revokeError !== void 0) {
    throw revokeError;
  }
}

// src/inputs.ts
var APP_ID_PATTERN = /^\d+$/;
var KEY_NAME_PATTERN = /^[A-Za-z0-9-]{1,127}$/;
var KEY_VERSION_PATTERN = /^[A-Za-z0-9-]+$/;
var TENANT_ID_PATTERN = /^[A-Za-z0-9.-]{1,128}$/;
var CLIENT_ID_PATTERN = /^\S+$/;
var OWNER_OR_REPO_PATTERN = /^[A-Za-z0-9._-]+$/;
var PERMISSION_LEVELS = /* @__PURE__ */ new Set(["read", "write", "admin"]);
function splitList(raw) {
  return raw.split(/[,\r\n]+/).map((item) => item.trim()).filter((item) => item.length > 0);
}
function parseVaultUrl(raw) {
  if (!raw) {
    throw new StageError("key-vault-sign", "input 'vault-url' is required");
  }
  let parsed;
  try {
    parsed = new URL(raw);
  } catch {
    throw new StageError(
      "key-vault-sign",
      "input 'vault-url' must be a valid https:// URL with no path"
    );
  }
  if (parsed.protocol !== "https:" || !parsed.hostname || parsed.username !== "" || parsed.password !== "" || parsed.search !== "" || parsed.hash !== "" || parsed.pathname !== "/") {
    throw new StageError(
      "key-vault-sign",
      "input 'vault-url' must use https:// with a host and no path, query, or fragment"
    );
  }
  return parsed.origin;
}
function parseGithubApiUrl(raw) {
  const candidate = raw || "https://api.github.com";
  let parsed;
  try {
    parsed = new URL(candidate);
  } catch {
    throw new StageError(
      "installation-lookup",
      "input 'github-api-url' must be a valid http(s) URL"
    );
  }
  if (parsed.protocol !== "https:" && parsed.protocol !== "http:" || !parsed.hostname || parsed.username !== "" || parsed.password !== "" || parsed.search !== "" || parsed.hash !== "") {
    throw new StageError(
      "installation-lookup",
      "input 'github-api-url' must be a valid http(s) URL without credentials, query, or fragment"
    );
  }
  return parsed.toString().replace(/\/+$/, "");
}
function parseCallingRepository(env) {
  const full = env.GITHUB_REPOSITORY?.trim() ?? "";
  const parts = full.split("/");
  if (parts.length !== 2 || !parts[0] || !parts[1]) {
    throw new StageError(
      "installation-lookup",
      "GITHUB_REPOSITORY must be set to '<owner>/<repository>' when 'owner' is not provided"
    );
  }
  return { owner: parts[0], repo: parts[1] };
}
function parsePermissions(env) {
  const prefix = "INPUT_PERMISSION-";
  const result = {};
  let count = 0;
  for (const [key, rawValue] of Object.entries(env)) {
    if (!key.startsWith(prefix)) {
      continue;
    }
    const value = rawValue?.trim() ?? "";
    if (!value) {
      continue;
    }
    const suffix = key.slice(prefix.length).toLowerCase();
    if (!suffix || !/^[a-z0-9-]+$/.test(suffix)) {
      throw new StageError("token-request", "invalid permission input name");
    }
    if (!PERMISSION_LEVELS.has(value)) {
      throw new StageError(
        "token-request",
        `input 'permission-${suffix}' must be one of read, write, or admin`
      );
    }
    const apiName = suffix.replace(/-/g, "_");
    result[apiName] = value;
    count += 1;
  }
  return count > 0 ? result : void 0;
}
function parseInstallationRepositories(raw) {
  const entries = splitList(raw);
  if (entries.length === 0) {
    return void 0;
  }
  const wildcardEntries = entries.filter((entry) => entry.includes("*"));
  if (wildcardEntries.length > 0) {
    if (entries.length !== 1) {
      throw new StageError(
        "installation-scope",
        "input 'installation-repositories' may use '*' only as a single '<owner>/*' entry"
      );
    }
    const single = entries[0];
    const parts = single.split("/");
    if (parts.length !== 2 || parts[1] !== "*" || !parts[0] || !OWNER_OR_REPO_PATTERN.test(parts[0])) {
      throw new StageError(
        "installation-scope",
        "input 'installation-repositories' wildcard must be in '<owner>/*' form"
      );
    }
    return {
      kind: "wildcard",
      ownerLower: parts[0].toLowerCase(),
      raw: single
    };
  }
  const reposLower = /* @__PURE__ */ new Set();
  for (const entry of entries) {
    const parts = entry.split("/");
    if (parts.length !== 2 || !parts[0] || !parts[1] || !OWNER_OR_REPO_PATTERN.test(parts[0]) || !OWNER_OR_REPO_PATTERN.test(parts[1])) {
      throw new StageError(
        "installation-scope",
        "input 'installation-repositories' entries must be in '<owner>/<repository>' form"
      );
    }
    reposLower.add(`${parts[0].toLowerCase()}/${parts[1].toLowerCase()}`);
  }
  return { kind: "exact", reposLower };
}
function parseMainInputs(env = process.env) {
  const appId = getInput("app-id", env);
  if (!APP_ID_PATTERN.test(appId)) {
    throw new StageError(
      "token-request",
      "input 'app-id' must be a numeric GitHub App ID"
    );
  }
  const vaultUrl = parseVaultUrl(getInput("vault-url", env));
  const keyName = getInput("key-name", env);
  if (!KEY_NAME_PATTERN.test(keyName)) {
    throw new StageError(
      "key-vault-sign",
      "input 'key-name' must be 1 to 127 letters, digits, or dashes"
    );
  }
  const keyVersionRaw = getInput("key-version", env);
  let keyVersion;
  if (keyVersionRaw) {
    if (!KEY_VERSION_PATTERN.test(keyVersionRaw)) {
      throw new StageError(
        "key-vault-sign",
        "input 'key-version' must contain only letters, digits, or dashes"
      );
    }
    keyVersion = keyVersionRaw;
  }
  const azureTenantId = getInput("azure-tenant-id", env);
  if (!TENANT_ID_PATTERN.test(azureTenantId)) {
    throw new StageError(
      "azure-sign-in",
      "input 'azure-tenant-id' is required and must be a valid tenant identifier"
    );
  }
  const azureClientId = getInput("azure-client-id", env);
  if (!CLIENT_ID_PATTERN.test(azureClientId)) {
    throw new StageError(
      "azure-sign-in",
      "input 'azure-client-id' is required"
    );
  }
  const ownerInput = getInput("owner", env);
  if (ownerInput && !OWNER_OR_REPO_PATTERN.test(ownerInput)) {
    throw new StageError(
      "installation-lookup",
      "input 'owner' must be a valid GitHub account name"
    );
  }
  const repositoriesInput = splitList(getInput("repositories", env));
  for (const repo of repositoriesInput) {
    if (!OWNER_OR_REPO_PATTERN.test(repo)) {
      throw new StageError(
        "token-request",
        "input 'repositories' entries must be repository names under owner without '/'"
      );
    }
  }
  let owner;
  let repositories;
  if (!ownerInput && repositoriesInput.length === 0) {
    const calling = parseCallingRepository(env);
    owner = calling.owner;
    repositories = [calling.repo];
  } else if (!ownerInput && repositoriesInput.length > 0) {
    const calling = parseCallingRepository(env);
    owner = calling.owner;
    repositories = repositoriesInput;
  } else if (ownerInput && repositoriesInput.length === 0) {
    owner = ownerInput;
    repositories = void 0;
  } else {
    owner = ownerInput;
    repositories = repositoriesInput;
  }
  const permissions = parsePermissions(env);
  const installationRepositories = parseInstallationRepositories(
    getInput("installation-repositories", env)
  );
  const skipRaw = getInput("skip-token-revoke", env).toLowerCase();
  let skipTokenRevoke = false;
  if (skipRaw === "true") {
    skipTokenRevoke = true;
  } else if (skipRaw === "" || skipRaw === "false") {
    skipTokenRevoke = false;
  } else {
    throw new StageError(
      "token-revoke",
      "input 'skip-token-revoke' must be 'true' or 'false'"
    );
  }
  const githubApiUrl = parseGithubApiUrl(
    getInput("github-api-url", env) || env.GITHUB_API_URL?.trim() || ""
  );
  return {
    appId,
    vaultUrl,
    keyName,
    keyVersion,
    azureTenantId,
    azureClientId,
    owner,
    repositories,
    permissions,
    installationRepositories,
    skipTokenRevoke,
    githubApiUrl
  };
}

// src/main.ts
async function runMain(env = process.env, deps = {}) {
  const fetchImpl = deps.fetch ?? fetch;
  const stdout = deps.stdout ?? process.stdout;
  const now = deps.now ?? Date.now;
  const config = parseMainInputs(env);
  const oidcToken = await requestActionsOidcToken(env, fetchImpl);
  const vaultAccessToken = await exchangeEntraAccessToken(
    config.azureTenantId,
    config.azureClientId,
    oidcToken,
    fetchImpl,
    deps.entraBaseUrl
  );
  const { signingInput, digestBase64Url } = buildAppJwtSigningInput(
    config.appId,
    now()
  );
  const signature = await signDigestWithKeyVault(
    config.vaultUrl,
    config.keyName,
    config.keyVersion,
    vaultAccessToken,
    digestBase64Url,
    fetchImpl
  );
  const appJwt = `${signingInput}.${signature}`;
  const installation = await lookupInstallation(
    config.githubApiUrl,
    appJwt,
    config.owner,
    config.repositories,
    fetchImpl
  );
  if (config.installationRepositories) {
    await verifyInstallationScope(
      config.githubApiUrl,
      appJwt,
      installation,
      config.owner,
      config.installationRepositories,
      fetchImpl
    );
  }
  const minted = await createInstallationToken(
    config.githubApiUrl,
    appJwt,
    installation.id,
    config.repositories,
    config.permissions,
    fetchImpl
  );
  maskValue(minted.token, stdout);
  saveState("token", minted.token, env);
  saveState("github-api-url", config.githubApiUrl, env);
  saveState(
    "skip-token-revoke",
    config.skipTokenRevoke ? "true" : "false",
    env
  );
  setOutput("token", minted.token, env);
  setOutput("installation-id", String(installation.id), env);
  setOutput("app-slug", installation.appSlug, env);
  setOutput("expires-at", minted.expiresAt, env);
  return {
    token: minted.token,
    installationId: installation.id,
    appSlug: installation.appSlug,
    expiresAt: minted.expiresAt
  };
}

// src/index.ts
runMain().catch((error) => {
  const message = error instanceof StageError ? error.message : "azure-key-vault-github-app-token failed with an unexpected error";
  writeError(message);
  process.exitCode = 1;
});
