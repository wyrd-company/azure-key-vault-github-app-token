// src/actions.ts
function escapeCommandValue(value) {
  return value.replace(/%/g, "%25").replace(/\r/g, "%0D").replace(/\n/g, "%0A");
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
function getState(name, env = process.env) {
  const raw = env[`STATE_${name}`];
  return raw === void 0 ? "" : raw.trim();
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

// src/github.ts
var GITHUB_API_VERSION = "2022-11-28";
var USER_AGENT = "wyrd-company-azure-key-vault-github-app-token";
function githubHeaders(bearerToken) {
  return {
    Authorization: `Bearer ${bearerToken}`,
    Accept: "application/vnd.github+json",
    "X-GitHub-Api-Version": GITHUB_API_VERSION,
    "User-Agent": USER_AGENT
  };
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

// src/post-runner.ts
async function runPost(env = process.env, deps = {}) {
  const fetchImpl = deps.fetch ?? fetch;
  const stdout = deps.stdout ?? process.stdout;
  const skip = getState("skip-token-revoke", env).toLowerCase() === "true";
  const token = getState("token", env);
  if (!token) {
    return false;
  }
  maskValue(token, stdout);
  if (skip) {
    return false;
  }
  const githubApiUrl = getState("github-api-url", env) || env.GITHUB_API_URL?.trim().replace(/\/+$/, "") || "https://api.github.com";
  await revokeInstallationToken(githubApiUrl, token, fetchImpl);
  return true;
}

// src/post.ts
runPost().catch((error) => {
  const message = error instanceof StageError ? error.message : "token-revoke: failed with an unexpected error";
  writeError(message);
  process.exitCode = 1;
});
