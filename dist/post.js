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
var SAFE_ERROR_CODE = /^[A-Za-z0-9_.-]{1,64}$/;
var StageError = class extends Error {
  stage;
  status;
  code;
  constructor(stage, detail, details = {}) {
    const parts = [];
    if (details.status !== void 0) {
      parts.push(`HTTP ${details.status}`);
    }
    if (details.code !== void 0 && SAFE_ERROR_CODE.test(details.code)) {
      parts.push(`code=${details.code}`);
    }
    const suffix = parts.length > 0 ? ` (${parts.join(", ")})` : "";
    super(`${stage}: ${detail}${suffix}`);
    this.name = "StageError";
    this.stage = stage;
    this.status = details.status;
    this.code = details.code;
  }
};
function safeCode(value) {
  if (typeof value !== "string") {
    return void 0;
  }
  const trimmed = value.trim();
  return SAFE_ERROR_CODE.test(trimmed) ? trimmed : void 0;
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
    return safeCode(record.error);
  }
  if (kind === "key-vault") {
    const errObj = record.error;
    if (errObj && typeof errObj === "object") {
      return safeCode(errObj.code);
    }
    return void 0;
  }
  if (Array.isArray(record.errors) && record.errors.length > 0) {
    const first = record.errors[0];
    if (first && typeof first === "object") {
      const code = safeCode(first.code);
      if (code) {
        return code;
      }
    }
  }
  return safeCode(record.code);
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
