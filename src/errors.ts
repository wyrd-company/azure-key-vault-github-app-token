export type Stage =
  | "azure-sign-in"
  | "key-vault-sign"
  | "installation-lookup"
  | "installation-scope"
  | "token-request"
  | "token-revoke";

export interface StageErrorDetails {
  status?: number;
  code?: string;
}

const ENTRA_ERROR_CODES = new Set([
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
  "unsupported_grant_type",
]);

const KEY_VAULT_ERROR_CODES = new Set([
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
  "VaultNotFound",
]);

const GITHUB_ERROR_CODES = new Set([
  "already_exists",
  "custom",
  "forbidden",
  "invalid",
  "missing",
  "missing_field",
  "not_found",
  "unauthorized",
  "unprocessable",
]);

const ALL_RECOGNIZED_CODES = new Set([
  ...ENTRA_ERROR_CODES,
  ...KEY_VAULT_ERROR_CODES,
  ...GITHUB_ERROR_CODES,
]);

export class StageError extends Error {
  readonly stage: Stage;
  readonly status?: number;
  readonly code?: string;

  constructor(stage: Stage, detail: string, details: StageErrorDetails = {}) {
    const parts: string[] = [];
    if (details.status !== undefined) {
      parts.push(`HTTP ${details.status}`);
    }
    const recognizedCode =
      details.code !== undefined && ALL_RECOGNIZED_CODES.has(details.code)
        ? details.code
        : undefined;
    if (recognizedCode !== undefined) {
      parts.push(`code=${recognizedCode}`);
    }
    const suffix = parts.length > 0 ? ` (${parts.join(", ")})` : "";
    super(`${stage}: ${detail}${suffix}`);
    this.name = "StageError";
    this.stage = stage;
    this.status = details.status;
    this.code = recognizedCode;
  }
}

export type ServiceKind = "entra" | "key-vault" | "github";

function allowedCode(
  value: unknown,
  allowlist: Set<string>,
): string | undefined {
  if (typeof value !== "string") {
    return undefined;
  }
  const trimmed = value.trim();
  return allowlist.has(trimmed) ? trimmed : undefined;
}

export function extractServiceErrorCode(
  bodyText: string,
  kind: ServiceKind,
): string | undefined {
  if (!bodyText) {
    return undefined;
  }
  let parsed: unknown;
  try {
    parsed = JSON.parse(bodyText);
  } catch {
    return undefined;
  }
  if (!parsed || typeof parsed !== "object") {
    return undefined;
  }
  const record = parsed as Record<string, unknown>;

  if (kind === "entra") {
    return allowedCode(record.error, ENTRA_ERROR_CODES);
  }

  if (kind === "key-vault") {
    const errObj = record.error;
    if (errObj && typeof errObj === "object") {
      return allowedCode(
        (errObj as Record<string, unknown>).code,
        KEY_VAULT_ERROR_CODES,
      );
    }
    return undefined;
  }

  if (Array.isArray(record.errors) && record.errors.length > 0) {
    const first = record.errors[0];
    if (first && typeof first === "object") {
      const code = allowedCode(
        (first as Record<string, unknown>).code,
        GITHUB_ERROR_CODES,
      );
      if (code) {
        return code;
      }
    }
  }
  return allowedCode(record.code, GITHUB_ERROR_CODES);
}
