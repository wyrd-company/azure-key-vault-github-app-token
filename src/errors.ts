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

const SAFE_ERROR_CODE = /^[A-Za-z0-9_.-]{1,64}$/;

export class StageError extends Error {
  readonly stage: Stage;
  readonly status?: number;
  readonly code?: string;

  constructor(stage: Stage, detail: string, details: StageErrorDetails = {}) {
    const parts: string[] = [];
    if (details.status !== undefined) {
      parts.push(`HTTP ${details.status}`);
    }
    if (details.code !== undefined && SAFE_ERROR_CODE.test(details.code)) {
      parts.push(`code=${details.code}`);
    }
    const suffix = parts.length > 0 ? ` (${parts.join(", ")})` : "";
    super(`${stage}: ${detail}${suffix}`);
    this.name = "StageError";
    this.stage = stage;
    this.status = details.status;
    this.code = details.code;
  }
}

export type ServiceKind = "entra" | "key-vault" | "github";

function safeCode(value: unknown): string | undefined {
  if (typeof value !== "string") {
    return undefined;
  }
  const trimmed = value.trim();
  return SAFE_ERROR_CODE.test(trimmed) ? trimmed : undefined;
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
    return safeCode(record.error);
  }

  if (kind === "key-vault") {
    const errObj = record.error;
    if (errObj && typeof errObj === "object") {
      return safeCode((errObj as Record<string, unknown>).code);
    }
    return undefined;
  }

  // GitHub REST API error payloads may have `errors[0].code` or `status`.
  if (Array.isArray(record.errors) && record.errors.length > 0) {
    const first = record.errors[0];
    if (first && typeof first === "object") {
      const code = safeCode((first as Record<string, unknown>).code);
      if (code) {
        return code;
      }
    }
  }
  return safeCode(record.code);
}
