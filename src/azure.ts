import { createHash } from "node:crypto";
import type { Env } from "./actions.ts";
import { extractServiceErrorCode, StageError } from "./errors.ts";

export type FetchLike = typeof fetch;

const OIDC_AUDIENCE = "api://AzureADTokenExchange";
const KEY_VAULT_SCOPE = "https://vault.azure.net/.default";
const KEY_VAULT_API_VERSION = "7.4";
const DEFAULT_ENTRA_BASE_URL = "https://login.microsoftonline.com";

export function base64UrlEncode(input: Buffer | string): string {
  const buf = typeof input === "string" ? Buffer.from(input, "utf8") : input;
  return buf
    .toString("base64")
    .replace(/\+/g, "-")
    .replace(/\//g, "_")
    .replace(/=+$/g, "");
}

export function stripBase64UrlPadding(value: string): string {
  return value.replace(/=+$/g, "");
}

export async function requestActionsOidcToken(
  env: Env,
  fetchImpl: FetchLike = fetch,
): Promise<string> {
  const requestUrlRaw = env.ACTIONS_ID_TOKEN_REQUEST_URL?.trim();
  const requestToken = env.ACTIONS_ID_TOKEN_REQUEST_TOKEN?.trim();

  if (!requestUrlRaw || !requestToken) {
    throw new StageError(
      "azure-sign-in",
      "GitHub Actions OIDC environment is unavailable; ensure the job grants 'id-token: write'",
    );
  }

  let requestUrl: URL;
  try {
    requestUrl = new URL(requestUrlRaw);
  } catch {
    throw new StageError(
      "azure-sign-in",
      "ACTIONS_ID_TOKEN_REQUEST_URL is not a valid URL",
    );
  }
  requestUrl.searchParams.set("audience", OIDC_AUDIENCE);

  let response: Response;
  try {
    response = await fetchImpl(requestUrl.toString(), {
      method: "GET",
      headers: {
        Authorization: `Bearer ${requestToken}`,
        Accept: "application/json",
      },
    });
  } catch {
    throw new StageError(
      "azure-sign-in",
      "network error while requesting GitHub Actions OIDC token",
    );
  }

  const bodyText = await response.text().catch(() => "");
  if (!response.ok) {
    throw new StageError(
      "azure-sign-in",
      "failed to obtain GitHub Actions OIDC token",
      {
        status: response.status,
        code: extractServiceErrorCode(bodyText, "entra"),
      },
    );
  }

  let parsed: unknown;
  try {
    parsed = JSON.parse(bodyText);
  } catch {
    throw new StageError(
      "azure-sign-in",
      "GitHub Actions OIDC endpoint returned invalid JSON",
      { status: response.status },
    );
  }

  const oidcToken =
    parsed && typeof parsed === "object"
      ? (parsed as Record<string, unknown>).value
      : undefined;

  if (typeof oidcToken !== "string" || oidcToken.length === 0) {
    throw new StageError(
      "azure-sign-in",
      "GitHub Actions OIDC response did not contain a token",
      { status: response.status },
    );
  }

  return oidcToken;
}

export async function exchangeEntraAccessToken(
  tenantId: string,
  clientId: string,
  oidcToken: string,
  fetchImpl: FetchLike = fetch,
  entraBaseUrl: string = DEFAULT_ENTRA_BASE_URL,
): Promise<string> {
  const base = entraBaseUrl.replace(/\/+$/, "");
  const tokenUrl = `${base}/${encodeURIComponent(tenantId)}/oauth2/v2.0/token`;

  const form = new URLSearchParams({
    grant_type: "client_credentials",
    client_id: clientId,
    client_assertion_type:
      "urn:ietf:params:oauth:client-assertion-type:jwt-bearer",
    client_assertion: oidcToken,
    scope: KEY_VAULT_SCOPE,
  });

  let response: Response;
  try {
    response = await fetchImpl(tokenUrl, {
      method: "POST",
      headers: {
        "Content-Type": "application/x-www-form-urlencoded",
        Accept: "application/json",
      },
      body: form.toString(),
    });
  } catch {
    throw new StageError(
      "azure-sign-in",
      "network error while exchanging OIDC token with Microsoft Entra ID",
    );
  }

  const bodyText = await response.text().catch(() => "");
  if (!response.ok) {
    throw new StageError(
      "azure-sign-in",
      "Microsoft Entra ID token exchange failed",
      {
        status: response.status,
        code: extractServiceErrorCode(bodyText, "entra"),
      },
    );
  }

  let parsed: unknown;
  try {
    parsed = JSON.parse(bodyText);
  } catch {
    throw new StageError(
      "azure-sign-in",
      "Microsoft Entra ID returned invalid JSON",
      { status: response.status },
    );
  }

  const accessToken =
    parsed && typeof parsed === "object"
      ? (parsed as Record<string, unknown>).access_token
      : undefined;

  if (typeof accessToken !== "string" || accessToken.length === 0) {
    throw new StageError(
      "azure-sign-in",
      "Microsoft Entra ID response did not contain an access token",
      { status: response.status },
    );
  }

  return accessToken;
}

export function buildAppJwtSigningInput(
  appId: string,
  nowMs: number = Date.now(),
): { signingInput: string; digestBase64Url: string } {
  const nowSec = Math.floor(nowMs / 1000);
  const header = { alg: "RS256", typ: "JWT" };
  const payload = {
    iat: nowSec - 60,
    exp: nowSec + 540,
    iss: String(appId),
  };

  const signingInput = `${base64UrlEncode(JSON.stringify(header))}.${base64UrlEncode(JSON.stringify(payload))}`;
  const digest = createHash("sha256").update(signingInput, "utf8").digest();
  return {
    signingInput,
    digestBase64Url: base64UrlEncode(digest),
  };
}

export async function signDigestWithKeyVault(
  vaultUrl: string,
  keyName: string,
  keyVersion: string | undefined,
  vaultAccessToken: string,
  digestBase64Url: string,
  fetchImpl: FetchLike = fetch,
): Promise<string> {
  const versionSegment = keyVersion ? encodeURIComponent(keyVersion) : "";
  // When key-version is omitted, keep the empty version segment (`/keys/<name>//sign`)
  // to match the Azure Key Vault REST API and Azure SDK convention for latest enabled version.
  const signUrl = `${vaultUrl}/keys/${encodeURIComponent(keyName)}/${versionSegment}/sign?api-version=${KEY_VAULT_API_VERSION}`;

  let response: Response;
  try {
    response = await fetchImpl(signUrl, {
      method: "POST",
      headers: {
        Authorization: `Bearer ${vaultAccessToken}`,
        "Content-Type": "application/json",
        Accept: "application/json",
      },
      body: JSON.stringify({
        alg: "RS256",
        value: digestBase64Url,
      }),
    });
  } catch {
    throw new StageError(
      "key-vault-sign",
      "network error while calling Azure Key Vault sign endpoint",
    );
  }

  const bodyText = await response.text().catch(() => "");
  if (!response.ok) {
    throw new StageError(
      "key-vault-sign",
      "Azure Key Vault sign request failed",
      {
        status: response.status,
        code: extractServiceErrorCode(bodyText, "key-vault"),
      },
    );
  }

  let parsed: unknown;
  try {
    parsed = JSON.parse(bodyText);
  } catch {
    throw new StageError(
      "key-vault-sign",
      "Azure Key Vault returned invalid JSON",
      { status: response.status },
    );
  }

  const signature =
    parsed && typeof parsed === "object"
      ? (parsed as Record<string, unknown>).value
      : undefined;

  if (typeof signature !== "string" || signature.length === 0) {
    throw new StageError(
      "key-vault-sign",
      "Azure Key Vault sign response did not contain a signature",
      { status: response.status },
    );
  }

  return stripBase64UrlPadding(signature);
}
