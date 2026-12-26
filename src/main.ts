import {
  type Env,
  maskValue,
  type OutputWriter,
  saveState,
  setOutput,
} from "./actions.ts";
import {
  buildAppJwtSigningInput,
  exchangeEntraAccessToken,
  type FetchLike,
  requestActionsOidcToken,
  signDigestWithKeyVault,
} from "./azure.ts";
import {
  createInstallationToken,
  lookupInstallation,
  verifyInstallationScope,
} from "./github.ts";
import { parseMainInputs } from "./inputs.ts";

export interface MainRuntimeDeps {
  fetch?: FetchLike;
  entraBaseUrl?: string;
  now?: () => number;
  stdout?: OutputWriter;
}

export interface MainResult {
  token: string;
  installationId: number;
  appSlug: string;
  expiresAt: string;
}

export async function runMain(
  env: Env = process.env,
  deps: MainRuntimeDeps = {},
): Promise<MainResult> {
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
    deps.entraBaseUrl,
  );

  const { signingInput, digestBase64Url } = buildAppJwtSigningInput(
    config.appId,
    now(),
  );
  const signature = await signDigestWithKeyVault(
    config.vaultUrl,
    config.keyName,
    config.keyVersion,
    vaultAccessToken,
    digestBase64Url,
    fetchImpl,
  );
  const appJwt = `${signingInput}.${signature}`;

  const installation = await lookupInstallation(
    config.githubApiUrl,
    appJwt,
    config.owner,
    config.repositories,
    fetchImpl,
  );

  if (config.installationRepositories) {
    await verifyInstallationScope(
      config.githubApiUrl,
      appJwt,
      installation,
      config.owner,
      config.installationRepositories,
      fetchImpl,
    );
  }

  const minted = await createInstallationToken(
    config.githubApiUrl,
    appJwt,
    installation.id,
    config.repositories,
    config.permissions,
    fetchImpl,
  );

  // Mask the installation token BEFORE writing it to GITHUB_OUTPUT or GITHUB_STATE.
  maskValue(minted.token, stdout);

  saveState("token", minted.token, env);
  saveState("github-api-url", config.githubApiUrl, env);
  saveState(
    "skip-token-revoke",
    config.skipTokenRevoke ? "true" : "false",
    env,
  );

  setOutput("token", minted.token, env);
  setOutput("installation-id", String(installation.id), env);
  setOutput("app-slug", installation.appSlug, env);
  setOutput("expires-at", minted.expiresAt, env);

  return {
    token: minted.token,
    installationId: installation.id,
    appSlug: installation.appSlug,
    expiresAt: minted.expiresAt,
  };
}
