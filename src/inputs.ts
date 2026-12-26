import { type Env, getInput } from "./actions.ts";
import { StageError } from "./errors.ts";

export type PermissionLevel = "read" | "write" | "admin";

export type InstallationScopePolicy =
  | { kind: "wildcard"; ownerLower: string; raw: string }
  | { kind: "exact"; reposLower: Set<string> };

export interface MainConfig {
  appId: string;
  vaultUrl: string;
  keyName: string;
  keyVersion?: string;
  azureTenantId: string;
  azureClientId: string;
  owner: string;
  repositories?: string[];
  permissions?: Record<string, PermissionLevel>;
  installationRepositories?: InstallationScopePolicy;
  skipTokenRevoke: boolean;
  githubApiUrl: string;
}

const APP_ID_PATTERN = /^\d+$/;
const KEY_NAME_PATTERN = /^[A-Za-z0-9-]{1,127}$/;
const KEY_VERSION_PATTERN = /^[A-Za-z0-9-]+$/;
const TENANT_ID_PATTERN = /^[A-Za-z0-9.-]{1,128}$/;
const CLIENT_ID_PATTERN = /^\S+$/;
const OWNER_OR_REPO_PATTERN = /^[A-Za-z0-9._-]+$/;
const PERMISSION_LEVELS = new Set<PermissionLevel>(["read", "write", "admin"]);

function splitList(raw: string): string[] {
  return raw
    .split(/[,\r\n]+/)
    .map((item) => item.trim())
    .filter((item) => item.length > 0);
}

function parseVaultUrl(raw: string): string {
  if (!raw) {
    throw new StageError("key-vault-sign", "input 'vault-url' is required");
  }
  let parsed: URL;
  try {
    parsed = new URL(raw);
  } catch {
    throw new StageError(
      "key-vault-sign",
      "input 'vault-url' must be a valid https:// URL with no path",
    );
  }
  if (
    parsed.protocol !== "https:" ||
    !parsed.hostname ||
    parsed.username !== "" ||
    parsed.password !== "" ||
    parsed.search !== "" ||
    parsed.hash !== "" ||
    parsed.pathname !== "/"
  ) {
    throw new StageError(
      "key-vault-sign",
      "input 'vault-url' must use https:// with a host and no path, query, or fragment",
    );
  }
  return parsed.origin;
}

function parseGithubApiUrl(raw: string): string {
  const candidate = raw || "https://api.github.com";
  let parsed: URL;
  try {
    parsed = new URL(candidate);
  } catch {
    throw new StageError(
      "installation-lookup",
      "input 'github-api-url' must be a valid http(s) URL",
    );
  }
  if (
    (parsed.protocol !== "https:" && parsed.protocol !== "http:") ||
    !parsed.hostname ||
    parsed.username !== "" ||
    parsed.password !== "" ||
    parsed.search !== "" ||
    parsed.hash !== ""
  ) {
    throw new StageError(
      "installation-lookup",
      "input 'github-api-url' must be a valid http(s) URL without credentials, query, or fragment",
    );
  }
  return parsed.toString().replace(/\/+$/, "");
}

function parseCallingRepository(env: Env): { owner: string; repo: string } {
  const full = env.GITHUB_REPOSITORY?.trim() ?? "";
  const parts = full.split("/");
  if (parts.length !== 2 || !parts[0] || !parts[1]) {
    throw new StageError(
      "installation-lookup",
      "GITHUB_REPOSITORY must be set to '<owner>/<repository>' when 'owner' is not provided",
    );
  }
  return { owner: parts[0], repo: parts[1] };
}

function parsePermissions(
  env: Env,
): Record<string, PermissionLevel> | undefined {
  const prefix = "INPUT_PERMISSION-";
  const result: Record<string, PermissionLevel> = {};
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
      throw new StageError(
        "token-request",
        `invalid permission input name '${key}'`,
      );
    }
    if (!PERMISSION_LEVELS.has(value as PermissionLevel)) {
      throw new StageError(
        "token-request",
        `input 'permission-${suffix}' must be one of read, write, or admin`,
      );
    }
    const apiName = suffix.replace(/-/g, "_");
    result[apiName] = value as PermissionLevel;
    count += 1;
  }

  return count > 0 ? result : undefined;
}

function parseInstallationRepositories(
  raw: string,
): InstallationScopePolicy | undefined {
  const entries = splitList(raw);
  if (entries.length === 0) {
    return undefined;
  }

  const wildcardEntries = entries.filter((entry) => entry.includes("*"));
  if (wildcardEntries.length > 0) {
    if (entries.length !== 1) {
      throw new StageError(
        "installation-scope",
        "input 'installation-repositories' may use '*' only as a single '<owner>/*' entry",
      );
    }
    const single = entries[0] as string;
    const parts = single.split("/");
    if (
      parts.length !== 2 ||
      parts[1] !== "*" ||
      !parts[0] ||
      !OWNER_OR_REPO_PATTERN.test(parts[0])
    ) {
      throw new StageError(
        "installation-scope",
        "input 'installation-repositories' wildcard must be in '<owner>/*' form",
      );
    }
    return {
      kind: "wildcard",
      ownerLower: parts[0].toLowerCase(),
      raw: single,
    };
  }

  const reposLower = new Set<string>();
  for (const entry of entries) {
    const parts = entry.split("/");
    if (
      parts.length !== 2 ||
      !parts[0] ||
      !parts[1] ||
      !OWNER_OR_REPO_PATTERN.test(parts[0]) ||
      !OWNER_OR_REPO_PATTERN.test(parts[1])
    ) {
      throw new StageError(
        "installation-scope",
        `input 'installation-repositories' entry '${entry}' must be in '<owner>/<repository>' form`,
      );
    }
    reposLower.add(`${parts[0].toLowerCase()}/${parts[1].toLowerCase()}`);
  }

  return { kind: "exact", reposLower };
}

export function parseMainInputs(env: Env = process.env): MainConfig {
  const appId = getInput("app-id", env);
  if (!APP_ID_PATTERN.test(appId)) {
    throw new StageError(
      "token-request",
      "input 'app-id' must be a numeric GitHub App ID",
    );
  }

  const vaultUrl = parseVaultUrl(getInput("vault-url", env));

  const keyName = getInput("key-name", env);
  if (!KEY_NAME_PATTERN.test(keyName)) {
    throw new StageError(
      "key-vault-sign",
      "input 'key-name' must be 1 to 127 letters, digits, or dashes",
    );
  }

  const keyVersionRaw = getInput("key-version", env);
  let keyVersion: string | undefined;
  if (keyVersionRaw) {
    if (!KEY_VERSION_PATTERN.test(keyVersionRaw)) {
      throw new StageError(
        "key-vault-sign",
        "input 'key-version' must contain only letters, digits, or dashes",
      );
    }
    keyVersion = keyVersionRaw;
  }

  const azureTenantId = getInput("azure-tenant-id", env);
  if (!TENANT_ID_PATTERN.test(azureTenantId)) {
    throw new StageError(
      "azure-sign-in",
      "input 'azure-tenant-id' is required and must be a valid tenant identifier",
    );
  }

  const azureClientId = getInput("azure-client-id", env);
  if (!CLIENT_ID_PATTERN.test(azureClientId)) {
    throw new StageError(
      "azure-sign-in",
      "input 'azure-client-id' is required",
    );
  }

  const ownerInput = getInput("owner", env);
  if (ownerInput && !OWNER_OR_REPO_PATTERN.test(ownerInput)) {
    throw new StageError(
      "installation-lookup",
      "input 'owner' must be a valid GitHub account name",
    );
  }

  const repositoriesInput = splitList(getInput("repositories", env));
  for (const repo of repositoriesInput) {
    if (!OWNER_OR_REPO_PATTERN.test(repo)) {
      throw new StageError(
        "token-request",
        `input 'repositories' entry '${repo}' must be a repository name under owner without '/'`,
      );
    }
  }

  let owner: string;
  let repositories: string[] | undefined;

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
    repositories = undefined;
  } else {
    owner = ownerInput;
    repositories = repositoriesInput;
  }

  const permissions = parsePermissions(env);
  const installationRepositories = parseInstallationRepositories(
    getInput("installation-repositories", env),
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
      "input 'skip-token-revoke' must be 'true' or 'false'",
    );
  }

  const githubApiUrl = parseGithubApiUrl(
    getInput("github-api-url", env) || env.GITHUB_API_URL?.trim() || "",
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
    githubApiUrl,
  };
}
