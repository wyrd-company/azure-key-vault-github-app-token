import type { FetchLike } from "./azure.ts";
import { extractServiceErrorCode, StageError } from "./errors.ts";
import type { InstallationScopePolicy, PermissionLevel } from "./inputs.ts";

const GITHUB_API_VERSION = "2022-11-28";
const USER_AGENT = "wyrd-company-azure-key-vault-github-app-token";
const MAX_SCOPE_PAGES = 500;
const SAFE_REPO_FULL_NAME = /^[A-Za-z0-9._-]+\/[A-Za-z0-9._-]+$/;

export interface InstallationInfo {
  id: number;
  appSlug: string;
  repositorySelection: string;
}

export interface InstallationTokenResult {
  token: string;
  expiresAt: string;
}

function githubHeaders(bearerToken: string): Record<string, string> {
  return {
    Authorization: `Bearer ${bearerToken}`,
    Accept: "application/vnd.github+json",
    "X-GitHub-Api-Version": GITHUB_API_VERSION,
    "User-Agent": USER_AGENT,
  };
}

function parseInstallationPayload(
  bodyText: string,
  status: number,
): InstallationInfo {
  let parsed: unknown;
  try {
    parsed = JSON.parse(bodyText);
  } catch {
    throw new StageError(
      "installation-lookup",
      "GitHub returned invalid JSON for installation lookup",
      { status },
    );
  }
  if (!parsed || typeof parsed !== "object") {
    throw new StageError(
      "installation-lookup",
      "GitHub returned an unexpected installation payload",
      { status },
    );
  }
  const record = parsed as Record<string, unknown>;
  const id = record.id;
  const appSlug = record.app_slug;
  const repositorySelection = record.repository_selection;

  if (
    typeof id !== "number" ||
    !Number.isInteger(id) ||
    id <= 0 ||
    typeof appSlug !== "string" ||
    appSlug.length === 0 ||
    typeof repositorySelection !== "string"
  ) {
    throw new StageError(
      "installation-lookup",
      "GitHub installation response is missing required fields",
      { status },
    );
  }

  return { id, appSlug, repositorySelection };
}

export async function lookupInstallation(
  githubApiUrl: string,
  appJwt: string,
  owner: string,
  repositories: string[] | undefined,
  fetchImpl: FetchLike = fetch,
): Promise<InstallationInfo> {
  const encodedOwner = encodeURIComponent(owner);

  if (repositories && repositories.length === 1) {
    const repo = repositories[0] as string;
    const url = `${githubApiUrl}/repos/${encodedOwner}/${encodeURIComponent(repo)}/installation`;
    let response: Response;
    try {
      response = await fetchImpl(url, {
        method: "GET",
        headers: githubHeaders(appJwt),
      });
    } catch {
      throw new StageError(
        "installation-lookup",
        "network error while looking up repository installation",
      );
    }

    const bodyText = await response.text().catch(() => "");
    if (!response.ok) {
      throw new StageError(
        "installation-lookup",
        "failed to look up GitHub App installation for repository",
        {
          status: response.status,
          code: extractServiceErrorCode(bodyText, "github"),
        },
      );
    }
    return parseInstallationPayload(bodyText, response.status);
  }

  const orgUrl = `${githubApiUrl}/orgs/${encodedOwner}/installation`;
  let orgResponse: Response;
  try {
    orgResponse = await fetchImpl(orgUrl, {
      method: "GET",
      headers: githubHeaders(appJwt),
    });
  } catch {
    throw new StageError(
      "installation-lookup",
      "network error while looking up organization installation",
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
        code: extractServiceErrorCode(orgBody, "github"),
      },
    );
  }

  const userUrl = `${githubApiUrl}/users/${encodedOwner}/installation`;
  let userResponse: Response;
  try {
    userResponse = await fetchImpl(userUrl, {
      method: "GET",
      headers: githubHeaders(appJwt),
    });
  } catch {
    throw new StageError(
      "installation-lookup",
      "network error while looking up user installation",
    );
  }

  const userBody = await userResponse.text().catch(() => "");
  if (!userResponse.ok) {
    throw new StageError(
      "installation-lookup",
      "failed to look up GitHub App installation for owner",
      {
        status: userResponse.status,
        code: extractServiceErrorCode(userBody, "github"),
      },
    );
  }

  return parseInstallationPayload(userBody, userResponse.status);
}

function parseNextLink(
  linkHeader: string | null,
  expectedOrigin: string,
): string | undefined {
  if (!linkHeader) {
    return undefined;
  }
  const segments = linkHeader.split(",");
  for (const segment of segments) {
    const match = segment.match(/<([^>]+)>\s*;\s*rel="next"/i);
    if (match?.[1]) {
      let nextUrl: URL;
      try {
        nextUrl = new URL(match[1]);
      } catch {
        throw new StageError(
          "installation-scope",
          "GitHub pagination Link header contained an invalid URL",
        );
      }
      if (nextUrl.origin !== expectedOrigin) {
        throw new StageError(
          "installation-scope",
          "GitHub pagination Link header pointed to a different origin",
        );
      }
      return nextUrl.toString();
    }
  }
  return undefined;
}

export async function createInstallationToken(
  githubApiUrl: string,
  appJwt: string,
  installationId: number,
  repositories: string[] | undefined,
  permissions: Record<string, PermissionLevel> | undefined,
  fetchImpl: FetchLike = fetch,
  errorStage: "token-request" | "installation-scope" = "token-request",
): Promise<InstallationTokenResult> {
  const url = `${githubApiUrl}/app/installations/${installationId}/access_tokens`;
  const payload: Record<string, unknown> = {};
  if (repositories !== undefined) {
    payload.repositories = repositories;
  }
  if (permissions !== undefined) {
    payload.permissions = permissions;
  }

  let response: Response;
  try {
    response = await fetchImpl(url, {
      method: "POST",
      headers: {
        ...githubHeaders(appJwt),
        "Content-Type": "application/json",
      },
      body: JSON.stringify(payload),
    });
  } catch {
    throw new StageError(
      errorStage,
      "network error while requesting GitHub App installation token",
    );
  }

  const bodyText = await response.text().catch(() => "");
  if (!response.ok) {
    throw new StageError(
      errorStage,
      "GitHub App installation token request failed",
      {
        status: response.status,
        code: extractServiceErrorCode(bodyText, "github"),
      },
    );
  }

  let parsed: unknown;
  try {
    parsed = JSON.parse(bodyText);
  } catch {
    throw new StageError(
      errorStage,
      "GitHub returned invalid JSON for installation token",
      { status: response.status },
    );
  }

  if (!parsed || typeof parsed !== "object") {
    throw new StageError(
      errorStage,
      "GitHub returned an unexpected installation token payload",
      { status: response.status },
    );
  }

  const record = parsed as Record<string, unknown>;
  const token = record.token;
  const expiresAt = record.expires_at;

  if (
    typeof token !== "string" ||
    token.length === 0 ||
    typeof expiresAt !== "string" ||
    expiresAt.length === 0
  ) {
    throw new StageError(
      errorStage,
      "GitHub installation token response is missing required fields",
      { status: response.status },
    );
  }

  return { token, expiresAt };
}

export async function revokeInstallationToken(
  githubApiUrl: string,
  token: string,
  fetchImpl: FetchLike = fetch,
): Promise<void> {
  const url = `${githubApiUrl}/installation/token`;
  let response: Response;
  try {
    response = await fetchImpl(url, {
      method: "DELETE",
      headers: githubHeaders(token),
    });
  } catch {
    throw new StageError(
      "token-revoke",
      "network error while revoking GitHub App installation token",
    );
  }

  const bodyText = await response.text().catch(() => "");
  if (!response.ok) {
    throw new StageError(
      "token-revoke",
      "failed to revoke GitHub App installation token",
      {
        status: response.status,
        code: extractServiceErrorCode(bodyText, "github"),
      },
    );
  }
}

export async function verifyInstallationScope(
  githubApiUrl: string,
  appJwt: string,
  installation: InstallationInfo,
  owner: string,
  policy: InstallationScopePolicy,
  fetchImpl: FetchLike = fetch,
): Promise<void> {
  if (installation.repositorySelection === "all") {
    if (
      policy.kind === "wildcard" &&
      policy.ownerLower === owner.toLowerCase()
    ) {
      return;
    }
    throw new StageError(
      "installation-scope",
      `installation has repository_selection 'all', which is only permitted when 'installation-repositories' is '${owner}/*'`,
    );
  }

  const inspection = await createInstallationToken(
    githubApiUrl,
    appJwt,
    installation.id,
    undefined,
    { metadata: "read" },
    fetchImpl,
    "installation-scope",
  );

  const expectedOrigin = new URL(githubApiUrl).origin;
  const unexpected: string[] = [];
  let primaryError: unknown;
  let revokeError: unknown;

  try {
    let nextUrl: string | undefined =
      `${githubApiUrl}/installation/repositories?per_page=100`;
    let pageCount = 0;

    while (nextUrl) {
      pageCount += 1;
      if (pageCount > MAX_SCOPE_PAGES) {
        throw new StageError(
          "installation-scope",
          `exceeded maximum pagination depth (${MAX_SCOPE_PAGES}) while listing installation repositories`,
        );
      }

      let response: Response;
      try {
        response = await fetchImpl(nextUrl, {
          method: "GET",
          headers: githubHeaders(inspection.token),
        });
      } catch {
        throw new StageError(
          "installation-scope",
          "network error while listing installation repositories",
        );
      }

      const bodyText = await response.text().catch(() => "");
      if (!response.ok) {
        throw new StageError(
          "installation-scope",
          "failed to list installation repositories",
          {
            status: response.status,
            code: extractServiceErrorCode(bodyText, "github"),
          },
        );
      }

      let parsed: unknown;
      try {
        parsed = JSON.parse(bodyText);
      } catch {
        throw new StageError(
          "installation-scope",
          "GitHub returned invalid JSON while listing installation repositories",
          { status: response.status },
        );
      }

      const repos =
        parsed && typeof parsed === "object"
          ? (parsed as Record<string, unknown>).repositories
          : undefined;

      if (!Array.isArray(repos)) {
        throw new StageError(
          "installation-scope",
          "GitHub installation repositories response did not contain a repositories array",
          { status: response.status },
        );
      }

      for (const item of repos) {
        const fullName =
          item && typeof item === "object"
            ? (item as Record<string, unknown>).full_name
            : undefined;
        if (typeof fullName !== "string" || fullName.length === 0) {
          continue;
        }
        const lower = fullName.toLowerCase();
        const allowed =
          policy.kind === "wildcard"
            ? lower.startsWith(`${policy.ownerLower}/`)
            : policy.reposLower.has(lower);
        if (!allowed) {
          unexpected.push(
            SAFE_REPO_FULL_NAME.test(fullName)
              ? fullName
              : "<invalid-repository-name>",
          );
        }
      }

      nextUrl = parseNextLink(response.headers.get("link"), expectedOrigin);
    }

    if (unexpected.length > 0) {
      throw new StageError(
        "installation-scope",
        `installation reaches repositories outside 'installation-repositories': ${unexpected.join(", ")}`,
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

  if (primaryError !== undefined) {
    throw primaryError;
  }
  if (revokeError !== undefined) {
    throw revokeError;
  }
}
