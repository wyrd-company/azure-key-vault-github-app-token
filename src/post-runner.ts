import { type Env, getState, maskValue, type OutputWriter } from "./actions.ts";
import type { FetchLike } from "./azure.ts";
import { revokeInstallationToken } from "./github.ts";

export interface PostRuntimeDeps {
  fetch?: FetchLike;
  stdout?: OutputWriter;
}

export async function runPost(
  env: Env = process.env,
  deps: PostRuntimeDeps = {},
): Promise<boolean> {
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

  const githubApiUrl =
    getState("github-api-url", env) ||
    env.GITHUB_API_URL?.trim().replace(/\/+$/, "") ||
    "https://api.github.com";

  await revokeInstallationToken(githubApiUrl, token, fetchImpl);
  return true;
}
