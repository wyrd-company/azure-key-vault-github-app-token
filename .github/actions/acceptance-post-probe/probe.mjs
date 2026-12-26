import { readFileSync, unlinkSync } from "node:fs";

const tokenFile = process.env["INPUT_TOKEN-FILE"]?.trim();
const apiUrl = (process.env.GITHUB_API_URL || "https://api.github.com").replace(
  /\/+$/,
  "",
);
const repo = process.env.GITHUB_REPOSITORY?.trim();

if (!tokenFile || !repo) {
  console.error("::error::acceptance-post-probe missing token-file or repo");
  process.exit(1);
}

let token = "";
try {
  token = readFileSync(tokenFile, "utf8").trim();
} finally {
  try {
    unlinkSync(tokenFile);
  } catch {
    // Ignore if already absent.
  }
}

if (!token) {
  console.error("::error::acceptance-post-probe found empty token file");
  process.exit(1);
}

const response = await fetch(`${apiUrl}/repos/${repo}`, {
  headers: {
    Authorization: `Bearer ${token}`,
    Accept: "application/vnd.github+json",
    "X-GitHub-Api-Version": "2022-11-28",
  },
});

if (response.status !== 401) {
  console.error(
    `::error::expected HTTP 401 after action post-step revocation, got HTTP ${response.status}`,
  );
  process.exit(1);
}
