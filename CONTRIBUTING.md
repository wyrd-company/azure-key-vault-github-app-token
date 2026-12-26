# Contributing

## Reporting an issue

Open a GitHub issue with the failing stage name, HTTP status, and error code (never include tokens, OIDC assertions, or signatures).

## Proposing a change

Open a pull request targeting `main` using Conventional Commit subjects. Every pull request runs `task check` in CI and requires an approving review before merge.

## Setting up

Install Node.js (version in `.node-version`), `pnpm`, `task`, `uv`, `actionlint`, and `lefthook`, then run:

```sh
task setup
task hooks:install
```

## Checking a change

Run all checks locally before pushing:

```sh
task build
task check
```

Run `task format` to format TypeScript, Markdown, and YAML files.
