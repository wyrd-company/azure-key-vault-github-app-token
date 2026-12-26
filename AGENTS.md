# AGENTS.md

## Orient

`wyrd-company/azure-key-vault-github-app-token` is a zero-runtime-dependency Node 24 GitHub Action that mints scoped GitHub App installation tokens by signing the App JWT in Azure Key Vault via Microsoft Entra ID federated OIDC.

```tree
.
├── action.yml         # Action metadata, inputs, outputs, and node24 main/post entrypoints
├── src/               # TypeScript implementation (zero runtime npm dependencies)
├── dist/              # Committed esbuild ESM bundles (dist/index.js, dist/post.js)
├── scripts/           # Build, commit-msg, and license check scripts
└── tests/             # Node test runner unit and integration tests
```

## Thar be Dragons

- **Committed `dist/` bundles:** GitHub Actions executes `dist/index.js` and `dist/post.js` directly. Run `task build` after any `src/` edit; `task check` fails if `dist/` drifts from `src/`.
- **Zero token leakage:** Never log or include OIDC tokens, Entra access tokens, Key Vault signatures, App JWTs, installation tokens, or raw HTTP request/response bodies in any error message or log output. Mask the installation token with `::add-mask::` before writing it to `GITHUB_OUTPUT` or `GITHUB_STATE`.
- **Key Vault latest-version URL:** When `key-version` is omitted, the Key Vault sign endpoint must keep the empty version segment (`POST <vault-url>/keys/<key-name>//sign?api-version=7.4`), matching the Azure SDK convention.
- **Installation scope inspection:** When `installation-repositories` is set and `repository_selection` is not `all`, always revoke the temporary `metadata: read` inspection token in a `finally` block even when scope verification fails.
