import { writeError } from "./actions.ts";
import { StageError } from "./errors.ts";
import { runMain } from "./main.ts";

runMain().catch((error: unknown) => {
  const message =
    error instanceof StageError
      ? error.message
      : "azure-key-vault-github-app-token failed with an unexpected error";
  writeError(message);
  process.exitCode = 1;
});
