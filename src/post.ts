import { writeError } from "./actions.ts";
import { StageError } from "./errors.ts";
import { runPost } from "./post-runner.ts";

runPost().catch((error: unknown) => {
  const message =
    error instanceof StageError
      ? error.message
      : "token-revoke: failed with an unexpected error";
  writeError(message);
  process.exitCode = 1;
});
