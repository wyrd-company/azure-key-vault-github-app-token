import { randomBytes } from "node:crypto";
import { appendFileSync } from "node:fs";

export type Env = Record<string, string | undefined>;

export interface OutputWriter {
  write(chunk: string): void;
}

function escapeCommandValue(value: string): string {
  return value.replace(/%/g, "%25").replace(/\r/g, "%0D").replace(/\n/g, "%0A");
}

function appendFileCommand(
  filePath: string,
  name: string,
  value: string,
): void {
  const delimiter = `ghadelimiter_${randomBytes(16).toString("hex")}`;
  const payload = `${name}<<${delimiter}\n${value}\n${delimiter}\n`;
  appendFileSync(filePath, payload, { encoding: "utf8" });
}

export function getInput(name: string, env: Env = process.env): string {
  const key = `INPUT_${name.replace(/ /g, "_").toUpperCase()}`;
  const raw = env[key];
  return raw === undefined ? "" : raw.trim();
}

export function maskValue(
  value: string,
  stdout: OutputWriter = process.stdout,
): void {
  if (!value) {
    return;
  }
  stdout.write(`::add-mask::${escapeCommandValue(value)}\n`);
}

export function writeError(
  message: string,
  stdout: OutputWriter = process.stdout,
): void {
  stdout.write(`::error::${escapeCommandValue(message)}\n`);
}

export function writeWarning(
  message: string,
  stdout: OutputWriter = process.stdout,
): void {
  stdout.write(`::warning::${escapeCommandValue(message)}\n`);
}

export function setOutput(
  name: string,
  value: string,
  env: Env = process.env,
): void {
  const filePath = env.GITHUB_OUTPUT;
  if (!filePath) {
    throw new Error("GITHUB_OUTPUT environment variable is not set");
  }
  appendFileCommand(filePath, name, value);
}

export function saveState(
  name: string,
  value: string,
  env: Env = process.env,
): void {
  const filePath = env.GITHUB_STATE;
  if (!filePath) {
    throw new Error("GITHUB_STATE environment variable is not set");
  }
  appendFileCommand(filePath, name, value);
}

export function getState(name: string, env: Env = process.env): string {
  const raw = env[`STATE_${name}`];
  return raw === undefined ? "" : raw.trim();
}
