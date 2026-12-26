import { mkdir, readFile, writeFile } from "node:fs/promises";
import path from "node:path";
import { build } from "esbuild";

const checkOnly = process.argv.includes("--check");
const rootDir = process.cwd();

const entrypoints = [
  { entry: "src/index.ts", out: "dist/index.js" },
  { entry: "src/post.ts", out: "dist/post.js" },
];

let outOfDate = false;

for (const { entry, out } of entrypoints) {
  const result = await build({
    entryPoints: [path.join(rootDir, entry)],
    bundle: true,
    platform: "node",
    target: "node24",
    format: "esm",
    sourcemap: false,
    minify: false,
    legalComments: "none",
    write: false,
  });

  const output = result.outputFiles[0];
  if (!output) {
    throw new Error(`esbuild produced no output for ${entry}`);
  }

  const outPath = path.join(rootDir, out);
  if (checkOnly) {
    let existing = "";
    try {
      existing = await readFile(outPath, "utf8");
    } catch {
      existing = "";
    }
    if (existing !== output.text) {
      console.error(`${out} is out of date; run 'task build' to update it.`);
      outOfDate = true;
    }
  } else {
    await mkdir(path.dirname(outPath), { recursive: true });
    await writeFile(outPath, output.text, "utf8");
  }
}

if (outOfDate) {
  process.exit(1);
}
