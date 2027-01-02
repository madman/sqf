// Install only the supplied local package in a clean consumer directory.
import { execFileSync } from "node:child_process";
import {
  copyFileSync,
  mkdtempSync,
  rmSync,
  writeFileSync,
  realpathSync,
  existsSync,
} from "node:fs";
import { tmpdir } from "node:os";
import { resolve, join } from "node:path";
import { platformPair } from "./platform.mjs";
platformPair();
const [archive, destination, flag] = process.argv.slice(2);
if (!archive || !destination || (flag && flag !== "--regression")) {
  throw new Error(
    "Usage: node run.mjs PACKAGE.tgz NEW_OUTPUT_DIR [--regression]",
  );
}
const tgz = realpathSync(archive);
const output = resolve(destination);
if (existsSync(output)) throw new Error("Choose a new output directory");
const cwd = mkdtempSync(join(tmpdir(), "sqf consumer "));
try {
  const files = [
    "pilot",
    "factory",
    "platform",
    "worker",
    "provider",
    "profile",
    "create-rust-pack",
  ];
  if (flag) files.push("regression");
  for (const file of files)
    copyFileSync(
      new URL("./" + file + ".mjs", import.meta.url),
      join(cwd, file + ".mjs"),
    );
  writeFileSync(
    join(cwd, "package.json"),
    JSON.stringify({ private: true, type: "module" }),
  );
  const options = {
    cwd,
    stdio: "inherit",
    env: { ...process.env, npm_config_cache: join(cwd, "cache") },
  };
  execFileSync(
    "npm",
    [
      "install",
      "--offline",
      "--ignore-scripts",
      "--no-audit",
      "--no-fund",
      "--no-save",
      tgz,
    ],
    options,
  );
  execFileSync(
    process.execPath,
    ["pilot.mjs", output, ...(flag ? [flag] : [])],
    options,
  );
} finally {
  rmSync(cwd, { recursive: true, force: true });
}
