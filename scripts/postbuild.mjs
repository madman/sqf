import { chmodSync, copyFileSync, mkdirSync } from "node:fs";
import { dirname, resolve } from "node:path";

const cliPath = resolve(process.cwd(), "dist", "cli.js");
chmodSync(cliPath, 0o755);

const schemaSrc = resolve(
  process.cwd(),
  "src",
  "validate-external",
  "external-project.schema.json",
);
const schemaDst = resolve(
  process.cwd(),
  "dist",
  "validate-external",
  "external-project.schema.json",
);
mkdirSync(dirname(schemaDst), { recursive: true });
copyFileSync(schemaSrc, schemaDst);
