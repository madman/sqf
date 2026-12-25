import { chmodSync } from "node:fs";
import { resolve } from "node:path";

const cliPath = resolve(process.cwd(), "dist", "cli.js");
chmodSync(cliPath, 0o755);
