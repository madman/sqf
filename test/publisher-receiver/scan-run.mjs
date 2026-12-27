import { spawnSync } from "node:child_process";
import { dirname, resolve } from "node:path";
import { fileURLToPath } from "node:url";

const __dirname = dirname(fileURLToPath(import.meta.url));
const TEST_FILE = resolve(__dirname, "../publisher-receiver.test.mjs");

const FORBIDDEN_MARKERS = ["canary-jti-", "canary-body", "canary-token"];

const res = spawnSync(process.execPath, ["--test", TEST_FILE], {
  env: process.env,
  encoding: "buffer",
  maxBuffer: 16 * 1024 * 1024,
});

const stdoutBuf = res.stdout ?? Buffer.alloc(0);
const stderrBuf = res.stderr ?? Buffer.alloc(0);
const combined = Buffer.concat([stdoutBuf, stderrBuf]);

let markerHits = 0;
const hitCategories = [];
for (const marker of FORBIDDEN_MARKERS) {
  if (combined.includes(Buffer.from(marker, "utf8"))) {
    markerHits += 1;
    hitCategories.push(marker);
  }
}

const summary = {
  child_exit_code: res.status ?? 1,
  stdout_bytes_scanned: stdoutBuf.byteLength,
  stderr_bytes_scanned: stderrBuf.byteLength,
  leaks_found: markerHits,
  categories_hit: hitCategories,
};

console.log(JSON.stringify(summary));

if (res.status !== 0 || markerHits > 0) {
  process.exit(1);
}
process.exit(0);
