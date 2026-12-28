import assert from "node:assert/strict";
import { spawnSync } from "node:child_process";
import { mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join, resolve } from "node:path";

const tgzArg = process.argv[2];
if (!tgzArg) {
  console.error("usage: node test/packed.mjs <path-to-tgz>");
  process.exit(2);
}

const tgzPath = resolve(tgzArg);
const distCli = resolve(process.cwd(), "dist/cli.js");
const sampleFile = resolve(process.cwd(), "testdata/B01.json");

// 1. Inspect tarball contents (N11)
const tarList = spawnSync("tar", ["-tzf", tgzPath], { encoding: "utf8" });
assert.equal(tarList.status, 0, tarList.stderr);
const entries = tarList.stdout.trim().split("\n");
for (const forbidden of ["fixtures", "testdata", "test/", "src/", "scripts/", "acceptance/", "typescript", "publisher-receiver/"]) {
  assert.equal(
    entries.some((e) => e.includes(forbidden)),
    false,
    `Tarball must not contain '${forbidden}': ${entries.join(", ")}`,
  );
}
assert.ok(entries.includes("package/dist/cli.js"), "Missing package/dist/cli.js in tarball");

// 2. Compare dist CLI output directly
const distRes = spawnSync(process.execPath, [distCli, "demo", sampleFile], { encoding: "utf8" });
assert.equal(distRes.status, 0, distRes.stderr);

// 3. Offline npx with fresh cache, Cyrillic + spaces path (N12) + all B01-B09 byte-equality
const fixtures = JSON.parse(readFileSync(resolve(process.cwd(), "fixtures/assessment_cases.json"), "utf8"));
const workDir = mkdtempSync(join(tmpdir(), "sqf-pack-work-"));
const cacheDir = mkdtempSync(join(tmpdir(), "sqf-npm-cache-"));
try {
  const cyrillicDir = join(workDir, "тестова тека");
  mkdirSync(cyrillicDir, { recursive: true });
  const inputPath = join(cyrillicDir, "B01.json");
  writeFileSync(inputPath, readFileSync(sampleFile));

  let useNpx = true;
  const npxRes = spawnSync(
    "npx",
    ["--offline", "--yes", "--ignore-scripts", "--package", tgzPath, "sqf", "demo", inputPath],
    {
      cwd: workDir,
      env: { ...process.env, npm_config_cache: cacheDir },
      encoding: "utf8",
    },
  );
  let runCase;
  if (npxRes.status !== 0) {
    useNpx = false;
    const prefixDir = join(workDir, "prefix");
    mkdirSync(prefixDir, { recursive: true });
    const installRes = spawnSync(
      "npm",
      ["install", "--offline", "--ignore-scripts", "--prefix", prefixDir, tgzPath],
      {
        cwd: workDir,
        env: { ...process.env, npm_config_cache: cacheDir },
        encoding: "utf8",
      },
    );
    assert.equal(installRes.status, 0, `npm install fallback failed: ${installRes.stderr}`);
    const binPath = join(prefixDir, "node_modules/.bin/sqf");
    runCase = (file) => spawnSync(binPath, ["demo", file], { cwd: workDir, encoding: "utf8" });
    const first = runCase(inputPath);
    assert.equal(first.status, 0, first.stderr);
    assert.equal(first.stdout, distRes.stdout);
  } else {
    assert.equal(npxRes.stdout, distRes.stdout);
    runCase = (file) =>
      spawnSync(
        "npx",
        ["--offline", "--yes", "--ignore-scripts", "--package", tgzPath, "sqf", "demo", file],
        { cwd: workDir, env: { ...process.env, npm_config_cache: cacheDir }, encoding: "utf8" },
      );
  }

  for (const tc of fixtures.cases) {
    const caseFile = join(cyrillicDir, `${tc.id}.json`);
    writeFileSync(caseFile, JSON.stringify({ ...fixtures.defaults, ...tc.override }));
    const dRes = spawnSync(process.execPath, [distCli, "demo", caseFile], { encoding: "utf8" });
    const pRes = runCase(caseFile);
    assert.equal(dRes.status, 0, `${tc.id} dist stderr: ${dRes.stderr}`);
    assert.equal(pRes.status, 0, `${tc.id} packed stderr: ${pRes.stderr}`);
    assert.equal(pRes.stdout, dRes.stdout, `${tc.id} packed output differs from dist`);
  }

  console.log(
    useNpx
      ? "OK: packed tarball verified via offline npx (B01-B09 byte-identical)."
      : "OK: packed tarball verified via isolated offline install (B01-B09 byte-identical).",
  );
} finally {
  rmSync(workDir, { recursive: true, force: true });
  rmSync(cacheDir, { recursive: true, force: true });
}
