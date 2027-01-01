#!/usr/bin/env node
/**
 * Reproducible maintainer script to import a verified declarative extension package
 * from a local checkout (e.g., quality-packs/packs/go) into packs/stdlib/.
 *
 * Pure offline copy + verification tool. Never invoked by sqf runtime.
 * Never copies provider code.
 *
 * Usage:
 *   node scripts/import-stdlib-pack.mjs \
 *     --pack-dir /abs/path/to/quality-packs/packs/go \
 *     --expected-digest sha256:<64-hex> \
 *     [--replaces capabilityRef:builtinType@builtinRevision]
 */

import { createHash } from "node:crypto";
import { cpSync, existsSync, mkdirSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { dirname, isAbsolute, join, resolve } from "node:path";
import { fileURLToPath } from "node:url";

const REPO_ROOT = resolve(dirname(fileURLToPath(import.meta.url)), "..");
const STDLIB_ROOT = join(REPO_ROOT, "packs", "stdlib");

function sha256Prefixed(bytes) {
  return `sha256:${createHash("sha256").update(bytes).digest("hex")}`;
}

function canonicalJson(value) {
  if (value === null) return "null";
  if (typeof value === "boolean") return value ? "true" : "false";
  if (typeof value === "number") return String(value);
  if (typeof value === "string") return JSON.stringify(value);
  if (Array.isArray(value)) return `[${value.map(canonicalJson).join(",")}]`;
  const keys = Object.keys(value).sort();
  return `{${keys.map((k) => `${JSON.stringify(k)}:${canonicalJson(value[k])}`).join(",")}}`;
}

function parseArgs(argv) {
  let packDir = null;
  let expectedDigest = null;
  const replaces = [];
  for (let i = 0; i < argv.length; i += 1) {
    const a = argv[i];
    if (a === "--pack-dir") {
      packDir = argv[++i] ?? null;
    } else if (a === "--expected-digest") {
      expectedDigest = argv[++i] ?? null;
    } else if (a === "--replaces") {
      const spec = argv[++i] ?? "";
      const colonIdx = spec.indexOf(":");
      const atIdx = spec.lastIndexOf("@");
      if (colonIdx <= 0 || atIdx <= colonIdx + 1 || atIdx === spec.length - 1) {
        throw new Error(`Invalid --replaces format: ${spec}`);
      }
      replaces.push({
        capabilityRef: spec.slice(0, colonIdx),
        builtinType: spec.slice(colonIdx + 1, atIdx),
        builtinRevision: spec.slice(atIdx + 1),
      });
    } else {
      throw new Error(`Unknown argument: ${a}`);
    }
  }
  if (!packDir || !isAbsolute(packDir)) {
    throw new Error("--pack-dir must be an absolute path");
  }
  if (!expectedDigest || !/^sha256:[0-9a-f]{64}$/.test(expectedDigest)) {
    throw new Error("--expected-digest must be sha256:<64-hex>");
  }
  return { packDir, expectedDigest, replaces };
}

const { packDir, expectedDigest, replaces } = parseArgs(process.argv.slice(2));
const manifestPath = join(packDir, "manifest.canonical.json");
const digestPath = join(packDir, "manifest.sha256");
const envelopePath = join(packDir, "envelope.canonical.json");

const manifestBytes = readFileSync(manifestPath);
const actualDigest = sha256Prefixed(manifestBytes);
if (actualDigest !== expectedDigest) {
  throw new Error(`Manifest digest mismatch: actual=${actualDigest} expected=${expectedDigest}`);
}

const detached = readFileSync(digestPath, "utf8").trim();
if (detached !== expectedDigest) {
  throw new Error(`manifest.sha256 mismatch: detached=${detached} expected=${expectedDigest}`);
}

const manifest = JSON.parse(manifestBytes.toString("utf8"));
if (manifest.schema !== "ext-package/1") {
  throw new Error(`Unsupported manifest schema: ${manifest.schema}`);
}
const canonicalBytes = Buffer.from(canonicalJson(manifest), "utf8");
if (!manifestBytes.equals(canonicalBytes)) {
  throw new Error("manifest.canonical.json is not canonical UTF-8 JSON");
}

const envelopeBytes = readFileSync(envelopePath);
const envelope = JSON.parse(envelopeBytes.toString("utf8"));
if (envelope.schema !== "ext-package-envelope/1" || envelope.manifestDigest !== expectedDigest) {
  throw new Error("envelope.canonical.json mismatch");
}

const safePkgDir = manifest.path.replaceAll("/", "__");
const relLocation = `packages/${safePkgDir}/${manifest.packageRevision}`;
const destDir = join(STDLIB_ROOT, relLocation);

rmSync(destDir, { recursive: true, force: true });
mkdirSync(destDir, { recursive: true });
cpSync(manifestPath, join(destDir, "manifest.canonical.json"));
cpSync(digestPath, join(destDir, "manifest.sha256"));
cpSync(envelopePath, join(destDir, "envelope.canonical.json"));
if (existsSync(join(packDir, "README.md"))) {
  cpSync(join(packDir, "README.md"), join(destDir, "README.md"));
}

for (const mat of manifest.materials) {
  const srcMat = join(packDir, mat.path);
  const dstMat = join(destDir, mat.path);
  const matBytes = readFileSync(srcMat);
  if (matBytes.byteLength !== mat.size) {
    throw new Error(`Material size mismatch for ${mat.path}`);
  }
  const matDigest = sha256Prefixed(matBytes);
  if (matDigest !== mat.digest) {
    throw new Error(`Material digest mismatch for ${mat.path}`);
  }
  mkdirSync(dirname(dstMat), { recursive: true });
  cpSync(srcMat, dstMat);
}

const markers = manifest.capabilities
  .filter((cap) => cap.kind === "discovery-marker")
  .map((cap) => ({
    capabilityRef: `${manifest.path}/${cap.localId}@${cap.revision}`,
    filename: cap.marker.filename,
    label: cap.marker.label,
    operator: cap.marker.operator,
    revision: cap.marker.revision,
    type: cap.marker.type,
  }))
  .sort((a, b) => (a.capabilityRef < b.capabilityRef ? -1 : a.capabilityRef > b.capabilityRef ? 1 : 0));

const sortedReplaces = [...replaces].sort((a, b) =>
  a.capabilityRef < b.capabilityRef ? -1 : a.capabilityRef > b.capabilityRef ? 1 : 0,
);

const indexPath = join(STDLIB_ROOT, "index.canonical.json");
const existingPackages = existsSync(indexPath)
  ? JSON.parse(readFileSync(indexPath, "utf8")).packages.filter(
      (p) => !(p.path === manifest.path && p.packageRevision === manifest.packageRevision),
    )
  : [];

const newEntry = {
  autoSelect: true,
  location: relLocation,
  manifestDigest: expectedDigest,
  markers,
  packageRevision: manifest.packageRevision,
  path: manifest.path,
  replaces: sortedReplaces,
};

const allPackages = [...existingPackages, newEntry].sort((a, b) =>
  a.path < b.path
    ? -1
    : a.path > b.path
      ? 1
      : a.packageRevision < b.packageRevision
        ? -1
        : a.packageRevision > b.packageRevision
          ? 1
          : 0,
);

const indexObj = {
  packages: allPackages,
  schema: "ext-source-index/1",
  sourceId: "sqf-stdlib",
};

const indexBytes = Buffer.from(canonicalJson(indexObj), "utf8");
const indexDigest = sha256Prefixed(indexBytes);
mkdirSync(STDLIB_ROOT, { recursive: true });
writeFileSync(indexPath, indexBytes);
writeFileSync(join(STDLIB_ROOT, "index.sha256"), `${indexDigest}\n`, "utf8");

console.log(
  `[import-stdlib-pack] OK ${manifest.path}@${manifest.packageRevision} digest=${expectedDigest} indexDigest=${indexDigest}`,
);
