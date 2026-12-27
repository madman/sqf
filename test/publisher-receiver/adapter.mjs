import { createHash } from "node:crypto";
import {
  existsSync,
  lstatSync,
  mkdirSync,
  readdirSync,
  readFileSync,
  realpathSync,
  writeFileSync,
} from "node:fs";
import { isAbsolute, relative, resolve } from "node:path";
import { pathToFileURL } from "node:url";

export const REQUIRED_KIT_FILES = [
  "SHA256SUMS",
  "vectors.mjs",
  "expected.json",
  "sequences.json",
  "manifest.json",
  "example.plan.json",
  "example.statement.json",
];

const REQUIRED_INDEXED_FILES = REQUIRED_KIT_FILES.filter((f) => f !== "SHA256SUMS");

function sha256Hex(buf) {
  return createHash("sha256").update(buf).digest("hex");
}

function isSafeRelativeEntry(relFile) {
  if (!relFile || isAbsolute(relFile) || relFile.includes("\\") || relFile.includes("\0")) {
    return false;
  }
  const parts = relFile.split("/");
  return parts.every((p) => p.length > 0 && p !== "." && p !== "..");
}

export function loadKit(kitDir, requireKit) {
  if (!kitDir) {
    if (requireKit) {
      throw new Error("SQF_B1316_REQUIRE=1 requires SQF_B1316_DIR to be set");
    }
    return null;
  }
  const absDir = resolve(kitDir);
  if (!existsSync(absDir)) {
    throw new Error(`SQF_B1316_DIR does not exist: ${absDir}`);
  }
  const realRoot = realpathSync(absDir);
  for (const name of REQUIRED_KIT_FILES) {
    const filePath = resolve(absDir, name);
    if (!existsSync(filePath)) {
      throw new Error(`Missing required kit file: ${name}`);
    }
  }

  // Verify SHA256SUMS strictly: exact 1-to-1 coverage, no duplicates,
  // no traversal/symlinks escaping root, no unindexed files, exact hashes.
  const sumsText = readFileSync(resolve(absDir, "SHA256SUMS"), "utf8");
  const lines = sumsText
    .split(/\r?\n/)
    .map((l) => l.trim())
    .filter((l) => l.length > 0);
  if (lines.length === 0) {
    throw new Error("SHA256SUMS is empty");
  }

  const indexed = new Map();
  for (const line of lines) {
    const match = /^([0-9a-f]{64})\s+\*?(.+)$/.exec(line);
    if (!match) {
      throw new Error("Malformed SHA256SUMS line");
    }
    const [, expectedHash, relFile] = match;
    if (!isSafeRelativeEntry(relFile)) {
      throw new Error(`Unsafe path in SHA256SUMS: ${relFile}`);
    }
    if (relFile === "SHA256SUMS") {
      throw new Error("SHA256SUMS must not list itself");
    }
    if (indexed.has(relFile)) {
      throw new Error(`Duplicate entry in SHA256SUMS: ${relFile}`);
    }
    const target = resolve(realRoot, relFile);
    const relFromRoot = relative(realRoot, target);
    if (relFromRoot.startsWith("..") || isAbsolute(relFromRoot)) {
      throw new Error(`SHA256SUMS entry escapes kit directory: ${relFile}`);
    }
    if (!existsSync(target)) {
      throw new Error(`File listed in SHA256SUMS missing: ${relFile}`);
    }
    const st = lstatSync(target);
    if (st.isSymbolicLink()) {
      throw new Error(`Symlink not allowed in kit directory: ${relFile}`);
    }
    const realTarget = realpathSync(target);
    const relReal = relative(realRoot, realTarget);
    if (relReal.startsWith("..") || isAbsolute(relReal)) {
      throw new Error(`Resolved path escapes kit directory: ${relFile}`);
    }
    const actualHash = sha256Hex(readFileSync(target));
    if (actualHash !== expectedHash) {
      throw new Error(`SHA256 mismatch for ${relFile}`);
    }
    indexed.set(relFile, expectedHash);
  }

  for (const required of REQUIRED_INDEXED_FILES) {
    if (!indexed.has(required)) {
      throw new Error(`Missing required file in SHA256SUMS index: ${required}`);
    }
  }

  // Reject unindexed files present in kit directory
  for (const entry of readdirSync(absDir)) {
    if (entry === "SHA256SUMS") continue;
    if (!indexed.has(entry)) {
      throw new Error(`Unindexed file in kit directory: ${entry}`);
    }
  }

  const expected = JSON.parse(readFileSync(resolve(absDir, "expected.json"), "utf8"));
  const sequences = JSON.parse(readFileSync(resolve(absDir, "sequences.json"), "utf8"));
  const manifestBytes = readFileSync(resolve(absDir, "manifest.json"));

  return {
    absDir,
    expected,
    sequences,
    manifestBytes: new Uint8Array(manifestBytes),
    async importVectors() {
      return import(pathToFileURL(resolve(absDir, "vectors.mjs")).href);
    },
  };
}

export function safeReceiptProjection(receipt) {
  if (!receipt) return null;
  // Strip random receipt_id so forward/reverse comparisons are deterministic
  return {
    accepted_at: receipt.accepted_at,
    policy_version: receipt.policy_version,
    body_sha256: receipt.body_sha256,
    challenge_sha256: receipt.challenge_sha256,
    jti_sha256: receipt.jti_sha256,
    issuer: receipt.issuer,
    subject: receipt.subject,
    publisher: receipt.publisher,
    profile: receipt.profile,
    request_id: receipt.request_id,
    repository_id: receipt.repository_id,
    repository_owner_id: receipt.repository_owner_id,
    workflow_id: receipt.workflow_id,
    workflow_ref: receipt.workflow_ref,
    workflow_oid: receipt.workflow_oid,
    ref: receipt.ref,
    run_id: receipt.run_id,
    attempt: receipt.attempt,
    job_key: receipt.job_key,
    job_id: receipt.job_id,
    check_run_id: receipt.check_run_id,
    phase: receipt.phase,
    subject_mode: receipt.subject_mode,
    fixture_id: receipt.fixture_id,
    plan_sha256: receipt.plan_sha256,
    manifest_sha256: receipt.manifest_sha256,
    uploads: receipt.uploads,
  };
}

export function writeJsonlIfConfigured(filename, rows) {
  const outDir = process.env.SQF_B1316_OUT_DIR;
  if (!outDir) return;
  mkdirSync(resolve(outDir), { recursive: true });
  const content = rows.map((r) => JSON.stringify(r)).join("\n") + "\n";
  writeFileSync(resolve(outDir, filename), content, "utf8");
}

export function writeJsonIfConfigured(filename, data) {
  const outDir = process.env.SQF_B1316_OUT_DIR;
  if (!outDir) return;
  mkdirSync(resolve(outDir), { recursive: true });
  writeFileSync(resolve(outDir, filename), JSON.stringify(data, null, 2) + "\n", "utf8");
}

export function scanBufferForLeaks(buf, forbiddenStrings) {
  const hits = [];
  for (const needle of forbiddenStrings) {
    if (!needle || needle.length === 0) continue;
    if (buf.includes(Buffer.from(needle, "utf8"))) {
      hits.push(needle.startsWith("canary-") ? needle : "exact-jwt-match");
    }
  }
  return hits;
}
