import { createHash } from "node:crypto";
import { existsSync, readFileSync, writeFileSync, mkdirSync } from "node:fs";
import { resolve } from "node:path";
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

function sha256Hex(buf) {
  return createHash("sha256").update(buf).digest("hex");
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
  for (const name of REQUIRED_KIT_FILES) {
    const filePath = resolve(absDir, name);
    if (!existsSync(filePath)) {
      throw new Error(`Missing required kit file: ${name}`);
    }
  }

  // Verify SHA256SUMS strictly
  const sumsText = readFileSync(resolve(absDir, "SHA256SUMS"), "utf8");
  const lines = sumsText
    .split(/\r?\n/)
    .map((l) => l.trim())
    .filter((l) => l.length > 0);
  if (lines.length === 0) {
    throw new Error("SHA256SUMS is empty");
  }
  for (const line of lines) {
    const match = /^([0-9a-f]{64})\s+\*?(.+)$/.exec(line);
    if (!match) {
      throw new Error(`Malformed SHA256SUMS line`);
    }
    const [, expectedHash, relFile] = match;
    const target = resolve(absDir, relFile);
    if (!existsSync(target)) {
      throw new Error(`File listed in SHA256SUMS missing: ${relFile}`);
    }
    const actualHash = sha256Hex(readFileSync(target));
    if (actualHash !== expectedHash) {
      throw new Error(`SHA256 mismatch for ${relFile}`);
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
