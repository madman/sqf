import { createHash, generateKeyPairSync, sign } from "node:crypto";
import { closeSync, readFileSync } from "node:fs";
import { join } from "node:path";
import {
  LOCAL_TEST_ISSUER,
  createPublisherReceiver,
} from "../../dist/publisher-receiver/index.js";
import {
  computeTrialBindingKey,
  harnessSubmitTrial,
  issueInProcessPermit,
  recoverTrial,
  startTrial,
} from "../../dist/publisher-receiver/probe/coordinator.js";
import { RECEIVER_FILE } from "../../dist/publisher-receiver/probe/storage.js";

function sha256Hex(buf) {
  return createHash("sha256").update(buf).digest("hex");
}

function b64url(obj) {
  return Buffer.from(JSON.stringify(obj)).toString("base64url");
}

const configPath = process.argv[2];
const mode = process.argv[3]; // "start" | "submit" | "recover"
const fault = process.argv[4] || "";
const usePipeFd = process.argv[5] === "pipe";
const nowMsArg = process.argv[6] ? Number(process.argv[6]) : undefined;
const nowSArg = process.argv[7] ? Number(process.argv[7]) : undefined;
const clockKnownArg = process.argv[8] !== "unknown";

const cfg = JSON.parse(readFileSync(configPath, "utf8"));
const trialDir = cfg.trialDir;
const planBytes = Buffer.from(cfg.planBytesBase64, "base64");
const manifestBytes = Buffer.from(cfg.manifestBytesBase64, "base64");
const packetBytes = Buffer.from(cfg.packetBytesBase64, "base64");
const challenge = cfg.challenge;
const expectedManifestSha256 = cfg.expectedManifestSha256;

// Generate an ephemeral local-test RSA keypair per worker when submitting,
// or load the trial's test-only public/private JWK from config JSON (temp file only).
const policy = cfg.policy;
const privateJwk = cfg.privateJwk;
const clockMs = () => nowMsArg ?? cfg.defaultNowMs;
const clockS = () => nowSArg ?? cfg.defaultNowS;

function onFault(point) {
  if (fault && fault === point) {
    process.kill(process.pid, "SIGKILL");
  }
}

function openReceiver(dbPath) {
  return createPublisherReceiver({
    dbPath,
    policy,
    clock: clockS,
    busyTimeoutMs: 5000,
    testHooks: {
      beforeCommit: () => onFault("before_commit"),
      afterCommit: () => onFault("after_commit"),
    },
  });
}

function makeSignedSubmitInput() {
  const planObj = JSON.parse(planBytes.toString("utf8"));
  const bodyObj = {
    profile: planObj.profile,
    publisher: planObj.publisher,
    request_id: planObj.request_id,
    repository_id: planObj.repository_id,
    workflow_id: planObj.workflow_id,
    workflow_ref: planObj.workflow_ref,
    workflow_oid: planObj.workflow_oid,
    job_key: planObj.job_key,
    subject: planObj.subject,
    phase: planObj.phase,
    manifest_sha256: planObj.manifest_sha256,
    plan_sha256: sha256Hex(planBytes),
    challenge,
    run_id: cfg.identity.run_id,
    attempt: cfg.identity.attempt,
    job_id: cfg.identity.job_id,
    check_run_id: cfg.identity.check_run_id,
    uploads: [
      {
        role: "build",
        step_id: "upload_build",
        artifact_id: "7001",
        sha256: "2".repeat(64),
      },
      {
        role: "raw",
        step_id: "upload_raw",
        artifact_id: "7002",
        sha256: "3".repeat(64),
      },
    ],
  };
  const body = new Uint8Array(Buffer.from(JSON.stringify(bodyObj) + "\n"));
  const t = clockS();
  const payload = {
    iss: LOCAL_TEST_ISSUER,
    sub: policy.sub,
    iat: t - 1,
    nbf: t - 1,
    exp: t + 60,
    jti: cfg.jti ?? "worker-jti-1",
    repository_id: planObj.repository_id,
    repository_owner_id: planObj.repository_owner_id,
    event_name: "workflow_dispatch",
    ref: planObj.ref,
    sha: planObj.workflow_oid,
    workflow_ref: planObj.workflow_ref,
    workflow_sha: planObj.workflow_oid,
    run_id: cfg.identity.run_id,
    run_attempt: cfg.identity.attempt,
    runner_environment: "github-hosted",
    aud: `urn:sqf:publisher:v1:${challenge}:${sha256Hex(body)}`,
  };
  const headerB64 = b64url({ alg: "RS256", kid: policy.keys[0].kid, typ: "JWT" });
  const payloadB64 = b64url(payload);
  const signingInput = `${headerB64}.${payloadB64}`;
  const keyObj = privateJwk;
  const sig = sign("sha256", Buffer.from(signingInput), {
    key: keyObj,
    format: "jwk",
  }).toString("base64url");
  return { body, jwt: `${signingInput}.${sig}` };
}

let result;
if (mode === "start") {
  const bindingKey = computeTrialBindingKey(cfg.identity);
  const permit = usePipeFd
    ? { pipeFd: 3 }
    : cfg.issuePermit
      ? issueInProcessPermit(trialDir, bindingKey)
      : { pipeFd: undefined };
  result = startTrial({
    trialDir,
    expectations: cfg.expectations,
    provenance: cfg.provenance,
    expectedManifestSha256,
    artifact: {
      planBytes: new Uint8Array(planBytes),
      manifestBytes: new Uint8Array(manifestBytes),
      packetBytes: new Uint8Array(packetBytes),
      challenge,
      start_s: cfg.artifact.start_s,
      end_s: cfg.artifact.end_s,
      binding: cfg.artifact.binding,
      key_pin: cfg.artifact.key_pin,
    },
    clockMs,
    clockS,
    permit,
    openReceiver,
    busyTimeoutMs: 5000,
    onFault,
  });
  if (usePipeFd) {
    try {
      closeSync(3);
    } catch {
      // ignore
    }
  }
} else if (mode === "submit") {
  result = await harnessSubmitTrial({
    trialDir,
    identity: cfg.identity,
    expectedManifestSha256,
    closeMs: cfg.expectations.close_ms,
    submitInput: makeSignedSubmitInput(),
    clockS,
    openReceiver,
    busyTimeoutMs: 5000,
    onFault,
  });
} else if (mode === "recover") {
  result = recoverTrial({
    trialDir,
    expectations: cfg.expectations,
    identity: cfg.identity,
    expectedManifestSha256,
    clockKnown: clockKnownArg,
    clockS,
    busyTimeoutMs: 5000,
    onFault,
  });
} else {
  throw new Error(`Unknown worker mode: ${mode}`);
}

process.stdout.write(JSON.stringify(result) + "\n");
