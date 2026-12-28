import {
  asNonEmptyString,
  asObject,
  isPositiveDecimalString,
  isSafeUnixSeconds,
  isWorkflowOid,
  isSha256Hex,
  isValidChallenge,
  parseStrictJsonBytesNoBom,
  requireExactKeys,
} from "./strict-json.js";
import { sha256Hex } from "./crypto.js";
import {
  MAX_BODY_BYTES,
  SUPPORTED_JOB_KEY,
  SUPPORTED_PHASE,
  SUPPORTED_PROFILE,
  SUPPORTED_PUBLISHER,
  SUPPORTED_SUBJECT_MODE,
  type JobSnapshot,
  type RegistrationInput,
  type SafeUpload,
  type StoredRegistration,
  type ValidatedPlan,
  type ValidatedStatement,
} from "./types.js";
import type { JsonObject } from "../json/parse.js";

const PLAN_KEYS = [
  "profile",
  "publisher",
  "request_id",
  "repository_id",
  "repository_owner_id",
  "workflow_id",
  "workflow_ref",
  "workflow_oid",
  "ref",
  "job_key",
  "subject",
  "phase",
  "manifest_sha256",
  "challenge_sha256",
] as const;

const SUBJECT_KEYS = ["mode", "fixture_id"] as const;

const STATEMENT_KEYS = [
  "profile",
  "publisher",
  "request_id",
  "repository_id",
  "workflow_id",
  "workflow_ref",
  "workflow_oid",
  "job_key",
  "subject",
  "phase",
  "manifest_sha256",
  "plan_sha256",
  "challenge",
  "run_id",
  "attempt",
  "job_id",
  "check_run_id",
  "uploads",
] as const;

const UPLOAD_KEYS = ["role", "step_id", "artifact_id", "sha256"] as const;

function parseSubject(obj: JsonObject): { readonly mode: string; readonly fixture_id: string } | null {
  if (!requireExactKeys(obj, SUBJECT_KEYS)) {
    return null;
  }
  const mode = asNonEmptyString(obj.get("mode"));
  const fixture_id = asNonEmptyString(obj.get("fixture_id"));
  if (mode !== SUPPORTED_SUBJECT_MODE || fixture_id === null) {
    return null;
  }
  return { mode, fixture_id };
}

export function parsePlanBytes(rawBytes: Uint8Array): ValidatedPlan | null {
  let root;
  try {
    root = parseStrictJsonBytesNoBom(rawBytes, MAX_BODY_BYTES);
  } catch {
    return null;
  }
  const obj = asObject(root);
  if (obj === null || !requireExactKeys(obj, PLAN_KEYS)) {
    return null;
  }

  const profile = asNonEmptyString(obj.get("profile"));
  const publisher = asNonEmptyString(obj.get("publisher"));
  const request_id = asNonEmptyString(obj.get("request_id"));
  const repository_id = asNonEmptyString(obj.get("repository_id"));
  const repository_owner_id = asNonEmptyString(obj.get("repository_owner_id"));
  const workflow_id = asNonEmptyString(obj.get("workflow_id"));
  const workflow_ref = asNonEmptyString(obj.get("workflow_ref"));
  const workflow_oid = asNonEmptyString(obj.get("workflow_oid"));
  const ref = asNonEmptyString(obj.get("ref"));
  const job_key = asNonEmptyString(obj.get("job_key"));
  const phase = asNonEmptyString(obj.get("phase"));
  const manifest_sha256 = asNonEmptyString(obj.get("manifest_sha256"));
  const challenge_sha256 = asNonEmptyString(obj.get("challenge_sha256"));
  const subjectVal = obj.get("subject");
  const subjectObj = subjectVal !== undefined ? asObject(subjectVal) : null;
  const subject = subjectObj !== null ? parseSubject(subjectObj) : null;

  if (
    profile !== SUPPORTED_PROFILE ||
    publisher !== SUPPORTED_PUBLISHER ||
    request_id === null ||
    !isPositiveDecimalString(repository_id) ||
    !isPositiveDecimalString(repository_owner_id) ||
    !isPositiveDecimalString(workflow_id) ||
    workflow_ref === null ||
    !isWorkflowOid(workflow_oid) ||
    ref === null ||
    job_key !== SUPPORTED_JOB_KEY ||
    subject === null ||
    phase !== SUPPORTED_PHASE ||
    !isSha256Hex(manifest_sha256) ||
    !isSha256Hex(challenge_sha256)
  ) {
    return null;
  }

  return {
    profile,
    publisher,
    request_id,
    repository_id,
    repository_owner_id,
    workflow_id,
    workflow_ref,
    workflow_oid,
    ref,
    job_key,
    subject_mode: subject.mode,
    fixture_id: subject.fixture_id,
    phase,
    manifest_sha256,
    challenge_sha256,
    plan_sha256: sha256Hex(rawBytes),
  };
}

export function validateRegistrationInput(
  input: RegistrationInput,
  registrationId: string,
): StoredRegistration | null {
  if (input === null || typeof input !== "object") {
    return null;
  }
  if (!(input.plan instanceof Uint8Array)) {
    return null;
  }
  // Copy buffer immediately so caller mutation cannot affect verified state
  const planCopy = new Uint8Array(input.plan);
  const plan = parsePlanBytes(planCopy);
  if (plan === null) {
    return null;
  }
  if (!(input.manifestBytes instanceof Uint8Array)) {
    return null;
  }
  const manifestCopy = new Uint8Array(input.manifestBytes);
  if (sha256Hex(manifestCopy) !== plan.manifest_sha256) {
    return null;
  }
  if (!isValidChallenge(input.challenge)) {
    return null;
  }
  const challenge_sha256 = sha256Hex(input.challenge);
  if (challenge_sha256 !== plan.challenge_sha256) {
    return null;
  }
  if (!isPositiveDecimalString(input.run_id) || !isPositiveDecimalString(input.attempt)) {
    return null;
  }
  // Synthetic profile S1 only permits attempt "1"
  if (input.attempt !== "1") {
    return null;
  }
  if (typeof input.active !== "boolean") {
    return null;
  }
  if (!isSafeUnixSeconds(input.start) || !isSafeUnixSeconds(input.end) || input.start > input.end) {
    return null;
  }
  if (!Array.isArray(input.jobs)) {
    return null;
  }
  const jobsCopy: JobSnapshot[] = [];
  for (const job of input.jobs) {
    if (job === null || typeof job !== "object") {
      return null;
    }
    if (
      !isPositiveDecimalString(job.job_id) ||
      !isPositiveDecimalString(job.check_run_id) ||
      typeof job.job_key !== "string" ||
      job.job_key.length === 0 ||
      typeof job.status !== "string" ||
      job.status.length === 0
    ) {
      return null;
    }
    jobsCopy.push({
      job_id: job.job_id,
      check_run_id: job.check_run_id,
      job_key: job.job_key,
      status: job.status,
    });
  }

  return {
    registration_id: registrationId,
    challenge_sha256,
    plan_sha256: plan.plan_sha256,
    manifest_sha256: plan.manifest_sha256,
    profile: plan.profile,
    publisher: plan.publisher,
    request_id: plan.request_id,
    repository_id: plan.repository_id,
    repository_owner_id: plan.repository_owner_id,
    workflow_id: plan.workflow_id,
    workflow_ref: plan.workflow_ref,
    workflow_oid: plan.workflow_oid,
    ref: plan.ref,
    job_key: plan.job_key,
    subject_mode: plan.subject_mode,
    fixture_id: plan.fixture_id,
    phase: plan.phase,
    run_id: input.run_id,
    attempt: input.attempt,
    jobs: jobsCopy,
    active: input.active,
    start_ts: input.start,
    end_ts: input.end,
  };
}

export function parseStatementBytes(rawBytes: Uint8Array): ValidatedStatement | null {
  let root;
  try {
    root = parseStrictJsonBytesNoBom(rawBytes, MAX_BODY_BYTES);
  } catch {
    return null;
  }
  const obj = asObject(root);
  if (obj === null || !requireExactKeys(obj, STATEMENT_KEYS)) {
    return null;
  }

  const profile = asNonEmptyString(obj.get("profile"));
  const publisher = asNonEmptyString(obj.get("publisher"));
  const request_id = asNonEmptyString(obj.get("request_id"));
  const repository_id = asNonEmptyString(obj.get("repository_id"));
  const workflow_id = asNonEmptyString(obj.get("workflow_id"));
  const workflow_ref = asNonEmptyString(obj.get("workflow_ref"));
  const workflow_oid = asNonEmptyString(obj.get("workflow_oid"));
  const job_key = asNonEmptyString(obj.get("job_key"));
  const phase = asNonEmptyString(obj.get("phase"));
  const manifest_sha256 = asNonEmptyString(obj.get("manifest_sha256"));
  const plan_sha256 = asNonEmptyString(obj.get("plan_sha256"));
  const challenge = asNonEmptyString(obj.get("challenge"));
  const run_id = asNonEmptyString(obj.get("run_id"));
  const attempt = asNonEmptyString(obj.get("attempt"));
  const job_id = asNonEmptyString(obj.get("job_id"));
  const check_run_id = asNonEmptyString(obj.get("check_run_id"));
  const subjectVal = obj.get("subject");
  const subjectObj = subjectVal !== undefined ? asObject(subjectVal) : null;
  const subject = subjectObj !== null ? parseSubject(subjectObj) : null;
  const uploadsVal = obj.get("uploads");

  if (
    profile === null ||
    publisher === null ||
    request_id === null ||
    !isPositiveDecimalString(repository_id) ||
    !isPositiveDecimalString(workflow_id) ||
    workflow_ref === null ||
    !isWorkflowOid(workflow_oid) ||
    job_key === null ||
    subject === null ||
    phase === null ||
    !isSha256Hex(manifest_sha256) ||
    !isSha256Hex(plan_sha256) ||
    !isValidChallenge(challenge) ||
    !isPositiveDecimalString(run_id) ||
    !isPositiveDecimalString(attempt) ||
    !isPositiveDecimalString(job_id) ||
    !isPositiveDecimalString(check_run_id) ||
    !Array.isArray(uploadsVal)
  ) {
    return null;
  }

  const rawUploads: SafeUpload[] = [];
  for (const item of uploadsVal) {
    const uObj = asObject(item);
    if (uObj === null || !requireExactKeys(uObj, UPLOAD_KEYS)) {
      return null;
    }
    const role = asNonEmptyString(uObj.get("role"));
    const step_id = asNonEmptyString(uObj.get("step_id"));
    const artifact_id = asNonEmptyString(uObj.get("artifact_id"));
    const sha256 = asNonEmptyString(uObj.get("sha256"));
    if (role === null || step_id === null || artifact_id === null || sha256 === null) {
      return null;
    }
    rawUploads.push({
      role: role as "build" | "raw",
      step_id: step_id as "upload_build" | "upload_raw",
      artifact_id,
      sha256,
    });
  }

  return {
    profile,
    publisher,
    request_id,
    repository_id,
    workflow_id,
    workflow_ref,
    workflow_oid,
    job_key,
    subject_mode: subject.mode,
    fixture_id: subject.fixture_id,
    phase,
    manifest_sha256,
    plan_sha256,
    challenge,
    run_id,
    attempt,
    job_id,
    check_run_id,
    uploads: rawUploads,
  };
}

export function validateUploads(uploads: readonly SafeUpload[]): readonly SafeUpload[] | null {
  if (uploads.length !== 2) {
    return null;
  }
  const seenRoles = new Set<string>();
  const seenArtifacts = new Set<string>();
  const normalized: SafeUpload[] = [];

  for (const u of uploads) {
    if (u.role !== "build" && u.role !== "raw") {
      return null;
    }
    const expectedStep = u.role === "build" ? "upload_build" : "upload_raw";
    if (u.step_id !== expectedStep) {
      return null;
    }
    if (!isPositiveDecimalString(u.artifact_id)) {
      return null;
    }
    if (!isSha256Hex(u.sha256)) {
      return null;
    }
    if (seenRoles.has(u.role) || seenArtifacts.has(u.artifact_id)) {
      return null;
    }
    seenRoles.add(u.role);
    seenArtifacts.add(u.artifact_id);
    normalized.push({
      role: u.role,
      step_id: expectedStep,
      artifact_id: u.artifact_id,
      sha256: u.sha256,
    });
  }
  if (!seenRoles.has("build") || !seenRoles.has("raw")) {
    return null;
  }
  // Canonical ordering for safe receipt projection
  normalized.sort((a, b) => (a.role < b.role ? -1 : a.role > b.role ? 1 : 0));
  return normalized;
}
