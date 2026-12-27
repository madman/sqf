import { createHash } from "node:crypto";
import { isJsonObject, parseExtJsonBytes, type ExtJsonValue } from "../validate-external/json.js";
import {
  isSafeCaptureFileName,
  validateArtifactsPage,
  validateAttempt,
  validateC0,
  validateChannel,
  validateDispatch,
  validateErrorBody,
  validateIndex,
  validateJobsPage,
  validatePlan,
  validateRequest,
  validateResponse,
  validateRunsPage,
  validateSelf,
  validateStatement,
} from "./schema.js";
import {
  B138_LIMITS,
  type B138ArtifactsPage,
  type B138Attempt,
  type B138C0,
  type B138CaptureBytes,
  type B138Channel,
  type B138ControlBytes,
  type B138Diagnostic,
  type B138Dispatch,
  type B138DispatchBytes,
  type B138Index,
  type B138IndexRecord,
  type B138JobsPage,
  type B138Plan,
  type B138Request,
  type B138Response,
  type B138RunsPage,
  type B138Statement,
} from "./types.js";

export function sha256Hex(bytes: Uint8Array): string {
  return createHash("sha256").update(bytes).digest("hex");
}

function tryParseStrictJson(
  bytes: Uint8Array,
): { readonly ok: true; readonly value: ExtJsonValue } | { readonly ok: false; readonly message: string } {
  try {
    return { ok: true, value: parseExtJsonBytes(bytes, { allowFloats: false, allowNegative: false }) };
  } catch (err) {
    const msg = err instanceof Error ? err.message : String(err);
    return { ok: false, message: msg };
  }
}

export interface DecodedRecord<T> {
  readonly record: B138IndexRecord;
  readonly bytes: Uint8Array;
  readonly sha256: string;
  readonly data: T | null;
  readonly errorMessage: string | null;
}

export interface B138Decoded {
  readonly c0: B138C0;
  readonly plan: B138Plan;
  readonly planSha256: string;
  readonly request: B138Request;
  readonly requestSha256: string;
  readonly dispatch: B138Dispatch;
  readonly responseBytes: Uint8Array;
  readonly responseSha256: string;
  readonly response: B138Response | null;
  readonly responseIsJsonObject: boolean;
  readonly channel: B138Channel;
  readonly index: B138Index;
  readonly records: readonly B138IndexRecord[];
  readonly fileBytes: ReadonlyMap<string, Uint8Array>;
  readonly fileSha256: ReadonlyMap<string, string>;
  readonly runs: readonly DecodedRecord<B138RunsPage>[];
  readonly attempts: readonly DecodedRecord<B138Attempt>[];
  readonly jobs: readonly DecodedRecord<B138JobsPage>[];
  readonly artifacts: readonly DecodedRecord<B138ArtifactsPage>[];
  readonly statements: readonly DecodedRecord<B138Statement>[];
  readonly zips: readonly DecodedRecord<null>[];
  readonly selfRecords: readonly DecodedRecord<{ readonly statement_sha256: string }>[];
  readonly logRecords: readonly DecodedRecord<null>[];
  readonly inventoryMismatch: boolean;
  readonly diagnostics: readonly B138Diagnostic[];
}

export type B138DecodeResult =
  | { readonly ok: true; readonly value: B138Decoded }
  | { readonly ok: false; readonly error: string; readonly diagnostics: readonly B138Diagnostic[] };

function fail(code: string, message: string, diags: B138Diagnostic[]): B138DecodeResult {
  diags.push({ step: 1, code, message });
  return { ok: false, error: message, diagnostics: diags };
}

/**
 * Strictly decodes all raw byte inputs for B13.8.
 * - Computes SHA-256 on raw bytes before any parsing.
 * - Rejects UTF-8 BOM, invalid UTF-8, duplicate JSON keys, unsafe paths, extra/missing files.
 * - Validates response.bin according to dispatch.status.
 * - Preserves exact decimal integer IDs as strings without Number rounding.
 */
export function decodeB138(
  control: B138ControlBytes,
  dispatchBytes: B138DispatchBytes,
  capture: B138CaptureBytes,
  channelBytes: Uint8Array,
): B138DecodeResult {
  const diagnostics: B138Diagnostic[] = [];

  if (
    (capture.unsafeFilePaths !== undefined && capture.unsafeFilePaths.length > 0) ||
    (capture.duplicateFilePaths !== undefined && capture.duplicateFilePaths.length > 0)
  ) {
    return fail("unsafe_or_duplicate_path", "Unsafe or duplicate capture file paths detected", diagnostics);
  }

  for (const key of capture.files.keys()) {
    if (!isSafeCaptureFileName(key)) {
      return fail("unsafe_path", `Unsafe capture file name: ${key}`, diagnostics);
    }
  }

  if (capture.files.size > B138_LIMITS.MAX_CAPTURE_FILES) {
    return fail("limit_exceeded", "Capture file count exceeds limit", diagnostics);
  }

  const planSha256 = sha256Hex(control.plan);
  const requestSha256 = sha256Hex(dispatchBytes.request);
  const responseSha256 = sha256Hex(dispatchBytes.response);

  const c0Parsed = tryParseStrictJson(control.c0);
  if (!c0Parsed.ok) return fail("invalid_c0_json", `c0.json: ${c0Parsed.message}`, diagnostics);
  const c0 = validateC0(c0Parsed.value);
  if (c0 === null) return fail("invalid_c0_schema", "c0.json does not match c0.schema.json", diagnostics);

  const planParsed = tryParseStrictJson(control.plan);
  if (!planParsed.ok) return fail("invalid_plan_json", `plan.json: ${planParsed.message}`, diagnostics);
  const plan = validatePlan(planParsed.value);
  if (plan === null) return fail("invalid_plan_schema", "plan.json does not match plan.schema.json", diagnostics);

  const reqParsed = tryParseStrictJson(dispatchBytes.request);
  if (!reqParsed.ok) return fail("invalid_request_json", `request.json: ${reqParsed.message}`, diagnostics);
  const request = validateRequest(reqParsed.value);
  if (request === null) return fail("invalid_request_schema", "request.json does not match request.schema.json", diagnostics);

  const dispParsed = tryParseStrictJson(dispatchBytes.dispatch);
  if (!dispParsed.ok) return fail("invalid_dispatch_json", `dispatch.json: ${dispParsed.message}`, diagnostics);
  const dispatch = validateDispatch(dispParsed.value);
  if (dispatch === null) return fail("invalid_dispatch_schema", "dispatch.json does not match dispatch.schema.json", diagnostics);

  const chanParsed = tryParseStrictJson(channelBytes);
  if (!chanParsed.ok) return fail("invalid_channel_json", `channel.json: ${chanParsed.message}`, diagnostics);
  const channel = validateChannel(chanParsed.value);
  if (channel === null) return fail("invalid_channel_schema", "channel.json does not match channel.schema.json", diagnostics);

  const idxParsed = tryParseStrictJson(capture.index);
  if (!idxParsed.ok) return fail("invalid_index_json", `index.json: ${idxParsed.message}`, diagnostics);
  const index = validateIndex(idxParsed.value);
  if (index === null) return fail("invalid_index_schema", "index.json does not match index.schema.json", diagnostics);

  if (index.records.length > B138_LIMITS.MAX_INDEX_RECORDS) {
    return fail("limit_exceeded", "index.records count exceeds limit", diagnostics);
  }

  // Decode response.bin based on dispatch.status (contract §5 step 1)
  let response: B138Response | null = null;
  let responseIsJsonObject = false;
  if (dispatch.status === 200n) {
    const respParsed = tryParseStrictJson(dispatchBytes.response);
    if (!respParsed.ok) {
      return fail("invalid_response_json", `response.bin: ${respParsed.message}`, diagnostics);
    }
    responseIsJsonObject = isJsonObject(respParsed.value);
    response = validateResponse(respParsed.value);
    if (response === null && !responseIsJsonObject) {
      return fail("invalid_response_schema", "response.bin is not a JSON object", diagnostics);
    }
  } else if (dispatch.status === null || dispatch.status === 204n) {
    if (dispatchBytes.response.byteLength !== 0) {
      return fail("invalid_response_body", "response.bin must be empty for null/204 status", diagnostics);
    }
  }

  // Check duplicate indexed file names and unindexed/extra files
  const seenFiles = new Set<string>();
  const fileSha256 = new Map<string, string>();
  let inventoryMismatch = false;

  for (const rec of index.records) {
    if (seenFiles.has(rec.file)) {
      return fail("duplicate_index_file", `Duplicate file in index.json: ${rec.file}`, diagnostics);
    }
    seenFiles.add(rec.file);
    const bytes = capture.files.get(rec.file);
    if (bytes === undefined) {
      return fail("missing_indexed_file", `File listed in index.json is missing: ${rec.file}`, diagnostics);
    }
    const actualSha = sha256Hex(bytes);
    fileSha256.set(rec.file, actualSha);
    if (bytes.byteLength !== Number(rec.size) || actualSha !== rec.sha256) {
      inventoryMismatch = true;
      diagnostics.push({
        step: 1,
        code: "inventory_hash_mismatch",
        message: `File ${rec.file} size/sha256 does not match index.json`,
      });
    }
  }

  // Reject extra/unindexed files in capture directory
  for (const name of capture.files.keys()) {
    if (!seenFiles.has(name)) {
      return fail("unindexed_file", `Unindexed file in capture directory: ${name}`, diagnostics);
    }
  }
  if (capture.actualFileNames !== undefined) {
    for (const name of capture.actualFileNames) {
      if (!seenFiles.has(name)) {
        return fail("unindexed_file", `Unindexed file in capture directory: ${name}`, diagnostics);
      }
    }
  }

  // Verify C0 and dispatch hashes/sizes
  if (c0.plan_sha256 !== planSha256) {
    inventoryMismatch = true;
    diagnostics.push({ step: 1, code: "c0_plan_hash_mismatch", message: "c0.plan_sha256 != sha256(plan.json)" });
  }
  if (
    dispatchBytes.request.byteLength !== Number(dispatch.request.size) ||
    requestSha256 !== dispatch.request.sha256
  ) {
    inventoryMismatch = true;
    diagnostics.push({ step: 1, code: "dispatch_request_hash_mismatch", message: "request.json size/sha256 mismatch" });
  }
  if (
    dispatchBytes.response.byteLength !== Number(dispatch.response.size) ||
    responseSha256 !== dispatch.response.sha256
  ) {
    inventoryMismatch = true;
    diagnostics.push({ step: 1, code: "dispatch_response_hash_mismatch", message: "response.bin size/sha256 mismatch" });
  }

  // Decode individual capture records
  const runs: DecodedRecord<B138RunsPage>[] = [];
  const attempts: DecodedRecord<B138Attempt>[] = [];
  const jobs: DecodedRecord<B138JobsPage>[] = [];
  const artifacts: DecodedRecord<B138ArtifactsPage>[] = [];
  const statements: DecodedRecord<B138Statement>[] = [];
  const zips: DecodedRecord<null>[] = [];
  const selfRecords: DecodedRecord<{ readonly statement_sha256: string }>[] = [];
  const logRecords: DecodedRecord<null>[] = [];

  for (const rec of index.records) {
    const bytes = capture.files.get(rec.file);
    if (bytes === undefined) {
      return fail("missing_indexed_file", `Missing file: ${rec.file}`, diagnostics);
    }
    const sha = fileSha256.get(rec.file) ?? sha256Hex(bytes);

    if (rec.kind === "zip801" || rec.kind === "zip802" || rec.kind === "log") {
      if (rec.kind === "zip801" || rec.kind === "zip802") {
        zips.push({ record: rec, bytes, sha256: sha, data: null, errorMessage: null });
      } else {
        logRecords.push({ record: rec, bytes, sha256: sha, data: null, errorMessage: null });
      }
      continue;
    }

    const parsed = tryParseStrictJson(bytes);
    if (!parsed.ok) {
      return fail("invalid_record_json", `${rec.file}: ${parsed.message}`, diagnostics);
    }

    if (rec.kind === "statement") {
      const validated = validateStatement(parsed.value);
      if (validated === null) return fail("invalid_statement_schema", `${rec.file} fails statement.schema.json`, diagnostics);
      statements.push({ record: rec, bytes, sha256: sha, data: validated, errorMessage: null });
      continue;
    }

    if (rec.kind === "self") {
      const validated = validateSelf(parsed.value);
      if (validated === null) return fail("invalid_self_schema", `${rec.file} fails self.schema.json`, diagnostics);
      selfRecords.push({ record: rec, bytes, sha256: sha, data: validated, errorMessage: null });
      continue;
    }

    // HTTP API records: validate entity schema on 200, error schema otherwise
    if (rec.status !== 200n) {
      const errBody = validateErrorBody(parsed.value);
      if (errBody === null) {
        return fail("invalid_error_schema", `${rec.file} (status=${rec.status}) fails error.schema.json`, diagnostics);
      }
      const entry = { record: rec, bytes, sha256: sha, data: null, errorMessage: errBody.message };
      if (rec.kind === "runs") runs.push(entry);
      else if (rec.kind === "attempt") attempts.push(entry);
      else if (rec.kind === "jobs") jobs.push(entry);
      else if (rec.kind === "artifacts") artifacts.push(entry);
      continue;
    }

    if (rec.kind === "runs") {
      const validated = validateRunsPage(parsed.value);
      if (validated === null) return fail("invalid_runs_schema", `${rec.file} fails runs.schema.json`, diagnostics);
      runs.push({ record: rec, bytes, sha256: sha, data: validated, errorMessage: null });
    } else if (rec.kind === "attempt") {
      const validated = validateAttempt(parsed.value);
      if (validated === null) return fail("invalid_attempt_schema", `${rec.file} fails attempt.schema.json`, diagnostics);
      attempts.push({ record: rec, bytes, sha256: sha, data: validated, errorMessage: null });
    } else if (rec.kind === "jobs") {
      const validated = validateJobsPage(parsed.value);
      if (validated === null) return fail("invalid_jobs_schema", `${rec.file} fails jobs.schema.json`, diagnostics);
      jobs.push({ record: rec, bytes, sha256: sha, data: validated, errorMessage: null });
    } else if (rec.kind === "artifacts") {
      const validated = validateArtifactsPage(parsed.value);
      if (validated === null) return fail("invalid_artifacts_schema", `${rec.file} fails artifacts.schema.json`, diagnostics);
      artifacts.push({ record: rec, bytes, sha256: sha, data: validated, errorMessage: null });
    }
  }

  return {
    ok: true,
    value: {
      c0,
      plan,
      planSha256,
      request,
      requestSha256,
      dispatch,
      responseBytes: dispatchBytes.response,
      responseSha256,
      response,
      responseIsJsonObject,
      channel,
      index,
      records: index.records,
      fileBytes: capture.files,
      fileSha256,
      runs,
      attempts,
      jobs,
      artifacts,
      statements,
      zips,
      selfRecords,
      logRecords,
      inventoryMismatch,
      diagnostics,
    },
  };
}
