export const CONTRACT_VERSION = "sqf.probe.decision.v1-draft";
export const PINNED_API_VERSION = "2026-03-10";

const DECIMAL_ID_RE = /^[1-9][0-9]*$/;
const HEX64_RE = /^[0-9a-f]{64}$/;
const REQUEST_ID_RE = /^[a-zA-Z0-9_-]{1,64}$/;
const EVENT_ORDER = Object.freeze(["INTENT", "REGISTERED", "SUBMIT_INTENT", "CONFIRMED"]);

const BASE_EFFECTS = Object.freeze({
  register: false,
  submit: false,
  record_confirmed: false,
  verify: false,
  dispatch: false,
  upload: false,
});

function freezeEffects(overrides = {}) {
  return Object.freeze({
    ...BASE_EFFECTS,
    ...overrides,
    dispatch: false,
    upload: false,
  });
}

function decisionResult(decision, reasons, effects = {}, binding = null) {
  return Object.freeze({
    version: CONTRACT_VERSION,
    decision,
    reasons: Object.freeze(Array.isArray(reasons) ? [...reasons] : [reasons]),
    effects: freezeEffects(effects),
    binding: binding ? Object.freeze({ ...binding }) : null,
  });
}

export class StrictJsonError extends Error {
  constructor(code, message) {
    super(message);
    this.name = "StrictJsonError";
    this.code = code;
  }
}

/**
 * Pure strict JSON parser that preserves integer tokens as canonical decimal
 * strings before any conversion to JS Number, and rejects duplicate object keys
 * (including via \uXXXX escapes) and non-finite literals.
 */
export function parseStrictDecimalJson(text) {
  if (typeof text !== "string") {
    throw new StrictJsonError("STOP_INVALID", "JSON input must be a string");
  }
  let pos = 0;
  const len = text.length;

  function skipWs() {
    while (pos < len) {
      const c = text.charCodeAt(pos);
      if (c === 0x20 || c === 0x09 || c === 0x0a || c === 0x0d) {
        pos += 1;
      } else {
        break;
      }
    }
  }

  function parseString() {
    if (text.charCodeAt(pos) !== 0x22) {
      throw new StrictJsonError("STOP_INVALID", "Expected string");
    }
    const start = pos;
    pos += 1;
    while (pos < len) {
      const c = text.charCodeAt(pos);
      if (c === 0x22) {
        pos += 1;
        return JSON.parse(text.slice(start, pos));
      }
      if (c < 0x20) {
        throw new StrictJsonError("STOP_INVALID", "Unescaped control character");
      }
      if (c === 0x5c) {
        pos += 1;
        if (pos >= len) {
          throw new StrictJsonError("STOP_INVALID", "Unterminated escape");
        }
        const esc = text.charCodeAt(pos);
        if (esc === 0x75) {
          if (pos + 4 >= len) {
            throw new StrictJsonError("STOP_INVALID", "Incomplete unicode escape");
          }
          for (let i = 1; i <= 4; i += 1) {
            const h = text.charCodeAt(pos + i);
            const ok =
              (h >= 0x30 && h <= 0x39) ||
              (h >= 0x41 && h <= 0x46) ||
              (h >= 0x61 && h <= 0x66);
            if (!ok) {
              throw new StrictJsonError("STOP_INVALID", "Invalid unicode escape");
            }
          }
          pos += 5;
        } else if (
          esc === 0x22 ||
          esc === 0x5c ||
          esc === 0x2f ||
          esc === 0x62 ||
          esc === 0x66 ||
          esc === 0x6e ||
          esc === 0x72 ||
          esc === 0x74
        ) {
          pos += 1;
        } else {
          throw new StrictJsonError("STOP_INVALID", "Invalid escape sequence");
        }
      } else {
        pos += 1;
      }
    }
    throw new StrictJsonError("STOP_INVALID", "Unterminated string");
  }

  function parseNumber() {
    const start = pos;
    let isFloat = false;
    if (text.charCodeAt(pos) === 0x2d) {
      pos += 1;
    }
    if (pos >= len) {
      throw new StrictJsonError("STOP_INVALID", "Incomplete number");
    }
    if (text.charCodeAt(pos) === 0x30) {
      pos += 1;
    } else if (text.charCodeAt(pos) >= 0x31 && text.charCodeAt(pos) <= 0x39) {
      pos += 1;
      while (pos < len && text.charCodeAt(pos) >= 0x30 && text.charCodeAt(pos) <= 0x39) {
        pos += 1;
      }
    } else {
      throw new StrictJsonError("STOP_INVALID", "Invalid number");
    }
    if (pos < len && text.charCodeAt(pos) === 0x2e) {
      isFloat = true;
      pos += 1;
      if (pos >= len || text.charCodeAt(pos) < 0x30 || text.charCodeAt(pos) > 0x39) {
        throw new StrictJsonError("STOP_INVALID", "Invalid fraction");
      }
      while (pos < len && text.charCodeAt(pos) >= 0x30 && text.charCodeAt(pos) <= 0x39) {
        pos += 1;
      }
    }
    if (pos < len && (text.charCodeAt(pos) === 0x65 || text.charCodeAt(pos) === 0x45)) {
      isFloat = true;
      pos += 1;
      if (pos < len && (text.charCodeAt(pos) === 0x2b || text.charCodeAt(pos) === 0x2d)) {
        pos += 1;
      }
      if (pos >= len || text.charCodeAt(pos) < 0x30 || text.charCodeAt(pos) > 0x39) {
        throw new StrictJsonError("STOP_INVALID", "Invalid exponent");
      }
      while (pos < len && text.charCodeAt(pos) >= 0x30 && text.charCodeAt(pos) <= 0x39) {
        pos += 1;
      }
    }
    const raw = text.slice(start, pos);
    if (isFloat) {
      const n = Number(raw);
      if (!Number.isFinite(n)) {
        throw new StrictJsonError("STOP_INVALID", "Non-finite number");
      }
      return n;
    }
    return raw;
  }

  function parseValue() {
    skipWs();
    if (pos >= len) {
      throw new StrictJsonError("STOP_INVALID", "Unexpected end of JSON");
    }
    const c = text.charCodeAt(pos);
    if (c === 0x7b) {
      pos += 1;
      const obj = Object.create(null);
      const seen = new Set();
      skipWs();
      if (text.charCodeAt(pos) === 0x7d) {
        pos += 1;
        return obj;
      }
      while (true) {
        skipWs();
        const key = parseString();
        if (seen.has(key)) {
          throw new StrictJsonError("STOP_DUPLICATE_KEY", `Duplicate key: ${key}`);
        }
        seen.add(key);
        skipWs();
        if (text.charCodeAt(pos) !== 0x3a) {
          throw new StrictJsonError("STOP_INVALID", "Expected ':'");
        }
        pos += 1;
        obj[key] = parseValue();
        skipWs();
        const next = text.charCodeAt(pos);
        if (next === 0x2c) {
          pos += 1;
          continue;
        }
        if (next === 0x7d) {
          pos += 1;
          return obj;
        }
        throw new StrictJsonError("STOP_INVALID", "Expected ',' or '}'");
      }
    }
    if (c === 0x5b) {
      pos += 1;
      const arr = [];
      skipWs();
      if (text.charCodeAt(pos) === 0x5d) {
        pos += 1;
        return arr;
      }
      while (true) {
        arr.push(parseValue());
        skipWs();
        const next = text.charCodeAt(pos);
        if (next === 0x2c) {
          pos += 1;
          continue;
        }
        if (next === 0x5d) {
          pos += 1;
          return arr;
        }
        throw new StrictJsonError("STOP_INVALID", "Expected ',' or ']'");
      }
    }
    if (c === 0x22) return parseString();
    if (c === 0x2d || (c >= 0x30 && c <= 0x39)) return parseNumber();
    if (text.startsWith("true", pos)) {
      pos += 4;
      return true;
    }
    if (text.startsWith("false", pos)) {
      pos += 5;
      return false;
    }
    if (text.startsWith("null", pos)) {
      pos += 4;
      return null;
    }
    throw new StrictJsonError("STOP_INVALID", "Unexpected token");
  }

  const value = parseValue();
  skipWs();
  if (pos !== len) {
    throw new StrictJsonError("STOP_INVALID", "Trailing characters");
  }
  return value;
}

export function normalizeCanonicalId(value) {
  if (typeof value === "string") {
    if (!DECIMAL_ID_RE.test(value)) {
      return { ok: false, reason: "STOP_ID" };
    }
    return { ok: true, value };
  }
  if (typeof value === "number") {
    if (!Number.isSafeInteger(value) || value <= 0) {
      return { ok: false, reason: "STOP_PRECISION" };
    }
    return { ok: true, value: String(value) };
  }
  return { ok: false, reason: "STOP_ID" };
}

function isPlainObject(v) {
  return v !== null && typeof v === "object" && !Array.isArray(v);
}

function isSafeInt(v) {
  return typeof v === "number" && Number.isSafeInteger(v);
}

function isHex64(v) {
  return typeof v === "string" && HEX64_RE.test(v);
}

function checkExpectations(exp) {
  if (!isPlainObject(exp)) return { ok: false, reason: "STOP_INVALID" };
  if (typeof exp.repository !== "string" || !exp.repository.includes("/")) {
    return { ok: false, reason: "STOP_INVALID" };
  }
  if (!REQUEST_ID_RE.test(String(exp.request_id ?? ""))) {
    return { ok: false, reason: "STOP_INVALID" };
  }
  for (const key of ["repository_id", "owner_id", "workflow_id", "actor_id"]) {
    const id = normalizeCanonicalId(exp[key]);
    if (!id.ok) return id;
  }
  if (typeof exp.plan_sha256 !== "string" || !isHex64(exp.plan_sha256)) {
    return { ok: false, reason: "STOP_PLAN_HASH" };
  }
  if (exp.plan_sha256_kind !== "synthetic_placeholder" && exp.plan_sha256_kind !== "plan_wire_sha256") {
    return { ok: false, reason: "STOP_PLAN_HASH_KIND" };
  }
  if (typeof exp.key_pin !== "string" || exp.key_pin.length === 0) {
    return { ok: false, reason: "STOP_KEY" };
  }
  if (typeof exp.packet_sha256 !== "string" || !isHex64(exp.packet_sha256)) {
    return { ok: false, reason: "STOP_PACKET_HASH" };
  }
  if (exp.ref !== undefined && (typeof exp.ref !== "string" || exp.ref.trim().length === 0)) {
    return { ok: false, reason: "STOP_INVALID" };
  }
  if (exp.sha !== undefined && !isHex64(exp.sha)) {
    return { ok: false, reason: "STOP_INVALID" };
  }
  return { ok: true };
}

function asSafeIntFromRaw(v, fromRaw) {
  if (typeof v === "number") return Number.isSafeInteger(v) ? v : null;
  if (fromRaw && typeof v === "string" && /^-?(?:0|[1-9][0-9]*)$/.test(v)) {
    const n = Number(v);
    if (Number.isSafeInteger(n) && String(n) === v) return n;
  }
  return null;
}

function checkApiVersion(resp, exp) {
  const expected = exp.api_version ?? PINNED_API_VERSION;
  if (resp.version !== undefined && resp.version !== expected) {
    return false;
  }
  return true;
}

function evaluateReader(reader, exp, runner) {
  if (!isPlainObject(reader)) return { status: "STOP", reason: "STOP_INVALID" };
  if (!isPlainObject(runner)) return { status: "STOP", reason: "STOP_INVALID" };
  if (reader.clock_known !== true) return { status: "STOP", reason: "STOP_TIME" };
  if (!isSafeInt(reader.bind_start_ms)) return { status: "STOP", reason: "STOP_TIME" };
  if (!isSafeInt(exp.receipt_latest_ms) || !isSafeInt(exp.start_end_ms) || !isSafeInt(exp.close_ms)) {
    return { status: "STOP", reason: "STOP_TIME" };
  }

  let dispatch = reader.dispatch;
  let dispatchFromRaw = false;
  if (typeof dispatch === "string") {
    try {
      dispatch = parseStrictDecimalJson(dispatch);
      dispatchFromRaw = true;
    } catch (err) {
      return { status: "STOP", reason: err.code || "STOP_INVALID" };
    }
  }
  if (!isPlainObject(dispatch)) return { status: "STOP", reason: "STOP_INVALID" };
  if (!checkApiVersion(dispatch, exp)) return { status: "STOP", reason: "STOP_API_VERSION" };
  const dispatchEarliest = asSafeIntFromRaw(dispatch.earliest_ms, dispatchFromRaw);
  const dispatchLatest = asSafeIntFromRaw(dispatch.latest_ms, dispatchFromRaw);
  if (dispatchEarliest === null || dispatchLatest === null) {
    return { status: "STOP", reason: "STOP_TIME" };
  }
  // Dispatch send time vs response receive time must remain distinguishable when provided.
  let dispatchReceive = null;
  if (dispatch.receive_ms !== undefined) {
    dispatchReceive = asSafeIntFromRaw(dispatch.receive_ms, dispatchFromRaw);
    if (dispatchReceive === null || dispatchReceive < dispatchEarliest || dispatchReceive >= exp.close_ms) {
      return { status: "STOP", reason: "STOP_TIME" };
    }
  }

  const a = exp.receipt_latest_ms;
  const b = dispatchEarliest;
  const c = dispatchLatest;
  const e = exp.start_end_ms;
  const f = exp.close_ms;
  const g = reader.bind_start_ms;
  if (!(a < b && b <= c && c <= g && g < f && c < e && e <= f && e - b <= 900000 && f - b <= 1800000)) {
    return { status: "STOP", reason: "STOP_TIME" };
  }

  const apiBase = `https://api.github.com/repos/${exp.repository}`;
  const expectedDispatchUrl = `${apiBase}/actions/workflows/${exp.workflow_id}/dispatches`;
  if (
    dispatch.url !== expectedDispatchUrl ||
    asSafeIntFromRaw(dispatch.status, dispatchFromRaw) !== 200 ||
    dispatch.complete !== true ||
    dispatch.limited !== false ||
    !isPlainObject(dispatch.body)
  ) {
    return { status: "STOP", reason: "STOP_READER_DISPATCH" };
  }

  const ridRes = normalizeCanonicalId(dispatch.body.workflow_run_id);
  if (!ridRes.ok) return { status: "STOP", reason: ridRes.reason };
  const rid = ridRes.value;
  const runUrl = `${apiBase}/actions/runs/${rid}`;
  if (dispatch.body.run_url !== runUrl) {
    return { status: "STOP", reason: "STOP_READER_URL" };
  }

  // Runner validation (runner is required in reader mode).
  if ("job_id" in runner) return { status: "STOP", reason: "STOP_SELF_ID" };
  if (runner.REQUEST_ID !== exp.request_id) return { status: "STOP", reason: "STOP_RUNNER_BINDING" };
  if (runner.PLAN_SHA256 !== exp.plan_sha256) return { status: "STOP", reason: "STOP_PLAN_HASH" };
  if (runner.GITHUB_RUN_ID !== rid) return { status: "STOP", reason: "STOP_RUNNER_BINDING" };
  if (runner.GITHUB_RUN_ATTEMPT !== "1") return { status: "STOP", reason: "STOP_ATTEMPT" };
  if (runner.GITHUB_JOB !== (exp.job_name ?? "measure")) return { status: "STOP", reason: "STOP_RUNNER_BINDING" };
  if (runner.GITHUB_REPOSITORY !== exp.repository) return { status: "STOP", reason: "STOP_RUNNER_BINDING" };
  if (runner.GITHUB_REPOSITORY_ID !== exp.repository_id) return { status: "STOP", reason: "STOP_RUNNER_BINDING" };
  if (runner.GITHUB_REPOSITORY_OWNER_ID !== exp.owner_id) return { status: "STOP", reason: "STOP_RUNNER_BINDING" };
  if (exp.ref !== undefined && runner.GITHUB_REF !== exp.ref) return { status: "STOP", reason: "STOP_RUNNER_BINDING" };
  if (exp.event_name !== undefined && runner.GITHUB_EVENT_NAME !== exp.event_name) {
    return { status: "STOP", reason: "STOP_RUNNER_BINDING" };
  }
  if (exp.sha !== undefined && (runner.GITHUB_SHA !== exp.sha || runner.GITHUB_WORKFLOW_SHA !== exp.sha)) {
    return { status: "STOP", reason: "STOP_RUNNER_BINDING" };
  }
  if (exp.workflow_ref !== undefined && runner.GITHUB_WORKFLOW_REF !== exp.workflow_ref) {
    return { status: "STOP", reason: "STOP_RUNNER_BINDING" };
  }
  const checkRes = normalizeCanonicalId(runner.CHECK_ID);
  if (!checkRes.ok) return { status: "STOP", reason: checkRes.reason };
  const checkId = checkRes.value;

  const polls = reader.polls;
  if (!Array.isArray(polls) || polls.length === 0) {
    return { status: "STOP", reason: "STOP_NO_READ" };
  }

  let prevEnd = -5000;
  let firstRunStart = null;

  for (let i = 0; i < polls.length; i += 1) {
    let poll = polls[i];
    let pollFromRaw = false;
    if (typeof poll === "string") {
      try {
        poll = parseStrictDecimalJson(poll);
        pollFromRaw = true;
      } catch (err) {
        return { status: "STOP", reason: err.code || "STOP_INVALID" };
      }
    }
    if (!isPlainObject(poll) || poll.clock_known !== true) {
      return { status: "STOP", reason: "STOP_TIME" };
    }
    const start = asSafeIntFromRaw(poll.send_ms, pollFromRaw);
    const end = asSafeIntFromRaw(poll.receive_ms, pollFromRaw);
    if (start === null || end === null || start < 0 || start > end) {
      return { status: "STOP", reason: "STOP_TIME" };
    }
    if (start - prevEnd < 5000) {
      return { status: "STOP", reason: "STOP_INTERVAL" };
    }
    if (end >= 90000 || g + end >= f) {
      return { status: "STOP", reason: "STOP_DEADLINE" };
    }
    if (i === 0 && dispatchReceive !== null && dispatchReceive > g + start) {
      return { status: "STOP", reason: "STOP_TIME" };
    }
    prevEnd = end;

    const runResp = poll.run;
    if (
      !isPlainObject(runResp) ||
      runResp.url !== runUrl ||
      asSafeIntFromRaw(runResp.status, pollFromRaw) !== 200 ||
      runResp.complete !== true ||
      runResp.limited !== false ||
      !isPlainObject(runResp.body)
    ) {
      return { status: "STOP", reason: "STOP_READER_INCOMPLETE" };
    }
    if (!checkApiVersion(runResp, exp)) return { status: "STOP", reason: "STOP_API_VERSION" };
    const r = runResp.body;
    const rId = normalizeCanonicalId(r.id);
    if (!rId.ok || rId.value !== rid) return { status: "STOP", reason: rId.ok ? "STOP_RUN_ID" : rId.reason };
    if (asSafeIntFromRaw(r.run_attempt, pollFromRaw) !== 1) return { status: "STOP", reason: "STOP_ATTEMPT" };
    const rWf = normalizeCanonicalId(r.workflow_id);
    if (!rWf.ok || rWf.value !== exp.workflow_id) return { status: "STOP", reason: "STOP_READER_BINDING" };
    if (exp.workflow_path !== undefined && r.path !== exp.workflow_path) {
      return { status: "STOP", reason: "STOP_READER_BINDING" };
    }
    if (exp.ref !== undefined && exp.ref.startsWith("refs/heads/")) {
      const expectedBranch = exp.ref.slice("refs/heads/".length);
      if (typeof r.head_branch !== "string" || r.head_branch !== expectedBranch) {
        return { status: "STOP", reason: "STOP_READER_BINDING" };
      }
    }
    if (exp.event_name !== undefined && r.event !== exp.event_name) {
      return { status: "STOP", reason: "STOP_READER_BINDING" };
    }
    if (exp.sha !== undefined && r.head_sha !== exp.sha) {
      return { status: "STOP", reason: "STOP_READER_BINDING" };
    }
    if (r.status !== "in_progress" || r.conclusion !== null) return { status: "STOP", reason: "STOP_READER_STATE" };
    if (exp.display_title !== undefined && r.display_title !== exp.display_title) {
      return { status: "STOP", reason: "STOP_MARKER" };
    }
    if (!isPlainObject(r.repository) || !isPlainObject(r.repository.owner)) {
      return { status: "STOP", reason: "STOP_READER_BINDING" };
    }
    const repoId = normalizeCanonicalId(r.repository.id);
    const ownerId = normalizeCanonicalId(r.repository.owner.id);
    if (!repoId.ok || repoId.value !== exp.repository_id || r.repository.full_name !== exp.repository) {
      return { status: "STOP", reason: "STOP_READER_URL" };
    }
    if (!ownerId.ok || ownerId.value !== exp.owner_id) {
      return { status: "STOP", reason: "STOP_READER_BINDING" };
    }
    for (const actorKey of ["actor", "triggering_actor"]) {
      if (!isPlainObject(r[actorKey])) return { status: "STOP", reason: "STOP_ACTOR" };
      const actorRes = normalizeCanonicalId(r[actorKey].id);
      if (!actorRes.ok || actorRes.value !== exp.actor_id) {
        return { status: "STOP", reason: "STOP_ACTOR" };
      }
    }
    const runStartedAt = asSafeIntFromRaw(r.run_started_at_ms, pollFromRaw);
    if (runStartedAt === null) return { status: "STOP", reason: "STOP_TIME" };
    if (runStartedAt < c || runStartedAt >= e || runStartedAt > g) {
      return { status: "STOP", reason: "STOP_TIME" };
    }
    if (firstRunStart !== null && runStartedAt !== firstRunStart) {
      return { status: "STOP", reason: "STOP_TIME" };
    }
    firstRunStart = runStartedAt;

    const jobsResp = poll.jobs;
    const expectedJobsUrl = `${runUrl}/attempts/1/jobs?per_page=100&page=1`;
    if (
      !isPlainObject(jobsResp) ||
      jobsResp.url !== expectedJobsUrl ||
      asSafeIntFromRaw(jobsResp.status, pollFromRaw) !== 200 ||
      jobsResp.complete !== true ||
      jobsResp.limited !== false ||
      jobsResp.next !== false ||
      !isPlainObject(jobsResp.body)
    ) {
      return { status: "STOP", reason: "STOP_READER_INCOMPLETE" };
    }
    if (!checkApiVersion(jobsResp, exp)) return { status: "STOP", reason: "STOP_API_VERSION" };
    const jobs = jobsResp.body.jobs;
    if (!Array.isArray(jobs)) return { status: "STOP", reason: "STOP_READER_INCOMPLETE" };
    if (jobs.length > 1) return { status: "STOP", reason: "STOP_CARDINALITY" };
    if (asSafeIntFromRaw(jobsResp.body.total_count, pollFromRaw) !== jobs.length) {
      return { status: "STOP", reason: "STOP_READER_INCOMPLETE" };
    }

    if (jobs.length === 0) {
      if (end + 5000 >= Math.min(90000, f - g)) {
        return { status: "STOP", reason: "STOP_NO_RETRY_SLOT" };
      }
      continue;
    }

    const job = jobs[0];
    if (!isPlainObject(job)) return { status: "STOP", reason: "STOP_INVALID" };
    const jRunId = normalizeCanonicalId(job.run_id);
    if (!jRunId.ok || jRunId.value !== rid || job.run_url !== runUrl) {
      return { status: "STOP", reason: "STOP_READER_URL" };
    }
    if (
      job.name !== (exp.job_name ?? "measure") ||
      job.status !== "in_progress" ||
      job.conclusion !== null ||
      (job.completed_at !== undefined && job.completed_at !== null)
    ) {
      return { status: "STOP", reason: "STOP_READER_STATE" };
    }
    if (job.run_attempt !== undefined && asSafeIntFromRaw(job.run_attempt, pollFromRaw) !== 1) {
      return { status: "STOP", reason: "STOP_ATTEMPT" };
    }
    if (exp.sha !== undefined && job.head_sha !== undefined && job.head_sha !== exp.sha) {
      return { status: "STOP", reason: "STOP_READER_BINDING" };
    }
    const expectedCheckUrl = `${apiBase}/check-runs/${checkId}`;
    if (job.check_run_url !== expectedCheckUrl) {
      return { status: "STOP", reason: "STOP_CHECK_URL" };
    }
    const jobStartedAt = asSafeIntFromRaw(job.started_at_ms, pollFromRaw);
    if (jobStartedAt === null || jobStartedAt < runStartedAt || jobStartedAt > g || jobStartedAt >= e) {
      return { status: "STOP", reason: "STOP_TIME" };
    }
    const jidRes = normalizeCanonicalId(job.id);
    if (!jidRes.ok) return { status: "STOP", reason: jidRes.reason };
    if (i !== polls.length - 1) return { status: "STOP", reason: "STOP_AFTER_BOUND" };

    return {
      status: "BOUND",
      binding: {
        request_id: exp.request_id,
        plan_sha256: exp.plan_sha256,
        repository_id: exp.repository_id,
        run_id: rid,
        attempt: "1",
        job_id: jidRes.value,
        check_run_id: checkId,
      },
    };
  }

  return { status: "WAIT", reason: "EMPTY" };
}

function checkBindingObject(b, exp) {
  if (!isPlainObject(b)) return { ok: false, reason: "STOP_BINDING" };
  if (b.request_id !== exp.request_id) return { ok: false, reason: "STOP_BINDING" };
  if (b.plan_sha256 !== exp.plan_sha256) return { ok: false, reason: "STOP_PLAN_HASH" };
  const repo = normalizeCanonicalId(b.repository_id);
  const run = normalizeCanonicalId(b.run_id);
  const job = normalizeCanonicalId(b.job_id);
  const check = normalizeCanonicalId(b.check_run_id);
  if (!repo.ok || !run.ok || !job.ok || !check.ok) {
    const bad = [repo, run, job, check].find((r) => !r.ok);
    return { ok: false, reason: bad.reason };
  }
  if (repo.value !== exp.repository_id) return { ok: false, reason: "STOP_BINDING" };
  if (b.attempt !== "1") return { ok: false, reason: "STOP_ATTEMPT" };
  if (b.packet_sha256 !== exp.packet_sha256) return { ok: false, reason: "STOP_PACKET_HASH" };
  if (b.key_pin !== exp.key_pin) return { ok: false, reason: "STOP_KEY" };
  return {
    ok: true,
    binding: {
      request_id: b.request_id,
      plan_sha256: b.plan_sha256,
      repository_id: repo.value,
      run_id: run.value,
      attempt: "1",
      job_id: job.value,
      check_run_id: check.value,
    },
  };
}

function checkBridge(bridge, exp) {
  if (!isPlainObject(bridge)) return { ok: false, reason: "STOP_BINDING" };
  if (bridge.history_valid !== true) return { ok: false, reason: "STOP_INVALID" };
  if (bridge.updated_rows !== 1) return { ok: false, reason: "STOP_INVALID" };
  const rows = bridge.rows;
  if (!Array.isArray(rows) || rows.length !== 1) {
    return { ok: false, reason: "STOP_BINDING" };
  }
  const row = rows[0];
  if (!isPlainObject(row) || row.state !== "TAKEN") {
    return { ok: false, reason: "STOP_BINDING" };
  }
  return checkBindingObject(row.binding, exp);
}

function checkProvenance(ctx, exp) {
  if (!isPlainObject(ctx)) return { ok: false, reason: "STOP_PROVENANCE" };
  if (ctx.provenance_verified !== true) return { ok: false, reason: "STOP_PROVENANCE" };
  if (ctx.key_pin !== exp.key_pin) return { ok: false, reason: "STOP_KEY" };
  if (ctx.packet_sha256 !== exp.packet_sha256) return { ok: false, reason: "STOP_PACKET_HASH" };
  if (ctx.plan_sha256 !== exp.plan_sha256) return { ok: false, reason: "STOP_PLAN_HASH" };
  return { ok: true };
}

function evaluateRecover(input, exp) {
  const journal = input.journal;
  if (!isPlainObject(journal) || journal.present !== true || !Array.isArray(journal.events)) {
    return decisionResult("STOP", ["STOP_INVALID"]);
  }
  const events = journal.events;
  const n = events.length;
  if (n < 1 || n > 4) {
    return decisionResult("STOP", ["STOP_INVALID"]);
  }

  let regFromJournal = "";
  for (let i = 0; i < n; i += 1) {
    const ev = events[i];
    if (!isPlainObject(ev) || ev.seq !== i + 1 || ev.kind !== EVENT_ORDER[i]) {
      return decisionResult("STOP", ["STOP_INVALID"]);
    }
    if (!isSafeInt(ev.stamp)) {
      return decisionResult("STOP", ["STOP_TIME"]);
    }
    if (i === 1) {
      if (typeof ev.reg_id !== "string" || ev.reg_id.length === 0) {
        return decisionResult("STOP", ["STOP_INVALID"]);
      }
      regFromJournal = ev.reg_id;
    } else if (i > 1 && ev.reg_id !== regFromJournal) {
      return decisionResult("STOP", ["STOP_INVALID"]);
    }
    if (i > 0 && ev.stamp < events[i - 1].stamp) {
      return decisionResult("STOP", ["STOP_TIME"]);
    }
    if (i === 3 && (typeof ev.receipt_id !== "string" || ev.receipt_id.length === 0)) {
      return decisionResult("STOP", ["STOP_INVALID"]);
    }
  }

  const time = input.time;
  if (!isPlainObject(time) || time.precision !== "second" || time.clock_known !== true) {
    return decisionResult("STOP", ["STOP_TIME"]);
  }
  if (!isSafeInt(time.now_s) || !isSafeInt(time.close_s) || !isSafeInt(exp.close_ms)) {
    return decisionResult("STOP", ["STOP_TIME"]);
  }
  const pinnedCloseS = Math.floor(exp.close_ms / 1000);
  if (time.close_s > pinnedCloseS) {
    return decisionResult("STOP", ["STOP_TIME"]);
  }
  if (time.now_s < events[n - 1].stamp || time.now_s >= time.close_s || time.now_s * 1000 >= exp.close_ms) {
    return decisionResult("STOP", ["STOP_TIME"]);
  }

  const rx = input.receiver;
  if (!isPlainObject(rx) || rx.present !== true) {
    return decisionResult("STOP", ["STOP_INVALID"]);
  }
  const prov = checkProvenance(rx, exp);
  if (!prov.ok) {
    return decisionResult("STOP", [prov.reason]);
  }
  if (typeof rx.registration_id !== "string" || rx.registration_id.length === 0) {
    return decisionResult("STOP", ["STOP_INVALID"]);
  }

  const receiptAbsent = rx.receipt_id === null || rx.receipt_id === undefined || rx.receipt_id === "";
  if (!receiptAbsent && typeof rx.receipt_id !== "string") {
    return decisionResult("STOP", ["STOP_INVALID"]);
  }
  if (receiptAbsent && n === 4) {
    const code = rx.registration_id === regFromJournal ? "STOP_LOST_RECEIPT" : "STOP_LOST_RECEIPT+REG_ID";
    return decisionResult("STOP", [code]);
  }
  if (n >= 2 && rx.registration_id !== regFromJournal) {
    return decisionResult("STOP", ["STOP_REG_ID"]);
  }
  if (receiptAbsent) {
    return decisionResult("STOP", [n === 3 ? "STOP_UNCERTAIN" : "STOP_REG_ONLY"]);
  }
  if (rx.receipt_complete !== true) {
    return decisionResult("STOP", ["STOP_INCOMPLETE_RECEIPT"]);
  }
  if (n < 3) {
    return decisionResult("STOP", ["STOP_ORDER"]);
  }
  if (!isSafeInt(rx.accepted_at_s)) {
    return decisionResult("STOP", ["STOP_TIME"]);
  }
  const upperBound = n === 4 ? events[3].stamp : time.now_s;
  if (rx.accepted_at_s < events[2].stamp || rx.accepted_at_s > upperBound) {
    return decisionResult("STOP", ["STOP_TIME"]);
  }
  if (n === 4) {
    if (rx.receipt_id !== events[3].receipt_id) {
      return decisionResult("STOP", ["STOP_RECEIPT_ID"]);
    }
    return decisionResult("VERIFIED", ["MATCH"], { verify: true });
  }
  return decisionResult("RECORDED", ["RECORD_CONFIRMED"], { record_confirmed: true });
}

export function evaluateProbeDecision(input) {
  if (!isPlainObject(input)) {
    return decisionResult("STOP", ["STOP_INVALID"]);
  }
  if (input.version !== CONTRACT_VERSION) {
    return decisionResult("STOP", ["STOP_VERSION"]);
  }

  const latches = isPlainObject(input.latches) ? input.latches : {};
  if (latches.stop === true || latches.quarantine === true || latches.checking === true) {
    return decisionResult("LATCHED", ["LATCHED"]);
  }

  const expCheck = checkExpectations(input.expectations);
  if (!expCheck.ok) {
    return decisionResult("STOP", [expCheck.reason]);
  }
  const exp = input.expectations;

  if (input.mode === "recover") {
    return evaluateRecover(input, exp);
  }
  if (input.mode !== "start") {
    return decisionResult("DENIED", ["DENIED_MODE"]);
  }

  const permit = isPlainObject(input.permit) ? input.permit : { state: "missing" };
  if (permit.state !== "unused") {
    const code =
      permit.state === "consumed"
        ? "PERMIT_CONSUMED"
        : permit.state === "missing"
          ? "PERMIT_MISSING"
          : "PERMIT_UNKNOWN";
    return decisionResult("DENIED", [code]);
  }

  const provCheck = checkProvenance(input.provenance, exp);
  if (!provCheck.ok) {
    return decisionResult("STOP", [provCheck.reason]);
  }

  let readerBinding = null;
  if (input.reader !== undefined) {
    const readerRes = evaluateReader(input.reader, exp, input.runner);
    if (readerRes.status === "WAIT") {
      return decisionResult("WAIT", [readerRes.reason]);
    }
    if (readerRes.status !== "BOUND") {
      return decisionResult("STOP", [readerRes.reason]);
    }
    readerBinding = readerRes.binding;
  }

  const bridgeRes = checkBridge(input.bridge, exp);
  if (!bridgeRes.ok) {
    return decisionResult("STOP", [bridgeRes.reason]);
  }

  if (readerBinding) {
    for (const k of ["request_id", "plan_sha256", "repository_id", "run_id", "attempt", "job_id", "check_run_id"]) {
      if (bridgeRes.binding[k] !== readerBinding[k]) {
        return decisionResult("STOP", ["STOP_BINDING"]);
      }
    }
  }

  return decisionResult("ALLOW_REGISTER", ["BOUND_PERMITTED"], { register: true }, bridgeRes.binding);
}
