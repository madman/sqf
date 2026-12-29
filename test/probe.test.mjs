import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { dirname, join } from "node:path";
import { test } from "node:test";
import { fileURLToPath } from "node:url";

import {
  CONTRACT_VERSION,
  StrictJsonError,
  evaluateProbeDecision,
  parseStrictDecimalJson,
} from "./probe/evaluate.mjs";

const here = dirname(fileURLToPath(import.meta.url));
const fixture = JSON.parse(readFileSync(join(here, "probe/vectors.json"), "utf8"));

function deepClone(v) {
  return JSON.parse(JSON.stringify(v));
}

function deepFreeze(obj) {
  if (obj === null || typeof obj !== "object") return obj;
  Object.freeze(obj);
  for (const key of Object.keys(obj)) {
    deepFreeze(obj[key]);
  }
  return obj;
}

function makeBaseSnapshot(mode) {
  const expectations = deepClone(fixture.base_expectations);
  const runner = deepClone(fixture.base_runner);
  const binding = deepClone(fixture.base_binding);
  const reader = deepClone(fixture.base_reader);
  const pins = {
    provenance_verified: true,
    key_pin: expectations.key_pin,
    plan_sha256: expectations.plan_sha256,
    packet_sha256: expectations.packet_sha256,
  };
  return {
    version: CONTRACT_VERSION,
    mode,
    latches: { stop: false, quarantine: false, checking: false },
    permit: { state: "unused" },
    provenance: { ...pins },
    expectations,
    runner,
    reader,
    bridge: {
      history_valid: true,
      updated_rows: 1,
      rows: [{ state: "TAKEN", binding }],
    },
    journal: {
      present: true,
      events: deepClone(fixture.base_journal_4.events),
    },
    receiver: {
      ...pins,
      present: true,
      registration_id: "reg-0001",
      receipt_id: "rcpt-0001",
      accepted_at_s: 1893456030,
      receipt_complete: true,
    },
    time: {
      precision: "second",
      clock_known: true,
      now_s: 1893456033,
      close_s: 1893457801,
    },
  };
}

function buildSnapshot(vector) {
  const snap = makeBaseSnapshot(vector.mode);
  const p = vector.patch ?? {};
  const has = (k) => Object.prototype.hasOwnProperty.call(p, k);

  if (has("version")) snap.version = p.version;
  if (has("expectations")) Object.assign(snap.expectations, p.expectations);
  if (has("binding")) Object.assign(snap.bridge.rows[0].binding, p.binding);
  if (has("latches")) Object.assign(snap.latches, p.latches);
  if (has("permit")) snap.permit = p.permit;
  if (has("provenance")) Object.assign(snap.provenance, p.provenance);
  if (has("receiver")) Object.assign(snap.receiver, p.receiver);
  if (has("time")) Object.assign(snap.time, p.time);

  if (has("dispatch_latest_ms")) snap.reader.dispatch.latest_ms = p.dispatch_latest_ms;
  if (p.empty_jobs_page) snap.reader.polls[0].jobs.body = { total_count: 0, jobs: [] };
  if (p.extra_job) {
    const copy = deepClone(snap.reader.polls[0].jobs.body.jobs[0]);
    copy.id = "9007199254740999";
    snap.reader.polls[0].jobs.body.jobs.push(copy);
    snap.reader.polls[0].jobs.body.total_count = 2;
  }
  if (has("jobs_complete")) snap.reader.polls[0].jobs.complete = p.jobs_complete;
  if (has("run_attempt")) snap.reader.polls[0].run.body.run_attempt = p.run_attempt;
  if (has("display_title")) snap.reader.polls[0].run.body.display_title = p.display_title;
  if (has("check_run_url")) snap.reader.polls[0].jobs.body.jobs[0].check_run_url = p.check_run_url;
  if (has("poll_receive_ms")) snap.reader.polls[0].receive_ms = p.poll_receive_ms;
  if (has("two_polls_gap_ms")) {
    const second = deepClone(snap.reader.polls[0]);
    snap.reader.polls[0].jobs.body = { total_count: 0, jobs: [] };
    second.send_ms = snap.reader.polls[0].receive_ms + p.two_polls_gap_ms;
    second.receive_ms = second.send_ms + 100;
    snap.reader.polls.push(second);
  }
  if (p.use_raw_json_reader) {
    snap.reader.dispatch = JSON.stringify(snap.reader.dispatch).replace(
      '"workflow_run_id":"9007199254740993"',
      '"workflow_run_id":9007199254740993',
    );
    snap.reader.polls[0] = JSON.stringify(snap.reader.polls[0])
      .replace('"id":"9007199254740993"', '"id":9007199254740993')
      .replace('"id":"9007199254740997"', '"id":9007199254740997')
      .replace('"run_id":"9007199254740993"', '"run_id":9007199254740993');
  }
  if (has("raw_dispatch_override")) snap.reader.dispatch = p.raw_dispatch_override;

  if (has("bridge_rows")) {
    if (p.bridge_rows === 0) {
      snap.bridge.rows = [];
    } else if (p.bridge_rows === 2) {
      snap.bridge.rows.push({
        state: p.bridge_different ? "OPEN" : "TAKEN",
        binding: deepClone(snap.bridge.rows[0].binding),
      });
    }
  }
  if (has("bridge_history_valid")) snap.bridge.history_valid = p.bridge_history_valid;
  if (has("bridge_updated_rows")) snap.bridge.updated_rows = p.bridge_updated_rows;
  if (has("journal_len")) snap.journal.events = snap.journal.events.slice(0, p.journal_len);
  if (has("journal_present")) snap.journal.present = p.journal_present;

  return deepFreeze(snap);
}

const EXPECTED_POSITIVE_BINDING = Object.freeze({
  request_id: fixture.base_binding.request_id,
  plan_sha256: fixture.base_binding.plan_sha256,
  repository_id: fixture.base_binding.repository_id,
  run_id: fixture.base_binding.run_id,
  attempt: fixture.base_binding.attempt,
  job_id: fixture.base_binding.job_id,
  check_run_id: fixture.base_binding.check_run_id,
});

function assertVectorResult(vector, actual) {
  const want = vector.expected;
  assert.equal(actual.version, CONTRACT_VERSION, `${vector.id}: version`);
  assert.equal(actual.decision, want.decision, `${vector.id}: decision`);
  assert.deepEqual([...actual.reasons], want.reasons, `${vector.id}: reasons`);
  assert.equal(actual.effects.register, want.register, `${vector.id}: register`);
  assert.equal(actual.effects.submit, want.submit, `${vector.id}: submit`);
  assert.equal(actual.effects.record_confirmed, want.record_confirmed, `${vector.id}: record_confirmed`);
  assert.equal(actual.effects.verify, want.verify, `${vector.id}: verify`);
  // Global invariants: dispatch and upload are always forbidden.
  assert.equal(actual.effects.dispatch, false, `${vector.id}: dispatch must be false`);
  assert.equal(actual.effects.upload, false, `${vector.id}: upload must be false`);
  if (want.decision === "ALLOW_REGISTER") {
    assert.deepEqual(actual.binding, EXPECTED_POSITIVE_BINDING, `${vector.id}: binding`);
  } else {
    assert.equal(actual.binding, null, `${vector.id}: non-allow must have null binding`);
  }
  if (vector.mode === "recover") {
    assert.equal(actual.effects.register, false, `${vector.id}: recover cannot register`);
    assert.equal(actual.effects.submit, false, `${vector.id}: recover cannot submit`);
  }
}

function assertStopped(label, snapshot, expectedReason = undefined) {
  const actual = evaluateProbeDecision(deepFreeze(snapshot));
  assert.equal(actual.decision, "STOP", `${label}: decision`);
  assert.equal(actual.binding, null, `${label}: binding must be null`);
  assert.equal(Object.values(actual.effects).some(Boolean), false, `${label}: no effects allowed`);
  if (expectedReason !== undefined) {
    assert.deepEqual([...actual.reasons], [expectedReason], `${label}: reason`);
  }
}

test("probe vectors match independent expectations in forward order", () => {
  for (const vector of fixture.vectors) {
    const snapshot = buildSnapshot(vector);
    const result = evaluateProbeDecision(snapshot);
    assertVectorResult(vector, result);
  }
});

test("probe vectors match independent expectations in reverse order", () => {
  for (const vector of [...fixture.vectors].reverse()) {
    const snapshot = buildSnapshot(vector);
    const result = evaluateProbeDecision(snapshot);
    assertVectorResult(vector, result);
  }
});

test("parseStrictDecimalJson preserves distinct integers beyond MAX_SAFE_INTEGER", () => {
  const parsed = parseStrictDecimalJson(
    '{"run":9007199254740993,"check":9007199254740995,"job":9007199254740997}',
  );
  assert.equal(parsed.run, "9007199254740993");
  assert.equal(parsed.check, "9007199254740995");
  assert.equal(parsed.job, "9007199254740997");
  assert.notEqual(parsed.run, parsed.check);
  assert.notEqual(parsed.check, parsed.job);
});

test("parseStrictDecimalJson rejects duplicate keys including unicode escapes", () => {
  assert.throws(
    () => parseStrictDecimalJson('{"a":1,"\\u0061":2}'),
    (err) => err instanceof StrictJsonError && err.code === "STOP_DUPLICATE_KEY",
  );
  assert.throws(
    () => parseStrictDecimalJson('{"a":NaN}'),
    (err) => err instanceof StrictJsonError && err.code === "STOP_INVALID",
  );
});

test("B13.44 regressions: fail-closed bridge, provenance, recovery, reader, and type guards", () => {
  // A1–A5: missing/null bridge & provenance fields must fail closed.
  let s = makeBaseSnapshot("start");
  delete s.bridge.history_valid;
  assertStopped("A1-history-missing", s);

  s = makeBaseSnapshot("start");
  s.bridge.history_valid = null;
  assertStopped("A2-history-null", s);

  s = makeBaseSnapshot("start");
  delete s.bridge.updated_rows;
  assertStopped("A3-count-missing", s);

  s = makeBaseSnapshot("start");
  delete s.provenance;
  assertStopped("A4-provenance-missing", s, "STOP_PROVENANCE");

  s = makeBaseSnapshot("start");
  delete s.provenance.provenance_verified;
  assertStopped("A5-proof-missing", s, "STOP_PROVENANCE");

  // B1–B5: incomplete receipt, non-string receipt_id, missing receiver proof, extended close_s.
  s = makeBaseSnapshot("recover");
  s.receiver.receipt_complete = false;
  assertStopped("B1-incomplete", s, "STOP_INCOMPLETE_RECEIPT");

  s = makeBaseSnapshot("recover");
  s.journal.events.pop();
  s.receiver.receipt_complete = false;
  assertStopped("B2-incomplete-3", s, "STOP_INCOMPLETE_RECEIPT");

  s = makeBaseSnapshot("recover");
  s.journal.events.pop();
  s.receiver.receipt_id = true;
  assertStopped("B3-id-boolean", s, "STOP_INVALID");

  s = makeBaseSnapshot("recover");
  delete s.receiver.provenance_verified;
  assertStopped("B4-unverified", s, "STOP_PROVENANCE");

  s = makeBaseSnapshot("recover");
  s.time.now_s = s.expectations.close_ms / 1000;
  s.time.close_s = s.time.now_s + 100;
  assertStopped("B5-past-pinned-close", s, "STOP_TIME");

  // C1–C5, D1–D2: reader/runner mismatches and malformed runner types.
  s = makeBaseSnapshot("start");
  s.reader.polls[0].run.body.actor = { id: "58" };
  assertStopped("C1-actor-drift", s, "STOP_ACTOR");

  s = makeBaseSnapshot("start");
  delete s.runner;
  s.reader.polls[0].jobs.body.jobs[0].check_run_url = "https://example.invalid/";
  assertStopped("C2-wrong-check-without-runner", s, "STOP_INVALID");

  s = makeBaseSnapshot("start");
  s.reader.polls[0].jobs.body.jobs[0].completed_at = "2030-01-01T00:00:14Z";
  assertStopped("C3-completed-job", s, "STOP_READER_STATE");

  s = makeBaseSnapshot("start");
  s.expectations.ref = "refs/heads/main";
  s.runner.GITHUB_REF = "refs/heads/other";
  assertStopped("C4-wrong-ref", s, "STOP_RUNNER_BINDING");

  s = makeBaseSnapshot("start");
  s.reader.polls[0].jobs.version = "other";
  assertStopped("C5-bad-version", s, "STOP_API_VERSION");

  s = makeBaseSnapshot("start");
  s.runner = "invalid";
  assertStopped("D1-invalid-runner", s, "STOP_INVALID");

  s = makeBaseSnapshot("start");
  s.runner = null;
  s.bridge.rows[0].binding.check_run_id = "1";
  assertStopped("D2-null-runner-job-check", s, "STOP_INVALID");

  // Numeric equality of job_id and check_run_id from distinct proper sources is allowed.
  s = makeBaseSnapshot("start");
  const shared = s.runner.CHECK_ID;
  s.reader.polls[0].jobs.body.jobs[0].id = shared;
  s.bridge.rows[0].binding.job_id = shared;
  const equalRes = evaluateProbeDecision(deepFreeze(s));
  assert.equal(equalRes.decision, "ALLOW_REGISTER");
  assert.equal(equalRes.binding.job_id, shared);
  assert.equal(equalRes.binding.check_run_id, shared);

  // Runner must never self-report job_id.
  s = makeBaseSnapshot("start");
  s.runner.job_id = s.bridge.rows[0].binding.job_id;
  assertStopped("runner-self-job-id", s, "STOP_SELF_ID");

  // Dispatch send upper bound vs later response receive time (still before first poll) is allowed.
  s = makeBaseSnapshot("start");
  s.reader.dispatch.latest_ms = 1893456005000;
  s.reader.dispatch.receive_ms = 1893456006000;
  const dispatchRes = evaluateProbeDecision(deepFreeze(s));
  assert.equal(dispatchRes.decision, "ALLOW_REGISTER");

  // B13.45 regressions: head_branch vs pinned ref (including nested branches), mandatory actors, dispatch receive_ms bounds.
  s = makeBaseSnapshot("start");
  s.expectations.ref = "refs/heads/main";
  s.runner.GITHUB_REF = "refs/heads/main";
  s.reader.polls[0].run.body.head_branch = "other";
  assertStopped("B13.45-run-conflict", s, "STOP_READER_BINDING");

  s = makeBaseSnapshot("start");
  s.expectations.ref = "refs/heads/release/v1.0";
  s.runner.GITHUB_REF = "refs/heads/release/v1.0";
  s.reader.polls[0].run.body.head_branch = "release/v1.0";
  assert.equal(evaluateProbeDecision(deepFreeze(s)).decision, "ALLOW_REGISTER");

  s = makeBaseSnapshot("start");
  delete s.reader.polls[0].run.body.actor;
  assertStopped("B13.45-actor-missing", s, "STOP_ACTOR");

  s = makeBaseSnapshot("start");
  s.reader.polls[0].run.body.actor = null;
  assertStopped("B13.45-actor-null", s, "STOP_ACTOR");

  s = makeBaseSnapshot("start");
  delete s.reader.polls[0].run.body.triggering_actor;
  assertStopped("B13.45-trigger-missing", s, "STOP_ACTOR");

  s = makeBaseSnapshot("start");
  s.reader.polls[0].run.body.triggering_actor = null;
  assertStopped("B13.45-trigger-null", s, "STOP_ACTOR");

  s = makeBaseSnapshot("start");
  s.reader.dispatch.receive_ms = s.expectations.close_ms + 1;
  assertStopped("B13.45-late-dispatch-response-close", s, "STOP_TIME");

  s = makeBaseSnapshot("start");
  s.reader.dispatch.receive_ms = s.reader.bind_start_ms + s.reader.polls[0].send_ms + 1;
  assertStopped("B13.45-late-dispatch-response-after-poll", s, "STOP_TIME");
});

test("malformed ref pins stop before branch matching", () => {
  for (const ref of [null, 42, false, "", " "]) {
    const s = makeBaseSnapshot("start");
    s.expectations.ref = ref;
    s.runner.GITHUB_REF = ref;
    assertStopped("invalid-ref-pin", s, "STOP_INVALID");
  }
});

test("evaluate.mjs is pure with zero imports or runtime side effects", () => {
  const source = readFileSync(join(here, "probe/evaluate.mjs"), "utf8");
  for (const forbidden of [/\bimport\s/, /\brequire\s*\(/, /\bprocess\./, /\bDate\.now\b/, /\bMath\.random\b/, /\bfetch\s*\(/]) {
    assert.equal(forbidden.test(source), false, `Forbidden pattern in evaluate.mjs: ${forbidden}`);
  }
});

test("negative control catches mutated decision output", () => {
  const vector = fixture.vectors.find((v) => v.id === "permit-02-consumed");
  assert.ok(vector, "missing negative control vector");
  const snapshot = buildSnapshot(vector);
  const actual = evaluateProbeDecision(snapshot);
  const mutated = {
    ...actual,
    decision: "ALLOW_REGISTER",
    effects: { ...actual.effects, register: true },
  };
  assert.throws(() => assertVectorResult(vector, mutated));
});

test("every mandatory vector group is covered", () => {
  const groups = new Set(fixture.vectors.map((v) => v.group));
  for (const required of ["precision", "reader", "permit", "bridge", "time", "recovery", "boundaries"]) {
    assert.ok(groups.has(required), `Missing required vector group: ${required}`);
  }
});
