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

function buildSnapshot(vector) {
  const p = vector.patch ?? {};
  const expectations = { ...deepClone(fixture.base_expectations), ...(p.expectations ?? {}) };
  const runner = deepClone(fixture.base_runner);
  const binding = { ...deepClone(fixture.base_binding), ...(p.binding ?? {}) };
  const reader = deepClone(fixture.base_reader);

  if (p.dispatch_latest_ms !== undefined) {
    reader.dispatch.latest_ms = p.dispatch_latest_ms;
  }
  if (p.empty_jobs_page) {
    reader.polls[0].jobs.body = { total_count: 0, jobs: [] };
  }
  if (p.extra_job) {
    const copy = deepClone(reader.polls[0].jobs.body.jobs[0]);
    copy.id = "9007199254740999";
    reader.polls[0].jobs.body.jobs.push(copy);
    reader.polls[0].jobs.body.total_count = 2;
  }
  if (p.jobs_complete === false) {
    reader.polls[0].jobs.complete = false;
  }
  if (p.run_attempt !== undefined) {
    reader.polls[0].run.body.run_attempt = p.run_attempt;
  }
  if (p.display_title !== undefined) {
    reader.polls[0].run.body.display_title = p.display_title;
  }
  if (p.check_run_url !== undefined) {
    reader.polls[0].jobs.body.jobs[0].check_run_url = p.check_run_url;
  }
  if (p.poll_receive_ms !== undefined) {
    reader.polls[0].receive_ms = p.poll_receive_ms;
  }
  if (p.two_polls_gap_ms !== undefined) {
    const second = deepClone(reader.polls[0]);
    reader.polls[0].jobs.body = { total_count: 0, jobs: [] };
    second.send_ms = reader.polls[0].receive_ms + p.two_polls_gap_ms;
    second.receive_ms = second.send_ms + 100;
    reader.polls.push(second);
  }
  if (p.use_raw_json_reader) {
    // Emit raw JSON with unquoted integer tokens beyond MAX_SAFE_INTEGER.
    reader.dispatch = JSON.stringify(reader.dispatch).replace(
      '"workflow_run_id":"9007199254740993"',
      '"workflow_run_id":9007199254740993',
    );
    reader.polls[0] = JSON.stringify(reader.polls[0])
      .replace('"id":"9007199254740993"', '"id":9007199254740993')
      .replace('"id":"9007199254740997"', '"id":9007199254740997')
      .replace('"run_id":"9007199254740993"', '"run_id":9007199254740993');
  }
  if (p.raw_dispatch_override !== undefined) {
    reader.dispatch = p.raw_dispatch_override;
  }

  let bridgeRows = [{ state: "TAKEN", binding }];
  if (p.bridge_rows === 0) {
    bridgeRows = [];
  } else if (p.bridge_rows === 2) {
    bridgeRows.push({
      state: p.bridge_different ? "OPEN" : "TAKEN",
      binding: deepClone(binding),
    });
  }

  const journalEvents = deepClone(fixture.base_journal_4.events).slice(0, p.journal_len ?? 4);
  const journal = {
    present: p.journal_present ?? true,
    events: journalEvents,
  };

  const receiver = {
    present: true,
    registration_id: "reg-0001",
    receipt_id: "rcpt-0001",
    accepted_at_s: 1893456030,
    provenance_verified: true,
    ...(p.receiver ?? {}),
  };

  const time = {
    precision: "second",
    clock_known: true,
    now_s: 1893456033,
    close_s: 1893457801,
    ...(p.time ?? {}),
  };

  return deepFreeze({
    version: p.version ?? CONTRACT_VERSION,
    mode: vector.mode,
    latches: { stop: false, quarantine: false, checking: false, ...(p.latches ?? {}) },
    permit: p.permit ?? { state: "unused" },
    provenance: {
      provenance_verified: true,
      key_pin: expectations.key_pin,
      plan_sha256: expectations.plan_sha256,
      packet_sha256: expectations.packet_sha256,
      ...(p.provenance ?? {}),
    },
    expectations,
    runner,
    reader,
    bridge: {
      history_valid: p.bridge_history_valid ?? true,
      updated_rows: p.bridge_updated_rows ?? 1,
      rows: bridgeRows,
    },
    journal,
    receiver,
    time,
  });
}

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
  if (vector.mode === "recover") {
    assert.equal(actual.effects.register, false, `${vector.id}: recover cannot register`);
    assert.equal(actual.effects.submit, false, `${vector.id}: recover cannot submit`);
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
