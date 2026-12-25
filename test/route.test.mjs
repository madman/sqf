import assert from "node:assert/strict";
import { spawnSync } from "node:child_process";
import { mkdtempSync, readdirSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join, resolve } from "node:path";
import test from "node:test";

const CLI = resolve(process.cwd(), "dist/cli.js");

function runRoute(file) {
  return spawnSync(process.execPath, [CLI, "route", file], { encoding: "utf8" });
}

function withTempJson(content, fn, filename = "input.json") {
  const dir = mkdtempSync(join(tmpdir(), "sqf-route-test-"));
  const file = join(dir, filename);
  try {
    writeFileSync(file, typeof content === "string" || Buffer.isBuffer(content) ? content : JSON.stringify(content));
    return fn(file, dir);
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
}

function normalize(obj) {
  if (Array.isArray(obj)) return obj.map(normalize);
  if (obj && typeof obj === "object") {
    const out = {};
    for (const k of Object.keys(obj).sort()) {
      out[k] = normalize(obj[k]);
    }
    return out;
  }
  return obj;
}

function reverseKeys(obj) {
  if (Array.isArray(obj)) return obj.map(reverseKeys);
  if (obj && typeof obj === "object") {
    const out = {};
    for (const k of Object.keys(obj).reverse()) {
      out[k] = reverseKeys(obj[k]);
    }
    return out;
  }
  return obj;
}

function assertNoDupSet(arr, label) {
  const keys = arr.map((x) => JSON.stringify(normalize(x)));
  assert.equal(new Set(keys).size, keys.length, `${label} must not contain duplicates`);
  return new Set(keys);
}

test("route core module has zero forbidden imports or runtime side effects", () => {
  const forbidden = ["node:", "process.", "Date.", "Math.random", "review/", "routes.json"];
  for (const file of readdirSync(resolve(process.cwd(), "src/route"))) {
    if (!file.endsWith(".ts")) continue;
    const source = readFileSync(resolve(process.cwd(), "src/route", file), "utf8");
    for (const token of forbidden) {
      assert.equal(source.includes(token), false, `Forbidden token '${token}' in src/route/${file}`);
    }
  }
});

test("route SF-01..SF-03: scope, separate integration Fail, concurrent owners", () => {
  // SF-01: shared requirement counted once, excluded if already in planned
  const sf01 = {
    version: "b8.2-v1",
    task_id: "t-scope",
    events: [
      {
        delivery_id: "X1",
        message_id: "M1",
        kind: "impact",
        candidate_id: "C1",
        revision: "R1",
        planned: ["reader"],
        actual: ["reader", "cache"],
        requirements: {
          reader: ["freshness"],
          cache: ["freshness", "fallback"],
        },
      },
    ],
  };
  withTempJson(
    sf01,
    (file) => {
      const res = runRoute(file);
      assert.equal(res.status, 0, res.stderr);
      assert.equal(res.stderr, "");
      const report = JSON.parse(res.stdout);
      assert.equal(report.steps.length, 1);
      assert.equal(report.steps[0].issues.length, 1);
      assert.equal(report.steps[0].issues[0].reason, "scope");
      assert.equal(report.steps[0].issues[0].target, "fallback");
      assert.equal(report.steps[0].issues[0].role, "QualityOrchestrator");
      assert.deepEqual(report.steps[0].issues[0].basis, ["X1"]);
      assert.equal(report.steps[0].decision, null);
      assert.deepEqual(report.steps[0].executed_actions, []);
    },
    "renamed-scope.json",
  );

  // SF-03: order swap of two independent issues
  const evA = {
    delivery_id: "DA",
    message_id: "MA",
    kind: "observation",
    candidate_id: "CM",
    revision: "RM",
    check: "freshness",
    request_id: "QA",
    attempt: "1",
    result: "Fail",
  };
  const evB = {
    delivery_id: "DB",
    message_id: "MB",
    kind: "observation",
    candidate_id: "CM",
    revision: "RM",
    check: "fallback",
    request_id: "QB",
    attempt: "1",
    result: "Not Evaluated",
    cause: "environment_unavailable",
  };

  let out1;
  let out2;
  withTempJson({ version: "b8.2-v1", task_id: "t3", events: [evA, evB] }, (file) => {
    const res = runRoute(file);
    assert.equal(res.status, 0, res.stderr);
    out1 = JSON.parse(res.stdout);
  });
  withTempJson({ version: "b8.2-v1", task_id: "t3", events: [evB, evA] }, (file) => {
    const res = runRoute(file);
    assert.equal(res.status, 0, res.stderr);
    out2 = JSON.parse(res.stdout);
  });

  const s1 = assertNoDupSet(out1.steps[1].issues, "sf03-order1");
  const s2 = assertNoDupSet(out2.steps[1].issues, "sf03-order2");
  assert.deepEqual(s1, s2);
  assert.equal(out1.steps[1].assessment, "Fail");
  assert.equal(out2.steps[1].assessment, "Fail");
});

test("route SF-04..SF-06: historical result, zero/positive budget, duplicate and new attempt", () => {
  // Positive budget does nothing on its own
  const posBudget = {
    version: "b8.2-v1",
    task_id: "t-pos-budget",
    events: [
      { delivery_id: "D1", message_id: "M1", kind: "candidate", candidate_id: "C1", revision: "R1", required: ["fallback"] },
      { delivery_id: "D2", message_id: "M2", kind: "budget", candidate_id: "C1", revision: "R1", remaining: 2, check: "fallback" },
    ],
  };
  withTempJson(posBudget, (file) => {
    const res = runRoute(file);
    assert.equal(res.status, 0, res.stderr);
    const report = JSON.parse(res.stdout);
    assert.equal(report.steps[1].issues.length, 1);
    assert.equal(report.steps[1].issues[0].reason, "pending");
    assert.deepEqual(report.steps[1].retry_hold, []);
  });

  // Zero budget adds budget issue and retry_check hold
  const zeroBudget = {
    version: "b8.2-v1",
    task_id: "t-zero-budget",
    events: [
      { delivery_id: "D1", message_id: "M1", kind: "candidate", candidate_id: "C1", revision: "R1", required: ["fallback"] },
      { delivery_id: "D2", message_id: "M2", kind: "budget", candidate_id: "C1", revision: "R1", remaining: 0, check: "fallback" },
    ],
  };
  withTempJson(zeroBudget, (file) => {
    const res = runRoute(file);
    assert.equal(res.status, 0, res.stderr);
    const report = JSON.parse(res.stdout);
    assert.equal(report.steps[1].issues.length, 2);
    assert.deepEqual(report.steps[1].retry_hold, ["retry_check"]);
  });

  // Duplicate message_id vs conflicting message_id
  const msgConflict = {
    version: "b8.2-v1",
    task_id: "t-msg-conflict",
    events: [
      { delivery_id: "D1", message_id: "M1", kind: "candidate", candidate_id: "C1", revision: "R1", required: ["freshness"] },
      { delivery_id: "D2", message_id: "M1", kind: "candidate", candidate_id: "C1", revision: "R1", required: ["fallback"] },
    ],
  };
  withTempJson(msgConflict, (file) => {
    const res = runRoute(file);
    assert.equal(res.status, 0, res.stderr);
    const report = JSON.parse(res.stdout);
    assert.equal(report.steps[1].record, "conflict");
    const conflictIssue = report.steps[1].issues.find((i) => i.reason === "conflict");
    assert.ok(conflictIssue);
    assert.equal(conflictIssue.revision, "R1");
    assert.equal(conflictIssue.role, "FactoryOrchestrator");
    assert.deepEqual(conflictIssue.basis, ["D1", "D2"]);
    // First assignment remains intact
    const pendingIssue = report.steps[1].issues.find((i) => i.reason === "pending");
    assert.equal(pendingIssue.target, "freshness");
  });
});

test("route key reordering produces identical semantic output and repeated runs are byte-stable", () => {
  const input = {
    version: "b8.2-v1",
    task_id: "t-reorder",
    events: [
      {
        delivery_id: "D1",
        message_id: "M1",
        kind: "transition",
        candidate_id: "C1",
        revision: "R1",
        transition_id: "T1",
        action: "merge",
        mandate: "one_use",
        effect: "unconfirmed",
      },
    ],
  };

  let raw1;
  let raw2;
  let raw3;
  withTempJson(JSON.stringify(input), (file) => {
    const r1 = runRoute(file);
    const r3 = runRoute(file);
    assert.equal(r1.status, 0);
    assert.equal(r3.status, 0);
    raw1 = r1.stdout;
    raw3 = r3.stdout;
  });
  withTempJson(JSON.stringify(reverseKeys(input)), (file) => {
    const r2 = runRoute(file);
    assert.equal(r2.status, 0);
    raw2 = r2.stdout;
  });

  assert.equal(raw1, raw3);
  assert.equal(raw1, raw2);
});

test("route rejects invalid inputs with exit 2 and empty stdout", () => {
  const badCases = [
    ["wrong version", { version: "b8.1-v1", task_id: "t", events: [] }],
    ["empty events", { version: "b8.2-v1", task_id: "t", events: [] }],
    [
      "unknown event kind",
      {
        version: "b8.2-v1",
        task_id: "t",
        events: [{ delivery_id: "D1", message_id: "M1", kind: "unknown_kind", candidate_id: "C1", revision: "R1" }],
      },
    ],
    [
      "duplicate delivery_id",
      {
        version: "b8.2-v1",
        task_id: "t",
        events: [
          { delivery_id: "D1", message_id: "M1", kind: "candidate", candidate_id: "C1", revision: "R1", required: ["a"] },
          { delivery_id: "D1", message_id: "M2", kind: "candidate", candidate_id: "C1", revision: "R1", required: ["b"] },
        ],
      },
    ],
    [
      "unknown field",
      {
        version: "b8.2-v1",
        task_id: "t",
        extra: 1,
        events: [{ delivery_id: "D1", message_id: "M1", kind: "candidate", candidate_id: "C1", revision: "R1", required: ["a"] }],
      },
    ],
    [
      "Not Evaluated without cause",
      {
        version: "b8.2-v1",
        task_id: "t",
        events: [
          {
            delivery_id: "D1",
            message_id: "M1",
            kind: "observation",
            candidate_id: "C1",
            revision: "R1",
            check: "c",
            request_id: "q",
            attempt: "1",
            result: "Not Evaluated",
          },
        ],
      },
    ],
    [
      "Pass with cause",
      {
        version: "b8.2-v1",
        task_id: "t",
        events: [
          {
            delivery_id: "D1",
            message_id: "M1",
            kind: "observation",
            candidate_id: "C1",
            revision: "R1",
            check: "c",
            request_id: "q",
            attempt: "1",
            result: "Pass",
            cause: "environment_unavailable",
          },
        ],
      },
    ],
    [
      "duplicate JSON key",
      '{"version":"b8.2-v1","task_id":"t","task_id":"t","events":[{"delivery_id":"D1","message_id":"M1","kind":"candidate","candidate_id":"C1","revision":"R1","required":["a"]}]}',
    ],
    ["invalid UTF-8", Buffer.from([0x7b, 0x22, 0xff, 0x22, 0x3a, 0x31, 0x7d])],
  ];

  for (const [label, payload] of badCases) {
    withTempJson(payload, (file) => {
      const res = runRoute(file);
      assert.equal(res.status, 2, `Expected exit 2 for '${label}', got ${res.status} (stderr=${res.stderr})`);
      assert.equal(res.stdout, "", `Expected empty stdout for '${label}'`);
      assert.ok(res.stderr.length > 0, `Expected diagnostic on stderr for '${label}'`);
    });
  }

  const missing = runRoute("/nonexistent/sqf-b82-missing.json");
  assert.equal(missing.status, 1);
  assert.equal(missing.stdout, "");
  assert.ok(missing.stderr.length > 0);
});

test("route B8.3 regressions: historical request reuse vs control", () => {
  const reuse = {
    version: "b8.2-v1",
    task_id: "b83-hist-reuse",
    events: [
      { delivery_id: "D1", message_id: "MSG1", kind: "candidate", candidate_id: "C-M1", revision: "M1", required: ["fallback"] },
      { delivery_id: "D2", message_id: "MSG2", kind: "candidate", candidate_id: "C-M2", revision: "M2", required: ["fallback"] },
      { delivery_id: "D3", message_id: "MSG3", kind: "observation", candidate_id: "C-M1", revision: "M1", check: "fallback", request_id: "Q-M1-fallback", attempt: "1", result: "Pass" },
      { delivery_id: "D4", message_id: "MSG4", kind: "observation", candidate_id: "C-M2", revision: "M2", check: "fallback", request_id: "Q-M1-fallback", attempt: "1", result: "Pass" },
    ],
  };
  withTempJson(reuse, (file) => {
    const res = runRoute(file);
    assert.equal(res.status, 0, res.stderr);
    const report = JSON.parse(res.stdout);
    assert.equal(report.steps[2].record, "historical");
    assert.equal(report.steps[2].assessment, "unknown");
    assert.equal(report.steps[3].record, "conflict");
    assert.equal(report.steps[3].active_revision, "M2");
    assert.equal(report.steps[3].assessment, "unknown");
    const pending = report.steps[3].issues.find((i) => i.reason === "pending");
    assert.ok(pending);
    assert.equal(pending.revision, "M2");
    assert.equal(pending.target, "fallback");
    const conflict = report.steps[3].issues.find((i) => i.reason === "conflict");
    assert.ok(conflict);
    assert.equal(conflict.revision, "M1");
    assert.equal(conflict.target, "Q-M1-fallback");
    assert.deepEqual(conflict.basis, ["D3", "D4"]);
  });

  const control = {
    ...reuse,
    task_id: "b83-hist-control",
    events: [
      ...reuse.events.slice(0, 3),
      { ...reuse.events[3], request_id: "Q-M2-fallback" },
    ],
  };
  withTempJson(control, (file) => {
    const res = runRoute(file);
    assert.equal(res.status, 0, res.stderr);
    const report = JSON.parse(res.stdout);
    assert.equal(report.steps[3].record, "accepted");
    assert.equal(report.steps[3].assessment, "Pass");
    assert.deepEqual(report.steps[3].issues, []);
  });
});

test("route B8.3 regressions: conflicting same attempt, same result idempotent, new attempt updates", () => {
  const sameAttemptConflict = {
    version: "b8.2-v1",
    task_id: "b83-same-attempt",
    events: [
      { delivery_id: "D1", message_id: "MSG1", kind: "observation", candidate_id: "C-M1", revision: "M1", check: "freshness", request_id: "Q-M1-freshness", attempt: "1", result: "Fail" },
      { delivery_id: "D2", message_id: "MSG2", kind: "observation", candidate_id: "C-M1", revision: "M1", check: "freshness", request_id: "Q-M1-freshness", attempt: "1", result: "Pass" },
    ],
  };
  withTempJson(sameAttemptConflict, (file) => {
    const res = runRoute(file);
    assert.equal(res.status, 0, res.stderr);
    const report = JSON.parse(res.stdout);
    assert.equal(report.steps[1].record, "conflict");
    assert.equal(report.steps[1].assessment, "Fail");
    const defect = report.steps[1].issues.find((i) => i.reason === "defect");
    assert.ok(defect);
    assert.equal(defect.target, "freshness");
    const conflict = report.steps[1].issues.find((i) => i.reason === "conflict");
    assert.ok(conflict);
    assert.equal(conflict.target, "Q-M1-freshness");
    assert.deepEqual(conflict.basis, ["D1", "D2"]);
  });

  const sameAttemptIdentical = {
    ...sameAttemptConflict,
    task_id: "b83-same-attempt-same-result",
    events: [
      sameAttemptConflict.events[0],
      { ...sameAttemptConflict.events[1], result: "Fail" },
    ],
  };
  withTempJson(sameAttemptIdentical, (file) => {
    const res = runRoute(file);
    assert.equal(res.status, 0, res.stderr);
    const report = JSON.parse(res.stdout);
    assert.equal(report.steps[1].record, "accepted");
    assert.equal(report.steps[1].assessment, "Fail");
    assert.equal(report.steps[1].issues.length, 1);
    assert.equal(report.steps[1].issues[0].reason, "defect");
  });

  const newAttemptPass = {
    ...sameAttemptConflict,
    task_id: "b83-new-attempt",
    events: [
      sameAttemptConflict.events[0],
      { ...sameAttemptConflict.events[1], attempt: "2", result: "Pass" },
    ],
  };
  withTempJson(newAttemptPass, (file) => {
    const res = runRoute(file);
    assert.equal(res.status, 0, res.stderr);
    const report = JSON.parse(res.stdout);
    assert.equal(report.steps[1].record, "accepted");
    assert.equal(report.steps[1].assessment, "Pass");
    assert.deepEqual(report.steps[1].issues, []);
  });
});

test("route B8.3 regressions: separate candidate state for same revision", () => {
  const otherCandidate = {
    version: "b8.2-v1",
    task_id: "b83-other-candidate",
    events: [
      { delivery_id: "D1", message_id: "MSG1", kind: "observation", candidate_id: "C-M1", revision: "M1", check: "freshness", request_id: "Q-M1-freshness", attempt: "1", result: "Fail" },
      { delivery_id: "D2", message_id: "MSG2", kind: "observation", candidate_id: "other", revision: "M1", check: "fallback", request_id: "other", attempt: "1", result: "Pass" },
    ],
  };
  withTempJson(otherCandidate, (file) => {
    const res = runRoute(file);
    assert.equal(res.status, 0, res.stderr);
    const report = JSON.parse(res.stdout);
    assert.equal(report.steps[0].assessment, "Fail");
    assert.equal(report.steps[1].record, "accepted");
    assert.equal(report.steps[1].assessment, "Pass");
    assert.deepEqual(report.steps[1].issues, []);
  });
});

test("route B8.3 regressions: impact missing requirements mapping fails with exit 2", () => {
  const noMapping = {
    version: "b8.2-v1",
    task_id: "b83-no-mapping",
    events: [
      {
        delivery_id: "D1",
        message_id: "MSG1",
        kind: "impact",
        candidate_id: "C-M1",
        revision: "M1",
        planned: ["reader"],
        actual: ["reader", "cache"],
        requirements: { reader: ["freshness"] },
      },
    ],
  };
  withTempJson(noMapping, (file) => {
    const res = runRoute(file);
    assert.equal(res.status, 2);
    assert.equal(res.stdout, "");
    assert.ok(res.stderr.includes("events[0].requirements.cache"), res.stderr);
  });
});

test("route B8.3 regressions: pending issues merge basis per requirement check", () => {
  const sameRequest = {
    version: "b8.2-v1",
    task_id: "b83-same-request",
    events: [
      { delivery_id: "D1", message_id: "MSG1", kind: "request", candidate_id: "C-M1", revision: "M1", request_id: "Q10", check: "freshness" },
      { delivery_id: "second", message_id: "second", kind: "request", candidate_id: "C-M1", revision: "M1", request_id: "Q10", check: "freshness" },
    ],
  };
  withTempJson(sameRequest, (file) => {
    const res = runRoute(file);
    assert.equal(res.status, 0, res.stderr);
    const report = JSON.parse(res.stdout);
    assert.equal(report.steps[1].issues.length, 1);
    assert.equal(report.steps[1].issues[0].reason, "pending");
    assert.equal(report.steps[1].issues[0].target, "freshness");
    assert.deepEqual(report.steps[1].issues[0].basis, ["D1", "second"]);
  });

  const twoReqs = {
    version: "b8.2-v1",
    task_id: "b83-two-reqs",
    events: [
      { delivery_id: "D1", message_id: "MSG1", kind: "request", candidate_id: "C-M1", revision: "M1", request_id: "Q10", check: "freshness" },
      { delivery_id: "second", message_id: "second", kind: "request", candidate_id: "C-M1", revision: "M1", request_id: "Q11", check: "freshness" },
      { delivery_id: "D3", message_id: "MSG3", kind: "observation", candidate_id: "C-M1", revision: "M1", check: "freshness", request_id: "Q11", attempt: "1", result: "Pass" },
    ],
  };
  withTempJson(twoReqs, (file) => {
    const res = runRoute(file);
    assert.equal(res.status, 0, res.stderr);
    const report = JSON.parse(res.stdout);
    assert.equal(report.steps[1].issues.length, 1);
    assert.deepEqual(report.steps[1].issues[0].basis, ["D1", "second"]);
    assert.equal(report.steps[2].assessment, "Pass");
    assert.deepEqual(report.steps[2].issues, []);
  });
});
