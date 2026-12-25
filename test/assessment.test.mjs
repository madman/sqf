import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { resolve } from "node:path";
import test from "node:test";
import { assess } from "../dist/assessment/assess.js";
import { decodeDemoInputBytes } from "../dist/demo/decode.js";

const fixturePath = resolve(process.cwd(), "fixtures/assessment_cases.json");
const fixtures = JSON.parse(readFileSync(fixturePath, "utf8"));

const EXPECTED_DETAILS = {
  B01: { resolution: "resolved", evaluation: "evaluated", use: "used", mismatches: [] },
  B02: { resolution: "resolved", evaluation: "evaluated", use: "used", mismatches: [] },
  B03: { resolution: "resolved", evaluation: "evaluated", use: "used", mismatches: [] },
  B04: { resolution: "resolved", evaluation: "evaluated", use: "rejected", mismatches: ["rps"] },
  B05: { resolution: "resolved", evaluation: "evaluated", use: "rejected", mismatches: ["revision"] },
  B06: { resolution: "resolved", evaluation: "evaluated", use: "missing", mismatches: [] },
  B07: { resolution: "resolved", evaluation: "evaluated", use: "rejected", mismatches: [] },
  B08: { resolution: "resolved", evaluation: "not_evaluated", use: "not_checked", mismatches: [] },
  B09: { resolution: "issue", evaluation: "not_started", use: "not_checked", mismatches: [] },
};

function mergeCase(defaults, override) {
  return { ...defaults, ...override };
}

for (const tc of fixtures.cases) {
  test(`Fixture ${tc.id}: ${tc.expected.reason}`, () => {
    const raw = JSON.stringify(mergeCase(fixtures.defaults, tc.override));
    const input = decodeDemoInputBytes(Buffer.from(raw, "utf8"));
    const result = assess(input);

    assert.equal(result.outcome, tc.expected.outcome);
    assert.equal(result.reason, tc.expected.reason);
    assert.equal(result.decision, tc.expected.decision);

    const details = EXPECTED_DETAILS[tc.id];
    assert.equal(result.resolution, details.resolution);
    assert.equal(result.evaluation, details.evaluation);
    assert.equal(result.use, details.use);
    assert.deepEqual(result.mismatches, details.mismatches);

    if (tc.id === "B09") {
      assert.equal(result.criterion, null);
    } else {
      assert.notEqual(result.criterion, null);
      assert.equal(result.criterion.metric, "p95");
      assert.equal(result.criterion.operator, "<=");
      assert.equal(result.criterion.unit, "ms");
    }
  });
}

test("N01: target mismatch and all three mismatches in stable order", () => {
  const onlyTarget = decodeDemoInputBytes(
    Buffer.from(
      JSON.stringify({
        ...fixtures.defaults,
        observation: { ...fixtures.defaults.observation, target: "Article API" },
      }),
      "utf8",
    ),
  );
  const resTarget = assess(onlyTarget);
  assert.equal(resTarget.reason, "context_mismatch");
  assert.deepEqual(resTarget.mismatches, ["target"]);

  const allThree = decodeDemoInputBytes(
    Buffer.from(
      JSON.stringify({
        ...fixtures.defaults,
        observation: {
          ...fixtures.defaults.observation,
          revision: "R156",
          target: "Article API",
          rps: 50,
        },
      }),
      "utf8",
    ),
  );
  const resAll = assess(allThree);
  assert.equal(resAll.outcome, "Inconclusive");
  assert.equal(resAll.reason, "context_mismatch");
  assert.deepEqual(resAll.mismatches, ["revision", "target", "rps"]);
});

test("N02: unusable source with 301 and wrong revision skips comparison", () => {
  const input = decodeDemoInputBytes(
    Buffer.from(
      JSON.stringify({
        ...fixtures.defaults,
        observation: {
          ...fixtures.defaults.observation,
          p95_ms: 301,
          revision: "R156",
          usable: false,
        },
      }),
      "utf8",
    ),
  );
  const res = assess(input);
  assert.equal(res.outcome, "Inconclusive");
  assert.equal(res.reason, "unusable_source");
  assert.equal(res.use, "rejected");
  assert.deepEqual(res.mismatches, []);
});

test("N03: unresolved threshold with evaluated=true; not_evaluated with observation present", () => {
  const unresolved = decodeDemoInputBytes(
    Buffer.from(
      JSON.stringify({
        ...fixtures.defaults,
        limit_ms: null,
        evaluated: true,
      }),
      "utf8",
    ),
  );
  const res1 = assess(unresolved);
  assert.equal(res1.resolution, "issue");
  assert.equal(res1.evaluation, "not_started");
  assert.equal(res1.outcome, null);
  assert.equal(res1.reason, "unresolved_threshold");

  const notEval = decodeDemoInputBytes(
    Buffer.from(
      JSON.stringify({
        ...fixtures.defaults,
        evaluated: false,
      }),
      "utf8",
    ),
  );
  const res2 = assess(notEval);
  assert.equal(res2.resolution, "resolved");
  assert.equal(res2.evaluation, "not_evaluated");
  assert.equal(res2.use, "not_checked");
  assert.equal(res2.outcome, null);
  assert.equal(res2.reason, "not_evaluated");
});

test("N04: exact int64 comparisons (0 vs 0, INT64_MAX vs INT64_MAX, 2^53+1 vs 2^53)", () => {
  const zeroInput = decodeDemoInputBytes(
    Buffer.from(
      '{"subject":"demo-backend","revision":"R157","target":"Search API","rule":"demo.p95","rule_revision":"1","rps":1,"limit_ms":0,"evaluated":true,"observation":{"id":"obs-0","revision":"R157","target":"Search API","p95_ms":0,"rps":1,"usable":true}}',
      "utf8",
    ),
  );
  assert.equal(assess(zeroInput).outcome, "Pass");

  const maxInput = decodeDemoInputBytes(
    Buffer.from(
      '{"subject":"demo-backend","revision":"R157","target":"Search API","rule":"demo.p95","rule_revision":"1","rps":9223372036854775807,"limit_ms":9223372036854775807,"evaluated":true,"observation":{"id":"obs-max","revision":"R157","target":"Search API","p95_ms":9223372036854775807,"rps":9223372036854775807,"usable":true}}',
      "utf8",
    ),
  );
  assert.equal(assess(maxInput).outcome, "Pass");

  const precisionInput = decodeDemoInputBytes(
    Buffer.from(
      '{"subject":"demo-backend","revision":"R157","target":"Search API","rule":"demo.p95","rule_revision":"1","rps":100,"limit_ms":9007199254740992,"evaluated":true,"observation":{"id":"obs-p","revision":"R157","target":"Search API","p95_ms":9007199254740993,"rps":100,"usable":true}}',
      "utf8",
    ),
  );
  assert.equal(assess(precisionInput).outcome, "Fail");
  assert.equal(assess(precisionInput).reason, "above_limit");
});
