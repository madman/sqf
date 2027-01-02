/**
 * Q04-RC.22 self-contained regression, invariant, and adapter tests
 * for the isolated TypeScript consumer trust evaluator.
 *
 * Requires NO Python, NO external kit, and NO network access.
 */

import assert from "node:assert/strict";
import { createHash } from "node:crypto";
import { readFileSync } from "node:fs";
import test from "node:test";
import { evaluate } from "../dist/consumer-trust/index.js";

const VECTORS_URL = new URL("./fixtures/consumer-trust-vectors.json", import.meta.url);
const EXPECTED_VECTORS_SHA256 = "af89f9f1ca5e827ce68fda81d69703afc4118143fcd91502a6d1d725f3a102f8";

const ART_DIGEST = "sha256:8f54c6ff9c051af27fa825cf3d30f2d5042e16804a07f86c478a91ea757814dc";
const SDK_DIGEST = "sha256:1111111111111111111111111111111111111111111111111111111111111111";
const RES_DIGEST = "sha256:2222222222222222222222222222222222222222222222222222222222222222";
const OTHER_DIGEST = "sha256:9999999999999999999999999999999999999999999999999999999999999999";

function deepFreeze(value) {
  if (value && typeof value === "object") {
    for (const v of Object.values(value)) {
      deepFreeze(v);
    }
    Object.freeze(value);
  }
  return value;
}

function validateVectorSet(rows) {
  if (!Array.isArray(rows) || rows.length !== 211) {
    throw new Error(`expected 211 vectors, got ${Array.isArray(rows) ? rows.length : "non-array"}`);
  }
  const ids = new Set();
  for (const row of rows) {
    if (!row || typeof row !== "object" || typeof row.id !== "string" || row.id.length === 0) {
      throw new Error("invalid vector entry");
    }
    if (ids.has(row.id)) {
      throw new Error(`duplicate vector id: ${row.id}`);
    }
    ids.add(row.id);
  }
  return ids;
}

function baseRequest(overrides = {}) {
  return {
    path: "sqf.stdlib/go",
    revision: "0.1.0",
    publisher: "fixture-publisher",
    artifact_digest: ART_DIGEST,
    sdk_manifest_digest: SDK_DIGEST,
    consumer: "fixture-consumer",
    scope: "lab",
    purpose: "review",
    format_profile: "declarative-no-resolver",
    resolver_digest: null,
    locator: null,
    is_dependency: false,
    parent_revision_id: null,
    ...overrides,
  };
}

function baseFacts(req, overrides = {}) {
  return {
    artifact_verified: true,
    artifact_digest: req.artifact_digest,
    sdk_manifest_digest: req.sdk_manifest_digest,
    resolver_digest: req.resolver_digest,
    publisher: req.publisher,
    mandate_id: "fixture-mandate",
    mandate_active: true,
    mandate_expiry: null,
    allowed_locators: null,
    historical_replay_only: false,
    evidence_signals: [],
    ...overrides,
  };
}

function allowFrom(req, overrides = {}) {
  return {
    decision_id: "dec-allow-1",
    authority_id: "auth-user-1",
    effect: "allow",
    issued: 0,
    expiry: null,
    path: req.path,
    revision: req.revision,
    publisher: req.publisher,
    artifact_digest: req.artifact_digest,
    sdk_manifest_digest: req.sdk_manifest_digest,
    resolver_digest: req.resolver_digest,
    consumer: req.consumer,
    scope: req.scope,
    purpose: req.purpose,
    format_profile: null,
    ...overrides,
  };
}

function denyFrom(req, overrides = {}) {
  return {
    decision_id: "dec-deny-1",
    authority_id: "auth-factory-1",
    effect: "deny",
    issued: 0,
    expiry: null,
    path: req.path,
    revision: req.revision,
    publisher: req.publisher,
    artifact_digest: req.artifact_digest,
    sdk_manifest_digest: req.sdk_manifest_digest,
    resolver_digest: req.resolver_digest,
    consumer: req.consumer,
    scope: req.scope,
    purpose: req.purpose,
    format_profile: null,
    ...overrides,
  };
}

function authority(authority_id, level, overrides = {}) {
  return {
    authority_id,
    level,
    can_allow: true,
    can_deny: true,
    required: false,
    allowed_scopes: ["lab"],
    allowed_purposes: ["review"],
    ...overrides,
  };
}

function personalContext(extra = []) {
  return {
    consumer: "fixture-consumer",
    mode: "personal",
    authorized_authorities: [authority("auth-user-1", "user"), ...extra],
  };
}

function basePolicy(overrides = {}) {
  return {
    policy_id: "lab-policy-1",
    lifetime: null,
    freshness: null,
    permits: true,
    require_resolver_digest: false,
    ...overrides,
  };
}

function baseState(overrides = {}) {
  return {
    known: true,
    state_version: 0,
    min_known_version: 0,
    state_source_verified: true,
    revoked_decisions: [],
    revoked_revisions: [],
    revoked_mandates: [],
    verified_active_at: null,
    ...overrides,
  };
}

function makeInput(overrides = {}) {
  const request = overrides.request ?? baseRequest();
  return {
    now: "now" in overrides ? overrides.now : 100,
    request,
    facts: overrides.facts ?? baseFacts(request),
    context: overrides.context ?? personalContext(),
    decisions: overrides.decisions ?? [allowFrom(request)],
    policy: overrides.policy ?? basePolicy(),
    revocation_state: overrides.revocation_state ?? baseState(),
  };
}

function permutations(items) {
  if (items.length <= 1) return [items];
  const out = [];
  for (let i = 0; i < items.length; i += 1) {
    const rest = [...items.slice(0, i), ...items.slice(i + 1)];
    for (const p of permutations(rest)) {
      out.push([items[i], ...p]);
    }
  }
  return out;
}

// ---------------------------------------------------------------------------
// 1. All 211 contract vectors (integrity, uniqueness, deep equality, frozen)
// ---------------------------------------------------------------------------
test("vectors.json matches all 211/211 expected results with full field equality", () => {
  const bytes = readFileSync(VECTORS_URL);
  const sha = createHash("sha256").update(bytes).digest("hex");
  assert.equal(sha, EXPECTED_VECTORS_SHA256, "vectors.json SHA-256 mismatch");

  const rows = JSON.parse(bytes.toString("utf8"));
  const ids = validateVectorSet(rows);
  assert.equal(ids.size, 211);

  let review20Count = 0;
  let review201Count = 0;
  for (const row of rows) {
    if (row.id.startsWith("review20/")) review20Count += 1;
    if (row.id.startsWith("review201/")) review201Count += 1;

    const snapshot = structuredClone(row.input);
    const frozen = deepFreeze(structuredClone(row.input));
    const res1 = evaluate(frozen);
    assert.ok(!(res1 instanceof Promise), `evaluate returned Promise for ${row.id}`);
    const res2 = evaluate(row.input);

    assert.deepEqual(Object.keys(res1).sort(), [
      "applied_decisions",
      "code",
      "ignored_decisions",
      "needs_external_state_stamp",
      "policy_id",
      "reasons",
    ]);
    assert.deepEqual(res1, row.expected, `mismatch for vector ${row.id}`);
    assert.deepEqual(res2, res1, `non-deterministic result for ${row.id}`);
    assert.deepEqual(row.input, snapshot, `input mutated for ${row.id}`);
  }
  assert.equal(review20Count, 19);
  assert.equal(review201Count, 31);
});

// ---------------------------------------------------------------------------
// 2. All 13 behavioral invariants (live recomputation)
// ---------------------------------------------------------------------------
const reqStd = baseRequest({ path: "sqf.stdlib/go", publisher: "fixture-std-pub" });
const reqTp = baseRequest({ path: "thirdparty.example/pkg", publisher: "fixture-tp-pub" });
const factRule = authority("auth-factory-1", "factory", { allowed_scopes: ["lab", "prod"] });
const distRule = authority("auth-dist-1", "distribution");

test("invariant 1: parity-no-grant-full-symmetry", () => {
  const rStd = evaluate(makeInput({ request: reqStd, decisions: [] }));
  const rTp = evaluate(makeInput({ request: reqTp, decisions: [] }));
  assert.equal(rStd.code, "unconfirmed");
  assert.deepEqual([rStd.code, rStd.reasons], [rTp.code, rTp.reasons]);
});

test("invariant 2: parity-with-grant-full-symmetry", () => {
  const rStd = evaluate(makeInput({ request: reqStd, decisions: [allowFrom(reqStd, { decision_id: "dec-parity-1" })] }));
  const rTp = evaluate(makeInput({ request: reqTp, decisions: [allowFrom(reqTp, { decision_id: "dec-parity-1" })] }));
  assert.equal(rStd.code, "lab-review-only");
  assert.deepEqual(rStd, rTp);
});

test("invariant 3: parity-factory-deny-full-symmetry", () => {
  const ctx = personalContext([factRule]);
  const rStd = evaluate(makeInput({ request: reqStd, context: ctx, decisions: [allowFrom(reqStd, { decision_id: "dec-u" }), denyFrom(reqStd, { decision_id: "dec-f-deny" })] }));
  const rTp = evaluate(makeInput({ request: reqTp, context: ctx, decisions: [allowFrom(reqTp, { decision_id: "dec-u" }), denyFrom(reqTp, { decision_id: "dec-f-deny" })] }));
  assert.equal(rStd.code, "denied");
  assert.deepEqual(rStd, rTp);
});

test("invariant 4: all-6-permutations-identical-full-result", () => {
  const decA = allowFrom(reqStd, { decision_id: "dec-perm-a", authority_id: "auth-user-1" });
  const decB = allowFrom(reqStd, { decision_id: "dec-perm-b", authority_id: "auth-dist-1" });
  const decC = denyFrom(reqStd, { decision_id: "dec-perm-c", authority_id: "auth-factory-1", scope: "prod" });
  const ctx = personalContext([distRule, factRule]);
  const perms = permutations([decA, decB, decC]);
  assert.equal(perms.length, 6);
  const results = perms.map((decisions) => evaluate(makeInput({ request: reqStd, context: ctx, decisions })));
  for (const r of results) {
    assert.deepEqual(r, results[0]);
  }
  assert.equal(results[0].code, "lab-review-only");
});

test("invariant 5: exact-duplicate-identical-full-result", () => {
  const uDec = allowFrom(reqStd, { decision_id: "dec-user-1" });
  const r1 = evaluate(makeInput({ request: reqStd, decisions: [uDec] }));
  const r2 = evaluate(makeInput({ request: reqStd, decisions: [uDec, structuredClone(uDec)] }));
  assert.deepEqual(r1, r2);
  assert.equal(r1.code, "lab-review-only");
});

test("invariant 6: conflict-order-independent-full-result", () => {
  const uDec = allowFrom(reqStd, { decision_id: "dec-user-1" });
  const conf = { ...uDec, effect: "deny" };
  const r1 = evaluate(makeInput({ request: reqStd, decisions: [uDec, conf] }));
  const r2 = evaluate(makeInput({ request: reqStd, decisions: [conf, uDec] }));
  assert.equal(r1.code, "conflict");
  assert.deepEqual(r1, r2);
});

test("invariant 7: rc201-validation-errors-order-independent", () => {
  const uDec = allowFrom(reqStd);
  const bad1 = { ...uDec, decision_id: "", artifact_digest: "sha256:1" };
  const bad2 = { ...uDec, decision_id: "dec-x", format_profile: "unknown" };
  const r1 = evaluate(makeInput({ request: reqStd, decisions: [bad1, bad2] }));
  const r2 = evaluate(makeInput({ request: reqStd, decisions: [bad2, bad1] }));
  assert.equal(r1.code, "invalid-input");
  assert.deepEqual(r1, r2);
});

test("invariant 8: f03-required-cannot-allow-documented-reason", () => {
  const facReqNoAllow = authority("auth-factory-1", "factory", { can_allow: false, can_deny: true, required: true });
  const r = evaluate(makeInput({ request: reqStd, context: personalContext([facReqNoAllow]), decisions: [allowFrom(reqStd)] }));
  assert.equal(r.code, "required-input-missing");
  assert.ok(r.reasons.includes("required-authority-cannot-allow:auth-factory-1"));
});

test("invariant 9: rc202-lf-validation-permutation-equal", () => {
  const uDec = allowFrom(reqStd);
  const pd1 = { ...denyFrom(reqStd), decision_id: "dec-pd-lf-1", scope: "lab", artifact_digest: `${ART_DIGEST}\n` };
  const pd2 = { ...denyFrom(reqStd), decision_id: "dec-pd-lf-2", scope: "lab", sdk_manifest_digest: `${SDK_DIGEST}\n` };
  const ctx = personalContext([authority("auth-factory-1", "factory")]);
  const r1 = evaluate(makeInput({ request: reqStd, context: ctx, decisions: [uDec, pd1, pd2] }));
  const r2 = evaluate(makeInput({ request: reqStd, context: ctx, decisions: [pd2, uDec, pd1] }));
  const r3 = evaluate(makeInput({ request: reqStd, context: ctx, decisions: [pd1, pd2, uDec] }));
  assert.equal(r1.code, "invalid-input");
  assert.deepEqual(r1, r2);
  assert.deepEqual(r1, r3);
});

test("invariant 10: d01-no-decision-has-cannot-allow-reason", () => {
  const d01Ctx = personalContext([authority("auth-factory-1", "factory", { required: true, can_allow: false })]);
  const r = evaluate(makeInput({ request: reqStd, context: d01Ctx, decisions: [] }));
  assert.equal(r.code, "required-input-missing");
  assert.ok(r.reasons.includes("required-authority-cannot-allow:auth-factory-1"));
});

test("invariant 11: d01-irrelevant-allow-keeps-both-reasons-and-ignored-id", () => {
  const d01Ctx = personalContext([authority("auth-factory-1", "factory", { required: true, can_allow: false })]);
  const irr = allowFrom(baseRequest({ path: "other/pkg" }), { decision_id: "dec-user-other-path" });
  const r = evaluate(makeInput({ request: reqStd, context: d01Ctx, decisions: [irr] }));
  assert.equal(r.code, "required-input-missing");
  assert.ok(r.reasons.includes("required-authority-cannot-allow:auth-factory-1"));
  assert.ok(r.reasons.includes("binding-mismatch:path"));
  assert.ok(r.ignored_decisions.includes("dec-user-other-path"));
});

test("invariant 12: d01-matching-allow-has-cannot-allow-reason-and-ignored-id", () => {
  const d01Ctx = personalContext([authority("auth-factory-1", "factory", { required: true, can_allow: false })]);
  const match = allowFrom(reqStd, { decision_id: "dec-user-match" });
  const r = evaluate(makeInput({ request: reqStd, context: d01Ctx, decisions: [match] }));
  assert.equal(r.code, "required-input-missing");
  assert.ok(r.reasons.includes("required-authority-cannot-allow:auth-factory-1"));
  assert.ok(r.ignored_decisions.includes("dec-user-match"));
});

test("invariant 13: d01-active-deny-has-explicit-deny", () => {
  const d01Ctx = personalContext([authority("auth-factory-1", "factory", { required: true, can_allow: false })]);
  const r = evaluate(makeInput({ request: reqStd, context: d01Ctx, decisions: [allowFrom(reqStd), denyFrom(reqStd)] }));
  assert.equal(r.code, "denied");
  assert.ok(r.reasons.includes("explicit-deny"));
});

// ---------------------------------------------------------------------------
// 3. Adapter hardening tests (shape, numbers, LF, empty sets, Unicode, null-proto)
// ---------------------------------------------------------------------------
test("adapter rejects missing, unknown, and invalid-shape inputs without throwing", () => {
  assert.equal(evaluate(null).code, "invalid-input");
  assert.ok(evaluate(null).reasons.includes("invalid-shape"));
  assert.equal(evaluate([]).code, "invalid-input");
  assert.equal(evaluate("str").code, "invalid-input");
  assert.equal(evaluate(new Date()).code, "invalid-input");

  const missingTop = makeInput();
  delete missingTop.policy;
  const rMiss = evaluate(missingTop);
  assert.equal(rMiss.code, "invalid-input");
  assert.ok(rMiss.reasons.includes("missing-field"));

  const extraTop = { ...makeInput(), extra: 123 };
  const rExtra = evaluate(extraTop);
  assert.equal(rExtra.code, "invalid-input");
  assert.ok(rExtra.reasons.includes("unknown-field"));

  const extraReq = makeInput({ request: { ...baseRequest(), trusted: true } });
  const rExtraReq = evaluate(extraReq);
  assert.equal(rExtraReq.code, "invalid-input");
  assert.ok(rExtraReq.reasons.includes("unknown-field"));

  // Inherited property via prototype must NOT satisfy required key.
  const protoReq = Object.create(baseRequest());
  const rProto = evaluate(makeInput({ request: protoReq }));
  assert.equal(rProto.code, "invalid-input");
  assert.ok(rProto.reasons.includes("invalid-request-type"));

  // Object.create(null) with exact own keys IS accepted.
  const nullProtoInput = Object.assign(Object.create(null), makeInput());
  assert.equal(evaluate(nullProtoInput).code, "lab-review-only");
});

test("adapter rejects sparse arrays", () => {
  const sparse = [];
  sparse.length = 1;
  const r = evaluate(makeInput({ decisions: sparse }));
  assert.equal(r.code, "invalid-input");
  assert.ok(r.reasons.includes("invalid-decisions-type"));
});

test("adapter rejects NaN, Infinity, unsafe integers, floats, negatives, and booleans for numbers", () => {
  for (const badNow of [NaN, Infinity, -Infinity, Number.MAX_SAFE_INTEGER + 1, 1.5, -1, true, false, "10"]) {
    const r = evaluate(makeInput({ now: badNow }));
    assert.equal(r.code, "invalid-input", `expected invalid-input for now=${String(badNow)}`);
    assert.ok(r.reasons.includes("invalid-now"));
  }
  const safeMax = evaluate(makeInput({ now: Number.MAX_SAFE_INTEGER, policy: basePolicy({ lifetime: Number.MAX_SAFE_INTEGER }) }));
  assert.equal(safeMax.code, "expired");
});

test("adapter handles empty sets distinctly from null and rejects trailing LF", () => {
  const rEmptyLoc = evaluate(makeInput({ facts: baseFacts(baseRequest(), { allowed_locators: [] }) }));
  assert.equal(rEmptyLoc.code, "unconfirmed");

  const rNullLoc = evaluate(makeInput({ facts: baseFacts(baseRequest(), { allowed_locators: null }) }));
  assert.equal(rNullLoc.code, "lab-review-only");

  const rLf = evaluate(makeInput({ request: baseRequest({ resolver_digest: `${RES_DIGEST}\n`, format_profile: "declarative-resolver-required" }) }));
  assert.equal(rLf.code, "invalid-input");
});

test("adapter sorts arrays by Unicode code point order, NOT UTF-16 code unit order", () => {
  // U+FFFD (BMP) < U+1F600 (astral), whereas in UTF-16 "\uD83D\uDE00" < "\uFFFD".
  const bmp = "\uFFFD";
  const astral = "\u{1F600}";
  const req = baseRequest();
  const r = evaluate(makeInput({
    request: req,
    facts: baseFacts(req, { evidence_signals: [astral, bmp] }),
  }));
  assert.equal(r.code, "lab-review-only");
  const signalReasons = r.reasons.filter((s) => s.startsWith("non-trust-signal:"));
  assert.deepEqual(signalReasons, [
    `non-trust-signal:${bmp}`,
    `non-trust-signal:${astral}`,
  ]);
});

test("negative control: validateVectorSet rejects empty set and duplicate IDs", () => {
  assert.throws(() => validateVectorSet([]), /expected 211 vectors/);
  const rows = JSON.parse(readFileSync(VECTORS_URL, "utf8"));
  const dup = structuredClone(rows);
  dup[1].id = dup[0].id;
  assert.throws(() => validateVectorSet(dup), /duplicate vector id/);
  const mutated = structuredClone(rows[0]);
  mutated.expected.code = "denied";
  assert.notDeepEqual(evaluate(mutated.input), mutated.expected);
});

// ---------------------------------------------------------------------------
// 4. Q04-RC.22.1 regressions (F01 array shape/own-data & F02 Python strip)
// ---------------------------------------------------------------------------
test("F01: rejects extra keys, shadowed methods, accessor elements, custom proto, and inherited indices", () => {
  // Extra property on non-empty array
  const extraArr = [allowFrom(baseRequest())];
  extraArr.extra = 1;
  assert.equal(evaluate(makeInput({ decisions: extraArr })).code, "invalid-input");

  // Empty array with overridden method (shadowed map)
  const emptyShadowed = [];
  Object.defineProperty(emptyShadowed, "map", { value: () => { throw new Error("must not be called"); } });
  const rEmptyShadowed = evaluate(makeInput({
    revocation_state: baseState({ revoked_revisions: emptyShadowed }),
  }));
  assert.equal(rEmptyShadowed.code, "invalid-input");
  assert.ok(rEmptyShadowed.reasons.includes("invalid-state-revoked-revisions"));

  // Valid empty array is accepted
  assert.equal(evaluate(makeInput({
    revocation_state: baseState({ revoked_revisions: [] }),
  })).code, "lab-review-only");

  // Symbol property on array
  const symArr = [];
  symArr[Symbol("x")] = 1;
  assert.equal(evaluate(makeInput({
    revocation_state: baseState({ revoked_decisions: symArr }),
  })).code, "invalid-input");

  // Accessor/getter element must NOT be invoked and must fail validation
  let getterCalled = false;
  const getterArr = [];
  Object.defineProperty(getterArr, 0, {
    enumerable: true,
    get() {
      getterCalled = true;
      return allowFrom(baseRequest());
    },
  });
  assert.equal(evaluate(makeInput({ decisions: getterArr })).code, "invalid-input");
  assert.equal(getterCalled, false);

  // Custom prototype array
  class SubArray extends Array {}
  const sub = new SubArray();
  assert.equal(evaluate(makeInput({
    revocation_state: baseState({ revoked_mandates: sub }),
  })).code, "invalid-input");

  // Frozen dense array is accepted
  const frozenDecs = Object.freeze([Object.freeze(allowFrom(baseRequest()))]);
  assert.equal(evaluate(makeInput({ decisions: frozenDecs })).code, "lab-review-only");
});

test("F02: whitespace check matches Python str.strip() semantics without mutating values", () => {
  const req = baseRequest();
  const pythonWs = ["\u001C", "\u001D", "\u001E", "\u001F", "\u0085", " \u0085\u001C\t\n"];
  for (const ws of pythonWs) {
    // mandate_id composed only of Python whitespace
    assert.equal(evaluate(makeInput({
      facts: baseFacts(req, { mandate_id: ws }),
    })).code, "invalid-input");

    // matching authority_id composed only of Python whitespace
    assert.equal(evaluate(makeInput({
      context: { consumer: req.consumer, mode: "personal", authorized_authorities: [authority(ws, "user")] },
      decisions: [allowFrom(req, { authority_id: ws })],
    })).code, "invalid-input");
  }

  // U+FEFF is NOT whitespace in Python str.strip()
  const bom = "\uFEFF";
  assert.equal(evaluate(makeInput({
    facts: baseFacts(req, { mandate_id: bom }),
  })).code, "lab-review-only");

  // Mixed whitespace with visible char is accepted and NOT trimmed before exact match
  const padded = "  mandate-1\u0085";
  assert.equal(evaluate(makeInput({
    facts: baseFacts(req, { mandate_id: padded }),
    revocation_state: baseState({ revoked_mandates: ["mandate-1"] }),
  })).code, "lab-review-only");
  assert.equal(evaluate(makeInput({
    facts: baseFacts(req, { mandate_id: padded }),
    revocation_state: baseState({ revoked_mandates: [padded] }),
  })).code, "stop-and-review");
});
