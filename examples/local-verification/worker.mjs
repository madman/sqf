import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { canonicalDigest, replayCoreEvaluationReport } from "sqf/factory-host";
import { impl } from "./factory.mjs";

const ALLOWED_MODES = new Set([
  "authorized",
  "deny",
  "omit",
  "historical-revoked",
]);

function buildReplayRequest(bundle, anchor, mode) {
  const input = bundle.input;
  // Explicit allowlist: never spread untrusted/stored bundle.input or anchor objects.
  const req = {
    rule: input.rule,
    criterion: input.criterion,
    applicability: input.applicability,
    authorization:
      mode === "historical-revoked"
        ? { authorized: false, revoked: true }
        : input.authorization,
    plan: input.plan,
    assignment: input.assignment,
    responses: input.responses,
    completenessAttestations: input.completenessAttestations,
    profileSelection: input.profileSelection,
    profileSnapshot: input.profileSnapshot,
    profileInput: bundle.profileInput,
    implementations: [impl],
    trustedAttestationDigests: anchor.trustedAttestationDigests,
    expectedCompletenessAttestationsDigest:
      anchor.expectedCompletenessAttestationsDigest,
    expectedProfileInputDigest: anchor.expectedProfileInputDigest,
    expectedProfileOutputDigest: anchor.expectedProfileOutputDigest,
    expectedPlanDigest: anchor.expectedPlanDigest,
    expectedCriterionDigest: anchor.expectedCriterionDigest,
    expectedAuthorizationDigest: anchor.expectedAuthorizationDigest,
    expectedApplicabilityDigest: anchor.expectedApplicabilityDigest,
    expectedReportDigest: anchor.expectedReportDigest,
  };
  // Replay authorization is decided exclusively by the current host, never by stored data.
  if (mode === "omit") {
    assert.equal(Object.hasOwn(req, "replayAuthorized"), false);
  } else {
    req.replayAuthorized =
      mode === "authorized" || mode === "historical-revoked";
  }
  return req;
}

const [bundleFile, anchorFile, mode] = process.argv.slice(2);
if (!ALLOWED_MODES.has(mode)) {
  console.log(
    JSON.stringify({ ok: false, reason: "invalid_replay_mode", calls: 0 }),
  );
} else {
  const load = (f) => JSON.parse(readFileSync(f));
  const b = load(bundleFile),
    a = load(anchorFile);
  if (canonicalDigest(b) !== a.bundleDigest) {
    console.log(
      JSON.stringify({ ok: false, reason: "bundle_changed", calls: 0 }),
    );
  } else {
    const req = buildReplayRequest(b, a, mode);
    const r = replayCoreEvaluationReport(req);
    console.log(
      JSON.stringify({
        ok: r.ok,
        reason: r.reason,
        calls: r.invocationCount,
        outcome: r.ok ? r.report.outcome : null,
        digest: r.ok ? r.reportDigest : null,
      }),
    );
  }
}
