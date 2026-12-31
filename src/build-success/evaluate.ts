/**
 * Pure Core verification, Evidence Use construction, and Product Report computation
 * for build.success.
 *
 * Zero scenario IDs, zero oracle imports, zero expected-value shortcuts.
 * Request and inspection matching is strictly by identity (never array position).
 * Provider facts never assign Outcome.
 */

import type { BootstrapSuccess } from "../ext/bootstrap.js";
import {
  encodeBuildBinding,
  encodeBuildContext,
  encodeBuildContextBytes,
  encodeBuildFact,
  encodeBuildMethod,
  encodeBuildRequirement,
  encodeBuildRule,
  encodeBuildSubject,
} from "./codec.js";
import { BuildContractError, sha256PrefixedBytes, utf8Encode } from "./json.js";
import type {
  BuildBinding,
  BuildDelivery,
  BuildEvaluationOutput,
  BuildInspection,
  BuildOutcome,
  BuildReport,
  BuildRequest,
  BuildUse,
  BuildUseState,
  IndependentBuildReview,
  TrustedBuildPlan,
} from "./types.js";

function requestIdentityKey(b: BuildBinding): string {
  return JSON.stringify([b.run, b.requestId, b.attempt, b.pointVersion, b.obligationId, b.target]);
}

function defaultStopReason(plan: TrustedBuildPlan): string {
  if (plan.stop !== null) return plan.stop;
  if (plan.requirement.applicability === "Not Applicable") return "no-obligation";
  if (plan.requirement.applicability === "Unknown") return "unknown-target";
  if (plan.requirement.resolution === "Unresolved") return "inventory-unbound";
  if (plan.requirement.activation === "Inactive") return "inactive";
  return "not-evaluated";
}

export interface DeliveryCheckSummary {
  readonly duplicates: readonly string[];
  readonly conflicts: readonly string[];
  readonly foreignSubjects: readonly string[];
  readonly uniquePayloadDigests: readonly string[];
}

export function verifyBuildPlanBindings(
  plan: TrustedBuildPlan,
  bootstrap?: BootstrapSuccess,
): void {
  const ruleDigest = sha256PrefixedBytes(encodeBuildRule(plan.rule));
  if (plan.requirement.definitionDigest !== ruleDigest) {
    throw new BuildContractError("BINDING_MISMATCH", "requirement.definitionDigest does not match rule");
  }

  const subjectDigest = sha256PrefixedBytes(encodeBuildSubject(plan.subject));
  const inventoryDigest = sha256PrefixedBytes(utf8Encode(JSON.stringify(plan.requirement.targets)));
  const methodDigest = sha256PrefixedBytes(encodeBuildMethod(plan.method));
  const requirementDigest = sha256PrefixedBytes(encodeBuildRequirement(plan.requirement));

  if (bootstrap !== undefined) {
    if (plan.subject.productId !== bootstrap.effective.product) {
      throw new BuildContractError("BOOTSTRAP_MISMATCH", "subject.productId does not match bootstrap effective.product");
    }
    if (plan.subject.manifestDigest !== bootstrap.effective.context) {
      throw new BuildContractError("BOOTSTRAP_MISMATCH", "subject.manifestDigest does not match bootstrap effective.context");
    }
    if (plan.requirement.policyDigest !== bootstrap.policyBundleDigest) {
      throw new BuildContractError("BOOTSTRAP_MISMATCH", "requirement.policyDigest does not match bootstrap policyBundleDigest");
    }
  }

  const seenReqKeys = new Set<string>();
  for (const [i, req] of plan.requests.entries()) {
    const b = req.binding;
    const key = requestIdentityKey(b);
    if (seenReqKeys.has(key)) {
      throw new BuildContractError("DUPLICATE_REQUEST", `Duplicate request identity at requests[${i}]`);
    }
    seenReqKeys.add(key);

    if (b.subjectDigest !== subjectDigest) {
      throw new BuildContractError("BINDING_MISMATCH", `requests[${i}].binding.subjectDigest mismatch`);
    }
    if (b.expectedInventoryDigest !== inventoryDigest) {
      throw new BuildContractError("BINDING_MISMATCH", `requests[${i}].binding.expectedInventoryDigest mismatch`);
    }
    if (b.contextDigest !== sha256PrefixedBytes(encodeBuildContextBytes(req.context))) {
      throw new BuildContractError("BINDING_MISMATCH", `requests[${i}].binding.contextDigest mismatch`);
    }
    if (b.methodRef !== methodDigest) {
      throw new BuildContractError("BINDING_MISMATCH", `requests[${i}].binding.methodRef mismatch`);
    }
    if (b.requirementRef !== requirementDigest) {
      throw new BuildContractError("BINDING_MISMATCH", `requests[${i}].binding.requirementRef mismatch`);
    }
    if (bootstrap !== undefined && b.lockDigest !== bootstrap.lockDigest) {
      throw new BuildContractError("BOOTSTRAP_MISMATCH", `requests[${i}].binding.lockDigest does not match bootstrap lockDigest`);
    }
  }
}

interface VerifiedUniqueDelivery {
  readonly delivery: BuildDelivery;
  readonly request: BuildRequest;
  readonly inspection: BuildInspection;
  readonly subjectMatch: boolean;
}

function indexRequests(plan: TrustedBuildPlan): Map<string, BuildRequest> {
  const map = new Map<string, BuildRequest>();
  for (const req of plan.requests) {
    map.set(requestIdentityKey(req.binding), req);
  }
  return map;
}

function indexInspections(review: IndependentBuildReview): Map<string, BuildInspection> {
  const map = new Map<string, BuildInspection>();
  const serialized = new Map<string, string>();
  for (const insp of review.inspections) {
    const json = JSON.stringify(insp);
    const existing = serialized.get(insp.payloadDigest);
    if (existing !== undefined) {
      if (existing !== json) {
        throw new BuildContractError(
          "DUPLICATE_INSPECTION",
          `Conflicting duplicate inspection for payloadDigest ${insp.payloadDigest}`,
        );
      }
      continue;
    }
    serialized.set(insp.payloadDigest, json);
    map.set(insp.payloadDigest, insp);
  }
  return map;
}

function verifyAndIndexDeliveries(
  plan: TrustedBuildPlan,
  deliveries: readonly BuildDelivery[],
  review: IndependentBuildReview,
  bootstrap?: BootstrapSuccess,
): {
  readonly summary: DeliveryCheckSummary;
  readonly uniqueDeliveries: readonly VerifiedUniqueDelivery[];
  readonly conflictMessages: ReadonlySet<string>;
} {
  verifyBuildPlanBindings(plan, bootstrap);

  const reqByKey = indexRequests(plan);
  const inspByDigest = indexInspections(review);

  const seenByMessage = new Map<string, Set<string>>();
  const foreign = new Set<string>();
  const duplicates: string[] = [];
  const conflictsSet = new Set<string>();
  const uniquePayloadDigests: string[] = [];
  const uniqueDeliveries: VerifiedUniqueDelivery[] = [];

  for (const [i, delivery] of deliveries.entries()) {
    const { fact, payloadDigest, material } = delivery;
    const req = reqByKey.get(requestIdentityKey(fact.binding));
    if (!req) {
      throw new BuildContractError(
        "BINDING_MISMATCH",
        `deliveries[${i}]: no matching request in trusted plan for identity ${requestIdentityKey(fact.binding)}`,
      );
    }
    if (encodeBuildBinding(fact.binding) !== encodeBuildBinding(req.binding)) {
      throw new BuildContractError("BINDING_MISMATCH", `deliveries[${i}]: fact.binding does not match request.binding`);
    }
    if (
      fact.actualTarget !== req.binding.target ||
      fact.methodRevision !== plan.method.revision ||
      encodeBuildContext(fact.actualContext) !== encodeBuildContext(req.context) ||
      material.sourceAttempt !== req.binding.attempt ||
      material.producer !== req.binding.providerBinding
    ) {
      throw new BuildContractError("BINDING_MISMATCH", `deliveries[${i}]: observed context or material provenance mismatch`);
    }

    const actualPayloadDigest = sha256PrefixedBytes(encodeBuildFact(fact));
    if (payloadDigest !== actualPayloadDigest) {
      throw new BuildContractError("PAYLOAD_DIGEST", `deliveries[${i}]: payloadDigest mismatch`);
    }

    const materialBytes = Buffer.from(material.base64, "base64");
    if (materialBytes.toString("base64") !== material.base64) {
      throw new BuildContractError("MATERIAL_DIGEST", `deliveries[${i}]: invalid or non-canonical base64`);
    }
    const actualMaterialDigest = sha256PrefixedBytes(materialBytes);
    if (actualMaterialDigest !== material.digest) {
      throw new BuildContractError("MATERIAL_DIGEST", `deliveries[${i}]: material bytes SHA-256 mismatch`);
    }
    if (material.digest !== fact.materialRef) {
      throw new BuildContractError("MATERIAL_REF", `deliveries[${i}]: material.digest !== fact.materialRef`);
    }
    if (materialBytes.byteLength !== material.size) {
      throw new BuildContractError("MATERIAL_SIZE", `deliveries[${i}]: material byte length !== material.size`);
    }

    const insp = inspByDigest.get(payloadDigest);
    if (!insp) {
      throw new BuildContractError(
        "MISSING_INSPECTION",
        `deliveries[${i}]: missing independent inspection for payloadDigest ${payloadDigest}`,
      );
    }
    if (fact.output === "present" && insp.after !== null) {
      const matches = insp.after.filter((a) => a.path === req.context.output);
      if (matches.length !== 1 || matches[0]!.digest !== material.digest || matches[0]!.size !== material.size) {
        throw new BuildContractError("INSPECTION_DIGEST", `deliveries[${i}]: observed artifact mismatch`);
      }
    }

    const subjectMatch = fact.actualSubject === req.binding.subjectDigest;
    if (!subjectMatch) {
      foreign.add(fact.messageId);
    }

    const variants = seenByMessage.get(fact.messageId) ?? new Set<string>();
    if (variants.has(payloadDigest)) {
      duplicates.push(fact.messageId);
    } else {
      if (variants.size > 0) {
        conflictsSet.add(fact.messageId);
      }
      variants.add(payloadDigest);
      seenByMessage.set(fact.messageId, variants);
      uniquePayloadDigests.push(payloadDigest);
      uniqueDeliveries.push({ delivery, request: req, inspection: insp, subjectMatch });
    }
  }

  return {
    summary: {
      duplicates,
      conflicts: [...conflictsSet],
      foreignSubjects: [...foreign],
      uniquePayloadDigests,
    },
    uniqueDeliveries,
    conflictMessages: conflictsSet,
  };
}

export function verifyDeliveryAgainstPlanAndReview(
  plan: TrustedBuildPlan,
  deliveries: readonly BuildDelivery[],
  review: IndependentBuildReview,
  bootstrap?: BootstrapSuccess,
): DeliveryCheckSummary {
  return verifyAndIndexDeliveries(plan, deliveries, review, bootstrap).summary;
}

export interface EvaluateBuildSuccessInput {
  readonly plan: TrustedBuildPlan;
  readonly deliveries: readonly BuildDelivery[];
  readonly review: IndependentBuildReview;
  readonly bootstrap?: BootstrapSuccess;
}

/**
 * Evaluate build.success from separated trusted inputs:
 * - plan (rule, method, requirement, subject, stop, requests)
 * - deliveries (provider fact, payloadDigest, material)
 * - review (independent artifact inspection / attribution)
 * - optional bootstrap (verified E-07/B-EXT-02 chain)
 */
export function evaluateBuildSuccess(input: EvaluateBuildSuccessInput): BuildEvaluationOutput {
  const { plan, deliveries, review, bootstrap } = input;
  const { summary, uniqueDeliveries, conflictMessages } = verifyAndIndexDeliveries(
    plan,
    deliveries,
    review,
    bootstrap,
  );

  const { applicability, activation, resolution, targets } = plan.requirement;
  const expected = targets === null ? null : [...targets];

  const shouldNotEvaluate =
    plan.stop !== null ||
    applicability !== "Applicable" ||
    activation !== "Active" ||
    resolution !== "Resolved";

  if (shouldNotEvaluate) {
    const report: BuildReport = {
      schema: "lab.build.report/1",
      applicability,
      activation,
      resolution,
      expected,
      observed: [],
      missing: expected === null ? null : [...expected],
      unexpected: [],
      duplicates: summary.duplicates,
      conflicts: summary.conflicts,
      useRefs: [],
      productCompleteness: "undetermined",
      reconciliation: defaultStopReason(plan),
      evaluationState: "Not Evaluated",
    };
    return {
      uses: [],
      report,
      duplicates: summary.duplicates,
      conflicts: summary.conflicts,
      foreignSubjects: summary.foreignSubjects,
      uniquePayloadDigests: summary.uniquePayloadDigests,
    };
  }

  const uses: BuildUse[] = [];
  const observed: string[] = [];
  const observedSet = new Set<string>();
  const usablePassTargets = new Set<string>();
  let hasAttributedFailure = false;
  let hasConflict = false;
  let hasNonUsable = false;

  for (const [idx, item] of uniqueDeliveries.entries()) {
    const { fact, payloadDigest, material } = item.delivery;
    const insp = item.inspection;

    let state: BuildUseState;
    let reason: string;
    let isFailureEvidence = false;
    let isPassEvidence = false;

    if (conflictMessages.has(fact.messageId)) {
      state = "conflict";
      reason = "message-conflict";
      hasConflict = true;
      hasNonUsable = true;
    } else if (!item.subjectMatch) {
      state = "rejected";
      reason = "subject-mismatch";
      hasNonUsable = true;
    } else if (
      fact.output === "present" &&
      insp.complete &&
      insp.beforeCleanup &&
      !fact.timeout &&
      fact.exitCode === 0 &&
      fact.wrapperExit === 0 &&
      insp.cause === null
    ) {
      state = "usable";
      reason = "verified-output";
      isPassEvidence = true;
    } else if (
      fact.output === "absent" &&
      insp.complete &&
      insp.beforeCleanup &&
      insp.cause !== null
    ) {
      state = "usable";
      reason = insp.cause;
      isFailureEvidence = true;
    } else if (fact.output === "not-inspected" && insp.cause !== null) {
      state = "usable";
      reason = insp.cause;
      isFailureEvidence = true;
    } else if (fact.output === "lost") {
      state = "insufficient";
      reason = "lost";
      hasNonUsable = true;
    } else if (fact.output === "partial") {
      state = "insufficient";
      reason = "partial";
      hasNonUsable = true;
    } else {
      state = "insufficient";
      reason = fact.diagnostic ?? insp.cause ?? "insufficient-evidence";
      hasNonUsable = true;
    }

    const use: BuildUse = {
      schema: "lab.build.use/1",
      useId: `u${idx}`,
      claimRef: "build-output",
      obligationId: fact.binding.obligationId,
      messageId: fact.messageId,
      payloadDigest,
      materialRefs: [material.digest],
      integrity: "verified",
      assurance: fact.origin === "synthetic" ? "simulated" : "recorded",
      freshness: fact.origin === "synthetic" ? "fixture-only" : "captured",
      bindingChecks: {
        subject: item.subjectMatch,
        request: true,
      },
      state,
      reason,
    };
    uses.push(use);

    if (state !== "rejected") {
      if (!observedSet.has(fact.actualTarget)) {
        observedSet.add(fact.actualTarget);
        observed.push(fact.actualTarget);
      }
      if (isPassEvidence) {
        usablePassTargets.add(fact.actualTarget);
      }
      if (isFailureEvidence) {
        hasAttributedFailure = true;
      }
    }
  }

  const missing = expected === null ? null : expected.filter((t) => !observedSet.has(t));
  const expectedSet = expected === null ? null : new Set(expected);
  const unexpected = expectedSet === null ? [] : observed.filter((t) => !expectedSet.has(t));

  let outcome: BuildOutcome;
  let reconciliation: string;

  if (hasConflict) {
    outcome = "Inconclusive";
    reconciliation = "conflict";
  } else if (hasAttributedFailure) {
    outcome = "Fail";
    reconciliation = missing !== null && missing.length > 0 ? "missing" : "review";
  } else if (missing !== null && missing.length > 0) {
    outcome = "Inconclusive";
    reconciliation = "missing";
  } else if (unexpected.length > 0) {
    outcome = "Inconclusive";
    reconciliation = "review";
  } else if (hasNonUsable) {
    outcome = "Inconclusive";
    reconciliation = "review";
  } else if (expected !== null && expected.length > 0 && expected.every((t) => usablePassTargets.has(t))) {
    outcome = "Pass";
    reconciliation = "matched";
  } else {
    outcome = "Inconclusive";
    reconciliation = "review";
  }

  const report: BuildReport = {
    schema: "lab.build.report/1",
    applicability,
    activation,
    resolution,
    expected,
    observed,
    missing,
    unexpected,
    duplicates: summary.duplicates,
    conflicts: summary.conflicts,
    useRefs: uses.map((u) => u.useId),
    productCompleteness: "undetermined",
    reconciliation,
    evaluationState: "Completed",
    outcome,
  };

  return {
    uses,
    report,
    duplicates: summary.duplicates,
    conflicts: summary.conflicts,
    foreignSubjects: summary.foreignSubjects,
    uniquePayloadDigests: summary.uniquePayloadDigests,
  };
}
