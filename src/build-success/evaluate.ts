/**
 * Pure Core verification, Evidence Use construction, and Product Report computation
 * for build.success.
 *
 * Zero scenario IDs, zero oracle imports, zero expected-value shortcuts.
 * Request and inspection matching is strictly by identity (never array position).
 * Provider facts never assign Outcome.
 */

import type { BootstrapSuccess } from "../ext/bootstrap.js";
import type { BuildSuccessPolicyObligation } from "../ext/types.js";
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
    if (bootstrap.policyBundle.schema !== "policy-bundle/2") {
      throw new BuildContractError("BOOTSTRAP_MISMATCH", "build.success requires policy-bundle/2 (cannot activate via policy-bundle/1)");
    }
  }

  const buildObligationsById = new Map<string, BuildSuccessPolicyObligation>();
  if (bootstrap !== undefined && bootstrap.policyBundle.schema === "policy-bundle/2") {
    for (const ob of bootstrap.policyBundle.obligations) {
      if (ob.rule === "build.success") {
        buildObligationsById.set(ob.id, ob);
      }
    }
    if (buildObligationsById.size === 0) {
      throw new BuildContractError("BOOTSTRAP_MISMATCH", "policy-bundle/2 contains no build.success obligations");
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
    if (b.authorizationRef.length === 0) {
      throw new BuildContractError("BINDING_MISMATCH", `requests[${i}].binding.authorizationRef must be non-empty`);
    }
    if (bootstrap !== undefined) {
      if (b.lockDigest !== bootstrap.lockDigest) {
        throw new BuildContractError("BOOTSTRAP_MISMATCH", `requests[${i}].binding.lockDigest does not match bootstrap lockDigest`);
      }
      const ob = buildObligationsById.get(b.obligationId);
      if (!ob) {
        throw new BuildContractError(
          "BOOTSTRAP_MISMATCH",
          `requests[${i}].binding.obligationId "${b.obligationId}" is not an activated build.success obligation in policy-bundle/2`,
        );
      }
      if (
        ob.target !== b.target ||
        ob.rule !== plan.rule.ruleId ||
        ob.ruleRevision !== plan.rule.revision ||
        ob.method !== plan.method.methodId ||
        ob.methodRevision !== plan.method.revision ||
        ob.providerBinding !== b.providerBinding ||
        ob.platform !== req.context.platform ||
        ob.cgo !== req.context.cgo ||
        JSON.stringify(ob.tags) !== JSON.stringify(req.context.tags) ||
        JSON.stringify(ob.flags) !== JSON.stringify(req.context.flags) ||
        ob.toolchain !== req.context.toolchain ||
        ob.moduleDigest !== req.context.moduleDigest ||
        ob.network !== req.context.network ||
        ob.cache !== req.context.cache ||
        ob.boundary !== req.context.boundary ||
        ob.path !== req.context.path ||
        ob.output !== req.context.output ||
        ob.requires !== req.context.requires ||
        ob.limitSeconds !== req.context.limitSeconds
      ) {
        throw new BuildContractError(
          "BOOTSTRAP_MISMATCH",
          `requests[${i}] does not match activated policy-bundle/2 obligation "${ob.id}"`,
        );
      }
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

  // Track distinct attempt numbers per (run, obligationId, pointVersion, target, contextDigest)
  // for required-path-no-generator reproduction.
  const noGenAttemptKey = (fact: BuildDelivery["fact"]): string =>
    JSON.stringify([
      fact.binding.run,
      fact.binding.obligationId,
      fact.binding.pointVersion,
      fact.actualTarget,
      fact.binding.contextDigest,
    ]);
  const hasConsistentFailureExecution = (fact: BuildDelivery["fact"]): boolean =>
    fact.started &&
    fact.host === plan.method.host &&
    fact.terminalState === "exit" &&
    !fact.timeout &&
    fact.signal === null &&
    fact.exitCode !== null &&
    fact.exitCode !== 0;

  const noGenAttemptsByScope = new Map<string, Set<number>>();
  for (const item of uniqueDeliveries) {
    const { fact } = item.delivery;
    const insp = item.inspection;
    if (
      item.subjectMatch &&
      !conflictMessages.has(fact.messageId) &&
      fact.output === "not-inspected" &&
      insp.cause === "required-path-no-generator" &&
      plan.subject.stable &&
      plan.subject.omissions.length === 0 &&
      hasConsistentFailureExecution(fact)
    ) {
      const scopeKey = noGenAttemptKey(fact);
      const set = noGenAttemptsByScope.get(scopeKey) ?? new Set<number>();
      set.add(fact.binding.attempt);
      noGenAttemptsByScope.set(scopeKey, set);
    }
  }

  const isCompatibleExecutableFormat = (platform: string, format: string): boolean => {
    const [expectedOs, expectedArch] = platform.split("/");
    if (expectedOs === "linux") {
      if (expectedArch === "amd64" || expectedArch === "arm64") {
        return format === "ELF64";
      }
      return format === "ELF64" || format === "ELF32";
    }
    if (expectedOs === "darwin") {
      return format.startsWith("Mach-O");
    }
    if (expectedOs === "windows") {
      return format.startsWith("PE");
    }
    return false;
  };

  for (const [idx, item] of uniqueDeliveries.entries()) {
    const { fact, payloadDigest, material } = item.delivery;
    const insp = item.inspection;
    const req = item.request;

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
    } else if (fact.output === "present") {
      const expectedArch = req.context.platform.includes("/")
        ? req.context.platform.split("/")[1]!
        : req.context.platform;
      const matches = insp.after !== null ? insp.after.filter((a) => a.path === req.context.output) : [];
      const artifact = matches.length === 1 ? matches[0]! : null;
      const modeInt = artifact !== null && /^[0-7]{3,4}$/.test(artifact.mode) ? Number.parseInt(artifact.mode, 8) : null;
      const isExecutable = modeInt !== null && (modeInt & 0o111) !== 0;

      if (!fact.started) {
        state = "insufficient";
        reason = "not-started";
        hasNonUsable = true;
      } else if (fact.host !== plan.method.host) {
        state = "insufficient";
        reason = "host-mismatch";
        hasNonUsable = true;
      } else if (fact.terminalState !== "exit" || fact.timeout || fact.signal !== null || fact.exitCode !== 0 || fact.wrapperExit !== 0) {
        state = "insufficient";
        reason = "incomplete-execution";
        hasNonUsable = true;
      } else if (!material.complete) {
        state = "insufficient";
        reason = "incomplete-material";
        hasNonUsable = true;
      } else if (!insp.complete || !insp.beforeCleanup || insp.cause !== null) {
        state = "insufficient";
        reason = insp.cause ?? "incomplete-inspection";
        hasNonUsable = true;
      } else if (insp.after === null || artifact === null) {
        state = "insufficient";
        reason = "missing-after-inspection";
        hasNonUsable = true;
      } else if (!artifact.fresh) {
        state = "insufficient";
        reason = "stale-output";
        hasNonUsable = true;
      } else if (artifact.kind !== "regular") {
        state = "insufficient";
        reason = "output-kind-mismatch";
        hasNonUsable = true;
      } else if (req.context.requires === "regular-executable" && !isExecutable) {
        state = "insufficient";
        reason = "output-mode-mismatch";
        hasNonUsable = true;
      } else if (artifact.format.length === 0 || (req.context.requires === "regular-executable" && !isCompatibleExecutableFormat(req.context.platform, artifact.format))) {
        state = "insufficient";
        reason = "format-mismatch";
        hasNonUsable = true;
      } else if (artifact.arch !== expectedArch) {
        state = "insufficient";
        reason = "arch-mismatch";
        hasNonUsable = true;
      } else {
        state = "usable";
        reason = "verified-output";
        isPassEvidence = true;
      }
    } else if (fact.output === "absent") {
      const confirmedAbsent =
        fact.started &&
        fact.host === plan.method.host &&
        fact.terminalState === "exit" &&
        !fact.timeout &&
        fact.signal === null &&
        fact.exitCode === 0 &&
        fact.wrapperExit === 0 &&
        insp.complete &&
        insp.beforeCleanup &&
        insp.after !== null &&
        insp.after.every((a) => a.path !== req.context.output);
      if (confirmedAbsent && insp.cause === "required-output-missing") {
        state = "usable";
        reason = insp.cause;
        isFailureEvidence = true;
      } else {
        state = "insufficient";
        reason = !fact.started ? "not-started" : (insp.cause ?? "unproven-absence");
        hasNonUsable = true;
      }
    } else if (fact.output === "not-inspected") {
      if (!hasConsistentFailureExecution(fact)) {
        state = "insufficient";
        reason = !fact.started ? "not-started" : "inconsistent-execution";
        hasNonUsable = true;
      } else if (insp.cause === "source") {
        state = "usable";
        reason = insp.cause;
        isFailureEvidence = true;
      } else if (insp.cause === "required-path-no-generator") {
        const attempts = noGenAttemptsByScope.get(noGenAttemptKey(fact));
        const fullSubject = plan.subject.stable && plan.subject.omissions.length === 0;
        if (fullSubject && attempts !== undefined && attempts.size >= 2) {
          state = "usable";
          reason = insp.cause;
          isFailureEvidence = true;
        } else {
          state = "insufficient";
          reason = fullSubject ? "unreproduced-missing-path" : "partial-subject";
          hasNonUsable = true;
        }
      } else {
        state = "insufficient";
        reason = fact.diagnostic ?? insp.cause ?? "insufficient-evidence";
        hasNonUsable = true;
      }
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
