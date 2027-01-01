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
  evaluationProfileTriplesEqual,
  resolveEvaluationProfile,
  validateEvaluationProfileTriple,
  type EvaluationProfileIdentity,
  type EvaluationProfileRegistry,
  type EvaluationProfileTriple,
} from "../evaluation-profile/index.js";
import {
  BUILD_SUCCESS_PROFILE_TRIPLE,
  isBuildSuccessProfileTriple,
  verifyBuildSuccessImplementationBinding,
  verifyBuildSuccessProfileOutput,
} from "./evaluation-profile-adapter.js";
import {
  encodeBuildBinding,
  encodeBuildContext,
  encodeBuildContextBytes,
  encodeBuildFact,
  encodeBuildMethod,
  encodeBuildRequirement,
  encodeBuildSubject,
} from "./codec.js";
import { BuildContractError, canonicalBuildDigest, sha256PrefixedBytes, utf8Encode } from "./json.js";
import {
  hasMatchingRuleDefinitionDigest,
  indexActivatedBuildObligations,
  matchesActivatedBuildObligation,
} from "./plan-bindings.js";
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
  if (!hasMatchingRuleDefinitionDigest(plan)) {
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

  let buildObligationsById = new Map<string, BuildSuccessPolicyObligation>();
  if (bootstrap !== undefined && bootstrap.policyBundle.schema === "policy-bundle/2") {
    buildObligationsById = indexActivatedBuildObligations(bootstrap.policyBundle);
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
        !matchesActivatedBuildObligation({
          obligation: ob,
          target: b.target,
          plan,
          context: req.context,
        }) ||
        ob.providerBinding !== b.providerBinding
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

export interface EvaluationProfileDispatchInput {
  readonly registry: EvaluationProfileRegistry;
  readonly triple: EvaluationProfileTriple;
  readonly selectionReason?: string;
  readonly expectedPlanDigest?: string;
  readonly expectedProfile?: EvaluationProfileIdentity;
  readonly expectedImplementationDigest?: string;
  readonly expectedRegistrySnapshotDigest?: string;
  readonly selfAuthorizationAttempt?: boolean;
  /** Optional observer hook fired immediately before invoking the authorized evaluator (for call-count tests). */
  readonly onBeforeInvoke?: () => void;
}

export interface EvaluateBuildSuccessInput {
  readonly plan: TrustedBuildPlan;
  readonly deliveries: readonly BuildDelivery[];
  readonly review: IndependentBuildReview;
  readonly bootstrap?: BootstrapSuccess;
  /**
   * Optional B-EXT-07.5.5.7 evaluation profile dispatch. When supplied, the
   * scoring function is selected strictly by exact triple from the authorized
   * registry after plan-binding verification. Unknown/ambiguous/revoked triples
   * refuse without invoking any evaluator or falling back.
   */
  readonly evaluationProfile?: EvaluationProfileDispatchInput;
}

export interface NormalizedBuildEvidenceItem {
  readonly messageId: string;
  readonly obligationId: string;
  readonly payloadDigest: string;
  readonly materialDigest: string;
  readonly materialComplete: boolean;
  readonly origin: string;
  readonly subjectMatch: boolean;
  readonly inConflict: boolean;
  readonly actualTarget: string;
  readonly contextDigest: string;
  readonly runScopeKey: string;
  readonly attemptNumber: number | null;
  readonly host: string;
  readonly started: boolean;
  readonly terminalState: "exit" | "timeout";
  readonly exitCode: number | null;
  readonly signal: string | null;
  readonly timeout: boolean;
  readonly wrapperExit: number;
  readonly diagnostic: string | null;
  readonly output: BuildDelivery["fact"]["output"];
  readonly expectedOutputPath: string;
  readonly expectedPlatform: string;
  readonly expectedRequires: string;
  readonly inspection: BuildInspection;
}

export interface ScoreBuildEvidenceInput {
  readonly applicability: BuildReport["applicability"];
  readonly activation: BuildReport["activation"];
  readonly resolution: BuildReport["resolution"];
  readonly expectedTargets: readonly string[] | null;
  readonly expectedHost: string;
  readonly subjectStable: boolean;
  readonly subjectOmissionsCount: number;
  readonly stopReason: string | null;
  readonly items: readonly NormalizedBuildEvidenceItem[];
  readonly duplicates: readonly string[];
  readonly conflicts: readonly string[];
  readonly foreignSubjects: readonly string[];
  readonly uniquePayloadDigests: readonly string[];
  readonly defaultReconciliation?: string;
}

function isCompatibleExecutableFormat(platform: string, format: string): boolean {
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
}

/**
 * Pure shared B-EXT-04.4 scoring function for both direct verification and local import.
 *
 * Applies identical preconditions for Pass, Fail, Inconclusive, and Not Evaluated,
 * never fabricating missing primary identifiers (attemptNumber may be null in imports).
 */
export function scoreBuildEvidenceItems(input: ScoreBuildEvidenceInput): BuildEvaluationOutput {
  const {
    applicability,
    activation,
    resolution,
    expectedTargets,
    expectedHost,
    subjectStable,
    subjectOmissionsCount,
    stopReason,
    items,
    duplicates,
    conflicts,
    foreignSubjects,
    uniquePayloadDigests,
  } = input;

  const expected = expectedTargets === null ? null : [...expectedTargets];

  const shouldNotEvaluate =
    stopReason !== null ||
    applicability !== "Applicable" ||
    activation !== "Active" ||
    resolution !== "Resolved";

  if (shouldNotEvaluate) {
    const reconciliation =
      stopReason ??
      (applicability === "Not Applicable"
        ? "no-obligation"
        : applicability === "Unknown"
          ? "unknown-target"
          : resolution === "Unresolved"
            ? "inventory-unbound"
            : activation === "Inactive"
              ? "inactive"
              : (input.defaultReconciliation ?? "not-evaluated"));
    const report: BuildReport = {
      schema: "lab.build.report/1",
      applicability,
      activation,
      resolution,
      expected,
      observed: [],
      missing: expected === null ? null : [...expected],
      unexpected: [],
      duplicates: [...duplicates],
      conflicts: [...conflicts],
      useRefs: [],
      productCompleteness: "undetermined",
      reconciliation,
      evaluationState: "Not Evaluated",
    };
    return {
      uses: [],
      report,
      duplicates: [...duplicates],
      conflicts: [...conflicts],
      foreignSubjects: [...foreignSubjects],
      uniquePayloadDigests: [...uniquePayloadDigests],
    };
  }

  const uses: BuildUse[] = [];
  const observed: string[] = [];
  const observedSet = new Set<string>();
  const usablePassTargets = new Set<string>();
  let hasAttributedFailure = false;
  let hasConflict = false;
  let hasNonUsable = false;

  const hasConsistentFailureExecution = (item: NormalizedBuildEvidenceItem): boolean =>
    item.started &&
    item.host === expectedHost &&
    item.terminalState === "exit" &&
    !item.timeout &&
    item.signal === null &&
    item.exitCode !== null &&
    item.exitCode !== 0;

  const noGenAttemptsByScope = new Map<string, Set<number>>();
  for (const item of items) {
    if (
      item.subjectMatch &&
      !item.inConflict &&
      item.attemptNumber !== null &&
      item.output === "not-inspected" &&
      item.inspection.cause === "required-path-no-generator" &&
      subjectStable &&
      subjectOmissionsCount === 0 &&
      hasConsistentFailureExecution(item)
    ) {
      const set = noGenAttemptsByScope.get(item.runScopeKey) ?? new Set<number>();
      set.add(item.attemptNumber);
      noGenAttemptsByScope.set(item.runScopeKey, set);
    }
  }

  for (const [idx, item] of items.entries()) {
    const insp = item.inspection;

    let state: BuildUseState;
    let reason: string;
    let isFailureEvidence = false;
    let isPassEvidence = false;

    if (item.inConflict) {
      state = "conflict";
      reason = "message-conflict";
      hasConflict = true;
      hasNonUsable = true;
    } else if (!item.subjectMatch) {
      state = "rejected";
      reason = "subject-mismatch";
      hasNonUsable = true;
    } else if (item.output === "present") {
      const expectedArch = item.expectedPlatform.includes("/")
        ? item.expectedPlatform.split("/")[1]!
        : item.expectedPlatform;
      const matches = insp.after !== null ? insp.after.filter((a) => a.path === item.expectedOutputPath) : [];
      const artifact = matches.length === 1 ? matches[0]! : null;
      const modeInt = artifact !== null && /^[0-7]{3,4}$/.test(artifact.mode) ? Number.parseInt(artifact.mode, 8) : null;
      const isExecutable = modeInt !== null && (modeInt & 0o111) !== 0;

      if (!item.started) {
        state = "insufficient";
        reason = "not-started";
        hasNonUsable = true;
      } else if (item.host !== expectedHost) {
        state = "insufficient";
        reason = "host-mismatch";
        hasNonUsable = true;
      } else if (item.terminalState !== "exit" || item.timeout || item.signal !== null || item.exitCode !== 0 || item.wrapperExit !== 0) {
        state = "insufficient";
        reason = "incomplete-execution";
        hasNonUsable = true;
      } else if (!item.materialComplete) {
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
      } else if (item.expectedRequires === "regular-executable" && !isExecutable) {
        state = "insufficient";
        reason = "output-mode-mismatch";
        hasNonUsable = true;
      } else if (artifact.format.length === 0 || (item.expectedRequires === "regular-executable" && !isCompatibleExecutableFormat(item.expectedPlatform, artifact.format))) {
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
    } else if (item.output === "absent") {
      const confirmedAbsent =
        item.started &&
        item.host === expectedHost &&
        item.terminalState === "exit" &&
        !item.timeout &&
        item.signal === null &&
        item.exitCode === 0 &&
        item.wrapperExit === 0 &&
        insp.complete &&
        insp.beforeCleanup &&
        insp.after !== null &&
        insp.after.every((a) => a.path !== item.expectedOutputPath);
      if (confirmedAbsent && insp.cause === "required-output-missing") {
        state = "usable";
        reason = insp.cause;
        isFailureEvidence = true;
      } else {
        state = "insufficient";
        reason = !item.started ? "not-started" : (insp.cause ?? "unproven-absence");
        hasNonUsable = true;
      }
    } else if (item.output === "not-inspected") {
      if (!hasConsistentFailureExecution(item)) {
        state = "insufficient";
        reason = !item.started ? "not-started" : "inconsistent-execution";
        hasNonUsable = true;
      } else if (insp.cause === "source") {
        state = "usable";
        reason = insp.cause;
        isFailureEvidence = true;
      } else if (insp.cause === "required-path-no-generator") {
        const attempts = noGenAttemptsByScope.get(item.runScopeKey);
        const fullSubject = subjectStable && subjectOmissionsCount === 0;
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
        reason = item.diagnostic ?? insp.cause ?? "insufficient-evidence";
        hasNonUsable = true;
      }
    } else if (item.output === "lost") {
      state = "insufficient";
      reason = "lost";
      hasNonUsable = true;
    } else if (item.output === "partial") {
      state = "insufficient";
      reason = "partial";
      hasNonUsable = true;
    } else {
      state = "insufficient";
      reason = item.diagnostic ?? insp.cause ?? "insufficient-evidence";
      hasNonUsable = true;
    }

    const use: BuildUse = {
      schema: "lab.build.use/1",
      useId: `u${idx}`,
      claimRef: "build-output",
      obligationId: item.obligationId,
      messageId: item.messageId,
      payloadDigest: item.payloadDigest,
      materialRefs: [item.materialDigest],
      integrity: "verified",
      assurance: item.origin === "synthetic" ? "simulated" : "recorded",
      freshness: item.origin === "synthetic" ? "fixture-only" : "captured",
      bindingChecks: {
        subject: item.subjectMatch,
        request: true,
      },
      state,
      reason,
    };
    uses.push(use);

    if (state !== "rejected") {
      if (!observedSet.has(item.actualTarget)) {
        observedSet.add(item.actualTarget);
        observed.push(item.actualTarget);
      }
      if (isPassEvidence) {
        usablePassTargets.add(item.actualTarget);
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
    duplicates: [...duplicates],
    conflicts: [...conflicts],
    useRefs: uses.map((u) => u.useId),
    productCompleteness: "undetermined",
    reconciliation,
    evaluationState: "Completed",
    outcome,
  };

  return {
    uses,
    report,
    duplicates: [...duplicates],
    conflicts: [...conflicts],
    foreignSubjects: [...foreignSubjects],
    uniquePayloadDigests: [...uniquePayloadDigests],
  };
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

  const normalizedItems: NormalizedBuildEvidenceItem[] = uniqueDeliveries.map((item) => {
    const { fact, payloadDigest, material } = item.delivery;
    return {
      messageId: fact.messageId,
      obligationId: fact.binding.obligationId,
      payloadDigest,
      materialDigest: material.digest,
      materialComplete: material.complete,
      origin: fact.origin,
      subjectMatch: item.subjectMatch,
      inConflict: conflictMessages.has(fact.messageId),
      actualTarget: fact.actualTarget,
      contextDigest: fact.binding.contextDigest,
      runScopeKey: JSON.stringify([
        fact.binding.run,
        fact.binding.obligationId,
        fact.binding.pointVersion,
        fact.actualTarget,
        fact.binding.contextDigest,
      ]),
      attemptNumber: fact.binding.attempt,
      host: fact.host,
      started: fact.started,
      terminalState: fact.terminalState,
      exitCode: fact.exitCode,
      signal: fact.signal,
      timeout: fact.timeout,
      wrapperExit: fact.wrapperExit,
      diagnostic: fact.diagnostic,
      output: fact.output,
      expectedOutputPath: item.request.context.output,
      expectedPlatform: item.request.context.platform,
      expectedRequires: item.request.context.requires,
      inspection: item.inspection,
    };
  });

  const scoreInput: ScoreBuildEvidenceInput = {
    applicability: plan.requirement.applicability,
    activation: plan.requirement.activation,
    resolution: plan.requirement.resolution,
    expectedTargets: plan.requirement.targets,
    expectedHost: plan.method.host,
    subjectStable: plan.subject.stable,
    subjectOmissionsCount: plan.subject.omissions.length,
    stopReason: plan.stop,
    items: normalizedItems,
    duplicates: summary.duplicates,
    conflicts: summary.conflicts,
    foreignSubjects: summary.foreignSubjects,
    uniquePayloadDigests: summary.uniquePayloadDigests,
    defaultReconciliation: defaultStopReason(plan),
  };

  if (input.evaluationProfile === undefined) {
    if (plan.evaluationProfileTriple !== undefined) {
      throw new BuildContractError(
        "EVALUATION_PROFILE_REFUSED",
        "plan pins evaluationProfileTriple; legacy evaluation path is forbidden",
      );
    }
    return scoreBuildEvidenceItems(scoreInput);
  }

  const ep = input.evaluationProfile;
  const planDigest = canonicalBuildDigest(plan);
  if (ep.expectedPlanDigest !== undefined && ep.expectedPlanDigest !== planDigest) {
    throw new BuildContractError(
      "BINDING_MISMATCH",
      "evaluationProfile.expectedPlanDigest does not match canonical plan digest",
    );
  }

  // F01: Validate plan-bound triple and compatibility with the build.success adapter BEFORE resolution/invocation.
  const requestedTripleCheck = validateEvaluationProfileTriple(ep.triple);
  if (!requestedTripleCheck.ok) {
    throw new BuildContractError(
      "EVALUATION_PROFILE_REFUSED",
      `${requestedTripleCheck.reason}: ${requestedTripleCheck.detail}`,
    );
  }
  let expectedTriple: EvaluationProfileTriple = BUILD_SUCCESS_PROFILE_TRIPLE;
  if (plan.evaluationProfileTriple !== undefined) {
    const planTripleCheck = validateEvaluationProfileTriple(plan.evaluationProfileTriple);
    if (!planTripleCheck.ok) {
      throw new BuildContractError(
        "EVALUATION_PROFILE_REFUSED",
        `${planTripleCheck.reason}: plan.evaluationProfileTriple is invalid: ${planTripleCheck.detail}`,
      );
    }
    expectedTriple = planTripleCheck.triple;
  }
  if (!isBuildSuccessProfileTriple(expectedTriple)) {
    throw new BuildContractError(
      "EVALUATION_PROFILE_REFUSED",
      "plan_triple_incompatible_with_build_success: expected triple is not supported by the build.success adapter",
    );
  }
  if (!evaluationProfileTriplesEqual(requestedTripleCheck.triple, expectedTriple)) {
    throw new BuildContractError(
      "EVALUATION_PROFILE_REFUSED",
      "plan_triple_mismatch: requested evaluation profile triple does not match the trusted plan binding",
    );
  }

  const resolved = resolveEvaluationProfile<ScoreBuildEvidenceInput, BuildEvaluationOutput>(
    ep.registry,
    {
      triple: requestedTripleCheck.triple,
      planDigest,
      ...(ep.selectionReason !== undefined ? { selectionReason: ep.selectionReason } : {}),
      ...(ep.expectedProfile !== undefined ? { expectedProfile: ep.expectedProfile } : {}),
      ...(ep.expectedImplementationDigest !== undefined
        ? { expectedImplementationDigest: ep.expectedImplementationDigest }
        : {}),
      ...(ep.expectedRegistrySnapshotDigest !== undefined
        ? { expectedRegistrySnapshotDigest: ep.expectedRegistrySnapshotDigest }
        : {}),
      ...(ep.selfAuthorizationAttempt !== undefined
        ? { selfAuthorizationAttempt: ep.selfAuthorizationAttempt }
        : {}),
    },
  );

  if (!resolved.ok) {
    throw new BuildContractError(
      "EVALUATION_PROFILE_REFUSED",
      `${resolved.reason}: ${resolved.detail}`,
    );
  }

  // F02: Verify trusted built-in implementation binding BEFORE invocation.
  const bindingCheck = verifyBuildSuccessImplementationBinding(resolved.implementation);
  if (!bindingCheck.ok) {
    throw new BuildContractError(
      "EVALUATION_PROFILE_REFUSED",
      `${bindingCheck.reason}: ${bindingCheck.detail}`,
    );
  }

  // Preserve Core evidence before any hook or evaluator can change nested data.
  const coreInput = structuredClone(scoreInput);
  ep.onBeforeInvoke?.();
  const rawOutput = resolved.implementation.evaluate(structuredClone(coreInput));

  // F02: Core retains normative outcome control and rejects invalid/divergent reports.
  const verifiedOutput = verifyBuildSuccessProfileOutput(coreInput, rawOutput);
  if (!verifiedOutput.ok) {
    throw new BuildContractError(
      "EVALUATION_PROFILE_REFUSED",
      `core_normative_mismatch: ${verifiedOutput.detail}`,
    );
  }

  return {
    ...verifiedOutput.output,
    evaluationProfileSelection: resolved.selection,
    evaluationProfileSnapshot: ep.registry.snapshot,
  };
}
