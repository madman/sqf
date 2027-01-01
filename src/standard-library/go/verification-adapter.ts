/**
 * Go build.success adapter for the technology-neutral verification-method API.
 *
 * All Go-specific parameters (cgo, tags, flags, toolchain, moduleDigest,
 * go.build, ruleId literals) stay strictly in `src/standard-library/go/`.
 * The neutral `src/verification-method/` layer never imports or references them.
 *
 * Authority rules (F02 & F03):
 * - NEVER fabricates default provider bindings or provider implementations.
 *   Callers must supply independently authorized `providerBindings` and actual
 *   `providerImplementations` (plus `methodCatalog`).
 * - Verifies `plan` bindings with existing `verifyBuildPlanBindings` and verifies
 *   that `request` belongs to `plan.requests`.
 * - NEVER copies expected assignment/plan/method/provider fields onto a received
 *   delivery. Mismatched legacy binding, methodRevision, context, or producer
 *   fields are surfaced explicitly so stale or foreign deliveries are rejected.
 */

import {
  encodeBuildBinding,
  encodeBuildContext,
  encodeBuildFact,
  encodeBuildMethod,
  encodeBuildSubject,
} from "../../build-success/codec.js";
import { verifyBuildPlanBindings } from "../../build-success/evaluate.js";
import { BuildContractError, sha256PrefixedBytes } from "../../build-success/json.js";
import type {
  BuildDelivery,
  BuildMethod,
  BuildRequest,
  BuildRule,
  TrustedBuildPlan,
} from "../../build-success/types.js";
import type { BootstrapSuccess } from "../../ext/bootstrap.js";
import {
  buildExpectedWorkPlan,
  computeMethodRevisionDigest,
  createWorkAssignment,
  selectMethodAndProvider,
  verifyAndReconcileResponses,
  type AssignmentResult,
  type ExpectedWorkPlan,
  type FactContract,
  type MethodRevision,
  type MethodSelectionResult,
  type NeutralEvaluationHandoff,
  type ObservedTool,
  type ObservedWorkResponse,
  type ProviderBinding,
  type ProviderImplementation,
  type ResponseOrigin,
  type RuleDefinition,
  type ToolConstraint,
} from "../../verification-method/index.js";

export const GO_STANDARD_LIBRARY_PATH = "sqf.stdlib/go";

export function toNeutralFactContractFromGoBuild(method: BuildMethod): FactContract {
  return {
    inputType: method.input,
    inputVersion: "1",
    factType: method.output,
    factVersion: "1",
    unit: method.unit,
  };
}

export function toNeutralRuleDefinitionFromBuildRule(
  rule: BuildRule,
  method: BuildMethod,
): RuleDefinition {
  return {
    ruleId: rule.ruleId,
    revision: rule.revision,
    semantics: rule.semantics,
    criterion: rule.criterion,
    factContract: toNeutralFactContractFromGoBuild(method),
  };
}

export function toNeutralMethodRevisionFromGoBuild(
  method: BuildMethod,
  libraryPath = GO_STANDARD_LIBRARY_PATH,
): MethodRevision {
  return {
    libraryPath,
    localId: method.methodId,
    revision: method.revision,
    contract: toNeutralFactContractFromGoBuild(method),
    supportedConditions: [`host:${method.host}`],
    limitations: [...method.limitations],
    platforms: [method.platform],
    requiredCapabilities: [...method.capabilities],
  };
}

export function parseGoToolchainConstraint(toolchain: string): ToolConstraint {
  if (toolchain.length === 0 || toolchain === "none") {
    return { kind: "none" };
  }
  return {
    kind: "required",
    name: "go",
    version: toolchain,
  };
}

export function parseObservedGoToolchain(toolchain: string | null): ObservedTool {
  if (toolchain === null) {
    return { kind: "unknown", reason: "toolchain_not_recorded" };
  }
  if (toolchain === "none") {
    return { kind: "none" };
  }
  return {
    kind: "observed",
    name: "go",
    version: toolchain,
  };
}

export function toOpaqueGoContextRecord(request: BuildRequest): Readonly<Record<string, unknown>> {
  const c = request.context;
  return {
    platform: c.platform,
    cgo: c.cgo,
    tags: [...c.tags],
    flags: [...c.flags],
    toolchain: c.toolchain,
    moduleDigest: c.moduleDigest,
    network: c.network,
    cache: c.cache,
    boundary: c.boundary,
    path: c.path,
    output: c.output,
    requires: c.requires,
    limitSeconds: c.limitSeconds,
  };
}

/**
 * Independently confirmed link from a legacy delivery messageId to a neutral
 * assignment & plan digest. Required only if a caller explicitly vouches for
 * that correlation from an external store (never fabricated from request).
 */
export interface VerifiedLegacyDeliveryLink {
  readonly assignmentId: string;
  readonly planDigest: string;
  readonly providerRevision: string;
  readonly expectedPayloadDigest?: string;
}

export interface RunGoBuildThroughNeutralApiInput {
  readonly plan: TrustedBuildPlan;
  readonly request: BuildRequest;
  readonly bootstrap?: BootstrapSuccess;
  /** Independently supplied method catalog (never synthesized). */
  readonly methodCatalog: readonly MethodRevision[];
  /** Independently authorized provider bindings (never synthesized). */
  readonly providerBindings: readonly ProviderBinding[];
  /** Actual verified provider implementations (never synthesized). */
  readonly providerImplementations: readonly ProviderImplementation[];
  readonly toolConstraint?: ToolConstraint;
  readonly libraryPath?: string;
  readonly assignmentId: string;
  readonly issuedAtMs: number;
  readonly freshRunRequired?: boolean;
  readonly previousAttempt?: number | null;
  readonly deliveries: readonly BuildDelivery[];
  readonly requiredRights?: readonly string[];
  /**
   * Optional independent correlation records keyed by `delivery.fact.messageId`.
   * Legacy `lab.build.fact/1` does not carry `assignmentId` or neutral `planDigest`.
   */
  readonly verifiedLegacyLinks?: Readonly<Record<string, VerifiedLegacyDeliveryLink>>;
  readonly adapterVersion?: string;
}

export type LegacyDeliveryMismatch = {
  readonly messageId: string;
  readonly reasons: readonly string[];
};

export type RunGoBuildThroughNeutralApiResult =
  | {
      readonly ok: true;
      readonly selection: Extract<MethodSelectionResult, { ok: true }>;
      readonly neutralPlan: ExpectedWorkPlan;
      readonly assignment: Extract<AssignmentResult, { ok: true }>["assignment"];
      readonly handoff: NeutralEvaluationHandoff;
      readonly legacyMethodDigest: string;
      readonly neutralMethodDigest: string;
      readonly legacyMismatches: readonly LegacyDeliveryMismatch[];
    }
  | {
      readonly ok: false;
      readonly stage: "plan-binding" | "selection" | "plan" | "assignment" | "reconcile";
      readonly reason: string;
      readonly detail: string;
      readonly startCount: 0;
    };

export function runGoBuildThroughNeutralApi(
  input: RunGoBuildThroughNeutralApiInput,
): RunGoBuildThroughNeutralApiResult {
  // 1. Existing Core build.success plan-binding verification.
  try {
    verifyBuildPlanBindings(input.plan, input.bootstrap);
  } catch (err) {
    const reason = err instanceof BuildContractError ? err.code : "plan_binding_invalid";
    return {
      ok: false,
      stage: "plan-binding",
      reason,
      detail: err instanceof Error ? err.message : String(err),
      startCount: 0,
    };
  }

  // 2. Verify that request belongs to plan.requests verbatim.
  const matchedPlanReq = input.plan.requests.find(
    (r) =>
      encodeBuildBinding(r.binding) === encodeBuildBinding(input.request.binding) &&
      encodeBuildContext(r.context) === encodeBuildContext(input.request.context),
  );
  if (!matchedPlanReq) {
    return {
      ok: false,
      stage: "plan-binding",
      reason: "request_not_in_plan",
      detail: "request binding or context is not present verbatim in plan.requests",
      startCount: 0,
    };
  }

  // 3. Require explicit independent catalogs (F03: never synthesize defaultBinding/defaultImpl).
  if (!Array.isArray(input.methodCatalog) || input.methodCatalog.length === 0) {
    return {
      ok: false,
      stage: "selection",
      reason: "missing_method_catalog",
      detail: "explicit methodCatalog is required; refusing to synthesize method metadata",
      startCount: 0,
    };
  }
  if (!Array.isArray(input.providerBindings) || input.providerBindings.length === 0) {
    return {
      ok: false,
      stage: "selection",
      reason: "missing_provider_binding",
      detail: "explicit independently authorized providerBindings are required",
      startCount: 0,
    };
  }
  if (!Array.isArray(input.providerImplementations) || input.providerImplementations.length === 0) {
    return {
      ok: false,
      stage: "selection",
      reason: "missing_provider_implementation",
      detail: "explicit providerImplementations are required",
      startCount: 0,
    };
  }

  const libraryPath = input.libraryPath ?? GO_STANDARD_LIBRARY_PATH;
  const contract = toNeutralFactContractFromGoBuild(input.plan.method);
  const toolConstraint = input.toolConstraint ?? parseGoToolchainConstraint(input.request.context.toolchain);
  const requiredRights = input.requiredRights ?? ["readSnapshot"];

  const selection = selectMethodAndProvider(
    {
      libraryPath,
      localId: input.plan.method.methodId,
      revision: input.plan.method.revision,
      requiredContract: contract,
      platform: input.request.context.platform,
      requiredCapabilities: [...input.plan.method.capabilities],
      requiredRights: [...requiredRights],
      toolConstraint,
      providerId: input.request.binding.providerBinding,
      authorization: {
        lockDigest: input.request.binding.lockDigest,
        policyDigest: input.plan.requirement.policyDigest,
        authorizationRef: input.request.binding.authorizationRef,
      },
    },
    input.methodCatalog,
    input.providerBindings,
    input.providerImplementations,
  );
  if (!selection.ok) {
    return {
      ok: false,
      stage: "selection",
      reason: selection.reason,
      detail: selection.detail,
      startCount: 0,
    };
  }

  const subjectDigest = sha256PrefixedBytes(encodeBuildSubject(input.plan.subject));
  const builtPlan = buildExpectedWorkPlan({
    productId: input.plan.subject.productId,
    subject: {
      productId: input.plan.subject.productId,
      subjectDigest,
      manifestDigest: input.plan.subject.manifestDigest,
      stable: input.plan.subject.stable,
      omissionsCount: input.plan.subject.omissions.length,
    },
    requirementId: input.plan.requirement.requirementId,
    rule: toNeutralRuleDefinitionFromBuildRule(input.plan.rule, input.plan.method),
    policyDigest: input.plan.requirement.policyDigest,
    scope: input.plan.requirement.scope,
    expectedTargets: input.plan.requirement.targets ?? [],
    expectedOutputs: [input.request.context.output],
    context: toOpaqueGoContextRecord(input.request),
    selection,
    authorization: {
      lockDigest: input.request.binding.lockDigest,
      policyDigest: input.plan.requirement.policyDigest,
      authorizationRef: input.request.binding.authorizationRef,
    },
  });
  if (!builtPlan.ok) {
    return {
      ok: false,
      stage: "plan",
      reason: builtPlan.reason,
      detail: builtPlan.detail,
      startCount: 0,
    };
  }

  const assigned = createWorkAssignment(builtPlan.plan, {
    assignmentId: input.assignmentId,
    runId: input.request.binding.run,
    attempt: input.request.binding.attempt,
    previousAttempt: input.previousAttempt ?? null,
    freshRunRequired: input.freshRunRequired ?? true,
    issuedAtMs: input.issuedAtMs,
    stopReason: input.plan.stop,
  });
  if (!assigned.ok) {
    return {
      ok: false,
      stage: "assignment",
      reason: assigned.reason,
      detail: assigned.detail,
      startCount: 0,
    };
  }

  const expectedBindingJson = encodeBuildBinding(input.request.binding);
  const expectedContextJson = encodeBuildContext(input.request.context);
  const legacyMethodDigest = sha256PrefixedBytes(encodeBuildMethod(input.plan.method));
  const expectedNeutralMethodDigest = computeMethodRevisionDigest(selection.method);
  const legacyMismatches: LegacyDeliveryMismatch[] = [];

  const responses: ObservedWorkResponse[] = input.deliveries.map((d) => {
    const mismatchReasons: string[] = [];

    if (encodeBuildBinding(d.fact.binding) !== expectedBindingJson) {
      mismatchReasons.push("legacy_binding_mismatch");
    }
    if (d.fact.binding.requestId !== input.request.binding.requestId) {
      mismatchReasons.push("legacy_request_id_mismatch");
    }
    if (d.fact.binding.methodRef !== legacyMethodDigest) {
      mismatchReasons.push("legacy_method_ref_mismatch");
    }
    if (d.fact.methodRevision !== input.plan.method.revision) {
      mismatchReasons.push("legacy_method_revision_mismatch");
    }
    if (d.fact.actualTarget !== input.request.binding.target) {
      mismatchReasons.push("legacy_target_mismatch");
    }
    if (encodeBuildContext(d.fact.actualContext) !== expectedContextJson) {
      mismatchReasons.push("legacy_context_mismatch");
    }
    if (d.material.producer !== input.request.binding.providerBinding) {
      mismatchReasons.push("legacy_producer_mismatch");
    }
    if (d.material.sourceAttempt !== input.request.binding.attempt) {
      mismatchReasons.push("legacy_source_attempt_mismatch");
    }

    if (mismatchReasons.length > 0) {
      legacyMismatches.push({ messageId: d.fact.messageId, reasons: mismatchReasons });
    }

    const integrityErrors: string[] = [];
    const actualPayloadDigest = sha256PrefixedBytes(encodeBuildFact(d.fact));
    if (d.payloadDigest !== actualPayloadDigest) {
      integrityErrors.push("payload_digest_mismatch");
    }
    const materialBytes = Buffer.from(d.material.base64, "base64");
    if (materialBytes.toString("base64") !== d.material.base64) {
      integrityErrors.push("material_non_canonical_base64");
    }
    if (materialBytes.byteLength !== d.material.size) {
      integrityErrors.push("material_size_mismatch");
    }
    if (sha256PrefixedBytes(materialBytes) !== d.material.digest) {
      integrityErrors.push("material_digest_mismatch");
    }
    if (d.material.digest !== d.fact.materialRef) {
      integrityErrors.push("material_ref_mismatch");
    }

    const link = input.verifiedLegacyLinks?.[d.fact.messageId];
    if (link?.expectedPayloadDigest !== undefined && link.expectedPayloadDigest !== d.payloadDigest) {
      integrityErrors.push("link_payload_digest_mismatch");
    }
    if (integrityErrors.length > 0) {
      mismatchReasons.push(...integrityErrors);
    }

    const bindingMatches = mismatchReasons.length === 0;
    const knownLosses = [...d.material.redactions];
    if (!link) {
      knownLosses.push("legacy-assignment-id-not-recorded");
    }

    const origin: ResponseOrigin =
      d.fact.origin === "direct"
        ? "direct"
        : d.fact.origin === "imported"
          ? "imported"
          : d.fact.origin === "synthetic"
            ? "synthetic"
            : "unknown";

    // F02: Do NOT copy expected assignment/plan/method/provider fields onto a delivery.
    // Only use an explicit independent link when legacy binding/context/method/producer/integrity match,
    // and preserve actual delivery fields verbatim.
    const methodRevMatches = d.fact.methodRevision === input.plan.method.revision;
    const methodRefMatches = d.fact.binding.methodRef === legacyMethodDigest;

    const bindingContradictions = mismatchReasons.filter((r) => !integrityErrors.includes(r));

    return {
      responseId: d.fact.messageId,
      messageId: d.fact.messageId,
      origin,
      assignmentId: link && bindingMatches ? link.assignmentId : null,
      runId: d.fact.binding.run,
      attempt: d.fact.binding.attempt,
      planDigest: link && bindingMatches ? link.planDigest : null,
      methodCanonicalRef: `${libraryPath}/${input.plan.method.methodId}@${d.fact.methodRevision}`,
      methodDigest: methodRevMatches && methodRefMatches
        ? expectedNeutralMethodDigest
        : d.fact.binding.methodRef,
      provider: {
        providerId: d.material.producer,
        revision: link && bindingMatches ? link.providerRevision : "unknown",
      },
      subjectDigest: d.fact.actualSubject,
      lockDigest: d.fact.binding.lockDigest,
      authorizationRef: d.fact.binding.authorizationRef,
      observedTool: parseObservedGoToolchain(d.fact.actualContext.toolchain),
      started: d.fact.started,
      exitCode: d.fact.exitCode,
      completed: d.fact.terminalState === "exit",
      targets: [
        {
          target: d.fact.actualTarget,
          status: d.fact.output === "present" ? "observed" : d.fact.output === "absent" ? "missing" : "error",
          ...(d.fact.diagnostic !== null ? { detail: d.fact.diagnostic } : {}),
        },
      ],
      rawDigest: d.payloadDigest,
      sourceRef: d.material.storageRef,
      adapterVersion: input.adapterVersion ?? "go-verification-adapter/3",
      knownLosses,
      ...(bindingContradictions.length > 0 ? { bindingContradictions } : {}),
      ...(integrityErrors.length > 0 ? { integrityErrors } : {}),
    };
  });

  const reconciled = verifyAndReconcileResponses(assigned.assignment, builtPlan.plan, responses);
  if (!reconciled.ok) {
    return {
      ok: false,
      stage: "reconcile",
      reason: reconciled.reason,
      detail: reconciled.detail,
      startCount: 0,
    };
  }

  return {
    ok: true,
    selection,
    neutralPlan: builtPlan.plan,
    assignment: assigned.assignment,
    handoff: reconciled,
    legacyMethodDigest,
    neutralMethodDigest: selection.methodDigest,
    legacyMismatches,
  };
}
