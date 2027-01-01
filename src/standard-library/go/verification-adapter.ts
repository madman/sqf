/**
 * Go build.success adapter for the technology-neutral verification-method API.
 *
 * All Go-specific parameters (cgo, tags, flags, toolchain, moduleDigest,
 * go.build, ruleId literals) stay strictly in `src/standard-library/go/`.
 * The neutral `src/verification-method/` layer never imports or references them.
 */

import {
  encodeBuildMethod,
  encodeBuildSubject,
} from "../../build-success/codec.js";
import { sha256PrefixedBytes } from "../../build-success/json.js";
import type {
  BuildDelivery,
  BuildMethod,
  BuildRequest,
  BuildRule,
  TrustedBuildPlan,
} from "../../build-success/types.js";
import {
  buildExpectedWorkPlan,
  canonicalMethodRef,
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

export interface RunGoBuildThroughNeutralApiInput {
  readonly plan: TrustedBuildPlan;
  readonly request: BuildRequest;
  readonly methodCatalog?: readonly MethodRevision[];
  readonly providerBindings?: readonly ProviderBinding[];
  readonly providerImplementations?: readonly ProviderImplementation[];
  readonly providerArtifactDigest: string;
  readonly providerRevision?: string;
  readonly providerRights?: readonly string[];
  readonly toolConstraint?: ToolConstraint;
  readonly libraryPath?: string;
  readonly assignmentId: string;
  readonly issuedAtMs: number;
  readonly freshRunRequired?: boolean;
  readonly previousAttempt?: number | null;
  readonly deliveries: readonly BuildDelivery[];
  readonly adapterVersion?: string;
}

export type RunGoBuildThroughNeutralApiResult =
  | {
      readonly ok: true;
      readonly selection: Extract<MethodSelectionResult, { ok: true }>;
      readonly neutralPlan: ExpectedWorkPlan;
      readonly assignment: Extract<AssignmentResult, { ok: true }>["assignment"];
      readonly handoff: NeutralEvaluationHandoff;
      readonly legacyMethodDigest: string;
      readonly neutralMethodDigest: string;
    }
  | {
      readonly ok: false;
      readonly stage: "selection" | "plan" | "assignment";
      readonly reason: string;
      readonly detail: string;
      readonly startCount: 0;
    };

export function runGoBuildThroughNeutralApi(
  input: RunGoBuildThroughNeutralApiInput,
): RunGoBuildThroughNeutralApiResult {
  const libraryPath = input.libraryPath ?? GO_STANDARD_LIBRARY_PATH;
  const method = toNeutralMethodRevisionFromGoBuild(input.plan.method, libraryPath);
  const methodRef = canonicalMethodRef(method);
  const contract = toNeutralFactContractFromGoBuild(input.plan.method);
  const toolConstraint = input.toolConstraint ?? parseGoToolchainConstraint(input.request.context.toolchain);
  const providerRevision = input.providerRevision ?? "1.0.0";
  const rights = input.providerRights ?? ["readSnapshot"];

  const methodCatalog = input.methodCatalog ?? [method];
  const defaultBinding: ProviderBinding = {
    bindingRef: `binding:${input.request.binding.providerBinding}`,
    methodCanonicalRef: methodRef,
    provider: {
      providerId: input.request.binding.providerBinding,
      revision: providerRevision,
    },
    expectedArtifactDigest: input.providerArtifactDigest,
    allowedPlatforms: [input.request.context.platform],
    allowedCapabilities: [...input.plan.method.capabilities],
    allowedRights: [...rights],
    authorizedBy: "core-policy",
    lockDigest: input.request.binding.lockDigest,
    policyDigest: input.plan.requirement.policyDigest,
    authorizationRef: input.request.binding.authorizationRef,
    revoked: false,
  };
  const defaultImpl: ProviderImplementation = {
    identity: defaultBinding.provider,
    artifactDigest: input.providerArtifactDigest,
    declaredMethods: [methodRef],
    declaredContracts: [contract],
    declaredPlatforms: [input.request.context.platform],
    declaredCapabilities: [...input.plan.method.capabilities],
    declaredRights: [...rights],
    declaredTool:
      toolConstraint.kind === "required"
        ? {
            kind: "tool",
            name: toolConstraint.name,
            version: toolConstraint.version,
            ...(toolConstraint.digest !== undefined ? { digest: toolConstraint.digest } : {}),
          }
        : { kind: "none" },
  };

  const selection = selectMethodAndProvider(
    {
      libraryPath,
      localId: input.plan.method.methodId,
      revision: input.plan.method.revision,
      requiredContract: contract,
      platform: input.request.context.platform,
      requiredCapabilities: [...input.plan.method.capabilities],
      requiredRights: [...rights],
      toolConstraint,
      providerId: input.request.binding.providerBinding,
      authorization: {
        lockDigest: input.request.binding.lockDigest,
        policyDigest: input.plan.requirement.policyDigest,
        authorizationRef: input.request.binding.authorizationRef,
      },
    },
    methodCatalog,
    input.providerBindings ?? [defaultBinding],
    input.providerImplementations ?? [defaultImpl],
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

  const responses: ObservedWorkResponse[] = input.deliveries.map((d) => ({
    responseId: d.fact.messageId,
    messageId: d.fact.messageId,
    origin: d.fact.origin === "imported" ? "imported" : "direct",
    assignmentId: input.assignmentId,
    runId: d.fact.binding.run,
    attempt: d.fact.binding.attempt,
    planDigest: builtPlan.plan.planDigest,
    methodCanonicalRef: methodRef,
    methodDigest: computeMethodRevisionDigest(method),
    provider: {
      providerId: d.material.producer,
      revision: providerRevision,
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
    adapterVersion: input.adapterVersion ?? "go-verification-adapter/1",
    knownLosses: [...d.material.redactions],
  }));

  const handoff = verifyAndReconcileResponses(assigned.assignment, builtPlan.plan, responses);

  return {
    ok: true,
    selection,
    neutralPlan: builtPlan.plan,
    assignment: assigned.assignment,
    handoff,
    legacyMethodDigest: sha256PrefixedBytes(encodeBuildMethod(input.plan.method)),
    neutralMethodDigest: selection.methodDigest,
  };
}
