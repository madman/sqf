/**
 * Pure exact selection of Method Revision, Provider Implementation,
 * independently authorized Provider Binding, and pre-launch Tool constraints.
 *
 * Never picks the first or newest candidate by arrival order.
 * Never treats provider self-declared capabilities as authorization.
 */

import { canonicalDigest } from "./canonical.js";
import type {
  DeclaredTool,
  FactContract,
  MethodRevision,
  MethodSelectionRequest,
  MethodSelectionResult,
  ProviderBinding,
  ProviderImplementation,
  RuleDefinition,
  SelectionRefusalReason,
  ToolConstraint,
} from "./types.js";

export function canonicalMethodRef(method: Pick<MethodRevision, "libraryPath" | "localId" | "revision">): string {
  return `${method.libraryPath}/${method.localId}@${method.revision}`;
}

export function computeRuleDefinitionDigest(rule: RuleDefinition): string {
  return canonicalDigest({
    ruleId: rule.ruleId,
    revision: rule.revision,
    semantics: rule.semantics,
    criterion: rule.criterion,
    factContract: {
      inputType: rule.factContract.inputType,
      inputVersion: rule.factContract.inputVersion,
      factType: rule.factContract.factType,
      factVersion: rule.factContract.factVersion,
      unit: rule.factContract.unit,
    },
  });
}

export function computeMethodRevisionDigest(method: MethodRevision): string {
  return canonicalDigest({
    libraryPath: method.libraryPath,
    localId: method.localId,
    revision: method.revision,
    contract: {
      inputType: method.contract.inputType,
      inputVersion: method.contract.inputVersion,
      factType: method.contract.factType,
      factVersion: method.contract.factVersion,
      unit: method.contract.unit,
    },
    supportedConditions: [...method.supportedConditions],
    limitations: [...method.limitations],
    platforms: [...method.platforms],
    requiredCapabilities: [...method.requiredCapabilities],
  });
}

export function computeToolConstraintDigest(tool: ToolConstraint): string {
  return canonicalDigest(tool);
}

function refuse(reason: SelectionRefusalReason, detail: string): MethodSelectionResult {
  return { ok: false, reason, detail, startCount: 0 };
}

function checkFactContract(
  actual: FactContract,
  required: FactContract,
): { readonly ok: true } | { readonly ok: false; readonly reason: SelectionRefusalReason; readonly detail: string } {
  if (actual.inputType !== required.inputType) {
    return {
      ok: false,
      reason: "incompatible_input_type",
      detail: `inputType ${actual.inputType} !== required ${required.inputType}`,
    };
  }
  if (actual.inputVersion !== required.inputVersion) {
    return {
      ok: false,
      reason: "incompatible_input_version",
      detail: `inputVersion ${actual.inputVersion} !== required ${required.inputVersion}`,
    };
  }
  if (actual.factType !== required.factType) {
    return {
      ok: false,
      reason: "incompatible_fact_type",
      detail: `factType ${actual.factType} !== required ${required.factType}`,
    };
  }
  if (actual.factVersion !== required.factVersion) {
    return {
      ok: false,
      reason: "incompatible_fact_version",
      detail: `factVersion ${actual.factVersion} !== required ${required.factVersion}`,
    };
  }
  if (actual.unit !== required.unit) {
    return {
      ok: false,
      reason: "incompatible_unit",
      detail: `unit ${actual.unit} !== required ${required.unit}`,
    };
  }
  return { ok: true };
}

function checkDeclaredTool(
  constraint: ToolConstraint,
  declared: DeclaredTool | undefined,
): { readonly ok: true } | { readonly ok: false; readonly reason: SelectionRefusalReason; readonly detail: string } {
  if (constraint.kind === "none") {
    if (declared !== undefined && declared.kind === "tool") {
      return {
        ok: false,
        reason: "tool_unexpected",
        detail: `method forbids external tool, but provider declares tool ${declared.name}@${declared.version}`,
      };
    }
    return { ok: true };
  }

  if (!declared || declared.kind !== "tool" || declared.name !== constraint.name) {
    return {
      ok: false,
      reason: "tool_unavailable",
      detail: `required tool ${constraint.name}@${constraint.version} is not declared by provider`,
    };
  }
  if (declared.version !== constraint.version) {
    return {
      ok: false,
      reason: "tool_version_mismatch",
      detail: `declared tool version ${declared.version} !== required ${constraint.version}`,
    };
  }
  if (constraint.digest !== undefined && declared.digest !== constraint.digest) {
    return {
      ok: false,
      reason: "tool_digest_mismatch",
      detail: `declared tool digest ${String(declared.digest)} !== pinned ${constraint.digest}`,
    };
  }
  return { ok: true };
}

function hasAll(haystack: readonly string[], needles: readonly string[]): string | null {
  const set = new Set(haystack);
  for (const item of needles) {
    if (!set.has(item)) return item;
  }
  return null;
}

function matchesContract(a: FactContract, b: FactContract): boolean {
  return (
    a.inputType === b.inputType &&
    a.inputVersion === b.inputVersion &&
    a.factType === b.factType &&
    a.factVersion === b.factVersion &&
    a.unit === b.unit
  );
}

export function selectMethodAndProvider(
  request: MethodSelectionRequest,
  methodCatalog: readonly MethodRevision[],
  providerBindings: readonly ProviderBinding[],
  providerImplementations: readonly ProviderImplementation[],
): MethodSelectionResult {
  // 1. Exact method selection (order-independent; ambiguity is refused).
  const methodMatches = methodCatalog.filter((m) => {
    if (m.localId !== request.localId || m.revision !== request.revision) return false;
    if (request.libraryPath !== undefined && m.libraryPath !== request.libraryPath) return false;
    return true;
  });

  if (methodMatches.length === 0) {
    return refuse(
      "missing_method",
      `no method found for ${request.libraryPath ?? "*"}/${request.localId}@${request.revision}`,
    );
  }
  if (methodMatches.length > 1) {
    const refs = methodMatches.map((m) => canonicalMethodRef(m)).sort();
    return refuse(
      "ambiguous_method",
      `multiple methods match ${request.libraryPath ?? "*"}/${request.localId}@${request.revision}: ${refs.join(", ")}`,
    );
  }

  const method = methodMatches[0]!;
  const methodRef = canonicalMethodRef(method);

  // 2. Fact contract & platform compatibility.
  const contractCheck = checkFactContract(method.contract, request.requiredContract);
  if (!contractCheck.ok) {
    return refuse(contractCheck.reason, contractCheck.detail);
  }
  if (!method.platforms.includes(request.platform)) {
    return refuse(
      "platform_unsupported",
      `method ${methodRef} does not support platform ${request.platform}`,
    );
  }

  // 3. Locate independently authorized provider binding (exact, no order fallback).
  const bindingMatches = providerBindings.filter((b) => {
    if (b.methodCanonicalRef !== methodRef) return false;
    if (request.providerId !== undefined && b.provider.providerId !== request.providerId) return false;
    return true;
  });

  if (bindingMatches.length === 0) {
    return refuse(
      "missing_provider_binding",
      `no authorized provider binding for ${methodRef}${request.providerId !== undefined ? ` and provider ${request.providerId}` : ""}`,
    );
  }
  if (bindingMatches.length > 1) {
    const ids = bindingMatches.map((b) => `${b.provider.providerId}@${b.provider.revision}`).sort();
    return refuse(
      "ambiguous_provider_binding",
      `multiple authorized provider bindings for ${methodRef}: ${ids.join(", ")}`,
    );
  }

  const binding = bindingMatches[0]!;

  // 4. Verify authorization context against binding.
  if (request.authorization.revoked === true || binding.revoked) {
    return refuse("authorization_revoked", `binding ${binding.bindingRef} or authorization is revoked`);
  }
  if (binding.lockDigest !== request.authorization.lockDigest) {
    return refuse(
      "lock_mismatch",
      `binding lockDigest ${binding.lockDigest} !== request lockDigest ${request.authorization.lockDigest}`,
    );
  }
  if (binding.policyDigest !== request.authorization.policyDigest) {
    return refuse(
      "policy_mismatch",
      `binding policyDigest ${binding.policyDigest} !== request policyDigest ${request.authorization.policyDigest}`,
    );
  }
  if (binding.authorizationRef !== request.authorization.authorizationRef) {
    return refuse(
      "authorization_mismatch",
      `binding authorizationRef ${binding.authorizationRef} !== request authorizationRef ${request.authorization.authorizationRef}`,
    );
  }

  // 5. Locate matching actual provider implementation.
  const implMatches = providerImplementations.filter(
    (p) =>
      p.identity.providerId === binding.provider.providerId &&
      p.identity.revision === binding.provider.revision,
  );
  if (implMatches.length !== 1) {
    return refuse(
      "missing_provider_implementation",
      `expected 1 implementation for ${binding.provider.providerId}@${binding.provider.revision}, found ${implMatches.length}`,
    );
  }
  const provider = implMatches[0]!;

  if (provider.artifactDigest !== binding.expectedArtifactDigest) {
    return refuse(
      "provider_artifact_mismatch",
      `provider artifact ${provider.artifactDigest} !== bound ${binding.expectedArtifactDigest}`,
    );
  }
  if (!provider.declaredMethods.includes(methodRef)) {
    return refuse(
      "provider_method_undeclared",
      `provider ${provider.identity.providerId}@${provider.identity.revision} does not declare ${methodRef}`,
    );
  }
  if (!provider.declaredContracts.some((c) => matchesContract(c, request.requiredContract))) {
    return refuse(
      "incompatible_fact_type",
      `provider ${provider.identity.providerId} does not declare matching fact contract`,
    );
  }
  if (!provider.declaredPlatforms.includes(request.platform) || !binding.allowedPlatforms.includes(request.platform)) {
    return refuse(
      "platform_unsupported",
      `platform ${request.platform} not supported/allowed by provider ${provider.identity.providerId}`,
    );
  }

  // 6. Capabilities: must be BOTH declared by provider AND allowed by independent binding.
  const neededCaps = Array.from(new Set([...method.requiredCapabilities, ...request.requiredCapabilities]));
  const missingDeclaredCap = hasAll(provider.declaredCapabilities, neededCaps);
  if (missingDeclaredCap !== null) {
    return refuse(
      "capability_not_declared",
      `provider does not declare required capability "${missingDeclaredCap}"`,
    );
  }
  const unauthorizedCap = hasAll(binding.allowedCapabilities, neededCaps);
  if (unauthorizedCap !== null) {
    return refuse(
      "capability_not_authorized",
      `independent binding does not authorize capability "${unauthorizedCap}" (self-declaration is insufficient)`,
    );
  }

  // 7. Rights: provider declared rights must be subset of binding allowedRights,
  //    and requested rights must be allowed by binding.
  const unauthorizedReqRight = hasAll(binding.allowedRights, request.requiredRights);
  if (unauthorizedReqRight !== null) {
    return refuse(
      "rights_not_authorized",
      `binding does not authorize required right "${unauthorizedReqRight}"`,
    );
  }
  const excessiveRight = hasAll(binding.allowedRights, provider.declaredRights);
  if (excessiveRight !== null) {
    return refuse(
      "rights_excessive",
      `provider declares right "${excessiveRight}" outside binding allowedRights`,
    );
  }

  // 8. Pre-launch tool constraint check.
  const toolCheck = checkDeclaredTool(request.toolConstraint, provider.declaredTool);
  if (!toolCheck.ok) {
    return refuse(toolCheck.reason, toolCheck.detail);
  }

  return {
    ok: true,
    method,
    methodCanonicalRef: methodRef,
    methodDigest: computeMethodRevisionDigest(method),
    provider,
    binding,
    toolConstraint: request.toolConstraint,
    toolConstraintDigest: computeToolConstraintDigest(request.toolConstraint),
  };
}
