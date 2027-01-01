/**
 * Pure, zero-I/O shared plan-binding checks for build.success.
 *
 * Used by both direct execution (`src/build-success/evaluate.ts`) and local
 * historical import (`src/build-import/evaluate.ts`) for conditions proven to
 * have identical meaning, codecs, and field ordering.
 *
 * Boundary rules:
 * - Lives in the build.success adapter layer (no ruleId or Go parameters in generic core).
 * - Never equates planned request context with observed claim context; each caller
 *   explicitly passes its own context record.
 * - Excludes route-specific checks such as `providerBinding`, `authorizationRef`,
 *   `lockDigest` placement, and fallback obligation maps without bootstrap.
 */

import type { BootstrapSuccess } from "../ext/bootstrap.js";
import type { BuildSuccessPolicyObligation } from "../ext/types.js";
import { encodeBuildRule } from "./codec.js";
import { sha256PrefixedBytes } from "./json.js";
import type { BuildContext, TrustedBuildPlan } from "./types.js";

/**
 * Verify that `plan.requirement.definitionDigest` matches the SHA-256 digest
 * of the canonically encoded `plan.rule` bytes.
 */
export function hasMatchingRuleDefinitionDigest(plan: TrustedBuildPlan): boolean {
  const ruleDigest = sha256PrefixedBytes(encodeBuildRule(plan.rule));
  return plan.requirement.definitionDigest === ruleDigest;
}

/**
 * Index activated `build.success` obligations from a verified `policy-bundle/2`
 * bundle by obligation ID (preserving existing last-wins Map semantics).
 */
export function indexActivatedBuildObligations(
  policyBundle: Extract<BootstrapSuccess["policyBundle"], { schema: "policy-bundle/2" }>,
): Map<string, BuildSuccessPolicyObligation> {
  const byId = new Map<string, BuildSuccessPolicyObligation>();
  for (const ob of policyBundle.obligations) {
    if (ob.rule === "build.success") {
      byId.set(ob.id, ob);
    }
  }
  return byId;
}

export interface ActivatedBuildObligationCheckInput {
  readonly obligation: BuildSuccessPolicyObligation;
  readonly target: string;
  readonly plan: TrustedBuildPlan;
  /** Route-supplied context: `req.context` for direct execution, `claim.actualContext` for import. */
  readonly context: BuildContext;
}

/**
 * Check the shared core fields linking a target, plan rule/method, and context
 * to an activated `policy-bundle/2` `build.success` obligation.
 *
 * Intentionally excludes `providerBinding` (direct-only; import has no
 * equivalent authoritative provider binding). Array order for `tags` and `flags`
 * is preserved verbatim without sorting or normalization.
 */
export function matchesActivatedBuildObligation(
  input: ActivatedBuildObligationCheckInput,
): boolean {
  const { obligation: ob, target, plan, context } = input;
  return (
    ob.target === target &&
    ob.rule === plan.rule.ruleId &&
    ob.ruleRevision === plan.rule.revision &&
    ob.method === plan.method.methodId &&
    ob.methodRevision === plan.method.revision &&
    ob.platform === context.platform &&
    ob.cgo === context.cgo &&
    JSON.stringify(ob.tags) === JSON.stringify(context.tags) &&
    JSON.stringify(ob.flags) === JSON.stringify(context.flags) &&
    ob.toolchain === context.toolchain &&
    ob.moduleDigest === context.moduleDigest &&
    ob.network === context.network &&
    ob.cache === context.cache &&
    ob.boundary === context.boundary &&
    ob.path === context.path &&
    ob.output === context.output &&
    ob.requires === context.requires &&
    ob.limitSeconds === context.limitSeconds
  );
}
