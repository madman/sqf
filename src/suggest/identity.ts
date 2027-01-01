import type { ProductIdentity } from "../local-subject/types.js";

/**
 * Neutral product identity states separating:
 * - discovery hint (descriptive only, never grants authority),
 * - caller-declared product ID (explicit claim, never grants authority),
 * - factory-verified product ID (taken exclusively from a verified bootstrap result).
 */
export type SubjectIdentityState =
  | {
      readonly kind: "hint";
      readonly id: string;
      readonly source: Exclude<ProductIdentity["source"], "caller">;
    }
  | {
      readonly kind: "declared";
      readonly id: string;
      readonly source: "caller";
    };

export type ProductIdentityResolution =
  | {
      readonly kind: "unconfirmed";
      readonly local: SubjectIdentityState;
      readonly verifiedProduct: null;
      readonly reason: "no_factory_binding";
    }
  | {
      readonly kind: "verified";
      readonly local: SubjectIdentityState;
      readonly verifiedProduct: string;
      readonly reason: "bootstrap_verified";
    }
  | {
      readonly kind: "rejected";
      readonly local: SubjectIdentityState;
      readonly verifiedProduct: null;
      readonly reason: string;
      readonly detail?: string;
    };

export function classifySubjectIdentity(
  subjectProduct: ProductIdentity,
  explicitProductId?: string,
): SubjectIdentityState {
  if (explicitProductId !== undefined) {
    return {
      kind: "declared",
      id: explicitProductId,
      source: "caller",
    };
  }
  if (subjectProduct.source === "caller") {
    return {
      kind: "declared",
      id: subjectProduct.id,
      source: "caller",
    };
  }
  return {
    kind: "hint",
    id: subjectProduct.id,
    source: subjectProduct.source,
  };
}

export function verifyIdentityAgainstBootstrap(
  local: SubjectIdentityState,
  verifiedProduct: string,
  hasBoundWorktreeRoot = false,
): ProductIdentityResolution {
  if (typeof verifiedProduct !== "string" || verifiedProduct.length === 0) {
    return {
      kind: "rejected",
      local,
      verifiedProduct: null,
      reason: "invalid-verified-product",
    };
  }
  if (local.id !== verifiedProduct) {
    return {
      kind: "rejected",
      local,
      verifiedProduct: null,
      reason: "product-mismatch",
      detail: `${local.id} !== ${verifiedProduct}`,
    };
  }
  if (local.kind === "hint" && !hasBoundWorktreeRoot) {
    return {
      kind: "rejected",
      local,
      verifiedProduct: null,
      reason: "unbound-hint-identity",
      detail: `hint source '${local.source}' cannot bind product '${verifiedProduct}' without verified worktreeRoot binding`,
    };
  }
  return {
    kind: "verified",
    local,
    verifiedProduct,
    reason: "bootstrap_verified",
  };
}
