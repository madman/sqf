import {
  BUNDLED_STDLIB_SOURCE_ID,
  getBundledStdlibIndexPath,
} from "./sources.js";

/**
 * Distribution-level approval for builtin discovery-marker replacements in the
 * bundled standard-library index shipped with this build.
 *
 * Bound strictly to BUNDLED_STDLIB_SOURCE_ID and the exact canonical index
 * bytes digest below. Never derived at runtime from the index file, detached
 * checksum, build script, or import script. Any change to the bundled index
 * requires explicit human review and an explicit update of this constant.
 *
 * Does NOT grant trust (R07), activation, execution rights, or outcomes.
 */
export const BUNDLED_STDLIB_APPROVED_REPLACEMENT_INDEX_DIGEST =
  "sha256:b52f10a24077df4e13d26e55512e10e92b9289b9f6ca133beb713f04ccf2fa06" as const;

export interface BundledSourceConfig {
  readonly sourceId: typeof BUNDLED_STDLIB_SOURCE_ID;
  readonly indexPath: string;
  readonly requireDetachedSha256: true;
  readonly approvedReplacementIndexDigest: string | null;
}

/**
 * Resolve the initial bundled source configuration supplied by packaging.
 * Callers can override the path or approval for isolated testing; passing
 * `approvedReplacementIndexDigest: null` removes the replacement approval.
 */
export function getBundledStdlibSourceConfig(overrides?: {
  readonly indexPath?: string;
  readonly approvedReplacementIndexDigest?: string | null;
}): BundledSourceConfig {
  return {
    sourceId: BUNDLED_STDLIB_SOURCE_ID,
    indexPath: overrides?.indexPath ?? getBundledStdlibIndexPath(),
    requireDetachedSha256: true,
    approvedReplacementIndexDigest:
      overrides?.approvedReplacementIndexDigest !== undefined
        ? overrides.approvedReplacementIndexDigest
        : BUNDLED_STDLIB_APPROVED_REPLACEMENT_INDEX_DIGEST,
  };
}
