import { sha256Hex } from "./decode.js";
import type { B13ReplayResult } from "./types.js";

export interface B13ReplayPrior {
  readonly key: readonly [string, string, string, string];
  readonly processing_id: string;
  readonly sha256: string;
}

export interface B13ReplayCandidate {
  readonly key: readonly [string, string, string, string];
  readonly processing_id: string;
  readonly bytes: Uint8Array;
}

/**
 * Pure boundary comparison for replay control (B13.2 §5).
 * Compares opaque bytes against a prior record by key, byte SHA-256, and processing_id.
 * Always reports 0 new measurements; does not implement a delivery registry.
 */
export function classifyB13Replay(
  prior: B13ReplayPrior,
  candidate: B13ReplayCandidate,
): B13ReplayResult {
  const sameKey =
    prior.key.length === candidate.key.length &&
    prior.key.every((part, idx) => part === candidate.key[idx]);
  if (!sameKey) {
    throw new Error("Replay comparison requires the same attempt key");
  }
  const candidateSha = sha256Hex(candidate.bytes);
  if (candidateSha !== prior.sha256) {
    return { outcome: "delivery_conflict", new_measurements: 0 };
  }
  if (candidate.processing_id !== prior.processing_id) {
    return { outcome: "reprocessed", new_measurements: 0 };
  }
  return { outcome: "duplicate", new_measurements: 0 };
}
