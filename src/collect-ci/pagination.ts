import { statusPriority } from "../replay-ci/checks.js";
import type { ReplayCheck, ReplayStatus } from "../replay-ci/types.js";
import type { PaginationStreamRecord, ProjectionEntry, SanitizedCallRecord } from "./types.js";

/**
 * Shared verifier for pagination continuity & explicit completion across both
 * live collection and offline replay.
 * Never infers completion from total_count alone or from missing metadata.
 */
export function verifyPaginationStream(
  stream: "jobs" | "artifacts",
  record: PaginationStreamRecord | undefined,
  savedPageCount: number,
  calls: readonly SanitizedCallRecord[],
  projections: readonly ProjectionEntry[],
): { readonly ok: true } | { readonly ok: false; readonly reason: string } {
  if (record === undefined) {
    return { ok: false, reason: "pagination_metadata_missing" };
  }
  if (record.stream !== stream) {
    return { ok: false, reason: "pagination_stream_mismatch" };
  }
  if (record.pages.length === 0) {
    return { ok: false, reason: "pagination_empty" };
  }

  const prefix = `${stream}_page_`;
  const streamCalls = calls.filter((c) => c.phase.startsWith(prefix));
  if (streamCalls.length !== record.pages.length) {
    return { ok: false, reason: "pagination_call_count_mismatch" };
  }

  for (let i = 0; i < record.pages.length; i += 1) {
    const page = record.pages[i]!;
    const call = streamCalls[i]!;
    const expectedSeq = i + 1;
    if (page.seq !== expectedSeq) {
      return { ok: false, reason: "pagination_sequence_gap" };
    }
    if (call.status !== page.status) {
      return { ok: false, reason: "pagination_call_status_mismatch" };
    }
    if (page.status !== 200 || page.projection_id === null) {
      return { ok: false, reason: "pagination_page_failed" };
    }
    const id = prefix + expectedSeq;
    const file = `attempts/1/${stream}-page-${expectedSeq}.json`;
    const projection = projections.find((p) => p.id === id);
    if (page.projection_id !== id || call.phase !== id || call.method !== "GET" ||
        call.timed_out || call.response_file !== file || projection?.source !== file ||
        projection.sha256 !== call.response_sha256) {
      return { ok: false, reason: "pagination_projection_mismatch" };
    }
    const isLast = i === record.pages.length - 1;
    if (!isLast && !page.has_next) {
      return { ok: false, reason: "pagination_missing_next_link" };
    }
    if (isLast && page.has_next) {
      return { ok: false, reason: "pagination_unfollowed_next_link" };
    }
  }

  if (savedPageCount !== record.pages.length) {
    return { ok: false, reason: "pagination_saved_count_mismatch" };
  }
  if (!record.complete) {
    return { ok: false, reason: "pagination_incomplete" };
  }
  return { ok: true };
}

/**
 * Pick the highest-priority ReplayCheck (invalid > mismatch > incomplete > consistent).
 */
export function pickWorstCheck(candidates: readonly ReplayCheck[]): ReplayCheck {
  let worst = candidates[0]!;
  for (let i = 1; i < candidates.length; i += 1) {
    const c = candidates[i]!;
    if (c.status === "skipped") continue;
    if (
      worst.status === "skipped" ||
      statusPriority(c.status as ReplayStatus) > statusPriority(worst.status as ReplayStatus)
    ) {
      worst = c;
    }
  }
  return worst;
}
