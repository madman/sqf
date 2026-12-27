import type { B138HistoricalResult } from "./types.js";

export interface B107HistoricalInput {
  readonly headersText: string;
  readonly knownRunId: string | null;
  readonly sourceSha256: string;
}

/**
 * Isolated validator for historical B10.7 evidence (HTTP 204 dispatch).
 * Never derives `response_id` from a 204 response, never creates C0, C1, or new measurements.
 */
export function evaluateB107Historical(input: B107HistoricalInput): B138HistoricalResult {
  const statusMatch = /^HTTP\/[0-9.]+\s+([0-9]{3})\b/m.exec(input.headersText);
  const apiMatch = /^X-Github-Api-Version-Selected:\s*(.+)$/im.exec(input.headersText);

  const httpStatus = statusMatch !== null && statusMatch[1] !== undefined ? Number(statusMatch[1]) : 0;
  const api = apiMatch !== null && apiMatch[1] !== undefined ? apiMatch[1].trim() : "unknown";

  if (httpStatus === 204) {
    return {
      origin: "historical",
      stage: "historical_only",
      api,
      http_status: 204,
      response_id: null,
      known_run_id: input.knownRunId,
      source_sha256: input.sourceSha256,
      time_binding: "unverified",
      native_c1: null,
      gaps: [
        "no_native_c0",
        "no_direct_response_id",
        "no_http_page_chain",
        "no_attempt_scoped_job_list",
        "publisher_unconfirmed",
        "no_independent_time",
      ],
    };
  }

  return {
    origin: "historical",
    stage: "historical_only",
    api,
    http_status: httpStatus,
    response_id: null,
    known_run_id: input.knownRunId,
    source_sha256: input.sourceSha256,
    time_binding: "unverified",
    native_c1: null,
    gaps: ["unexpected_historical_status"],
  };
}
