import type { DecodedRecord } from "./decode.js";
import type { B138ArtifactItem, B138ArtifactsPage, B138JobItem, B138JobsPage, B138RunItem, B138RunsPage } from "./types.js";

export interface LocatedItem<T> {
  readonly item: T;
  readonly file: string;
  readonly sha256: string;
  readonly index: number;
  readonly page: bigint;
}

export interface ParsedNextLink {
  readonly pathWithQuery: string;
  readonly page: bigint;
}

export interface ParsedUrlQuery {
  readonly pathname: string;
  readonly params: ReadonlyMap<string, string>;
}

/**
 * Strictly parses a relative path+query, rejecting duplicate query keys.
 */
export function parseStrictPathQuery(pathWithQuery: string): ParsedUrlQuery | null {
  if (!pathWithQuery.startsWith("/") || pathWithQuery.startsWith("//")) {
    return null;
  }
  let u: URL;
  try {
    u = new URL(`https://local${pathWithQuery}`);
  } catch {
    return null;
  }
  const params = new Map<string, string>();
  for (const [k, v] of u.searchParams.entries()) {
    if (params.has(k)) {
      return null;
    }
    params.set(k, v);
  }
  return { pathname: u.pathname, params };
}

/**
 * Strictly parses a Link header for a single `rel="next"` URL matching `expectedHost`.
 * Rejects malformed headers, multiple rel="next" entries, duplicate query params, or foreign hosts.
 */
export function parseNextLink(linkHeader: string, expectedHost: string): ParsedNextLink | null {
  const parts = linkHeader.split(",");
  let found: ParsedNextLink | null = null;
  for (const rawPart of parts) {
    const part = rawPart.trim();
    const m = /^<([^>\s]+)>;\s*rel="([^"]+)"$/.exec(part);
    if (m === null) {
      return null;
    }
    const urlStr = m[1];
    const rel = m[2];
    if (urlStr === undefined || rel === undefined) {
      return null;
    }
    if (rel !== "next") {
      continue;
    }
    if (found !== null) {
      return null;
    }
    let parsed: URL;
    try {
      parsed = new URL(urlStr);
    } catch {
      return null;
    }
    if (parsed.protocol !== "https:" || parsed.host !== expectedHost) {
      return null;
    }
    const pathWithQuery = parsed.pathname + parsed.search;
    const strict = parseStrictPathQuery(pathWithQuery);
    if (strict === null) {
      return null;
    }
    const pageStr = strict.params.get("page");
    if (pageStr === undefined || !/^[1-9][0-9]*$/.test(pageStr)) {
      return null;
    }
    found = {
      pathWithQuery,
      page: BigInt(pageStr),
    };
  }
  return found;
}

export interface ValidatedList<T> {
  readonly ok: true;
  readonly totalCount: bigint;
  readonly items: readonly LocatedItem<T>[];
  readonly normalizedFilters: ReadonlyMap<string, string>;
}

export type ListValidationResult<T> =
  | ValidatedList<T>
  | { readonly ok: false; readonly reason: "partition_required" | "pagination_incomplete"; readonly message: string };

interface PageAccessor<P, T> {
  readonly getTotal: (p: P) => bigint;
  readonly getItems: (p: P) => readonly T[];
  readonly getId: (item: T) => string;
  readonly enforceCap1000?: boolean;
}

function sameBasePathAndFilters(a: string, b: string): boolean {
  const pa = parseStrictPathQuery(a);
  const pb = parseStrictPathQuery(b);
  if (pa === null || pb === null || pa.pathname !== pb.pathname) {
    return false;
  }
  const keysA = [...pa.params.keys()].filter((k) => k !== "page").sort();
  const keysB = [...pb.params.keys()].filter((k) => k !== "page").sort();
  if (keysA.length !== keysB.length) {
    return false;
  }
  for (let i = 0; i < keysA.length; i += 1) {
    const k = keysA[i]!;
    if (k !== keysB[i]) return false;
    if (pa.params.get(k) !== pb.params.get(k)) return false;
  }
  return true;
}

export function validatePaginatedRound<P, T>(
  records: readonly DecodedRecord<P>[],
  expectedHost: string,
  accessor: PageAccessor<P, T>,
): ListValidationResult<T> {
  if (records.length === 0) {
    return { ok: false, reason: "pagination_incomplete", message: "Missing list pages" };
  }

  // Sort by page number for contiguous walk; detect duplicate page numbers and cycles.
  const byPage = new Map<bigint, DecodedRecord<P>>();
  for (const r of records) {
    if (byPage.has(r.record.page)) {
      return { ok: false, reason: "pagination_incomplete", message: `Duplicate page ${r.record.page}` };
    }
    byPage.set(r.record.page, r);
  }

  const pageCount = BigInt(byPage.size);
  let totalCount: bigint | null = null;
  let firstPath: string | null = null;
  const normalizedFilters = new Map<string, string>();
  const seenIds = new Set<string>();
  const visitedPages = new Set<bigint>();
  const items: LocatedItem<T>[] = [];

  for (let p = 1n; p <= pageCount; p += 1n) {
    const rec = byPage.get(p);
    if (rec === undefined || rec.data === null || rec.record.path === null) {
      return { ok: false, reason: "pagination_incomplete", message: `Missing page ${p}` };
    }
    if (visitedPages.has(p)) {
      return { ok: false, reason: "pagination_incomplete", message: `Link cycle detected at page ${p}` };
    }
    visitedPages.add(p);

    const parsedPath = parseStrictPathQuery(rec.record.path);
    if (parsedPath === null) {
      return { ok: false, reason: "pagination_incomplete", message: `Invalid or duplicate-param path on page ${p}` };
    }

    if (firstPath === null) {
      firstPath = rec.record.path;
      for (const [k, v] of parsedPath.params.entries()) {
        if (k !== "page") {
          normalizedFilters.set(k, v);
        }
      }
    } else if (!sameBasePathAndFilters(firstPath, rec.record.path)) {
      return { ok: false, reason: "pagination_incomplete", message: `Filter/path changed on page ${p}` };
    }

    // Check URL page param matches record.page if present
    const urlPage = parsedPath.params.get("page");
    if (urlPage !== undefined && urlPage !== p.toString(10)) {
      return { ok: false, reason: "pagination_incomplete", message: `URL page=${urlPage} != record.page=${p}` };
    }

    const tc = accessor.getTotal(rec.data);
    if (totalCount === null) {
      totalCount = tc;
    } else if (tc !== totalCount) {
      return { ok: false, reason: "pagination_incomplete", message: `Inconsistent total_count on page ${p}` };
    }

    if (accessor.enforceCap1000 && tc >= 1000n) {
      return {
        ok: false,
        reason: "partition_required",
        message: `Filtered list total_count=${tc} >= 1000 requires window partitioning`,
      };
    }

    const isLast = p === pageCount;
    if (rec.record.link !== null) {
      const next = parseNextLink(rec.record.link, expectedHost);
      if (next === null) {
        return { ok: false, reason: "pagination_incomplete", message: `Invalid Link header on page ${p}` };
      }
      if (isLast) {
        return { ok: false, reason: "pagination_incomplete", message: `Missing next page ${next.page} referenced by page ${p}` };
      }
      if (next.page !== p + 1n) {
        return { ok: false, reason: "pagination_incomplete", message: `Non-sequential/cyclic next link on page ${p}: target=${next.page}` };
      }
      if (!sameBasePathAndFilters(firstPath, next.pathWithQuery)) {
        return { ok: false, reason: "pagination_incomplete", message: `Next link filters differ on page ${p}` };
      }
    } else if (!isLast) {
      return { ok: false, reason: "pagination_incomplete", message: `Unexpected extra page after page ${p} with link=null` };
    }

    const pageItems = accessor.getItems(rec.data);
    for (let idx = 0; idx < pageItems.length; idx += 1) {
      const item = pageItems[idx]!;
      const id = accessor.getId(item);
      if (seenIds.has(id)) {
        return { ok: false, reason: "pagination_incomplete", message: `Duplicate item id=${id} in list` };
      }
      seenIds.add(id);
      items.push({
        item,
        file: `capture/${rec.record.file}`,
        sha256: rec.sha256,
        index: idx,
        page: p,
      });
    }
  }

  if (totalCount === null || BigInt(items.length) !== totalCount) {
    return {
      ok: false,
      reason: "pagination_incomplete",
      message: `Item count ${items.length} != total_count ${totalCount ?? "null"}`,
    };
  }

  return { ok: true, totalCount, items, normalizedFilters };
}

export function filtersEqual(a: ReadonlyMap<string, string>, b: ReadonlyMap<string, string>): boolean {
  if (a.size !== b.size) return false;
  for (const [k, v] of a.entries()) {
    if (b.get(k) !== v) return false;
  }
  return true;
}

export function validateRunsRound(
  records: readonly DecodedRecord<B138RunsPage>[],
  expectedHost: string,
): ListValidationResult<B138RunItem> {
  return validatePaginatedRound(records, expectedHost, {
    getTotal: (p) => p.total_count,
    getItems: (p) => p.workflow_runs,
    getId: (r) => r.id,
    enforceCap1000: true,
  });
}

export function validateJobsRound(
  records: readonly DecodedRecord<B138JobsPage>[],
  expectedHost: string,
): ListValidationResult<B138JobItem> {
  return validatePaginatedRound(records, expectedHost, {
    getTotal: (p) => p.total_count,
    getItems: (p) => p.jobs,
    getId: (j) => j.id,
  });
}

export function validateArtifactsRound(
  records: readonly DecodedRecord<B138ArtifactsPage>[],
  expectedHost: string,
): ListValidationResult<B138ArtifactItem> {
  return validatePaginatedRound(records, expectedHost, {
    getTotal: (p) => p.total_count,
    getItems: (p) => p.artifacts,
    getId: (a) => a.id,
  });
}

function canonicalKeyMap<T>(items: readonly LocatedItem<T>[], keyFn: (x: T) => string, valFn: (x: T) => string): Map<string, string> {
  const m = new Map<string, string>();
  for (const loc of items) {
    m.set(keyFn(loc.item), valFn(loc.item));
  }
  return m;
}

function mapsEqual(a: Map<string, string>, b: Map<string, string>): boolean {
  if (a.size !== b.size) return false;
  for (const [k, v] of a.entries()) {
    if (b.get(k) !== v) return false;
  }
  return true;
}

export function serializeRun(r: B138RunItem): string {
  return JSON.stringify([
    r.id,
    r.repository_id,
    r.repository_full_name,
    r.workflow_id,
    r.path,
    r.head_sha,
    r.actor_id,
    r.event,
    r.head_branch,
    r.display_title,
    r.created_at,
    r.run_attempt,
  ]);
}

export function serializeJob(j: B138JobItem): string {
  return JSON.stringify([j.id, j.run_id, j.run_attempt, j.name, j.started_at, j.completed_at, j.status, j.conclusion]);
}

export function serializeArtifact(a: B138ArtifactItem): string {
  return JSON.stringify([
    a.id,
    a.name,
    a.digest,
    a.size_in_bytes.toString(10),
    a.expired,
    a.workflow_run.id,
    a.workflow_run.repository_id,
    a.workflow_run.head_sha,
  ]);
}

export function runsRoundsMatch(
  r1: readonly LocatedItem<B138RunItem>[],
  r2: readonly LocatedItem<B138RunItem>[],
): boolean {
  return mapsEqual(
    canonicalKeyMap(r1, (x) => x.id, serializeRun),
    canonicalKeyMap(r2, (x) => x.id, serializeRun),
  );
}

export function jobsRoundsMatch(
  r1: readonly LocatedItem<B138JobItem>[],
  r2: readonly LocatedItem<B138JobItem>[],
): boolean {
  return mapsEqual(
    canonicalKeyMap(r1, (x) => x.id, serializeJob),
    canonicalKeyMap(r2, (x) => x.id, serializeJob),
  );
}

export function artifactsRoundsMatch(
  r1: readonly LocatedItem<B138ArtifactItem>[],
  r2: readonly LocatedItem<B138ArtifactItem>[],
): boolean {
  return mapsEqual(
    canonicalKeyMap(r1, (x) => x.id, serializeArtifact),
    canonicalKeyMap(r2, (x) => x.id, serializeArtifact),
  );
}
