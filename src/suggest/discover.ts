import { sha256Hex } from "../replay-ci/checks.js";
import type { LocalSubject } from "../local-subject/types.js";
import { describeSuggestion, type ValidatedCatalogEntry } from "./catalog.js";
import type {
  CoverageState,
  ExecutionState,
  FactState,
  RecordedObservationInput,
  SuggestFact,
  SuggestGap,
  SuggestObservation,
  SuggestRecommendation,
} from "./types.js";

const DEFAULT_MAX_DISCOVERY_ENTRIES = 4096;
const MAX_OBSERVATIONS = 512;

const utf8Encoder = new TextEncoder();

export function compareCodeUnits(a: string, b: string): number {
  if (a < b) return -1;
  if (a > b) return 1;
  return 0;
}

/**
 * Deterministic UTF-8 canonical JSON serialization for portable suggest artifacts
 * (supports Unicode/space file paths while preserving deterministic key ordering).
 */
export function canonicalUtf8Json(value: unknown): string {
  if (value === null) return "null";
  if (typeof value === "boolean") return value ? "true" : "false";
  if (typeof value === "number") {
    if (!Number.isSafeInteger(value) || value < 0) {
      throw new Error("Only non-negative safe integers are allowed");
    }
    return String(value);
  }
  if (typeof value === "string") return JSON.stringify(value);
  if (Array.isArray(value)) {
    return `[${value.map((item) => canonicalUtf8Json(item)).join(",")}]`;
  }
  if (typeof value === "object") {
    const rec = value as Record<string, unknown>;
    const keys = Object.keys(rec).sort(compareCodeUnits);
    const parts: string[] = [];
    for (const k of keys) {
      const v = rec[k];
      if (v === undefined) continue;
      parts.push(`${JSON.stringify(k)}:${canonicalUtf8Json(v)}`);
    }
    return `{${parts.join(",")}}`;
  }
  throw new Error(`Unsupported value type: ${typeof value}`);
}

export function sha256Utf8Canonical(value: unknown): string {
  return `sha256:${sha256Hex(utf8Encoder.encode(canonicalUtf8Json(value)))}`;
}

function posixBasename(relPath: string): string {
  const idx = relPath.lastIndexOf("/");
  return idx === -1 ? relPath : relPath.slice(idx + 1);
}

function posixDirname(relPath: string): string {
  const idx = relPath.lastIndexOf("/");
  return idx === -1 ? "." : relPath.slice(0, idx);
}

export function isSqfPath(relPath: string): boolean {
  return relPath === ".sqf" || relPath.startsWith(".sqf/");
}

export function isSensitiveExcluded(relPath: string): boolean {
  const parts = relPath.split("/");
  if (parts.includes(".git")) return true;
  const name = parts[parts.length - 1] ?? "";
  if (name.startsWith(".env") || name.endsWith(".pem")) return true;
  return false;
}

export function makeObservationId(obs: Omit<SuggestObservation, "id">): string {
  return sha256Utf8Canonical({
    origin: obs.origin,
    component: obs.component,
    type: obs.type,
    revision: obs.revision,
    source: obs.source,
    locator: obs.locator,
    value: obs.value,
    provider: obs.provider,
  });
}

export interface DiscoveryOutput {
  readonly observations: readonly SuggestObservation[];
  readonly facts: readonly SuggestFact[];
  readonly suggestions: readonly SuggestRecommendation[];
  readonly gaps: readonly SuggestGap[];
  readonly execution: ExecutionState;
  readonly coverage: CoverageState;
  readonly expectedDigest: string | null;
  readonly inputsDigest: string;
}

export function discoverFromSubject(params: {
  readonly subject: LocalSubject;
  readonly catalogEntries: readonly ValidatedCatalogEntry[];
  readonly catalogDigest: string;
  readonly maxEntries?: number;
  readonly expectedFiles?: readonly string[];
  readonly recordedObservations?: readonly RecordedObservationInput[];
  readonly extraInputMetadata?: Readonly<Record<string, string | boolean | null>>;
}): DiscoveryOutput {
  const maxEntries = params.maxEntries ?? DEFAULT_MAX_DISCOVERY_ENTRIES;
  const gaps: SuggestGap[] = [];
  let limited = false;

  // Record omissions from LocalSubject explicitly (skipping .sqf/).
  for (const om of params.subject.omissions) {
    if (isSqfPath(om.path)) continue;
    limited = true;
    gaps.push({ reason: om.reason, location: om.path });
  }

  // Filter eligible regular files from the single captured LocalSubject.
  // Never re-read file contents for filename matching and never branch on technology names.
  const eligibleFiles: Array<{ readonly path: string; readonly sha256: string }> = [];
  const eligiblePaths = new Set<string>();

  for (const entry of params.subject.entries) {
    if (isSqfPath(entry.path)) continue;
    if (entry.state === "deleted" || entry.kind === "missing") continue;
    if (entry.kind !== "file") continue;
    if (isSensitiveExcluded(entry.path)) {
      limited = true;
      gaps.push({ reason: "excluded", location: entry.path });
      continue;
    }
    if (eligibleFiles.length >= maxEntries) {
      limited = true;
      gaps.push({ reason: "budget", location: "root" });
      break;
    }
    if (entry.sha256 === null) {
      limited = true;
      gaps.push({ reason: "unreadable", location: entry.path });
      continue;
    }
    eligibleFiles.push({ path: entry.path, sha256: entry.sha256 });
    eligiblePaths.add(entry.path);
  }

  const obsById = new Map<string, SuggestObservation>();
  const catalogByTypeRev = new Map<string, ValidatedCatalogEntry>();

  const addObs = (raw: Omit<SuggestObservation, "id">): void => {
    const id = makeObservationId(raw);
    if (!obsById.has(id)) {
      obsById.set(id, { id, ...raw });
    }
  };

  // Generic declarative marker/1 evaluation: exact case-sensitive basename equality.
  for (const entry of params.catalogEntries) {
    const rule = entry.rule;
    catalogByTypeRev.set(`${rule.type}@${rule.revision}`, entry);
    if (rule.operator !== "regular-file-name") continue;
    for (const file of eligibleFiles) {
      if (posixBasename(file.path) === rule.filename) {
        addObs({
          origin: "declarative",
          component: posixDirname(file.path),
          type: rule.type,
          revision: rule.revision,
          source: file.sha256,
          locator: file.path,
          value: "present",
          provider: "core",
        });
      }
    }
  }

  // Optional recorded observations (strictly bound to the same Subject and head).
  const expectedHead = params.subject.headState === "unborn" ? "unborn" : (params.subject.headOid ?? "unborn");
  if (params.recordedObservations !== undefined) {
    for (const rec of params.recordedObservations) {
      if (!rec.trustedOrigin) {
        gaps.push({ reason: "unverifiedOrigin", location: rec.locator });
        continue;
      }
      if (
        rec.subjectManifestDigest !== params.subject.manifestDigest ||
        rec.head !== expectedHead
      ) {
        gaps.push({ reason: "contextMismatch", location: rec.locator });
        continue;
      }
      addObs({
        origin: "recorded",
        component: rec.component,
        type: rec.type,
        revision: rec.revision,
        source: rec.source,
        locator: rec.locator,
        value: rec.value,
        provider: rec.provider,
      });
    }
  }

  const allObservations = [...obsById.values()].sort((a, b) => compareCodeUnits(a.id, b.id));
  if (allObservations.length > MAX_OBSERVATIONS) {
    limited = true;
    gaps.push({ reason: "observation-budget", location: "root" });
  }
  const observations = allObservations.slice(0, MAX_OBSERVATIONS);

  // Compose facts grouped by (component, type, revision).
  const groups = new Map<string, { component: string; type: string; revision: string; refs: SuggestObservation[] }>();
  for (const obs of observations) {
    const typeKey = `${obs.type}@${obs.revision}`;
    if (!catalogByTypeRev.has(typeKey)) {
      gaps.push({ reason: "unknownType", location: obs.locator });
      continue;
    }
    const gKey = `${obs.component}\0${obs.type}\0${obs.revision}`;
    let group = groups.get(gKey);
    if (!group) {
      group = { component: obs.component, type: obs.type, revision: obs.revision, refs: [] };
      groups.set(gKey, group);
    }
    group.refs.push(obs);
  }

  const facts: SuggestFact[] = [];
  const sortedGroupKeys = [...groups.keys()].sort(compareCodeUnits);
  for (const gKey of sortedGroupKeys) {
    const g = groups.get(gKey)!;
    const values = new Set(g.refs.map((r) => r.value));
    const state: FactState =
      values.has("present") && values.has("absent")
        ? "conflict"
        : values.has("Unknown")
          ? "Unknown"
          : values.has("present")
            ? "present"
            : "absent";
    if (state === "conflict" || state === "Unknown") {
      gaps.push({ reason: state, location: g.component });
    }
    const basis = [...new Set(g.refs.map((r) => r.id))].sort(compareCodeUnits);
    facts.push({
      component: g.component,
      type: g.type,
      revision: g.revision,
      state,
      basis,
    });
  }

  if (facts.length === 0) {
    gaps.push({ reason: "noKnownMarker", location: "." });
  }

  // Optional independent expected file list check for coverage = "matched-list".
  let expectedDigest: string | null = null;
  if (params.expectedFiles !== undefined) {
    const expectedSet = new Set(params.expectedFiles);
    const expectedSorted = [...expectedSet].sort(compareCodeUnits);
    expectedDigest = sha256Utf8Canonical(expectedSorted);
    for (const exp of expectedSorted) {
      if (!eligiblePaths.has(exp)) {
        gaps.push({ reason: "missingExpected", location: exp });
      }
    }
    for (const actual of [...eligiblePaths].sort(compareCodeUnits)) {
      if (!expectedSet.has(actual)) {
        gaps.push({ reason: "unexpected", location: actual });
      }
    }
  }

  // Build descriptive recommendations for declarative present observations.
  const suggestions: SuggestRecommendation[] = [];
  const seenSuggestions = new Set<string>();
  for (const obs of observations) {
    if (obs.origin !== "declarative" || obs.value !== "present") continue;
    const catEntry = catalogByTypeRev.get(`${obs.type}@${obs.revision}`);
    if (!catEntry) continue;
    const sKey = `${obs.component}\0${obs.type}\0${obs.revision}\0${obs.locator}`;
    if (seenSuggestions.has(sKey)) continue;
    seenSuggestions.add(sKey);
    suggestions.push(
      describeSuggestion({
        component: obs.component,
        type: obs.type,
        revision: obs.revision,
        filename: catEntry.rule.filename,
        label: catEntry.rule.label,
        locator: obs.locator,
        source: obs.source,
        origin: catEntry.origin,
        ...(catEntry.externalPackage !== undefined ? { externalPackage: catEntry.externalPackage } : {}),
      }),
    );
  }
  suggestions.sort((a, b) =>
    compareCodeUnits(a.locator, b.locator) ||
    compareCodeUnits(a.type, b.type) ||
    compareCodeUnits(a.revision, b.revision),
  );

  // Deduplicate and deterministically sort gaps.
  const gapSet = new Map<string, SuggestGap>();
  for (const g of gaps) {
    const key = `${g.reason}\0${g.location}`;
    if (!gapSet.has(key)) gapSet.set(key, g);
  }
  const sortedGaps = [...gapSet.values()].sort(
    (a, b) => compareCodeUnits(a.reason, b.reason) || compareCodeUnits(a.location, b.location),
  );

  const execution: ExecutionState = limited ? "limited" : "finished";
  const coverage: CoverageState =
    sortedGaps.length > 0
      ? "partial"
      : expectedDigest !== null
        ? "matched-list"
        : "unverified";

  const inputsDigest = sha256Utf8Canonical({
    configPresent: params.subject.configPresent,
    catalogDigest: params.catalogDigest,
    extra: params.extraInputMetadata ?? {},
  });

  return {
    observations,
    facts,
    suggestions,
    gaps: sortedGaps,
    execution,
    coverage,
    expectedDigest,
    inputsDigest,
  };
}
