import { join } from "node:path";
import { compareAscii } from "../ext/canonical.js";
import type { LocalSubject } from "../local-subject/types.js";
import { getBundledStdlibSourceConfig } from "./bundled-source.js";
import type { ExternalPackageCatalogInput } from "./catalog.js";
import { isSqfPath, isSensitiveExcluded } from "./discover.js";
import { loadVerifiedPackage } from "./pack-loader.js";
import {
  getDefaultUserSourcesConfigPath,
  loadSourceIndex,
  loadUserSourcesConfig,
  type IndexReplacementRule,
  type LoadedSourceIndex,
  type SourceConfigEntry,
  type SourceIndexPackage,
} from "./sources.js";
import type { CheckedSourceRecord, SelectedPackageRecord } from "./types.js";

const MAX_SELECTED_PACKAGES = 32;

function posixBasename(relPath: string): string {
  const idx = relPath.lastIndexOf("/");
  return idx === -1 ? relPath : relPath.slice(idx + 1);
}

function sameReplacements(
  a: readonly IndexReplacementRule[],
  b: readonly IndexReplacementRule[],
): boolean {
  if (a.length !== b.length) return false;
  const sortKey = (r: IndexReplacementRule) => `${r.capabilityRef}\0${r.builtinType}@${r.builtinRevision}`;
  const sa = [...a].sort((x, y) => compareAscii(sortKey(x), sortKey(y)));
  const sb = [...b].sort((x, y) => compareAscii(sortKey(x), sortKey(y)));
  for (let i = 0; i < sa.length; i += 1) {
    if (sortKey(sa[i]!) !== sortKey(sb[i]!)) return false;
  }
  return true;
}

export function collectEligibleBasenames(subject: LocalSubject): Set<string> {
  const names = new Set<string>();
  for (const entry of subject.entries) {
    if (isSqfPath(entry.path)) continue;
    if (entry.state === "deleted" || entry.kind === "missing") continue;
    if (entry.kind !== "file") continue;
    if (isSensitiveExcluded(entry.path)) continue;
    if (entry.sha256 === null) continue;
    names.add(posixBasename(entry.path));
  }
  return names;
}

export interface AutoSelectSuccess {
  readonly ok: true;
  readonly checkedSources: readonly CheckedSourceRecord[];
  readonly selectedPackages: readonly SelectedPackageRecord[];
  readonly catalogInputs: readonly ExternalPackageCatalogInput[];
}

export interface AutoSelectFailure {
  readonly ok: false;
  readonly reason: string;
  readonly detail: string;
}

export type AutoSelectResult = AutoSelectSuccess | AutoSelectFailure;

export interface AutoSelectOptions {
  readonly subject: LocalSubject;
  readonly bundledStdlibIndexPath?: string;
  readonly bundledStdlibEnabled?: boolean;
  readonly bundledStdlibApprovedReplacementIndexDigest?: string | null;
  readonly userSourcesConfigPath?: string | null;
  readonly env?: NodeJS.ProcessEnv;
}

interface ConfiguredSourceDescriptor {
  readonly sourceId: string;
  readonly indexPath: string;
  readonly kind: "bundled-stdlib" | "user-config";
  readonly enabled: boolean;
  readonly requireDetachedSha256: boolean;
  readonly approvedReplacementIndexDigest?: string | null;
}

/**
 * Deterministic automatic selection of declarative discovery-marker packages
 * across all enabled configured sources (initial packaged source and user sources).
 *
 * Guarantees:
 * - User config is read before accessing the initial bundled source path, so
 *   disabling `includeBundledStdlib` avoids touching its filesystem path entirely.
 * - Validates all enabled source indexes before choosing any candidate.
 * - Disabled sources are skipped completely (never opened) and confer no approval.
 * - No `kind`, `sourceId`, package path, publisher, or `autoSelect` flag grants
 *   builtin replacement rights; every source uses the exact same approval check.
 * - Irrelevant packages (no matching filename in LocalSubject) are never opened.
 * - Same (path, packageRevision, manifestDigest) across sources is deduplicated as mirrors,
 *   choosing the lexicographically smallest sourceId regardless of config order.
 * - Same (path, packageRevision) with differing manifestDigest is a hard conflict.
 * - Multiple autoSelect revisions of the same path without pinning is a hard conflict.
 * - Never records machine-specific absolute paths in provenance output.
 */
export function selectAndLoadPackagesForSubject(options: AutoSelectOptions): AutoSelectResult {
  const userConfigPath =
    options.userSourcesConfigPath !== undefined
      ? options.userSourcesConfigPath
      : getDefaultUserSourcesConfigPath(options.env);

  // 1. Load optional user sources config (outside the product repo) FIRST,
  //    so `includeBundledStdlib: false` skips any filesystem access to the bundled source.
  let userEntries: readonly SourceConfigEntry[] = [];
  let userIncludeBundled = true;
  if (userConfigPath !== null) {
    const cfgRes = loadUserSourcesConfig(userConfigPath);
    if (!cfgRes.ok) {
      return { ok: false, reason: cfgRes.reason, detail: cfgRes.detail };
    }
    userEntries = cfgRes.sources;
    userIncludeBundled = cfgRes.includeBundledStdlib;
  }

  // 2. Assemble one uniform list of source descriptors.
  //    `kind` is strictly diagnostic provenance and never confers replacement rights.
  const bundledConfig = getBundledStdlibSourceConfig({
    ...(options.bundledStdlibIndexPath !== undefined
      ? { indexPath: options.bundledStdlibIndexPath }
      : {}),
    ...(options.bundledStdlibApprovedReplacementIndexDigest !== undefined
      ? { approvedReplacementIndexDigest: options.bundledStdlibApprovedReplacementIndexDigest }
      : {}),
  });
  const bundledEnabled = options.bundledStdlibEnabled ?? userIncludeBundled;

  const configuredSources: ConfiguredSourceDescriptor[] = [
    {
      sourceId: bundledConfig.sourceId,
      indexPath: bundledConfig.indexPath,
      kind: "bundled-stdlib" as const,
      enabled: bundledEnabled,
      requireDetachedSha256: bundledConfig.requireDetachedSha256,
      approvedReplacementIndexDigest: bundledConfig.approvedReplacementIndexDigest,
    },
    ...userEntries.map((entry): ConfiguredSourceDescriptor => ({
      sourceId: entry.sourceId,
      indexPath: entry.indexPath,
      kind: "user-config",
      enabled: entry.enabled,
      requireDetachedSha256: false,
      ...(entry.approvedReplacementIndexDigest !== undefined
        ? { approvedReplacementIndexDigest: entry.approvedReplacementIndexDigest }
        : {}),
    })),
  ].sort((a, b) => compareAscii(a.sourceId, b.sourceId));

  const checkedSources: CheckedSourceRecord[] = [];
  const loadedIndexes: LoadedSourceIndex[] = [];
  const approvedIndexDigestsBySourceId = new Map<string, string>();

  for (const desc of configuredSources) {
    if (!desc.enabled) {
      checkedSources.push({
        sourceId: desc.sourceId,
        kind: desc.kind,
        enabled: false,
      });
      continue;
    }
    const idxRes = loadSourceIndex({
      sourceId: desc.sourceId,
      indexPath: desc.indexPath,
      kind: desc.kind,
      requireDetachedSha256: desc.requireDetachedSha256,
    });
    if (!idxRes.ok) {
      return { ok: false, reason: idxRes.reason, detail: idxRes.detail };
    }
    loadedIndexes.push(idxRes.index);
    checkedSources.push({
      sourceId: idxRes.index.sourceId,
      kind: idxRes.index.kind,
      enabled: true,
      indexDigest: idxRes.index.indexDigest,
    });
    if (
      typeof desc.approvedReplacementIndexDigest === "string" &&
      desc.approvedReplacementIndexDigest.length > 0
    ) {
      approvedIndexDigestsBySourceId.set(desc.sourceId, desc.approvedReplacementIndexDigest);
    }
  }

  // 3. Intersect snapshot eligible basenames with autoSelect marker descriptors.
  const basenames = collectEligibleBasenames(options.subject);

  interface CandidateOffer {
    readonly source: LoadedSourceIndex;
    readonly pkg: SourceIndexPackage;
    readonly matchedFilenames: readonly string[];
  }

  const offersByPkgKey = new Map<string, CandidateOffer[]>();
  const revisionsByPath = new Map<string, Set<string>>();

  for (const index of loadedIndexes) {
    for (const pkg of index.packages) {
      if (!pkg.autoSelect) continue;
      const matched = new Set<string>();
      for (const m of pkg.markers) {
        if (m.operator === "regular-file-name" && basenames.has(m.filename)) {
          matched.add(m.filename);
        }
      }
      if (matched.size === 0) continue;

      const pkgKey = `${pkg.path}@${pkg.packageRevision}`;
      let offers = offersByPkgKey.get(pkgKey);
      if (!offers) {
        offers = [];
        offersByPkgKey.set(pkgKey, offers);
      }
      offers.push({
        source: index,
        pkg,
        matchedFilenames: [...matched].sort(compareAscii),
      });

      let revs = revisionsByPath.get(pkg.path);
      if (!revs) {
        revs = new Set<string>();
        revisionsByPath.set(pkg.path, revs);
      }
      revs.add(pkg.packageRevision);
    }
  }

  // 4. Reject ambiguous multiple autoSelect revisions for the same path.
  for (const [pkgPath, revs] of revisionsByPath.entries()) {
    if (revs.size > 1) {
      const sorted = [...revs].sort(compareAscii).join(", ");
      return {
        ok: false,
        reason: "package_revision_conflict",
        detail: `multiple autoSelect revisions for '${pkgPath}': ${sorted}`,
      };
    }
  }

  const sortedPkgKeys = [...offersByPkgKey.keys()].sort(compareAscii);
  if (sortedPkgKeys.length > MAX_SELECTED_PACKAGES) {
    return {
      ok: false,
      reason: "package_budget_exceeded",
      detail: `selected packages (${sortedPkgKeys.length}) exceed limit (${MAX_SELECTED_PACKAGES})`,
    };
  }

  // Discovery chooses identities. Resolution checks those identities against
  // every enabled index, even if that index did not trigger discovery.
  // Only matching autoSelect offers can supply bytes or grant a replacement.
  for (const index of loadedIndexes) {
    for (const pkg of index.packages) {
      const key = `${pkg.path}@${pkg.packageRevision}`;
      const offers = offersByPkgKey.get(key);
      if (!offers) continue;
      const reference = offers[0]!;
      if (reference.source === index) continue;
      if (reference.pkg.manifestDigest !== pkg.manifestDigest) {
        return {
          ok: false,
          reason: "package_digest_conflict",
          detail: `conflicting manifestDigest for '${key}' between '${reference.source.sourceId}' and '${index.sourceId}'`,
        };
      }
      const expected = new Map(reference.pkg.markers.map(m => [m.capabilityRef, m]));
      if (expected.size !== pkg.markers.length || pkg.markers.some(m => {
        const e = expected.get(m.capabilityRef);
        return !e || e.type !== m.type || e.revision !== m.revision ||
          e.operator !== m.operator || e.filename !== m.filename || e.label !== m.label;
      })) {
        return {
          ok: false,
          reason: "package_index_mismatch",
          detail: `inconsistent marker descriptors for '${key}' across enabled sources`,
        };
      }
    }
  }

  // 5. Deduplicate mirrors, detect digest/replacement conflicts, and verify each chosen package once.
  const selectedPackages: SelectedPackageRecord[] = [];
  const catalogInputs: ExternalPackageCatalogInput[] = [];

  for (const pkgKey of sortedPkgKeys) {
    const offers = offersByPkgKey.get(pkgKey)!;
    offers.sort((a, b) => compareAscii(a.source.sourceId, b.source.sourceId));

    const first = offers[0]!;
    for (let i = 1; i < offers.length; i += 1) {
      const other = offers[i]!;
      if (!sameReplacements(other.pkg.replaces, first.pkg.replaces)) {
        return {
          ok: false,
          reason: "package_replacement_conflict",
          detail: `conflicting replacement rules for '${pkgKey}' between '${first.source.sourceId}' and '${other.source.sourceId}'`,
        };
      }
    }

    // A source can advertise a replacement, but cannot authorize it itself.
    // Every enabled source — bundled or user-configured — must satisfy the exact
    // same pinned index-digest approval check. Identical mirrors share the same
    // verified manifest, markers, and replacement mapping.
    if (
      first.pkg.replaces.length > 0 &&
      !offers.some(
        ({ source }) =>
          approvedIndexDigestsBySourceId.get(source.sourceId) === source.indexDigest,
      )
    ) {
      return {
        ok: false,
        reason: "catalog_unauthorized_replacement",
        detail: `no operator approval for builtin replacements in '${pkgKey}'`,
      };
    }

    const packDir = join(first.source.sourceRoot, ...first.pkg.location.split("/"));
    const verified = loadVerifiedPackage(packDir, {
      expectedPath: first.pkg.path,
      expectedRevision: first.pkg.packageRevision,
      expectedManifestDigest: first.pkg.manifestDigest,
      sourceRoot: first.source.sourceRoot,
      relativeLocation: first.pkg.location,
      expectedMarkers: first.pkg.markers,
    });
    if (!verified.ok) {
      return { ok: false, reason: verified.reason, detail: verified.detail };
    }

    const replaceByCapRef = new Map(
      first.pkg.replaces.map((r) => [r.capabilityRef, r]),
    );
    const sortedReplacements = [...first.pkg.replaces].sort((a, b) =>
      compareAscii(a.capabilityRef, b.capabilityRef),
    );
    const mirrorSourceIds = offers.map((o) => o.source.sourceId);

    selectedPackages.push({
      path: verified.path,
      packageRevision: verified.packageRevision,
      manifestDigest: verified.manifestDigest,
      selectedSourceId: first.source.sourceId,
      mirrorSourceIds,
      matchedFilenames: first.matchedFilenames,
      reason: "matched-filename",
      replacements: sortedReplacements,
    });

    for (const cap of verified.capabilities) {
      const rep = replaceByCapRef.get(cap.canonicalRef);
      catalogInputs.push({
        rule: cap.rule,
        sourceRef: {
          packagePath: verified.path,
          packageRevision: verified.packageRevision,
          capabilityRef: cap.canonicalRef,
          manifestDigest: verified.manifestDigest,
          sourceId: first.source.sourceId,
          executionAvailable: verified.executionAvailable,
          trusted: verified.authority.trusted,
          activated: verified.authority.activated,
          grantedRights: verified.authority.grantedRights,
          outcome: verified.authority.outcome,
        },
        ...(rep !== undefined
          ? {
              replacesBuiltin: {
                type: rep.builtinType,
                revision: rep.builtinRevision,
              },
            }
          : {}),
      });
    }
  }

  return {
    ok: true,
    checkedSources,
    selectedPackages,
    catalogInputs,
  };
}
