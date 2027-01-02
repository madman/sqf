import { lstatSync, type BigIntStats } from "node:fs";
import { dirname, isAbsolute, join, resolve, sep } from "node:path";
import { fileURLToPath } from "node:url";
import {
  computeSdkDigest,
  parseStrictSdkJsonBytes,
} from "../ext-sdk/index.js";
import type { SdkJsonValue } from "../ext-sdk/canonical.js";
import { readRegularFileStable } from "../local-subject/file-read.js";

export const EXT_SOURCES_SCHEMA = "ext-sources/1" as const;
export const EXT_SOURCE_INDEX_SCHEMA = "ext-source-index/1" as const;
export const BUNDLED_STDLIB_SOURCE_ID = "sqf-stdlib" as const;

export const MAX_SOURCES = 16;
export const MAX_INDEX_PACKAGES = 64;
export const MAX_MARKERS_PER_PACKAGE = 32;
export const MAX_REPLACES_PER_PACKAGE = 32;
export const MAX_CONFIG_FILE_BYTES = 64 * 1024;
export const MAX_INDEX_FILE_BYTES = 512 * 1024;
export const MAX_DIGEST_FILE_BYTES = 256;

const SOURCE_ID_RE = /^[a-z0-9][a-z0-9._-]{0,63}$/;
const PATH_ID_RE =
  /^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?(?:\.[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?)+(?:\x2f[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?)+$/;
const SEMVER_RE = /^(?:0|[1-9][0-9]*)\.(?:0|[1-9][0-9]*)\.(?:0|[1-9][0-9]*)$/;
const DIGEST_RE = /^sha256:[0-9a-f]{64}$/;
const SAFE_REL_PATH_RE = /^[A-Za-z0-9._-]+(?:\x2f[A-Za-z0-9._-]+)*$/;
const MARKER_FILENAME_RE = /^[A-Za-z0-9][A-Za-z0-9._-]*$/;
const SIMPLE_ID_RE = /^[A-Za-z0-9][A-Za-z0-9._-]{0,127}$/;

const utf8Decoder = new TextDecoder("utf-8", { fatal: true, ignoreBOM: true });

export interface SourceConfigEntry {
  readonly sourceId: string;
  readonly indexPath: string;
  readonly enabled: boolean;
  readonly approvedReplacementIndexDigest?: string;
}

export interface IndexMarkerDescriptor {
  readonly capabilityRef: string;
  readonly type: string;
  readonly revision: string;
  readonly filename: string;
  readonly label: string;
  readonly operator: "regular-file-name";
}

export interface IndexReplacementRule {
  readonly capabilityRef: string;
  readonly builtinType: string;
  readonly builtinRevision: string;
}

export interface SourceIndexPackage {
  readonly path: string;
  readonly packageRevision: string;
  readonly manifestDigest: string;
  readonly location: string;
  readonly autoSelect: boolean;
  readonly markers: readonly IndexMarkerDescriptor[];
  readonly replaces: readonly IndexReplacementRule[];
}

export interface LoadedSourceIndex {
  readonly sourceId: string;
  readonly kind: "bundled-stdlib" | "user-config";
  readonly sourceRoot: string;
  readonly indexDigest: string;
  readonly packages: readonly SourceIndexPackage[];
}

export interface SourceLoadFailure {
  readonly ok: false;
  readonly reason: string;
  readonly detail: string;
}

function fail(reason: string, detail: string): SourceLoadFailure {
  return { ok: false, reason, detail };
}

export function statNoFollow(absPath: string): BigIntStats | null {
  try {
    return lstatSync(absPath, { bigint: true });
  } catch {
    return null;
  }
}

export function directoryUnchanged(dirPath: string, before: BigIntStats): boolean {
  const now = statNoFollow(dirPath);
  return (
    now !== null &&
    now.isDirectory() &&
    now.dev === before.dev &&
    now.ino === before.ino &&
    now.mtimeNs === before.mtimeNs &&
    now.ctimeNs === before.ctimeNs
  );
}

export function hasParentTraversal(pathStr: string): boolean {
  return pathStr.split(sep).includes("..") || pathStr.split("/").includes("..");
}

export function isSafeRelativeLocation(rel: string): boolean {
  if (rel.length === 0 || rel.length > 240) return false;
  if (!SAFE_REL_PATH_RE.test(rel)) return false;
  if (rel.includes("\\") || rel.includes("\0")) return false;
  return rel.split("/").every((seg) => seg !== "." && seg !== "..");
}

function asMap(value: SdkJsonValue): Map<string, SdkJsonValue> | null {
  return value instanceof Map ? value : null;
}

function checkExactKeys(
  obj: Map<string, SdkJsonValue>,
  allowedKeys: readonly string[],
  context: string,
): SourceLoadFailure | null {
  const allowed = new Set(allowedKeys);
  for (const key of obj.keys()) {
    if (!allowed.has(key)) {
      return fail("source_schema_invalid", `${context} contains unknown key '${key}'`);
    }
  }
  for (const key of allowedKeys) {
    if (!obj.has(key)) {
      return fail("source_schema_invalid", `${context} is missing required key '${key}'`);
    }
  }
  return null;
}

function getString(obj: Map<string, SdkJsonValue>, key: string): string | null {
  const v = obj.get(key);
  return typeof v === "string" ? v : null;
}

function getBoolean(obj: Map<string, SdkJsonValue>, key: string): boolean | null {
  const v = obj.get(key);
  return typeof v === "boolean" ? v : null;
}

function getArray(obj: Map<string, SdkJsonValue>, key: string): SdkJsonValue[] | null {
  const v = obj.get(key);
  return Array.isArray(v) ? v : null;
}

export function getBundledStdlibIndexPath(): string {
  const here = dirname(fileURLToPath(import.meta.url));
  return join(here, "..", "..", "packs", "stdlib", "index.canonical.json");
}

export function getDefaultUserSourcesConfigPath(env: NodeJS.ProcessEnv = process.env): string | null {
  const xdg = env.XDG_CONFIG_HOME;
  if (typeof xdg === "string" && xdg.length > 0 && isAbsolute(xdg)) {
    return join(xdg, "sqf", "sources.json");
  }
  const home = env.HOME;
  if (typeof home === "string" && home.length > 0 && isAbsolute(home)) {
    return join(home, ".config", "sqf", "sources.json");
  }
  return null;
}

function parseDetachedSha256(bytes: Uint8Array): string | null {
  let text: string;
  try {
    text = utf8Decoder.decode(bytes);
  } catch {
    return null;
  }
  if (text.endsWith("\r\n")) text = text.slice(0, -2);
  else if (text.endsWith("\n")) text = text.slice(0, -1);
  if (text.includes("\n") || text.includes("\r") || text.trim() !== text) return null;
  return DIGEST_RE.test(text) ? text : null;
}

export function loadUserSourcesConfig(
  configPath: string,
  options: {
    readonly readFileFn?: typeof readRegularFileStable;
    readonly beforeFileReadHook?: (absPath: string) => void;
  } = {},
): {
  readonly ok: true;
  readonly includeBundledStdlib: boolean;
  readonly sources: readonly SourceConfigEntry[];
} | SourceLoadFailure {
  if (configPath.includes("\0") || !isAbsolute(configPath)) {
    return fail("source_invalid_path", `sources config path must be absolute: '${configPath}'`);
  }
  if (hasParentTraversal(configPath)) {
    return fail("source_invalid_path", "sources config path must not contain '..'");
  }
  const normalizedPath = resolve(configPath);
  const parentDir = dirname(normalizedPath);
  const parentStat = statNoFollow(parentDir);
  if (parentStat === null) {
    // Missing config directory means no user sources are configured.
    return { ok: true, includeBundledStdlib: true, sources: [] };
  }
  if (parentStat.isSymbolicLink()) {
    return fail("source_symlink_rejected", "sources config directory must not be a symlink");
  }
  if (!parentStat.isDirectory()) {
    return fail("source_invalid_path", "sources config parent path is not a directory");
  }
  const fileStat = statNoFollow(normalizedPath);
  if (fileStat === null) {
    return { ok: true, includeBundledStdlib: true, sources: [] };
  }
  if (fileStat.isSymbolicLink()) {
    return fail("source_symlink_rejected", "sources.json must not be a symlink");
  }
  if (!fileStat.isFile()) {
    return fail("source_non_regular_file", "sources.json must be a regular file");
  }

  options.beforeFileReadHook?.(normalizedPath);
  if (!directoryUnchanged(parentDir, parentStat)) {
    return fail("source_changed_during_read", "sources config directory changed during read");
  }
  const readFn = options.readFileFn ?? readRegularFileStable;
  const readRes = readFn(normalizedPath, MAX_CONFIG_FILE_BYTES);
  if (!readRes.ok) {
    return fail(
      readRes.reason === "symlink_not_followed"
        ? "source_symlink_rejected"
        : readRes.reason === "size_limit_exceeded"
          ? "source_size_limit_exceeded"
          : readRes.reason === "changed_during_read"
            ? "source_changed_during_read"
            : "source_read_error",
      `sources.json: ${readRes.reason}`,
    );
  }
  if (!directoryUnchanged(parentDir, parentStat)) {
    return fail("source_changed_during_read", "sources config directory changed during read");
  }

  const parsed = parseStrictSdkJsonBytes(readRes.bytes);
  if (!parsed.ok) {
    return fail("source_schema_invalid", `sources.json: ${parsed.reason}: ${parsed.detail}`);
  }
  const root = asMap(parsed.value);
  if (!root) return fail("source_schema_invalid", "sources.json root must be an object");
  const includeBundledKey = "includeBundledStdlib";
  const rootKeys = ["schema", "sources"];
  if (root.has(includeBundledKey)) rootKeys.push(includeBundledKey);
  const rootKeyErr = checkExactKeys(root, rootKeys, "sources.json");
  if (rootKeyErr) return rootKeyErr;
  if (getString(root, "schema") !== EXT_SOURCES_SCHEMA) {
    return fail("source_schema_invalid", `sources.json.schema must be '${EXT_SOURCES_SCHEMA}'`);
  }
  let includeBundledStdlib = true;
  if (root.has(includeBundledKey)) {
    const rawIncludeBundled = getBoolean(root, includeBundledKey);
    if (rawIncludeBundled === null) {
      return fail("source_schema_invalid", `sources.json.${includeBundledKey} must be boolean`);
    }
    includeBundledStdlib = rawIncludeBundled;
  }
  const rawSources = getArray(root, "sources");
  if (!rawSources) return fail("source_schema_invalid", "sources.json.sources must be an array");
  if (rawSources.length > MAX_SOURCES) {
    return fail("source_budget_exceeded", `sources.json exceeds max sources (${MAX_SOURCES})`);
  }

  const sources: SourceConfigEntry[] = [];
  const seenIds = new Set<string>([BUNDLED_STDLIB_SOURCE_ID]);
  for (let i = 0; i < rawSources.length; i += 1) {
    const entry = asMap(rawSources[i]!);
    if (!entry) return fail("source_schema_invalid", `sources[${i}] must be an object`);
    const approvalKey = "approvedReplacementIndexDigest";
    const keys = ["sourceId", "indexPath", "enabled"];
    if (entry.has(approvalKey)) keys.push(approvalKey);
    const eKeyErr = checkExactKeys(entry, keys, `sources[${i}]`);
    if (eKeyErr) return eKeyErr;

    const sourceId = getString(entry, "sourceId");
    const indexPath = getString(entry, "indexPath");
    const enabled = getBoolean(entry, "enabled");
    if (sourceId === null || !SOURCE_ID_RE.test(sourceId)) {
      return fail("source_schema_invalid", `sources[${i}].sourceId is invalid`);
    }
    if (seenIds.has(sourceId)) {
      return fail("source_duplicate_id", `duplicate or reserved sourceId '${sourceId}'`);
    }
    if (indexPath === null || indexPath.length === 0 || indexPath.includes("\0") || !isAbsolute(indexPath)) {
      return fail("source_invalid_path", `sources[${i}].indexPath must be an absolute path`);
    }
    if (hasParentTraversal(indexPath)) {
      return fail("source_invalid_path", `sources[${i}].indexPath must not contain '..'`);
    }
    if (enabled === null) {
      return fail("source_schema_invalid", `sources[${i}].enabled must be boolean`);
    }
    seenIds.add(sourceId);
    const approval = getString(entry, approvalKey);
    if (entry.has(approvalKey) && (approval === null || !DIGEST_RE.test(approval))) {
      return fail("source_schema_invalid", `sources[${i}].${approvalKey} must be a SHA-256 digest`);
    }
    sources.push({ sourceId, indexPath, enabled,
      ...(approval !== null ? { approvedReplacementIndexDigest: approval } : {}),
    });
  }

  return { ok: true, includeBundledStdlib, sources };
}

function validateMarkerDescriptor(
  raw: SdkJsonValue,
  ctx: string,
): { readonly ok: true; readonly value: IndexMarkerDescriptor } | SourceLoadFailure {
  const obj = asMap(raw);
  if (!obj) return fail("source_index_invalid", `${ctx} must be an object`);
  const keyErr = checkExactKeys(
    obj,
    ["capabilityRef", "type", "revision", "filename", "label", "operator"],
    ctx,
  );
  if (keyErr) return keyErr;

  const capabilityRef = getString(obj, "capabilityRef");
  const type = getString(obj, "type");
  const revision = getString(obj, "revision");
  const filename = getString(obj, "filename");
  const label = getString(obj, "label");
  const operator = getString(obj, "operator");

  if (capabilityRef === null || capabilityRef.length === 0 || capabilityRef.length > 320) {
    return fail("source_index_invalid", `${ctx}.capabilityRef is invalid`);
  }
  if (type === null || !PATH_ID_RE.test(type)) {
    return fail("source_index_invalid", `${ctx}.type is invalid`);
  }
  if (revision === null || !SEMVER_RE.test(revision)) {
    return fail("source_index_invalid", `${ctx}.revision is invalid`);
  }
  if (
    filename === null ||
    filename === "." ||
    filename === ".." ||
    filename.includes("/") ||
    filename.includes("\\") ||
    !MARKER_FILENAME_RE.test(filename)
  ) {
    return fail("source_index_invalid", `${ctx}.filename is invalid`);
  }
  if (label === null || !SIMPLE_ID_RE.test(label)) {
    return fail("source_index_invalid", `${ctx}.label is invalid`);
  }
  if (operator !== "regular-file-name") {
    return fail("source_index_invalid", `${ctx}.operator must be 'regular-file-name'`);
  }

  return {
    ok: true,
    value: { capabilityRef, type, revision, filename, label, operator },
  };
}

function validateReplacementRule(
  raw: SdkJsonValue,
  ctx: string,
): { readonly ok: true; readonly value: IndexReplacementRule } | SourceLoadFailure {
  const obj = asMap(raw);
  if (!obj) return fail("source_index_invalid", `${ctx} must be an object`);
  const keyErr = checkExactKeys(obj, ["capabilityRef", "builtinType", "builtinRevision"], ctx);
  if (keyErr) return keyErr;

  const capabilityRef = getString(obj, "capabilityRef");
  const builtinType = getString(obj, "builtinType");
  const builtinRevision = getString(obj, "builtinRevision");
  if (capabilityRef === null || capabilityRef.length === 0 || capabilityRef.length > 320) {
    return fail("source_index_invalid", `${ctx}.capabilityRef is invalid`);
  }
  if (builtinType === null || !PATH_ID_RE.test(builtinType)) {
    return fail("source_index_invalid", `${ctx}.builtinType is invalid`);
  }
  if (builtinRevision === null || !SEMVER_RE.test(builtinRevision)) {
    return fail("source_index_invalid", `${ctx}.builtinRevision is invalid`);
  }
  return { ok: true, value: { capabilityRef, builtinType, builtinRevision } };
}

export function loadSourceIndex(params: {
  readonly sourceId: string;
  readonly indexPath: string;
  readonly kind: "bundled-stdlib" | "user-config";
  readonly requireDetachedSha256?: boolean;
  readonly readFileFn?: typeof readRegularFileStable;
  readonly beforeFileReadHook?: (absPath: string) => void;
}): { readonly ok: true; readonly index: LoadedSourceIndex } | SourceLoadFailure {
  const { sourceId, kind } = params;
  if (params.indexPath.includes("\0") || !isAbsolute(params.indexPath)) {
    return fail("source_invalid_path", `${sourceId}: indexPath must be absolute`);
  }
  if (hasParentTraversal(params.indexPath)) {
    return fail("source_invalid_path", `${sourceId}: indexPath must not contain '..'`);
  }

  const normalizedIndexPath = resolve(params.indexPath);
  const sourceRoot = dirname(normalizedIndexPath);
  const rootStat = statNoFollow(sourceRoot);
  if (rootStat === null) {
    return fail("source_index_unavailable", `${sourceId}: source directory not accessible`);
  }
  if (rootStat.isSymbolicLink()) {
    return fail("source_symlink_rejected", `${sourceId}: source root directory must not be a symlink`);
  }
  if (!rootStat.isDirectory()) {
    return fail("source_invalid_path", `${sourceId}: source root is not a directory`);
  }

  const indexStat = statNoFollow(normalizedIndexPath);
  if (indexStat === null) {
    return fail("source_index_unavailable", `${sourceId}: index file not accessible`);
  }
  if (indexStat.isSymbolicLink()) {
    return fail("source_symlink_rejected", `${sourceId}: index file must not be a symlink`);
  }
  if (!indexStat.isFile()) {
    return fail("source_non_regular_file", `${sourceId}: index must be a regular file`);
  }

  const readFn = params.readFileFn ?? readRegularFileStable;
  params.beforeFileReadHook?.(normalizedIndexPath);
  if (!directoryUnchanged(sourceRoot, rootStat)) {
    return fail("source_changed_during_read", `${sourceId}: source directory changed during read`);
  }
  const readRes = readFn(normalizedIndexPath, MAX_INDEX_FILE_BYTES);
  if (!readRes.ok) {
    return fail(
      readRes.reason === "symlink_not_followed"
        ? "source_symlink_rejected"
        : readRes.reason === "size_limit_exceeded"
          ? "source_size_limit_exceeded"
          : readRes.reason === "changed_during_read"
            ? "source_changed_during_read"
            : "source_index_unavailable",
      `${sourceId}: index read failed (${readRes.reason})`,
    );
  }
  if (!directoryUnchanged(sourceRoot, rootStat)) {
    return fail("source_changed_during_read", `${sourceId}: source directory changed during read`);
  }

  const indexDigest = computeSdkDigest(readRes.bytes);

  if (params.requireDetachedSha256) {
    const shaPath = join(sourceRoot, "index.sha256");
    const shaRes = readFn(shaPath, MAX_DIGEST_FILE_BYTES);
    if (!shaRes.ok) {
      return fail("source_index_invalid", `${sourceId}: missing or unreadable index.sha256 (${shaRes.reason})`);
    }
    const expectedDigest = parseDetachedSha256(shaRes.bytes);
    if (expectedDigest === null || expectedDigest !== indexDigest) {
      return fail("source_index_digest_mismatch", `${sourceId}: index.sha256 does not match index bytes`);
    }
    if (!directoryUnchanged(sourceRoot, rootStat)) {
      return fail("source_changed_during_read", `${sourceId}: source directory changed during read`);
    }
  }

  const parsed = parseStrictSdkJsonBytes(readRes.bytes);
  if (!parsed.ok) {
    return fail("source_index_invalid", `${sourceId}: ${parsed.reason}: ${parsed.detail}`);
  }
  const root = asMap(parsed.value);
  if (!root) return fail("source_index_invalid", `${sourceId}: index root must be an object`);
  const rootKeyErr = checkExactKeys(root, ["schema", "sourceId", "packages"], `${sourceId} index`);
  if (rootKeyErr) return rootKeyErr;
  if (getString(root, "schema") !== EXT_SOURCE_INDEX_SCHEMA) {
    return fail("source_index_invalid", `${sourceId}: index.schema must be '${EXT_SOURCE_INDEX_SCHEMA}'`);
  }
  const declaredSourceId = getString(root, "sourceId");
  if (declaredSourceId !== sourceId) {
    return fail(
      "source_index_invalid",
      `${sourceId}: index.sourceId '${String(declaredSourceId)}' does not match configured '${sourceId}'`,
    );
  }
  const rawPkgs = getArray(root, "packages");
  if (!rawPkgs) return fail("source_index_invalid", `${sourceId}: index.packages must be an array`);
  if (rawPkgs.length > MAX_INDEX_PACKAGES) {
    return fail("source_budget_exceeded", `${sourceId}: index exceeds max packages (${MAX_INDEX_PACKAGES})`);
  }

  const packages: SourceIndexPackage[] = [];
  const seenPkgKeys = new Set<string>();
  for (let i = 0; i < rawPkgs.length; i += 1) {
    const ctx = `${sourceId}.packages[${i}]`;
    const pkg = asMap(rawPkgs[i]!);
    if (!pkg) return fail("source_index_invalid", `${ctx} must be an object`);

    const allowedKeys = new Set([
      "path",
      "packageRevision",
      "manifestDigest",
      "location",
      "autoSelect",
      "markers",
      "replaces",
    ]);
    for (const k of pkg.keys()) {
      if (!allowedKeys.has(k)) {
        return fail("source_index_invalid", `${ctx} contains unknown key '${k}'`);
      }
    }
    for (const req of ["path", "packageRevision", "manifestDigest", "location", "autoSelect", "markers"]) {
      if (!pkg.has(req)) {
        return fail("source_index_invalid", `${ctx} is missing required key '${req}'`);
      }
    }

    const pkgPath = getString(pkg, "path");
    const packageRevision = getString(pkg, "packageRevision");
    const manifestDigest = getString(pkg, "manifestDigest");
    const location = getString(pkg, "location");
    const autoSelect = getBoolean(pkg, "autoSelect");
    const rawMarkers = getArray(pkg, "markers");
    const rawReplaces = pkg.has("replaces") ? getArray(pkg, "replaces") : [];

    if (pkgPath === null || !PATH_ID_RE.test(pkgPath)) {
      return fail("source_index_invalid", `${ctx}.path is invalid`);
    }
    if (packageRevision === null || !SEMVER_RE.test(packageRevision)) {
      return fail("source_index_invalid", `${ctx}.packageRevision is invalid`);
    }
    if (manifestDigest === null || !DIGEST_RE.test(manifestDigest)) {
      return fail("source_index_invalid", `${ctx}.manifestDigest is invalid`);
    }
    if (location === null || !isSafeRelativeLocation(location)) {
      return fail("source_index_invalid", `${ctx}.location is invalid`);
    }
    if (autoSelect === null) {
      return fail("source_index_invalid", `${ctx}.autoSelect must be boolean`);
    }
    if (!rawMarkers || rawMarkers.length === 0 || rawMarkers.length > MAX_MARKERS_PER_PACKAGE) {
      return fail("source_index_invalid", `${ctx}.markers must contain 1..${MAX_MARKERS_PER_PACKAGE} entries`);
    }
    if (!rawReplaces || rawReplaces.length > MAX_REPLACES_PER_PACKAGE) {
      return fail("source_index_invalid", `${ctx}.replaces must contain 0..${MAX_REPLACES_PER_PACKAGE} entries`);
    }

    const pkgKey = `${pkgPath}@${packageRevision}`;
    if (seenPkgKeys.has(pkgKey)) {
      return fail("source_index_duplicate_entry", `${sourceId}: duplicate package '${pkgKey}'`);
    }
    seenPkgKeys.add(pkgKey);

    const markers: IndexMarkerDescriptor[] = [];
    const seenCapRefs = new Set<string>();
    for (let j = 0; j < rawMarkers.length; j += 1) {
      const mRes = validateMarkerDescriptor(rawMarkers[j]!, `${ctx}.markers[${j}]`);
      if (!mRes.ok) return mRes;
      if (seenCapRefs.has(mRes.value.capabilityRef)) {
        return fail("source_index_invalid", `${ctx}: duplicate capabilityRef '${mRes.value.capabilityRef}'`);
      }
      seenCapRefs.add(mRes.value.capabilityRef);
      markers.push(mRes.value);
    }

    const replaces: IndexReplacementRule[] = [];
    for (let j = 0; j < rawReplaces.length; j += 1) {
      const rRes = validateReplacementRule(rawReplaces[j]!, `${ctx}.replaces[${j}]`);
      if (!rRes.ok) return rRes;
      if (!seenCapRefs.has(rRes.value.capabilityRef)) {
        return fail(
          "source_index_invalid",
          `${ctx}.replaces[${j}] references unknown capabilityRef '${rRes.value.capabilityRef}'`,
        );
      }
      if (replaces.some(r => r.capabilityRef === rRes.value.capabilityRef)) {
        return fail("source_index_invalid", `${ctx} repeats a replacement for '${rRes.value.capabilityRef}'`);
      }
      replaces.push(rRes.value);
    }

    packages.push({
      path: pkgPath,
      packageRevision,
      manifestDigest,
      location,
      autoSelect,
      markers,
      replaces,
    });
  }

  return {
    ok: true,
    index: {
      sourceId,
      kind,
      sourceRoot,
      indexDigest,
      packages,
    },
  };
}
