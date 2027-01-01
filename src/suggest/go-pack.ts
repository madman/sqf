import { lstatSync, readdirSync, type BigIntStats } from "node:fs";
import { isAbsolute, join, resolve, sep } from "node:path";
import {
  canonicalizeSdkJsonBytes,
  EXT_SDK_CONTRACT_VERSION,
  EXT_SDK_ENVELOPE_SCHEMA,
  EXT_SDK_MARKER_SCHEMA,
  EXT_SDK_MAX_PACKAGE_BYTES,
  EXT_SDK_PACKAGE_SCHEMA,
  EXT_SDK_SUPPORTED_RUNTIME,
  validateExtensionPackage,
  verifyExtensionPackageOffline,
  type ExtSdkAuthorityState,
  type ExtSdkMarkerRule,
} from "../ext-sdk/index.js";
import type { MarkerRule } from "../ext/types.js";
import { readRegularFileStable } from "../local-subject/file-read.js";
import type { ExternalPackageSourceRef } from "./types.js";

const utf8Decoder = new TextDecoder("utf-8", { fatal: true, ignoreBOM: true });

const MAX_DIGEST_FILE_BYTES = 256;
const MAX_MATERIAL_FILE_BYTES = 1024 * 1024;
const MAX_TOTAL_PACK_BYTES = 4 * 1024 * 1024;

export const GO_PACK_PILOT_PIN = Object.freeze({
  schema: EXT_SDK_PACKAGE_SCHEMA,
  envelopeSchema: EXT_SDK_ENVELOPE_SCHEMA,
  packagePath: "sqf.stdlib/go",
  packageRevision: "0.1.0",
  contract: EXT_SDK_CONTRACT_VERSION,
  author: "sqf-project",
  runtime: EXT_SDK_SUPPORTED_RUNTIME,
  capabilityLocalId: "go-mod",
  capabilityKind: "discovery-marker",
  capabilityRevision: "0.1.0",
  capabilityRef: "sqf.stdlib/go/go-mod@0.1.0",
  manifestDigest: "sha256:9cacb0e277763aa883b72aea25c5050d3fa763da3eeca579da345f970496577c",
  manifestSize: 1164,
  marker: Object.freeze<ExtSdkMarkerRule>({
    schema: EXT_SDK_MARKER_SCHEMA,
    type: "sqf.stdlib/go-mod",
    revision: "0.1.0",
    filename: "go.mod",
    label: "Go",
    operator: "regular-file-name",
  }),
  requiredRootEntries: Object.freeze([
    "envelope.canonical.json",
    "manifest.canonical.json",
    "manifest.sha256",
    "materials",
  ] as const),
  allowedRootEntries: Object.freeze([
    "README.md",
    "envelope.canonical.json",
    "manifest.canonical.json",
    "manifest.sha256",
    "materials",
  ] as const),
  allowedMaterialFiles: Object.freeze([
    "go-mod-boundary.md",
    "go-mod-marker-spec.txt",
    "go-mod-vectors.json",
  ] as const),
});

export interface VerifiedGoPack {
  readonly ok: true;
  readonly rule: MarkerRule;
  readonly sourceRef: ExternalPackageSourceRef;
  readonly authority: ExtSdkAuthorityState;
  readonly executionAvailable: false;
  readonly networkUsed: false;
  readonly codeExecuted: false;
  readonly limitations: readonly string[];
  readonly verifiedMaterials: readonly string[];
}

export interface GoPackFailure {
  readonly ok: false;
  readonly reason: string;
  readonly detail: string;
}

export type GoPackLoadResult = VerifiedGoPack | GoPackFailure;

export interface LoadGoPackOptions {
  /** Deterministic test hook invoked immediately before reading each allowlisted file. */
  readonly beforeFileReadHook?: (relPath: string) => void;
  /** Optional replacement reader for deterministic race/error unit tests. */
  readonly readFileFn?: typeof readRegularFileStable;
  /** Override max total bytes for negative budget tests only. */
  readonly maxTotalBytes?: number;
}

function fail(reason: string, detail: string): GoPackFailure {
  return { ok: false, reason, detail };
}

function bytesEqual(a: Uint8Array, b: Uint8Array): boolean {
  if (a.byteLength !== b.byteLength) return false;
  for (let i = 0; i < a.byteLength; i += 1) {
    if (a[i] !== b[i]) return false;
  }
  return true;
}

function statNoFollow(absPath: string): BigIntStats | null {
  try {
    return lstatSync(absPath, { bigint: true });
  } catch {
    return null;
  }
}

function parseDetachedDigest(bytes: Uint8Array): string | null {
  let text: string;
  try {
    text = utf8Decoder.decode(bytes);
  } catch {
    return null;
  }
  if (text.endsWith("\r\n")) {
    text = text.slice(0, -2);
  } else if (text.endsWith("\n")) {
    text = text.slice(0, -1);
  }
  if (text.includes("\n") || text.includes("\r") || text.trim() !== text) {
    return null;
  }
  return /^sha256:[0-9a-f]{64}$/.test(text) ? text : null;
}

/**
 * Load and strictly verify the pinned Q03.1 declarative Go discovery pilot pack
 * (`sqf.stdlib/go@0.1.0`) from an explicit local absolute directory path.
 *
 * Security invariants:
 * - Never executes package code, never imports files, never spawns Go, never uses network.
 * - Reads only allowlisted regular files via bounded O_NOFOLLOW stable reading.
 * - Never opens arbitrary paths declared by an unverified manifest.
 * - Verifies exact directory contents, canonical bytes, detached digest, envelope,
 *   all three materials, compatibility, full identity, and the single pinned marker.
 * - Preserves SDK authority state: accepted-structure, executionAvailable=false,
 *   trusted=false, activated=false, grantedRights=[], outcome=null.
 */
export function loadVerifiedGoPack(
  packDir: string,
  options: LoadGoPackOptions = {},
): GoPackLoadResult {
  if (typeof packDir !== "string" || packDir.length === 0) {
    return fail("go_pack_invalid_path", "pack directory path must be a non-empty string");
  }
  if (packDir.includes("\0")) {
    return fail("go_pack_invalid_path", "pack directory path contains NUL byte");
  }
  if (!isAbsolute(packDir)) {
    return fail("go_pack_invalid_path", `pack directory path must be absolute: '${packDir}'`);
  }

  // Never collapse ".." across a potential symlink. Strip trailing separators
  // and "." before lstat so that the final directory itself is inspected.
  if (packDir.split(sep).includes("..")) {
    return fail("go_pack_invalid_path", "pack directory must not contain parent references");
  }
  packDir = resolve(packDir);
  const rootStat = statNoFollow(packDir);
  if (rootStat === null) {
    return fail("go_pack_missing_dir", `pack directory not accessible: '${packDir}'`);
  }
  if (rootStat.isSymbolicLink()) {
    return fail("go_pack_symlink_rejected", "pack root directory must not be a symlink");
  }
  if (!rootStat.isDirectory()) {
    return fail("go_pack_not_directory", "pack path must be a regular directory");
  }

  let rootEntries;
  try {
    rootEntries = readdirSync(packDir, { withFileTypes: true });
  } catch (err: unknown) {
    const detail = err instanceof Error ? err.message : String(err);
    return fail("go_pack_read_error", `cannot list pack directory: ${detail}`);
  }

  const allowedRootSet = new Set<string>(GO_PACK_PILOT_PIN.allowedRootEntries);
  const seenRoot = new Set<string>();
  for (const dirent of rootEntries) {
    const name = dirent.name;
    if (!allowedRootSet.has(name)) {
      return fail("go_pack_unexpected_entry", `unexpected entry in pack directory: '${name}'`);
    }
    seenRoot.add(name);
  }
  for (const req of GO_PACK_PILOT_PIN.requiredRootEntries) {
    if (!seenRoot.has(req)) {
      return fail("go_pack_missing_entry", `missing required entry in pack directory: '${req}'`);
    }
  }

  // README.md is permitted for humans but never read or used in any decision.
  if (seenRoot.has("README.md")) {
    const readmeStat = statNoFollow(join(packDir, "README.md"));
    if (readmeStat === null) {
      return fail("go_pack_missing_entry", "README.md disappeared during inspection");
    }
    if (readmeStat.isSymbolicLink()) {
      return fail("go_pack_symlink_rejected", "README.md must not be a symlink");
    }
    if (!readmeStat.isFile()) {
      return fail("go_pack_non_regular_file", "README.md must be a regular file");
    }
  }

  const materialsDir = join(packDir, "materials");
  const materialsStat = statNoFollow(materialsDir);
  if (materialsStat === null) {
    return fail("go_pack_missing_entry", "materials directory disappeared during inspection");
  }
  if (materialsStat.isSymbolicLink()) {
    return fail("go_pack_symlink_rejected", "materials directory must not be a symlink");
  }
  if (!materialsStat.isDirectory()) {
    return fail("go_pack_not_directory", "materials must be a regular directory");
  }

  let materialEntries;
  try {
    materialEntries = readdirSync(materialsDir, { withFileTypes: true });
  } catch (err: unknown) {
    const detail = err instanceof Error ? err.message : String(err);
    return fail("go_pack_read_error", `cannot list materials directory: ${detail}`);
  }

  const allowedMatSet = new Set<string>(GO_PACK_PILOT_PIN.allowedMaterialFiles);
  const seenMat = new Set<string>();
  for (const dirent of materialEntries) {
    const name = dirent.name;
    if (!allowedMatSet.has(name)) {
      return fail("go_pack_unexpected_entry", `unexpected entry in materials directory: '${name}'`);
    }
    seenMat.add(name);
  }
  for (const req of GO_PACK_PILOT_PIN.allowedMaterialFiles) {
    if (!seenMat.has(req)) {
      return fail("go_pack_missing_entry", `missing required material file: 'materials/${req}'`);
    }
  }

  // Compare against the metadata captured before each directory listing.
  function directoryUnchanged(path: string, before: BigIntStats): boolean {
    const now = statNoFollow(path);
    return now !== null && now.isDirectory() &&
      now.dev === before.dev && now.ino === before.ino &&
      now.mtimeNs === before.mtimeNs && now.ctimeNs === before.ctimeNs;
  }
  const directoriesStable = (): boolean =>
    directoryUnchanged(packDir, rootStat) && directoryUnchanged(materialsDir, materialsStat);
  const directoryChanged = (): GoPackFailure =>
    fail("go_pack_changed_during_read", "pack directory or materials changed during inspection");

  const readFileFn = options.readFileFn ?? readRegularFileStable;
  const maxTotalBytes = options.maxTotalBytes ?? MAX_TOTAL_PACK_BYTES;
  let totalBytesRead = 0;

  const readAllowlisted = (relPath: string, maxBytes: number): { ok: true; bytes: Uint8Array } | GoPackFailure => {
    options.beforeFileReadHook?.(relPath);
    if (!directoriesStable()) return directoryChanged();
    const remaining = maxTotalBytes - totalBytesRead;
    if (remaining < 0) {
      return fail("go_pack_size_limit_exceeded", `pack total byte limit exceeded (${maxTotalBytes})`);
    }
    const effectiveMax = Math.min(maxBytes, remaining);
    const res = readFileFn(join(packDir, relPath), effectiveMax);
    if (!res.ok) {
      if (res.reason === "symlink_not_followed") {
        return fail("go_pack_symlink_rejected", `${relPath}: symlink is not permitted`);
      }
      if (res.reason === "non_regular_file") {
        return fail("go_pack_non_regular_file", `${relPath}: expected regular file`);
      }
      if (res.reason === "size_limit_exceeded") {
        return fail("go_pack_size_limit_exceeded", `${relPath}: exceeds max bytes (${effectiveMax})`);
      }
      if (res.reason === "changed_during_read") {
        return fail("go_pack_changed_during_read", `${relPath}: file changed during read`);
      }
      return fail("go_pack_read_error", `${relPath}: ${res.reason}`);
    }
    totalBytesRead += res.bytes.byteLength;
    return { ok: true, bytes: res.bytes };
  };

  // Read only allowlisted files once into memory; never re-read after validation.
  const manifestRead = readAllowlisted("manifest.canonical.json", EXT_SDK_MAX_PACKAGE_BYTES);
  if (!manifestRead.ok) return manifestRead;

  const digestRead = readAllowlisted("manifest.sha256", MAX_DIGEST_FILE_BYTES);
  if (!digestRead.ok) return digestRead;

  const envelopeRead = readAllowlisted("envelope.canonical.json", EXT_SDK_MAX_PACKAGE_BYTES);
  if (!envelopeRead.ok) return envelopeRead;

  const materialsMap = new Map<string, Uint8Array>();
  for (const name of GO_PACK_PILOT_PIN.allowedMaterialFiles) {
    const relPath = `materials/${name}`;
    const matRead = readAllowlisted(relPath, MAX_MATERIAL_FILE_BYTES);
    if (!matRead.ok) return matRead;
    materialsMap.set(relPath, matRead.bytes);
  }

  if (!directoriesStable()) return directoryChanged();

  // 1. Validate manifest structure and digest against SQF-side pin.
  const manifestRes = validateExtensionPackage(manifestRead.bytes, {
    expectedManifestDigest: GO_PACK_PILOT_PIN.manifestDigest,
  });
  if (!manifestRes.ok) {
    return fail("go_pack_manifest_invalid", `${manifestRes.reason}: ${manifestRes.detail}`);
  }
  if (manifestRead.bytes.byteLength !== GO_PACK_PILOT_PIN.manifestSize) {
    return fail(
      "go_pack_pin_mismatch",
      `manifest size ${manifestRead.bytes.byteLength} !== pinned ${GO_PACK_PILOT_PIN.manifestSize}`,
    );
  }
  if (!bytesEqual(manifestRead.bytes, manifestRes.canonicalBytes)) {
    return fail("go_pack_non_canonical", "manifest.canonical.json bytes are not canonical E-03 UTF-8 JSON");
  }

  // 2. Validate detached manifest.sha256 digest file.
  const detachedDigest = parseDetachedDigest(digestRead.bytes);
  if (detachedDigest === null) {
    return fail("go_pack_digest_file_invalid", "manifest.sha256 must contain a single sha256:<64-hex> digest");
  }
  if (detachedDigest !== manifestRes.manifestDigest || detachedDigest !== GO_PACK_PILOT_PIN.manifestDigest) {
    return fail(
      "go_pack_digest_mismatch",
      `manifest.sha256 (${detachedDigest}) does not match pinned digest (${GO_PACK_PILOT_PIN.manifestDigest})`,
    );
  }

  // 3. Validate envelope.canonical.json structure, digest, canonical bytes, and manifest equality.
  const envelopeRes = validateExtensionPackage(envelopeRead.bytes, {
    expectedManifestDigest: GO_PACK_PILOT_PIN.manifestDigest,
  });
  if (!envelopeRes.ok) {
    return fail("go_pack_envelope_invalid", `${envelopeRes.reason}: ${envelopeRes.detail}`);
  }
  if (!bytesEqual(envelopeRes.canonicalBytes, manifestRes.canonicalBytes)) {
    return fail("go_pack_envelope_mismatch", "envelope manifest does not match manifest.canonical.json");
  }
  const expectedEnvelopeBytes = canonicalizeSdkJsonBytes({
    schema: GO_PACK_PILOT_PIN.envelopeSchema,
    manifestDigest: manifestRes.manifestDigest,
    manifest: manifestRes.manifest,
  });
  if (!bytesEqual(envelopeRead.bytes, expectedEnvelopeBytes)) {
    return fail("go_pack_non_canonical", "envelope.canonical.json bytes are not canonical E-03 UTF-8 JSON");
  }

  // 4. Verify all three materials offline via SDK.
  const offlineRes = verifyExtensionPackageOffline(manifestRead.bytes, materialsMap, {
    expectedManifestDigest: GO_PACK_PILOT_PIN.manifestDigest,
  });
  if (!offlineRes.ok) {
    return fail("go_pack_material_invalid", `${offlineRes.reason}: ${offlineRes.detail}`);
  }

  // 5. Verify exact pinned package identity, compatibility, material set, and single marker rule.
  const m = offlineRes.manifest;
  if (
    m.schema !== GO_PACK_PILOT_PIN.schema ||
    m.path !== GO_PACK_PILOT_PIN.packagePath ||
    m.packageRevision !== GO_PACK_PILOT_PIN.packageRevision ||
    m.contract !== GO_PACK_PILOT_PIN.contract ||
    m.author !== GO_PACK_PILOT_PIN.author ||
    m.compatibility.runtime !== GO_PACK_PILOT_PIN.runtime ||
    m.compatibility.minContract !== GO_PACK_PILOT_PIN.contract ||
    m.compatibility.maxContract !== GO_PACK_PILOT_PIN.contract
  ) {
    return fail("go_pack_identity_mismatch", `unexpected package identity or compatibility: ${m.path}@${m.packageRevision}`);
  }

  const expectedMatPaths = new Set(GO_PACK_PILOT_PIN.allowedMaterialFiles.map((n) => `materials/${n}`));
  if (
    offlineRes.materials.length !== expectedMatPaths.size ||
    !offlineRes.materials.every((mat) => expectedMatPaths.has(mat.path) && mat.verified)
  ) {
    return fail("go_pack_material_invalid", "verified material set does not match pinned go pack materials");
  }

  if (m.capabilities.length !== 1 || offlineRes.canonicalIds.length !== 1) {
    return fail("go_pack_identity_mismatch", "go pilot pack must declare exactly one capability");
  }
  const cap = m.capabilities[0]!;
  const canonicalRef = offlineRes.canonicalIds[0]!;
  const mk = cap.marker;
  const pinMk = GO_PACK_PILOT_PIN.marker;
  if (
    cap.localId !== GO_PACK_PILOT_PIN.capabilityLocalId ||
    cap.kind !== GO_PACK_PILOT_PIN.capabilityKind ||
    cap.contract !== GO_PACK_PILOT_PIN.contract ||
    cap.revision !== GO_PACK_PILOT_PIN.capabilityRevision ||
    canonicalRef !== GO_PACK_PILOT_PIN.capabilityRef ||
    mk.schema !== pinMk.schema ||
    mk.type !== pinMk.type ||
    mk.revision !== pinMk.revision ||
    mk.filename !== pinMk.filename ||
    mk.label !== pinMk.label ||
    mk.operator !== pinMk.operator
  ) {
    return fail("go_pack_marker_mismatch", `unexpected capability or marker: ${canonicalRef}`);
  }

  const rule: MarkerRule = {
    schema: mk.schema,
    type: mk.type,
    revision: mk.revision,
    filename: mk.filename,
    label: mk.label,
    operator: mk.operator,
  };

  const sourceRef: ExternalPackageSourceRef = {
    packagePath: m.path,
    packageRevision: m.packageRevision,
    capabilityRef: canonicalRef,
    manifestDigest: offlineRes.manifestDigest,
    executionAvailable: offlineRes.executionAvailable,
    trusted: offlineRes.authority.trusted,
    activated: offlineRes.authority.activated,
    grantedRights: offlineRes.authority.grantedRights,
    outcome: offlineRes.authority.outcome,
  };

  return {
    ok: true,
    rule,
    sourceRef,
    authority: offlineRes.authority,
    executionAvailable: offlineRes.executionAvailable,
    networkUsed: offlineRes.networkUsed,
    codeExecuted: offlineRes.codeExecuted,
    limitations: offlineRes.limitations,
    verifiedMaterials: offlineRes.materials.map((mat) => mat.path),
  };
}
