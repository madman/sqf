/**
 * Builder helper for declarative `ext-package/1` marker declaration packages.
 * Produces byte-identical canonical JSON to an independent non-SDK implementation
 * following the published specification.
 */

import {
  canonicalizeSdkJson,
  canonicalizeSdkJsonBytes,
  computeSdkDigest,
} from "./canonical.js";
import {
  EXT_SDK_CONTRACT_VERSION,
  EXT_SDK_ENVELOPE_SCHEMA,
  EXT_SDK_MARKER_SCHEMA,
  EXT_SDK_PACKAGE_SCHEMA,
  EXT_SDK_SUPPORTED_RUNTIME,
  type CreatedMarkerPackage,
  type CreateMarkerPackageInput,
  type ExtSdkMaterialRef,
  type ExtSdkPackageEnvelope,
  type ExtSdkPackageManifest,
} from "./types.js";
import { validateExtensionPackage } from "./validate.js";

export function createMarkerDeclarationPackage(
  input: CreateMarkerPackageInput,
): CreatedMarkerPackage {
  const materialsMap: Record<string, Uint8Array> = Object.create(null);
  const materialRefs: ExtSdkMaterialRef[] = [];

  for (const m of input.materials ?? []) {
    const bytes = new Uint8Array(m.bytes);
    materialsMap[m.path] = bytes;
    materialRefs.push({
      id: m.id,
      role: m.role,
      mediaType: m.mediaType,
      path: m.path,
      size: bytes.byteLength,
      digest: computeSdkDigest(bytes),
    });
  }

  const manifest: ExtSdkPackageManifest = {
    schema: EXT_SDK_PACKAGE_SCHEMA,
    path: input.path,
    packageRevision: input.packageRevision,
    contract: EXT_SDK_CONTRACT_VERSION,
    author: input.author,
    compatibility: {
      minContract: EXT_SDK_CONTRACT_VERSION,
      maxContract: EXT_SDK_CONTRACT_VERSION,
      runtime: EXT_SDK_SUPPORTED_RUNTIME,
      platforms: [...input.platforms],
    },
    capabilities: input.capabilities.map((c) => ({
      localId: c.localId,
      kind: "discovery-marker",
      contract: EXT_SDK_CONTRACT_VERSION,
      revision: c.revision,
      marker: {
        schema: EXT_SDK_MARKER_SCHEMA,
        type: c.marker.type,
        revision: c.marker.revision,
        filename: c.marker.filename,
        label: c.marker.label,
        operator: "regular-file-name",
      },
    })),
    materials: materialRefs,
  };

  const canonicalJson = canonicalizeSdkJson(manifest);
  const canonicalBytes = canonicalizeSdkJsonBytes(manifest);
  const checked = validateExtensionPackage(canonicalBytes);
  if (!checked.ok) {
    throw new Error(`Invalid marker declaration package (${checked.reason}): ${checked.detail}`);
  }

  const manifestDigest = checked.manifestDigest;
  const envelope: ExtSdkPackageEnvelope = {
    schema: EXT_SDK_ENVELOPE_SCHEMA,
    manifestDigest,
    manifest,
  };

  return {
    manifest,
    envelope,
    manifestDigest,
    canonicalJson,
    canonicalBytes,
    materials: materialsMap,
  };
}
