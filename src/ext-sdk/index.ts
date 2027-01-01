/**
 * Narrow public entrypoint for the SQF Extension SDK (`sqf/ext-sdk`).
 *
 * Exposes ONLY declarative `ext-package/1` / `ext-package-envelope/1` types,
 * canonicalization, creation, validation, and offline verification.
 * Internal SQF codecs, filesystem readers, provider runtimes, and Go-specific
 * adapters are deliberately NOT exported here.
 */

export {
  EXT_SDK_CONTRACT_VERSION,
  EXT_SDK_ENVELOPE_SCHEMA,
  EXT_SDK_MARKER_SCHEMA,
  EXT_SDK_MAX_JSON_DEPTH,
  EXT_SDK_MAX_PACKAGE_BYTES,
  EXT_SDK_PACKAGE_SCHEMA,
  EXT_SDK_SUPPORTED_RUNTIME,
  type CreatedMarkerPackage,
  type CreateMarkerPackageInput,
  type ExtSdkAuthorityState,
  type ExtSdkCapabilityKind,
  type ExtSdkCollectionEntry,
  type ExtSdkCollectionResult,
  type ExtSdkCompatibility,
  type ExtSdkFailure,
  type ExtSdkFailureReason,
  type ExtSdkMarkerCapability,
  type ExtSdkMarkerRule,
  type ExtSdkMaterialRef,
  type ExtSdkMaterialRole,
  type ExtSdkOfflineCheckResult,
  type ExtSdkOfflineCheckSuccess,
  type ExtSdkOfflineMaterialCheck,
  type ExtSdkPackageEnvelope,
  type ExtSdkPackageManifest,
  type ExtSdkRuntimeMode,
  type ExtSdkValidationResult,
  type ExtSdkValidationSuccess,
} from "./types.js";

export {
  canonicalizeSdkJson,
  canonicalizeSdkJsonBytes,
  canonicalSdkDigest,
  computeSdkDigest,
  parseStrictSdkJsonBytes,
} from "./canonical.js";

export { createMarkerDeclarationPackage } from "./create.js";

export {
  validateExtensionPackage,
  validateMarkerRule,
  validatePackageCollection,
  verifyExtensionPackageOffline,
} from "./validate.js";
