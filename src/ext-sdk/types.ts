/**
 * Public closed contract types for SQF Extension SDK v1 (`ext-sdk/1`).
 *
 * This surface describes declarative extension packages and `marker/1` discovery
 * capabilities only. It confers NO trust, NO execution rights, NO policy
 * activation, and NO normative Outcome (Pass/Fail).
 */

export const EXT_SDK_PACKAGE_SCHEMA = "ext-package/1" as const;
export const EXT_SDK_ENVELOPE_SCHEMA = "ext-package-envelope/1" as const;
export const EXT_SDK_MARKER_SCHEMA = "marker/1" as const;
export const EXT_SDK_CONTRACT_VERSION = "1.0.0" as const;
export const EXT_SDK_SUPPORTED_RUNTIME = "declarative-only" as const;
export const EXT_SDK_MAX_PACKAGE_BYTES = 1048576;
export const EXT_SDK_MAX_JSON_DEPTH = 32;

export type ExtSdkCapabilityKind = "discovery-marker";
export type ExtSdkRuntimeMode = "declarative-only";
export type ExtSdkMaterialRole = "marker-spec" | "documentation" | "test-vector";

export interface ExtSdkMarkerRule {
  readonly schema: "marker/1";
  readonly type: string;
  readonly revision: string;
  readonly filename: string;
  readonly label: string;
  readonly operator: "regular-file-name";
}

export interface ExtSdkCompatibility {
  readonly minContract: "1.0.0";
  readonly maxContract: "1.0.0";
  readonly runtime: ExtSdkRuntimeMode;
  readonly platforms: readonly string[];
}

export interface ExtSdkMaterialRef {
  readonly id: string;
  readonly role: ExtSdkMaterialRole;
  readonly mediaType: string;
  readonly path: string;
  readonly size: number;
  readonly digest: string;
}

export interface ExtSdkMarkerCapability {
  readonly localId: string;
  readonly kind: ExtSdkCapabilityKind;
  readonly contract: "1.0.0";
  readonly revision: string;
  readonly marker: ExtSdkMarkerRule;
}

/**
 * Self-contained manifest payload (`ext-package/1`).
 * Deliberately contains NO `manifestDigest` field to avoid self-reference.
 * Its digest is `sha256:` over the canonical UTF-8 JSON bytes of this object.
 */
export interface ExtSdkPackageManifest {
  readonly schema: "ext-package/1";
  readonly path: string;
  readonly packageRevision: string;
  readonly contract: "1.0.0";
  readonly author: string;
  readonly compatibility: ExtSdkCompatibility;
  readonly capabilities: readonly ExtSdkMarkerCapability[];
  readonly materials: readonly ExtSdkMaterialRef[];
}

/**
 * Outer transport envelope (`ext-package-envelope/1`) that pairs an
 * `ext-package/1` manifest with its externally computed `manifestDigest`.
 */
export interface ExtSdkPackageEnvelope {
  readonly schema: "ext-package-envelope/1";
  readonly manifestDigest: string;
  readonly manifest: ExtSdkPackageManifest;
}

export type ExtSdkFailureReason =
  | "size"
  | "invalid-utf8"
  | "invalid-json"
  | "duplicate-key"
  | "depth-or-encoding-exceeded"
  | "unsupported-schema"
  | "unsupported-contract"
  | "unsupported-runtime"
  | "authority-field-forbidden"
  | "schema-invalid"
  | "invalid-path"
  | "invalid-id"
  | "invalid-revision"
  | "invalid-digest"
  | "duplicate-capability-id"
  | "duplicate-material"
  | "duplicate-identity"
  | "ambiguous-identity"
  | "manifest-digest-mismatch"
  | "missing-material"
  | "material-size-mismatch"
  | "material-digest-mismatch";

export interface ExtSdkFailure {
  readonly ok: false;
  readonly reason: ExtSdkFailureReason;
  readonly detail: string;
}

export interface ExtSdkAuthorityState {
  readonly trusted: false;
  readonly executable: false;
  readonly activated: false;
  readonly grantedRights: readonly [];
  readonly assessmentStatus: "not-assessed";
  readonly outcome: null;
}

export interface ExtSdkValidationSuccess {
  readonly ok: true;
  readonly status: "accepted-structure";
  readonly manifest: ExtSdkPackageManifest;
  readonly manifestDigest: string;
  readonly canonicalJson: string;
  readonly canonicalBytes: Uint8Array;
  readonly canonicalIds: readonly string[];
  readonly executionAvailable: false;
  readonly authority: ExtSdkAuthorityState;
  readonly limitations: readonly string[];
}

export type ExtSdkValidationResult = ExtSdkValidationSuccess | ExtSdkFailure;

export interface ExtSdkOfflineMaterialCheck {
  readonly id: string;
  readonly path: string;
  readonly size: number;
  readonly digest: string;
  readonly verified: true;
}

export interface ExtSdkOfflineCheckSuccess {
  readonly ok: true;
  readonly status: "accepted-structure";
  readonly manifest: ExtSdkPackageManifest;
  readonly manifestDigest: string;
  readonly canonicalBytes: Uint8Array;
  readonly canonicalIds: readonly string[];
  readonly materials: readonly ExtSdkOfflineMaterialCheck[];
  readonly networkUsed: false;
  readonly codeExecuted: false;
  readonly executionAvailable: false;
  readonly authority: ExtSdkAuthorityState;
  readonly limitations: readonly string[];
}

export type ExtSdkOfflineCheckResult = ExtSdkOfflineCheckSuccess | ExtSdkFailure;

export interface ExtSdkCollectionEntry {
  readonly path: string;
  readonly packageRevision: string;
  readonly localId: string;
  readonly canonicalRef: string;
  readonly manifestDigest: string;
}

export type ExtSdkCollectionResult =
  | {
      readonly ok: true;
      readonly packages: readonly ExtSdkValidationSuccess[];
      readonly entries: readonly ExtSdkCollectionEntry[];
      readonly authority: ExtSdkAuthorityState;
    }
  | ExtSdkFailure;

export interface CreateMarkerPackageInput {
  readonly path: string;
  readonly packageRevision: string;
  readonly author: string;
  readonly platforms: readonly string[];
  readonly capabilities: readonly {
    readonly localId: string;
    readonly revision: string;
    readonly marker: {
      readonly type: string;
      readonly revision: string;
      readonly filename: string;
      readonly label: string;
    };
  }[];
  readonly materials?: readonly {
    readonly id: string;
    readonly role: ExtSdkMaterialRole;
    readonly mediaType: string;
    readonly path: string;
    readonly bytes: Uint8Array;
  }[];
}

export interface CreatedMarkerPackage {
  readonly manifest: ExtSdkPackageManifest;
  readonly envelope: ExtSdkPackageEnvelope;
  readonly manifestDigest: string;
  readonly canonicalJson: string;
  readonly canonicalBytes: Uint8Array;
  readonly materials: Readonly<Record<string, Uint8Array>>;
}
