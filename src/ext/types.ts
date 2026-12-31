// Closed contract types for B-EXT-02 (E-02, E-03, E-07 profiles).

export type CapabilityPoint = "discovery" | "verification";
export type RequestedRight = "readSnapshot" | "network" | "secrets" | "writeSubject";
export type SupportedLanguage = "uk" | "en";
export type LanguageSource = "factory" | "project";
export type LockEventAction = "create" | "update" | "rollback";

export interface CapabilitySpec {
  readonly id: string;
  readonly point: CapabilityPoint;
  readonly contract: "1.0.0";
  readonly method: string;
  readonly methodRevision: string;
}

export interface DesiredRoot {
  readonly path: string;
  readonly revision: string;
  readonly capability: CapabilitySpec;
}

export interface DesiredSpec {
  readonly schema: "desired/1";
  readonly scope: string;
  readonly platform: string;
  readonly roots: readonly DesiredRoot[];
}

export interface OwnerBinding {
  readonly path: string;
  readonly authority: string;
}

export interface ResolutionPolicy {
  readonly schema: "policy/1";
  readonly owners: readonly OwnerBinding[];
  readonly sources: readonly string[];
  readonly maxNodes: number;
}

export interface CatalogEntry {
  readonly path: string;
  readonly revision: string;
  readonly locator: string;
  readonly manifestDigest: string;
}

export interface CatalogSpec {
  readonly schema: "catalog/1";
  readonly entries: readonly CatalogEntry[];
}

export interface ExtensionVariant {
  readonly platform: string;
  readonly digest: string;
}

export interface ExtensionDependency {
  readonly path: string;
  readonly revision: string;
}

export interface ExtensionManifest {
  readonly schema: "manifest/1";
  readonly path: string;
  readonly revision: string;
  readonly authority: string;
  readonly variants: readonly ExtensionVariant[];
  readonly capabilities: readonly CapabilitySpec[];
  readonly dependencies: readonly ExtensionDependency[];
  readonly requested: readonly RequestedRight[];
}

export interface SourceRecord {
  readonly schema: "source/1";
  readonly locator: string;
  readonly manifestDigest: string;
  readonly platform: string;
  readonly digest: string;
}

export interface GraphNode {
  readonly path: string;
  readonly revision: string;
  readonly manifestDigest: string;
  readonly artifact: string;
  readonly dependencies: readonly ExtensionDependency[];
}

export interface DependencyGraph {
  readonly schema: "graph/1";
  readonly nodes: readonly GraphNode[];
}

export interface LockSourceEntry {
  readonly path: string;
  readonly record: SourceRecord;
}

export interface LockRecord {
  readonly schema: "lock/1";
  readonly scope: string;
  readonly platform: string;
  readonly desired: string;
  readonly policy: string;
  readonly graph: string;
  readonly sources: readonly LockSourceEntry[];
}

export interface LockEvent {
  readonly schema: "event/1";
  readonly action: LockEventAction;
  readonly previous: string | null;
  readonly lock: string;
  readonly actor: string;
  readonly reason: string;
}

export interface WorkBinding {
  readonly schema: "work/1";
  readonly job: string;
  readonly event: string;
  readonly lock: string;
}

export interface MarkerRule {
  readonly schema: "marker/1";
  readonly type: string;
  readonly revision: string;
  readonly filename: string;
  readonly label: string;
  readonly operator: "regular-file-name";
}

export interface MarkerPin {
  readonly type: string;
  readonly revision: string;
  readonly digest: string;
}

export interface BootstrapSpec {
  readonly schema: "bootstrap/1";
  readonly factory: string;
  readonly pack: string;
  readonly adoption: string;
  readonly scope: string;
  readonly mode: "locked";
  readonly acquisition: "offline";
  readonly execution: "core-only";
  readonly language: SupportedLanguage;
  readonly allowLocal: readonly "language"[];
}

export interface FactoryPackSpec {
  readonly schema: "factory-pack/1";
  readonly path: string;
  readonly revision: string;
  readonly desired: string;
  readonly lock: string;
  readonly markers: readonly MarkerPin[];
  readonly policy: string;
}

export interface PolicyObligation {
  readonly id: string;
  readonly target: string;
  readonly rps: string;
  readonly limitMs: string;
  readonly method: string;
  readonly methodRevision: string;
  readonly rule: "demo.p95";
  readonly ruleRevision: "1";
}

export interface BuildSuccessPolicyObligation {
  readonly id: string;
  readonly target: string;
  readonly method: string;
  readonly methodRevision: string;
  readonly rule: "build.success";
  readonly ruleRevision: string;
  readonly platform: string;
  readonly cgo: 0 | 1;
  readonly tags: readonly string[];
  readonly flags: readonly string[];
  readonly toolchain: string;
  readonly moduleDigest: string;
  readonly network: string;
  readonly cache: string;
  readonly boundary: string;
  readonly path: string;
  readonly output: string;
  readonly requires: string;
  readonly limitSeconds: number;
  readonly providerBinding: string;
}

export type PolicyObligationV2 = PolicyObligation | BuildSuccessPolicyObligation;

export interface PolicyBundleSpec {
  readonly schema: "policy-bundle/1";
  readonly path: string;
  readonly revision: string;
  readonly obligations: readonly PolicyObligation[];
}

export interface PolicyBundleV2Spec {
  readonly schema: "policy-bundle/2";
  readonly path: string;
  readonly revision: string;
  readonly obligations: readonly PolicyObligationV2[];
}

export type AnyPolicyBundleSpec = PolicyBundleSpec | PolicyBundleV2Spec;

export interface AdoptionSpec {
  readonly schema: "adoption/1";
  readonly id: string;
  readonly issuer: string;
  readonly policy: string;
  readonly pack: string;
  readonly scope: string;
  readonly state: "adopted" | "withdrawn";
}

export interface ActivationSpec {
  readonly schema: "activation/1";
  readonly id: string;
  readonly adoption: string;
  readonly product: string;
  readonly scope: string;
  readonly state: "active" | "inactive";
}

export interface LocalOptionsSpec {
  readonly schema: "local-options/1";
  readonly language: SupportedLanguage;
}

export interface EffectiveContext {
  readonly schema: "effective/1";
  readonly product: string;
  readonly pack: string;
  readonly bootstrap: string;
  readonly adoption: string;
  readonly activation: string;
  readonly lock: string;
  readonly context: string;
  readonly policy: string;
  readonly plan: string;
  readonly language: SupportedLanguage;
  readonly languageSource: LanguageSource;
  readonly verifier: "import-only";
  readonly criticality: "Unknown";
  readonly baseline: null;
  readonly decision: null;
}

export interface ExtFailure {
  readonly ok: false;
  readonly reason: string;
  readonly detail?: string;
}

/**
 * Explicit caller-provided trust anchor for E-07 bootstrap verification.
 * Never derived from untrusted repository files, directory names, go.mod, or Git remotes.
 */
export interface BootstrapTrustAnchor {
  /** Independent expected SHA-256 digest of the canonical bootstrap/1 document. */
  readonly trustedBootstrapDigest: string;
  /** Authorized adoption issuer identifiers (e.g., requirements owner IDs). */
  readonly authorizedAdopters: readonly string[];
  /** Product identity from the external trusted binding. */
  readonly expectedProduct: string;
  /** Scope identity from the external trusted binding. */
  readonly expectedScope: string;
  /** Activation ID authorized outside the product by the factory operator. */
  readonly expectedActivationId: string | null;
}

export interface ExtReplayManifest {
  readonly schema: "sqf-ext-replay/1";
  readonly work: WorkBinding;
  readonly eventDigest: string;
  readonly lockDigest: string;
  readonly graphDigest: string;
  readonly effectiveDigest: string;
  readonly subjectDigest: string;
  readonly manifestDigest: string;
  readonly objectDigests: readonly string[];
  readonly historicalOnly: true;
  readonly assessmentStatus: "not-assessed";
}
