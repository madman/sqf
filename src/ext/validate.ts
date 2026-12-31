import {
  DECIMAL_NONNEG_RE,
  DECIMAL_POS_RE,
  expectArrayField,
  expectIntField,
  expectStringField,
  hasExactKeys,
  hasUniqueCanonicalItems,
  isDigest,
  isLocalLocator,
  isPathId,
  isPlainJsonObject,
  isSemver,
  isSimpleId,
} from "./canonical.js";
import type { JsonValue } from "../json/parse.js";
import type {
  AnyPolicyBundleSpec,
  ActivationSpec,
  AdoptionSpec,
  BootstrapSpec,
  BuildSuccessPolicyObligation,
  CapabilitySpec,
  CatalogEntry,
  CatalogSpec,
  DependencyGraph,
  DesiredRoot,
  DesiredSpec,
  EffectiveContext,
  ExtFailure,
  ExtensionDependency,
  ExtensionManifest,
  ExtensionVariant,
  FactoryPackSpec,
  GraphNode,
  LocalOptionsSpec,
  LockEvent,
  LockEventAction,
  LockRecord,
  LockSourceEntry,
  MarkerPin,
  MarkerRule,
  OwnerBinding,
  PolicyBundleSpec,
  PolicyBundleV2Spec,
  PolicyObligation,
  PolicyObligationV2,
  RequestedRight,
  ResolutionPolicy,
  SourceRecord,
  SupportedLanguage,
  WorkBinding,
} from "./types.js";

export type ValidateResult<T> = { readonly ok: true; readonly value: T } | ExtFailure;

function fail(reason: string, detail?: string): ExtFailure {
  return detail !== undefined ? { ok: false, reason, detail } : { ok: false, reason };
}

function validateCapabilityValue(value: JsonValue): CapabilitySpec | null {
  if (!isPlainJsonObject(value)) return null;
  if (!hasExactKeys(value, ["id", "point", "contract", "method", "methodRevision"])) return null;
  const id = expectStringField(value, "id");
  const point = expectStringField(value, "point");
  const contract = expectStringField(value, "contract");
  const method = expectStringField(value, "method");
  const methodRevision = expectStringField(value, "methodRevision");
  if (
    id === null || !isSimpleId(id) ||
    (point !== "discovery" && point !== "verification") ||
    contract !== "1.0.0" ||
    method === null || !isSimpleId(method) ||
    methodRevision === null || !isSemver(methodRevision)
  ) {
    return null;
  }
  return { id, point, contract, method, methodRevision };
}

function validateDependencyValue(value: JsonValue): ExtensionDependency | null {
  if (!isPlainJsonObject(value)) return null;
  if (!hasExactKeys(value, ["path", "revision"])) return null;
  const path = expectStringField(value, "path");
  const revision = expectStringField(value, "revision");
  if (path === null || !isPathId(path) || revision === null || !isSemver(revision)) return null;
  return { path, revision };
}

export function validateDesired(value: JsonValue): ValidateResult<DesiredSpec> {
  if (!isPlainJsonObject(value)) return fail("schema-desired");
  if (!hasExactKeys(value, ["schema", "scope", "platform", "roots"])) return fail("schema-desired");
  if (expectStringField(value, "schema") !== "desired/1") return fail("schema-desired");
  const scope = expectStringField(value, "scope");
  const platform = expectStringField(value, "platform");
  const rawRoots = expectArrayField(value, "roots");
  if (scope === null || !isSimpleId(scope) || platform === null || !isSimpleId(platform) || rawRoots === null) {
    return fail("schema-desired");
  }
  if (rawRoots.length < 1 || rawRoots.length > 64) return fail("schema-desired");
  const roots: DesiredRoot[] = [];
  for (const item of rawRoots) {
    if (!isPlainJsonObject(item) || !hasExactKeys(item, ["path", "revision", "capability"])) {
      return fail("schema-desired");
    }
    const path = expectStringField(item, "path");
    const revision = expectStringField(item, "revision");
    const rawCap = item.get("capability");
    if (path === null || !isPathId(path) || revision === null || !isSemver(revision) || rawCap === undefined) {
      return fail("schema-desired");
    }
    const capability = validateCapabilityValue(rawCap);
    if (capability === null) return fail("schema-desired");
    roots.push({ path, revision, capability });
  }
  if (!hasUniqueCanonicalItems(roots)) return fail("schema-desired");
  return { ok: true, value: { schema: "desired/1", scope, platform, roots } };
}

export function validatePolicy(value: JsonValue): ValidateResult<ResolutionPolicy> {
  if (!isPlainJsonObject(value)) return fail("schema-policy");
  if (!hasExactKeys(value, ["schema", "owners", "sources", "maxNodes"])) return fail("schema-policy");
  if (expectStringField(value, "schema") !== "policy/1") return fail("schema-policy");
  const rawOwners = expectArrayField(value, "owners");
  const rawSources = expectArrayField(value, "sources");
  const maxNodes = expectIntField(value, "maxNodes", 1n, 64n);
  if (rawOwners === null || rawSources === null || maxNodes === null) return fail("schema-policy");
  if (rawOwners.length < 1 || rawOwners.length > 64 || rawSources.length < 1 || rawSources.length > 64) {
    return fail("schema-policy");
  }
  const owners: OwnerBinding[] = [];
  for (const item of rawOwners) {
    if (!isPlainJsonObject(item) || !hasExactKeys(item, ["path", "authority"])) return fail("schema-policy");
    const path = expectStringField(item, "path");
    const authority = expectStringField(item, "authority");
    if (path === null || !isPathId(path) || authority === null || !isSimpleId(authority)) {
      return fail("schema-policy");
    }
    owners.push({ path, authority });
  }
  if (!hasUniqueCanonicalItems(owners)) return fail("schema-policy");
  const sources: string[] = [];
  for (const item of rawSources) {
    if (typeof item !== "string" || !isLocalLocator(item)) return fail("schema-policy");
    sources.push(item);
  }
  if (!hasUniqueCanonicalItems(sources)) return fail("schema-policy");
  return { ok: true, value: { schema: "policy/1", owners, sources, maxNodes } };
}

export function validateCatalog(value: JsonValue): ValidateResult<CatalogSpec> {
  if (!isPlainJsonObject(value)) return fail("schema-catalog");
  if (!hasExactKeys(value, ["schema", "entries"])) return fail("schema-catalog");
  if (expectStringField(value, "schema") !== "catalog/1") return fail("schema-catalog");
  const rawEntries = expectArrayField(value, "entries");
  if (rawEntries === null || rawEntries.length < 1 || rawEntries.length > 256) return fail("schema-catalog");
  const entries: CatalogEntry[] = [];
  for (const item of rawEntries) {
    if (!isPlainJsonObject(item) || !hasExactKeys(item, ["path", "revision", "locator", "manifestDigest"])) {
      return fail("schema-catalog");
    }
    const path = expectStringField(item, "path");
    const revision = expectStringField(item, "revision");
    const locator = expectStringField(item, "locator");
    const manifestDigest = expectStringField(item, "manifestDigest");
    if (
      path === null || !isPathId(path) ||
      revision === null || !isSemver(revision) ||
      locator === null || !isLocalLocator(locator) ||
      manifestDigest === null || !isDigest(manifestDigest)
    ) {
      return fail("schema-catalog");
    }
    entries.push({ path, revision, locator, manifestDigest });
  }
  if (!hasUniqueCanonicalItems(entries)) return fail("schema-catalog");
  return { ok: true, value: { schema: "catalog/1", entries } };
}

const VALID_RIGHTS = new Set<string>(["readSnapshot", "network", "secrets", "writeSubject"]);

export function validateManifest(value: JsonValue): ValidateResult<ExtensionManifest> {
  if (!isPlainJsonObject(value)) return fail("schema-manifest");
  if (
    !hasExactKeys(value, [
      "schema",
      "path",
      "revision",
      "authority",
      "variants",
      "capabilities",
      "dependencies",
      "requested",
    ])
  ) {
    return fail("schema-manifest");
  }
  if (expectStringField(value, "schema") !== "manifest/1") return fail("schema-manifest");
  const path = expectStringField(value, "path");
  const revision = expectStringField(value, "revision");
  const authority = expectStringField(value, "authority");
  const rawVariants = expectArrayField(value, "variants");
  const rawCapabilities = expectArrayField(value, "capabilities");
  const rawDependencies = expectArrayField(value, "dependencies");
  const rawRequested = expectArrayField(value, "requested");
  if (
    path === null || !isPathId(path) ||
    revision === null || !isSemver(revision) ||
    authority === null || !isSimpleId(authority) ||
    rawVariants === null || rawVariants.length < 1 || rawVariants.length > 64 ||
    rawCapabilities === null || rawCapabilities.length < 1 || rawCapabilities.length > 64 ||
    rawDependencies === null || rawDependencies.length > 64 ||
    rawRequested === null || rawRequested.length > 64
  ) {
    return fail("schema-manifest");
  }

  const variants: ExtensionVariant[] = [];
  for (const item of rawVariants) {
    if (!isPlainJsonObject(item) || !hasExactKeys(item, ["platform", "digest"])) return fail("schema-manifest");
    const platform = expectStringField(item, "platform");
    const digest = expectStringField(item, "digest");
    if (platform === null || !isSimpleId(platform) || digest === null || !isDigest(digest)) {
      return fail("schema-manifest");
    }
    variants.push({ platform, digest });
  }
  if (!hasUniqueCanonicalItems(variants)) return fail("schema-manifest");

  const capabilities: CapabilitySpec[] = [];
  for (const item of rawCapabilities) {
    const cap = validateCapabilityValue(item);
    if (cap === null) return fail("schema-manifest");
    capabilities.push(cap);
  }
  if (!hasUniqueCanonicalItems(capabilities)) return fail("schema-manifest");

  const dependencies: ExtensionDependency[] = [];
  for (const item of rawDependencies) {
    const dep = validateDependencyValue(item);
    if (dep === null) return fail("schema-manifest");
    dependencies.push(dep);
  }
  if (!hasUniqueCanonicalItems(dependencies)) return fail("schema-manifest");

  const requested: RequestedRight[] = [];
  for (const item of rawRequested) {
    if (typeof item !== "string" || !VALID_RIGHTS.has(item)) return fail("schema-manifest");
    requested.push(item as RequestedRight);
  }
  if (!hasUniqueCanonicalItems(requested)) return fail("schema-manifest");

  return {
    ok: true,
    value: { schema: "manifest/1", path, revision, authority, variants, capabilities, dependencies, requested },
  };
}

export function validateSourceRecord(value: JsonValue): ValidateResult<SourceRecord> {
  if (!isPlainJsonObject(value)) return fail("schema-source");
  if (!hasExactKeys(value, ["schema", "locator", "manifestDigest", "platform", "digest"])) {
    return fail("schema-source");
  }
  if (expectStringField(value, "schema") !== "source/1") return fail("schema-source");
  const locator = expectStringField(value, "locator");
  const manifestDigest = expectStringField(value, "manifestDigest");
  const platform = expectStringField(value, "platform");
  const digest = expectStringField(value, "digest");
  if (
    locator === null || !isLocalLocator(locator) ||
    manifestDigest === null || !isDigest(manifestDigest) ||
    platform === null || !isSimpleId(platform) ||
    digest === null || !isDigest(digest)
  ) {
    return fail("schema-source");
  }
  return { ok: true, value: { schema: "source/1", locator, manifestDigest, platform, digest } };
}

export function validateGraph(value: JsonValue): ValidateResult<DependencyGraph> {
  if (!isPlainJsonObject(value)) return fail("schema-graph");
  if (!hasExactKeys(value, ["schema", "nodes"])) return fail("schema-graph");
  if (expectStringField(value, "schema") !== "graph/1") return fail("schema-graph");
  const rawNodes = expectArrayField(value, "nodes");
  if (rawNodes === null || rawNodes.length < 1 || rawNodes.length > 64) return fail("schema-graph");
  const nodes: GraphNode[] = [];
  for (const item of rawNodes) {
    if (!isPlainJsonObject(item) || !hasExactKeys(item, ["path", "revision", "manifestDigest", "artifact", "dependencies"])) {
      return fail("schema-graph");
    }
    const path = expectStringField(item, "path");
    const revision = expectStringField(item, "revision");
    const manifestDigest = expectStringField(item, "manifestDigest");
    const artifact = expectStringField(item, "artifact");
    const rawDeps = expectArrayField(item, "dependencies");
    if (
      path === null || !isPathId(path) ||
      revision === null || !isSemver(revision) ||
      manifestDigest === null || !isDigest(manifestDigest) ||
      artifact === null || !isDigest(artifact) ||
      rawDeps === null || rawDeps.length > 64
    ) {
      return fail("schema-graph");
    }
    const dependencies: ExtensionDependency[] = [];
    for (const d of rawDeps) {
      const dep = validateDependencyValue(d);
      if (dep === null) return fail("schema-graph");
      dependencies.push(dep);
    }
    if (!hasUniqueCanonicalItems(dependencies)) return fail("schema-graph");
    nodes.push({ path, revision, manifestDigest, artifact, dependencies });
  }
  if (!hasUniqueCanonicalItems(nodes)) return fail("schema-graph");
  return { ok: true, value: { schema: "graph/1", nodes } };
}

export function validateLock(value: JsonValue): ValidateResult<LockRecord> {
  if (!isPlainJsonObject(value)) return fail("schema-lock");
  if (!hasExactKeys(value, ["schema", "scope", "platform", "desired", "policy", "graph", "sources"])) {
    return fail("schema-lock");
  }
  if (expectStringField(value, "schema") !== "lock/1") return fail("schema-lock");
  const scope = expectStringField(value, "scope");
  const platform = expectStringField(value, "platform");
  const desired = expectStringField(value, "desired");
  const policy = expectStringField(value, "policy");
  const graph = expectStringField(value, "graph");
  const rawSources = expectArrayField(value, "sources");
  if (
    scope === null || !isSimpleId(scope) ||
    platform === null || !isSimpleId(platform) ||
    desired === null || !isDigest(desired) ||
    policy === null || !isDigest(policy) ||
    graph === null || !isDigest(graph) ||
    rawSources === null || rawSources.length < 1 || rawSources.length > 64
  ) {
    return fail("schema-lock");
  }
  const sources: LockSourceEntry[] = [];
  for (const item of rawSources) {
    if (!isPlainJsonObject(item) || !hasExactKeys(item, ["path", "record"])) return fail("schema-lock");
    const path = expectStringField(item, "path");
    const rawRec = item.get("record");
    if (path === null || !isPathId(path) || rawRec === undefined) return fail("schema-lock");
    const rec = validateSourceRecord(rawRec);
    if (!rec.ok) return fail("schema-lock");
    sources.push({ path, record: rec.value });
  }
  if (!hasUniqueCanonicalItems(sources)) return fail("schema-lock");
  return { ok: true, value: { schema: "lock/1", scope, platform, desired, policy, graph, sources } };
}

export function validateEvent(value: JsonValue): ValidateResult<LockEvent> {
  if (!isPlainJsonObject(value)) return fail("schema-event");
  if (!hasExactKeys(value, ["schema", "previous", "lock", "action", "actor", "reason"])) {
    return fail("schema-event");
  }
  if (expectStringField(value, "schema") !== "event/1") return fail("schema-event");
  const rawPrev = value.get("previous");
  let previous: string | null;
  if (rawPrev === null) {
    previous = null;
  } else if (typeof rawPrev === "string" && isDigest(rawPrev)) {
    previous = rawPrev;
  } else {
    return fail("schema-event");
  }
  const lock = expectStringField(value, "lock");
  const action = expectStringField(value, "action");
  const actor = expectStringField(value, "actor");
  const reason = expectStringField(value, "reason");
  if (
    lock === null || !isDigest(lock) ||
    (action !== "create" && action !== "update" && action !== "rollback") ||
    actor === null || !isSimpleId(actor) ||
    reason === null || !isSimpleId(reason)
  ) {
    return fail("schema-event");
  }
  return { ok: true, value: { schema: "event/1", previous, lock, action: action as LockEventAction, actor, reason } };
}

export function validateWork(value: JsonValue): ValidateResult<WorkBinding> {
  if (!isPlainJsonObject(value)) return fail("schema-work");
  if (!hasExactKeys(value, ["schema", "job", "event", "lock"])) return fail("schema-work");
  if (expectStringField(value, "schema") !== "work/1") return fail("schema-work");
  const job = expectStringField(value, "job");
  const event = expectStringField(value, "event");
  const lock = expectStringField(value, "lock");
  if (job === null || !isSimpleId(job) || event === null || !isDigest(event) || lock === null || !isDigest(lock)) {
    return fail("schema-work");
  }
  return { ok: true, value: { schema: "work/1", job, event, lock } };
}

export function validateMarker(value: JsonValue): ValidateResult<MarkerRule> {
  if (!isPlainJsonObject(value)) return fail("schema-marker");
  if (!hasExactKeys(value, ["schema", "type", "revision", "filename", "label", "operator"])) {
    return fail("schema-marker");
  }
  if (expectStringField(value, "schema") !== "marker/1") return fail("schema-marker");
  const type = expectStringField(value, "type");
  const revision = expectStringField(value, "revision");
  const filename = expectStringField(value, "filename");
  const label = expectStringField(value, "label");
  const operator = expectStringField(value, "operator");
  if (
    type === null || !isPathId(type) ||
    revision === null || !isSemver(revision) ||
    filename === null || filename.length === 0 || filename.length > 128 || filename.includes("/") || filename.includes("\\") ||
    label === null || !isSimpleId(label) ||
    operator !== "regular-file-name"
  ) {
    return fail("schema-marker");
  }
  return { ok: true, value: { schema: "marker/1", type, revision, filename, label, operator } };
}

export function validateBootstrap(value: JsonValue): ValidateResult<BootstrapSpec> {
  if (!isPlainJsonObject(value)) return fail("schema-bootstrap");
  if (
    !hasExactKeys(value, [
      "schema",
      "factory",
      "pack",
      "adoption",
      "scope",
      "mode",
      "acquisition",
      "execution",
      "language",
      "allowLocal",
    ])
  ) {
    return fail("schema-bootstrap");
  }
  if (expectStringField(value, "schema") !== "bootstrap/1") return fail("schema-bootstrap");
  const factory = expectStringField(value, "factory");
  const pack = expectStringField(value, "pack");
  const adoption = expectStringField(value, "adoption");
  const scope = expectStringField(value, "scope");
  const mode = expectStringField(value, "mode");
  const acquisition = expectStringField(value, "acquisition");
  const execution = expectStringField(value, "execution");
  const language = expectStringField(value, "language");
  const rawAllowLocal = expectArrayField(value, "allowLocal");
  if (
    factory === null || !isSimpleId(factory) ||
    pack === null || !isDigest(pack) ||
    adoption === null || !isDigest(adoption) ||
    scope === null || !isSimpleId(scope) ||
    mode !== "locked" ||
    acquisition !== "offline" ||
    execution !== "core-only" ||
    (language !== "uk" && language !== "en") ||
    rawAllowLocal === null || rawAllowLocal.length > 32
  ) {
    return fail("schema-bootstrap");
  }
  const allowLocal: "language"[] = [];
  for (const item of rawAllowLocal) {
    if (item !== "language") return fail("schema-bootstrap");
    allowLocal.push("language");
  }
  if (!hasUniqueCanonicalItems(allowLocal)) return fail("schema-bootstrap");
  return {
    ok: true,
    value: {
      schema: "bootstrap/1",
      factory,
      pack,
      adoption,
      scope,
      mode,
      acquisition,
      execution,
      language: language as SupportedLanguage,
      allowLocal,
    },
  };
}

export function validateFactoryPack(value: JsonValue): ValidateResult<FactoryPackSpec> {
  if (!isPlainJsonObject(value)) return fail("schema-factory-pack");
  if (!hasExactKeys(value, ["schema", "path", "revision", "desired", "lock", "markers", "policy"])) {
    return fail("schema-factory-pack");
  }
  if (expectStringField(value, "schema") !== "factory-pack/1") return fail("schema-factory-pack");
  const path = expectStringField(value, "path");
  const revision = expectStringField(value, "revision");
  const desired = expectStringField(value, "desired");
  const lock = expectStringField(value, "lock");
  const rawMarkers = expectArrayField(value, "markers");
  const policy = expectStringField(value, "policy");
  if (
    path === null || !isPathId(path) ||
    revision === null || !isSemver(revision) ||
    desired === null || !isDigest(desired) ||
    lock === null || !isDigest(lock) ||
    rawMarkers === null || rawMarkers.length < 1 || rawMarkers.length > 32 ||
    policy === null || !isDigest(policy)
  ) {
    return fail("schema-factory-pack");
  }
  const markers: MarkerPin[] = [];
  for (const item of rawMarkers) {
    if (!isPlainJsonObject(item) || !hasExactKeys(item, ["type", "revision", "digest"])) {
      return fail("schema-factory-pack");
    }
    const type = expectStringField(item, "type");
    const mrev = expectStringField(item, "revision");
    const digest = expectStringField(item, "digest");
    if (type === null || !isPathId(type) || mrev === null || !isSemver(mrev) || digest === null || !isDigest(digest)) {
      return fail("schema-factory-pack");
    }
    markers.push({ type, revision: mrev, digest });
  }
  if (!hasUniqueCanonicalItems(markers)) return fail("schema-factory-pack");
  return {
    ok: true,
    value: { schema: "factory-pack/1", path, revision, desired, lock, markers, policy },
  };
}

const RULE_REVISION_RE = /^(?:0|[1-9][0-9]*)(?:\.(?:0|[1-9][0-9]*)\.(?:0|[1-9][0-9]*)(?:-[a-z0-9.-]+)?)?$/;
const SLASH_ID_RE = /^[A-Za-z0-9][A-Za-z0-9._\x2f-]{0,127}$/;
const PLATFORM_PAIR_RE = /^[a-z0-9_-]+\/[a-z0-9_-]+$/;
const SAFE_REL_POSIX_PATH_RE = /^[A-Za-z0-9._-]+(?:\x2f[A-Za-z0-9._-]+)*$/;

function isSafeRelPosixPath(value: string): boolean {
  if (value.length === 0 || value.length > 240) return false;
  if (!SAFE_REL_POSIX_PATH_RE.test(value)) return false;
  return value.split("/").every((seg) => seg !== "." && seg !== "..");
}

function validateDemoP95Obligation(item: JsonValue): PolicyObligation | null {
  if (
    !isPlainJsonObject(item) ||
    !hasExactKeys(item, ["id", "target", "rps", "limitMs", "method", "methodRevision", "rule", "ruleRevision"])
  ) {
    return null;
  }
  const id = expectStringField(item, "id");
  const target = expectStringField(item, "target");
  const rps = expectStringField(item, "rps");
  const limitMs = expectStringField(item, "limitMs");
  const method = expectStringField(item, "method");
  const methodRevision = expectStringField(item, "methodRevision");
  const rule = expectStringField(item, "rule");
  const ruleRevision = expectStringField(item, "ruleRevision");
  if (
    id === null || !isSimpleId(id) ||
    target === null || !isSimpleId(target) ||
    rps === null || !DECIMAL_POS_RE.test(rps) ||
    limitMs === null || (limitMs !== "Unknown" && !DECIMAL_NONNEG_RE.test(limitMs)) ||
    method === null || !isSimpleId(method) ||
    methodRevision === null || !isSemver(methodRevision) ||
    rule !== "demo.p95" ||
    ruleRevision !== "1"
  ) {
    return null;
  }
  return { id, target, rps, limitMs, method, methodRevision, rule, ruleRevision };
}

function validateBuildSuccessObligation(item: JsonValue): BuildSuccessPolicyObligation | null {
  if (
    !isPlainJsonObject(item) ||
    !hasExactKeys(item, [
      "id",
      "target",
      "method",
      "methodRevision",
      "rule",
      "ruleRevision",
      "platform",
      "cgo",
      "tags",
      "flags",
      "toolchain",
      "moduleDigest",
      "network",
      "cache",
      "boundary",
      "path",
      "output",
      "requires",
      "limitSeconds",
      "providerBinding",
    ])
  ) {
    return null;
  }
  const id = expectStringField(item, "id");
  const target = expectStringField(item, "target");
  const method = expectStringField(item, "method");
  const methodRevision = expectStringField(item, "methodRevision");
  const rule = expectStringField(item, "rule");
  const ruleRevision = expectStringField(item, "ruleRevision");
  const platform = expectStringField(item, "platform");
  const cgo = expectIntField(item, "cgo", 0n, 1n);
  const rawTags = expectArrayField(item, "tags");
  const rawFlags = expectArrayField(item, "flags");
  const toolchain = expectStringField(item, "toolchain");
  const moduleDigest = expectStringField(item, "moduleDigest");
  const network = expectStringField(item, "network");
  const cache = expectStringField(item, "cache");
  const boundary = expectStringField(item, "boundary");
  const path = expectStringField(item, "path");
  const output = expectStringField(item, "output");
  const requires = expectStringField(item, "requires");
  const limitSeconds = expectIntField(item, "limitSeconds", 1n, 86400n);
  const providerBinding = expectStringField(item, "providerBinding");

  if (
    id === null || !isSimpleId(id) ||
    target === null || !isSimpleId(target) ||
    method === null || !isSimpleId(method) ||
    methodRevision === null || !SLASH_ID_RE.test(methodRevision) ||
    rule !== "build.success" ||
    ruleRevision === null || !RULE_REVISION_RE.test(ruleRevision) ||
    platform === null || !PLATFORM_PAIR_RE.test(platform) ||
    (cgo !== 0 && cgo !== 1) ||
    rawTags === null || rawTags.length > 64 ||
    rawFlags === null || rawFlags.length > 64 ||
    toolchain === null || toolchain.length === 0 || toolchain.length > 128 ||
    moduleDigest === null || !isDigest(moduleDigest) ||
    network === null || network.length === 0 || network.length > 64 ||
    cache === null || cache.length === 0 || cache.length > 64 ||
    boundary === null || boundary.length === 0 || boundary.length > 64 ||
    path === null || !isSafeRelPosixPath(path) ||
    output === null || !isSafeRelPosixPath(output) ||
    requires === null || requires.length === 0 || requires.length > 64 ||
    limitSeconds === null ||
    providerBinding === null || !SLASH_ID_RE.test(providerBinding)
  ) {
    return null;
  }

  const tags: string[] = [];
  for (const t of rawTags) {
    if (typeof t !== "string" || t.length === 0 || t.length > 64) return null;
    tags.push(t);
  }
  const flags: string[] = [];
  for (const f of rawFlags) {
    if (typeof f !== "string" || f.length === 0 || f.length > 128) return null;
    flags.push(f);
  }

  return {
    id,
    target,
    method,
    methodRevision,
    rule,
    ruleRevision,
    platform,
    cgo,
    tags,
    flags,
    toolchain,
    moduleDigest,
    network,
    cache,
    boundary,
    path,
    output,
    requires,
    limitSeconds,
    providerBinding,
  };
}

export function validatePolicyBundleV1(value: JsonValue): ValidateResult<PolicyBundleSpec> {
  if (!isPlainJsonObject(value)) return fail("schema-policy-bundle");
  if (!hasExactKeys(value, ["schema", "path", "revision", "obligations"])) return fail("schema-policy-bundle");
  if (expectStringField(value, "schema") !== "policy-bundle/1") return fail("schema-policy-bundle");
  const path = expectStringField(value, "path");
  const revision = expectStringField(value, "revision");
  const rawObligations = expectArrayField(value, "obligations");
  if (
    path === null || !isPathId(path) ||
    revision === null || !isSemver(revision) ||
    rawObligations === null || rawObligations.length < 1 || rawObligations.length > 32
  ) {
    return fail("schema-policy-bundle");
  }
  const obligations: PolicyObligation[] = [];
  for (const item of rawObligations) {
    const ob = validateDemoP95Obligation(item);
    if (ob === null) return fail("schema-policy-bundle");
    obligations.push(ob);
  }
  if (!hasUniqueCanonicalItems(obligations)) return fail("schema-policy-bundle");
  return { ok: true, value: { schema: "policy-bundle/1", path, revision, obligations } };
}

export function validatePolicyBundleV2(value: JsonValue): ValidateResult<PolicyBundleV2Spec> {
  if (!isPlainJsonObject(value)) return fail("schema-policy-bundle");
  if (!hasExactKeys(value, ["schema", "path", "revision", "obligations"])) return fail("schema-policy-bundle");
  if (expectStringField(value, "schema") !== "policy-bundle/2") return fail("schema-policy-bundle");
  const path = expectStringField(value, "path");
  const revision = expectStringField(value, "revision");
  const rawObligations = expectArrayField(value, "obligations");
  if (
    path === null || !isPathId(path) ||
    revision === null || !isSemver(revision) ||
    rawObligations === null || rawObligations.length < 1 || rawObligations.length > 32
  ) {
    return fail("schema-policy-bundle");
  }
  const obligations: PolicyObligationV2[] = [];
  const seenIds = new Set<string>();
  for (const item of rawObligations) {
    if (!isPlainJsonObject(item)) return fail("schema-policy-bundle");
    const rule = expectStringField(item, "rule");
    const ob =
      rule === "demo.p95"
        ? validateDemoP95Obligation(item)
        : rule === "build.success"
          ? validateBuildSuccessObligation(item)
          : null;
    if (ob === null || seenIds.has(ob.id)) return fail("schema-policy-bundle");
    seenIds.add(ob.id);
    obligations.push(ob);
  }
  if (!hasUniqueCanonicalItems(obligations)) return fail("schema-policy-bundle");
  return { ok: true, value: { schema: "policy-bundle/2", path, revision, obligations } };
}

export function validatePolicyBundle(value: JsonValue): ValidateResult<AnyPolicyBundleSpec> {
  if (!isPlainJsonObject(value)) return fail("schema-policy-bundle");
  const schema = expectStringField(value, "schema");
  if (schema === "policy-bundle/1") return validatePolicyBundleV1(value);
  if (schema === "policy-bundle/2") return validatePolicyBundleV2(value);
  return fail("schema-policy-bundle");
}

export function validateAdoption(value: JsonValue): ValidateResult<AdoptionSpec> {
  if (!isPlainJsonObject(value)) return fail("schema-adoption");
  if (!hasExactKeys(value, ["schema", "id", "issuer", "policy", "pack", "scope", "state"])) {
    return fail("schema-adoption");
  }
  if (expectStringField(value, "schema") !== "adoption/1") return fail("schema-adoption");
  const id = expectStringField(value, "id");
  const issuer = expectStringField(value, "issuer");
  const policy = expectStringField(value, "policy");
  const pack = expectStringField(value, "pack");
  const scope = expectStringField(value, "scope");
  const state = expectStringField(value, "state");
  if (
    id === null || !isSimpleId(id) ||
    issuer === null || !isSimpleId(issuer) ||
    policy === null || !isDigest(policy) ||
    pack === null || !isDigest(pack) ||
    scope === null || !isSimpleId(scope) ||
    (state !== "adopted" && state !== "withdrawn")
  ) {
    return fail("schema-adoption");
  }
  return { ok: true, value: { schema: "adoption/1", id, issuer, policy, pack, scope, state } };
}

export function validateActivation(value: JsonValue): ValidateResult<ActivationSpec> {
  if (!isPlainJsonObject(value)) return fail("schema-activation");
  if (!hasExactKeys(value, ["schema", "id", "adoption", "product", "scope", "state"])) {
    return fail("schema-activation");
  }
  if (expectStringField(value, "schema") !== "activation/1") return fail("schema-activation");
  const id = expectStringField(value, "id");
  const adoption = expectStringField(value, "adoption");
  const product = expectStringField(value, "product");
  const scope = expectStringField(value, "scope");
  const state = expectStringField(value, "state");
  if (
    id === null || !isSimpleId(id) ||
    adoption === null || !isDigest(adoption) ||
    product === null || !isSimpleId(product) ||
    scope === null || !isSimpleId(scope) ||
    (state !== "active" && state !== "inactive")
  ) {
    return fail("schema-activation");
  }
  return { ok: true, value: { schema: "activation/1", id, adoption, product, scope, state } };
}

export function validateLocalOptions(value: JsonValue): ValidateResult<LocalOptionsSpec> {
  if (!isPlainJsonObject(value)) return fail("schema-local-options");
  if (!hasExactKeys(value, ["schema", "language"])) return fail("schema-local-options");
  if (expectStringField(value, "schema") !== "local-options/1") return fail("schema-local-options");
  const language = expectStringField(value, "language");
  if (language !== "uk" && language !== "en") return fail("schema-local-options");
  return { ok: true, value: { schema: "local-options/1", language: language as SupportedLanguage } };
}

export function validateEffective(value: JsonValue): ValidateResult<EffectiveContext> {
  if (!isPlainJsonObject(value)) return fail("schema-effective");
  if (
    !hasExactKeys(value, [
      "schema",
      "product",
      "pack",
      "bootstrap",
      "adoption",
      "activation",
      "lock",
      "context",
      "policy",
      "plan",
      "language",
      "languageSource",
      "verifier",
      "criticality",
      "baseline",
      "decision",
    ])
  ) {
    return fail("schema-effective");
  }
  if (expectStringField(value, "schema") !== "effective/1") return fail("schema-effective");
  const product = expectStringField(value, "product");
  const pack = expectStringField(value, "pack");
  const bootstrap = expectStringField(value, "bootstrap");
  const adoption = expectStringField(value, "adoption");
  const activation = expectStringField(value, "activation");
  const lock = expectStringField(value, "lock");
  const context = expectStringField(value, "context");
  const policy = expectStringField(value, "policy");
  const plan = expectStringField(value, "plan");
  const language = expectStringField(value, "language");
  const languageSource = expectStringField(value, "languageSource");
  const verifier = expectStringField(value, "verifier");
  const criticality = expectStringField(value, "criticality");
  const baseline = value.get("baseline");
  const decision = value.get("decision");
  if (
    product === null || !isSimpleId(product) ||
    pack === null || !isDigest(pack) ||
    bootstrap === null || !isDigest(bootstrap) ||
    adoption === null || !isDigest(adoption) ||
    activation === null || !isDigest(activation) ||
    lock === null || !isDigest(lock) ||
    context === null || !isDigest(context) ||
    policy === null || !isDigest(policy) ||
    plan === null || !isDigest(plan) ||
    (language !== "uk" && language !== "en") ||
    (languageSource !== "factory" && languageSource !== "project") ||
    verifier !== "import-only" ||
    criticality !== "Unknown" ||
    baseline !== null ||
    decision !== null
  ) {
    return fail("schema-effective");
  }
  return {
    ok: true,
    value: {
      schema: "effective/1",
      product,
      pack,
      bootstrap,
      adoption,
      activation,
      lock,
      context,
      policy,
      plan,
      language: language as SupportedLanguage,
      languageSource,
      verifier,
      criticality,
      baseline: null,
      decision: null,
    },
  };
}
