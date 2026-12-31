import {
  canonicalDigest,
  canonicalJsonBytes,
  canonicalJsonString,
  compareAscii,
  isDigest,
  isSimpleId,
  parseStrictExtJsonBytes,
  sha256Digest,
} from "./canonical.js";
import type {
  CapabilitySpec,
  CatalogEntry,
  CatalogSpec,
  DependencyGraph,
  DesiredRoot,
  DesiredSpec,
  ExtFailure,
  ExtensionDependency,
  ExtensionManifest,
  GraphNode,
  LockEvent,
  LockEventAction,
  LockRecord,
  LockSourceEntry,
  OwnerBinding,
  ResolutionPolicy,
  SourceRecord,
  WorkBinding,
} from "./types.js";
import {
  validateCatalog,
  validateDesired,
  validateEvent,
  validateGraph,
  validateLock,
  validateManifest,
  validatePolicy,
  validateSourceRecord,
  validateWork,
} from "./validate.js";

function fail(reason: string, detail?: string): ExtFailure {
  return detail !== undefined ? { ok: false, reason, detail } : { ok: false, reason };
}

export interface ResolveLocalLockInput {
  readonly desiredBytes: Uint8Array;
  readonly policyBytes: Uint8Array;
  readonly catalogBytes: Uint8Array;
  /** Content-addressed blob map: digest ("sha256:...") -> raw bytes. */
  readonly blobs: ReadonlyMap<string, Uint8Array>;
}

export interface ResolveLocalLockSuccess {
  readonly ok: true;
  readonly lockDigest: string;
  readonly graphDigest: string;
  readonly desiredDigest: string;
  readonly policyDigest: string;
  readonly graph: DependencyGraph;
  readonly lock: LockRecord;
  /** Immutable content-addressed store (original manifest/artifact bytes + canonical derived objects). */
  readonly objects: Map<string, Uint8Array>;
}

export type ResolveLocalLockResult = ResolveLocalLockSuccess | ExtFailure;

function fetchAndVerifyBlob(
  blobs: ReadonlyMap<string, Uint8Array>,
  digest: string,
): { readonly ok: true; readonly bytes: Uint8Array } | ExtFailure {
  if (!isDigest(digest)) return fail("invalid-digest", digest);
  const bytes = blobs.get(digest);
  if (bytes === undefined) return fail("missing-bytes", digest);
  const actual = sha256Digest(bytes);
  if (actual !== digest) return fail("integrity", digest);
  return { ok: true, bytes };
}

function sameCapability(a: CapabilitySpec, b: CapabilitySpec): boolean {
  return (
    a.id === b.id &&
    a.point === b.point &&
    a.contract === b.contract &&
    a.method === b.method &&
    a.methodRevision === b.methodRevision
  );
}

function compareRoots(a: DesiredRoot, b: DesiredRoot): number {
  return (
    compareAscii(a.path, b.path) ||
    compareAscii(a.revision, b.revision) ||
    compareAscii(a.capability.id, b.capability.id)
  );
}

export function resolveLocalLock(input: ResolveLocalLockInput): ResolveLocalLockResult {
  const parsedDesired = parseStrictExtJsonBytes(input.desiredBytes);
  if (!parsedDesired.ok) return parsedDesired;
  const valDesired = validateDesired(parsedDesired.value);
  if (!valDesired.ok) return valDesired;

  const parsedPolicy = parseStrictExtJsonBytes(input.policyBytes);
  if (!parsedPolicy.ok) return parsedPolicy;
  const valPolicy = validatePolicy(parsedPolicy.value);
  if (!valPolicy.ok) return valPolicy;

  const parsedCatalog = parseStrictExtJsonBytes(input.catalogBytes);
  if (!parsedCatalog.ok) return parsedCatalog;
  const valCatalog = validateCatalog(parsedCatalog.value);
  if (!valCatalog.ok) return valCatalog;

  // Normalize copies in E-03 order without mutating caller data.
  const desired: DesiredSpec = {
    schema: "desired/1",
    scope: valDesired.value.scope,
    platform: valDesired.value.platform,
    roots: [...valDesired.value.roots].sort(compareRoots),
  };
  const policy: ResolutionPolicy = {
    schema: "policy/1",
    owners: [...valPolicy.value.owners].sort((a: OwnerBinding, b: OwnerBinding) =>
      compareAscii(a.path, b.path),
    ),
    sources: [...valPolicy.value.sources],
    maxNodes: valPolicy.value.maxNodes,
  };
  const catalog: CatalogSpec = valCatalog.value;

  const owners = new Map<string, string>();
  for (const owner of policy.owners) {
    if (owners.has(owner.path)) {
      return fail("ambiguous-owner", owner.path);
    }
    owners.set(owner.path, owner.authority);
  }

  const sourcePriority = new Map<string, number>();
  for (let i = 0; i < policy.sources.length; i += 1) {
    sourcePriority.set(policy.sources[i]!, i);
  }

  const wanted = new Map<string, string>();
  const done = new Map<string, GraphNode>();
  const active = new Set<string>();
  const sources = new Map<string, LockSourceEntry>();
  const objects = new Map<string, Uint8Array>();
  const manifests = new Map<string, ExtensionManifest>();

  function putCanonical(obj: unknown): string {
    const bytes = canonicalJsonBytes(obj);
    const digest = sha256Digest(bytes);
    objects.set(digest, bytes);
    return digest;
  }

  function visit(path: string, rev: string): ExtFailure | null {
    const existing = wanted.get(path);
    if (existing !== undefined && existing !== rev) {
      return fail("version-conflict", `${path}: ${existing} vs ${rev}`);
    }
    wanted.set(path, rev);
    if (active.has(path)) {
      return fail("cycle", path);
    }
    if (done.has(path)) {
      return null;
    }
    if (wanted.size > policy.maxNodes) {
      return fail("budget", `maxNodes=${policy.maxNodes}`);
    }

    active.add(path);

    const exactHits: CatalogEntry[] = catalog.entries.filter(
      (e) => e.path === path && e.revision === rev,
    );
    if (exactHits.length === 0) {
      return fail("missing-dependency", `${path}@${rev}`);
    }

    const allowedHits = exactHits.filter((e) => sourcePriority.has(e.locator));
    if (allowedHits.length === 0) {
      return fail("forbidden-source", `${path}@${rev}`);
    }

    const uniqueManifestDigests = new Set(allowedHits.map((e) => e.manifestDigest));
    if (uniqueManifestDigests.size !== 1) {
      return fail("collision", `${path}@${rev}`);
    }

    // Select the first allowed source according to policy.sources priority order.
    let chosen = allowedHits[0]!;
    let bestRank = sourcePriority.get(chosen.locator)!;
    for (let i = 1; i < allowedHits.length; i += 1) {
      const candidate = allowedHits[i]!;
      const rank = sourcePriority.get(candidate.locator)!;
      if (rank < bestRank) {
        chosen = candidate;
        bestRank = rank;
      }
    }

    const md = chosen.manifestDigest;
    const rawManifest = fetchAndVerifyBlob(input.blobs, md);
    if (!rawManifest.ok) return rawManifest;

    const parsedManifest = parseStrictExtJsonBytes(rawManifest.bytes);
    if (!parsedManifest.ok) return parsedManifest;
    const valManifest = validateManifest(parsedManifest.value);
    if (!valManifest.ok) return valManifest;
    const m = valManifest.value;

    if (m.path !== path || m.revision !== rev) {
      return fail("identity", `${m.path}@${m.revision} !== ${path}@${rev}`);
    }
    if (owners.get(path) !== m.authority) {
      return fail("authority", `${path}: ${m.authority}`);
    }

    // Duplicate keys within manifest sub-collections (by path / id / platform).
    const depPaths = new Set(m.dependencies.map((d) => d.path));
    if (depPaths.size !== m.dependencies.length) return fail("duplicate-dependencies", path);
    const capIds = new Set(m.capabilities.map((c) => c.id));
    if (capIds.size !== m.capabilities.length) return fail("duplicate-capabilities", path);
    const variantPlatforms = new Set(m.variants.map((v) => v.platform));
    if (variantPlatforms.size !== m.variants.length) return fail("duplicate-variants", path);

    const variant = m.variants.find((v) => v.platform === desired.platform);
    if (variant === undefined) {
      return fail("platform", `${path}@${rev}: ${desired.platform}`);
    }

    const ad = variant.digest;
    const rawArtifact = fetchAndVerifyBlob(input.blobs, ad);
    if (!rawArtifact.ok) return rawArtifact;

    // Preserve original manifest and artifact bytes verbatim (never execute artifacts).
    objects.set(md, rawManifest.bytes);
    objects.set(ad, rawArtifact.bytes);

    const sortedDeps: ExtensionDependency[] = [...m.dependencies].sort((a, b) =>
      compareAscii(a.path, b.path),
    );
    for (const sub of sortedDeps) {
      const err = visit(sub.path, sub.revision);
      if (err !== null) return err;
    }

    active.delete(path);
    manifests.set(path, m);
    done.set(path, {
      path,
      revision: rev,
      manifestDigest: md,
      artifact: ad,
      dependencies: sortedDeps,
    });

    const sourceRec: SourceRecord = {
      schema: "source/1",
      locator: chosen.locator,
      manifestDigest: md,
      platform: desired.platform,
      digest: ad,
    };
    const checkedSource = validateSourceRecord(
      parseStrictExtJsonBytes(canonicalJsonBytes(sourceRec)).ok
        ? (parseStrictExtJsonBytes(canonicalJsonBytes(sourceRec)) as { ok: true; value: never }).value
        : null,
    );
    if (!checkedSource.ok) return checkedSource;
    sources.set(path, { path, record: checkedSource.value });
    return null;
  }

  const seenRoots = new Set<string>();
  for (const root of desired.roots) {
    const key = `${root.path}\0${root.capability.id}`;
    if (seenRoots.has(key)) {
      return fail("duplicate-root", `${root.path}:${root.capability.id}`);
    }
    seenRoots.add(key);

    const err = visit(root.path, root.revision);
    if (err !== null) return err;

    const manifest = manifests.get(root.path);
    if (!manifest || !manifest.capabilities.some((c) => sameCapability(c, root.capability))) {
      return fail("capability", `${root.path}:${root.capability.id}`);
    }
  }

  const sortedNodes = Array.from(done.keys())
    .sort(compareAscii)
    .map((k) => done.get(k)!);
  const graph: DependencyGraph = {
    schema: "graph/1",
    nodes: sortedNodes,
  };

  const desiredDigest = putCanonical(desired);
  const policyDigest = putCanonical(policy);
  const graphDigest = putCanonical(graph);

  const sortedSources = Array.from(sources.keys())
    .sort(compareAscii)
    .map((k) => sources.get(k)!);
  const lock: LockRecord = {
    schema: "lock/1",
    scope: desired.scope,
    platform: desired.platform,
    desired: desiredDigest,
    policy: policyDigest,
    graph: graphDigest,
    sources: sortedSources,
  };
  const lockDigest = putCanonical(lock);

  // Self-validate emitted derived records against closed schemas.
  const gp = parseStrictExtJsonBytes(objects.get(graphDigest)!);
  if (!gp.ok) return gp;
  const gv = validateGraph(gp.value);
  if (!gv.ok) return gv;

  const lp = parseStrictExtJsonBytes(objects.get(lockDigest)!);
  if (!lp.ok) return lp;
  const lv = validateLock(lp.value);
  if (!lv.ok) return lv;

  return {
    ok: true,
    lockDigest,
    graphDigest,
    desiredDigest,
    policyDigest,
    graph: gv.value,
    lock: lv.value,
    objects,
  };
}

export interface ReplayLocalLockSuccess {
  readonly ok: true;
  readonly lockDigest: string;
  readonly graphDigest: string;
  readonly graph: DependencyGraph;
  readonly lock: LockRecord;
  /** Replaying a lock verifies historical closure; it never grants or renews authorization. */
  readonly historicalOnly: true;
}

export type ReplayLocalLockResult = ReplayLocalLockSuccess | ExtFailure;

/**
 * Autonomous offline replay of a lock/1 using only its stored content-addressed objects.
 * Never reads any working directory, never touches the network, never executes a Provider.
 */
export function replayLocalLock(
  lockDigest: string,
  objects: ReadonlyMap<string, Uint8Array>,
): ReplayLocalLockResult {
  const lockBytes = fetchAndVerifyBlob(objects, lockDigest);
  if (!lockBytes.ok) return lockBytes;
  const lockParsed = parseStrictExtJsonBytes(lockBytes.bytes);
  if (!lockParsed.ok) return lockParsed;
  const lockVal = validateLock(lockParsed.value);
  if (!lockVal.ok) return lockVal;
  const lock = lockVal.value;

  const graphBytes = fetchAndVerifyBlob(objects, lock.graph);
  if (!graphBytes.ok) return graphBytes;
  const graphParsed = parseStrictExtJsonBytes(graphBytes.bytes);
  if (!graphParsed.ok) return graphParsed;
  const graphVal = validateGraph(graphParsed.value);
  if (!graphVal.ok) return graphVal;
  const graph = graphVal.value;

  const sourceByPath = new Map<string, string>();
  for (const s of lock.sources) {
    sourceByPath.set(s.path, s.record.locator);
  }

  const catalogEntries: CatalogEntry[] = [];
  for (const node of graph.nodes) {
    const locator = sourceByPath.get(node.path);
    if (locator === undefined) {
      return fail("missing-source", node.path);
    }
    catalogEntries.push({
      path: node.path,
      revision: node.revision,
      locator,
      manifestDigest: node.manifestDigest,
    });
  }
  const reconstructedCatalog: CatalogSpec = {
    schema: "catalog/1",
    entries: catalogEntries,
  };

  const desiredBytes = fetchAndVerifyBlob(objects, lock.desired);
  if (!desiredBytes.ok) return desiredBytes;
  const policyBytes = fetchAndVerifyBlob(objects, lock.policy);
  if (!policyBytes.ok) return policyBytes;

  const replayed = resolveLocalLock({
    desiredBytes: desiredBytes.bytes,
    policyBytes: policyBytes.bytes,
    catalogBytes: canonicalJsonBytes(reconstructedCatalog),
    blobs: objects,
  });
  if (!replayed.ok) return replayed;
  if (replayed.lockDigest !== lockDigest) {
    return fail("lock-mismatch", `${replayed.lockDigest} !== ${lockDigest}`);
  }

  return {
    ok: true,
    lockDigest,
    graphDigest: replayed.graphDigest,
    graph: replayed.graph,
    lock: replayed.lock,
    historicalOnly: true,
  };
}

export function createLockEvent(params: {
  readonly action: LockEventAction;
  readonly previous: string | null;
  readonly lock: string;
  readonly actor: string;
  readonly reason: string;
}): { readonly ok: true; readonly event: LockEvent; readonly eventDigest: string; readonly bytes: Uint8Array } | ExtFailure {
  const candidate = {
    schema: "event/1",
    action: params.action,
    previous: params.previous,
    lock: params.lock,
    actor: params.actor,
    reason: params.reason,
  };
  const bytes = canonicalJsonBytes(candidate);
  const parsed = parseStrictExtJsonBytes(bytes);
  if (!parsed.ok) return parsed;
  const val = validateEvent(parsed.value);
  if (!val.ok) return val;
  return {
    ok: true,
    event: val.value,
    eventDigest: sha256Digest(bytes),
    bytes,
  };
}

export function bindWorkToEvent(params: {
  readonly job: string;
  readonly eventDigest: string;
  readonly lockDigest: string;
}): { readonly ok: true; readonly work: WorkBinding; readonly workDigest: string; readonly bytes: Uint8Array } | ExtFailure {
  if (!isSimpleId(params.job) || !isDigest(params.eventDigest) || !isDigest(params.lockDigest)) {
    return fail("schema-work");
  }
  const candidate: WorkBinding = {
    schema: "work/1",
    job: params.job,
    event: params.eventDigest,
    lock: params.lockDigest,
  };
  const bytes = canonicalJsonBytes(candidate);
  const parsed = parseStrictExtJsonBytes(bytes);
  if (!parsed.ok) return parsed;
  const val = validateWork(parsed.value);
  if (!val.ok) return val;
  return {
    ok: true,
    work: val.value,
    workDigest: sha256Digest(bytes),
    bytes,
  };
}

export function verifyWorkBinding(
  work: WorkBinding,
  objects: ReadonlyMap<string, Uint8Array>,
): { readonly ok: true; readonly event: LockEvent } | ExtFailure {
  const eventBytes = fetchAndVerifyBlob(objects, work.event);
  if (!eventBytes.ok) return eventBytes;
  const parsed = parseStrictExtJsonBytes(eventBytes.bytes);
  if (!parsed.ok) return parsed;
  const val = validateEvent(parsed.value);
  if (!val.ok) return val;
  if (val.value.lock !== work.lock) {
    return fail("work-lock-mismatch", `${val.value.lock} !== ${work.lock}`);
  }
  return { ok: true, event: val.value };
}

/**
 * In-memory atomic lock state history implementing compare-and-swap (stale check),
 * revision-reuse protection, and explicit rollback verification.
 */
export class LockHistoryStore {
  private readonly objects = new Map<string, Uint8Array>();
  private readonly heads = new Map<string, string>();
  private readonly revisions = new Map<string, string>();

  getHead(scope: string): string | null {
    return this.heads.get(scope) ?? null;
  }

  getObject(digest: string): Uint8Array | undefined {
    const bytes = this.objects.get(digest);
    return bytes === undefined ? undefined : new Uint8Array(bytes);
  }

  snapshotObjects(): Map<string, Uint8Array> {
    return new Map(Array.from(this.objects, ([key, value]) => [key, new Uint8Array(value)] as const));
  }

  commit(params: {
    readonly expectedPrevious: string | null;
    readonly resolved: ResolveLocalLockSuccess;
    readonly action: LockEventAction;
    readonly actor: string;
    readonly reason: string;
    readonly failBeforeHeadHook?: () => void;
  }): { readonly ok: true; readonly eventDigest: string; readonly event: LockEvent } | ExtFailure {
    const replayed = replayLocalLock(params.resolved.lockDigest, params.resolved.objects);
    if (!replayed.ok) return replayed;

    const scope = replayed.lock.scope;
    const currentHead = this.heads.get(scope) ?? null;
    if (currentHead !== params.expectedPrevious) {
      return fail("stale", `expected=${String(params.expectedPrevious)} actual=${String(currentHead)}`);
    }
    if ((params.action === "create") !== (params.expectedPrevious === null)) {
      return fail("action", params.action);
    }

    if (params.action === "rollback") {
      let cursor = params.expectedPrevious;
      let found = false;
      while (cursor !== null) {
        const evBytes = this.objects.get(cursor);
        if (!evBytes) return fail("missing-bytes", cursor);
        const evParsed = parseStrictExtJsonBytes(evBytes);
        if (!evParsed.ok) return evParsed;
        const evVal = validateEvent(evParsed.value);
        if (!evVal.ok) return evVal;
        cursor = evVal.value.previous;
        if (evVal.value.lock === params.resolved.lockDigest) {
          found = true;
          break;
        }
      }
      if (!found) return fail("unknown-history", params.resolved.lockDigest);
    }

    // Check revision-reuse across all nodes before mutating store.
    const stagedRevisions = new Map<string, string>();
    for (const node of replayed.graph.nodes) {
      const key = `${node.path}@${node.revision}`;
      const existing = this.revisions.get(key);
      if (existing !== undefined && existing !== node.manifestDigest) {
        return fail("revision-reuse", key);
      }
      stagedRevisions.set(key, node.manifestDigest);
    }

    const ev = createLockEvent({
      action: params.action,
      previous: params.expectedPrevious,
      lock: params.resolved.lockDigest,
      actor: params.actor,
      reason: params.reason,
    });
    if (!ev.ok) return ev;

    // Verify all objects before staging.
    const stagedObjects = new Map<string, Uint8Array>();
    for (const [k, b] of params.resolved.objects.entries()) {
      if (sha256Digest(b) !== k) return fail("integrity", k);
      const prev = this.objects.get(k);
      if (prev !== undefined && canonicalJsonString(Buffer.from(prev).toString("base64")) !== canonicalJsonString(Buffer.from(b).toString("base64"))) {
        return fail("store-conflict", k);
      }
      stagedObjects.set(k, new Uint8Array(b));
    }
    stagedObjects.set(ev.eventDigest, ev.bytes);

    if (params.failBeforeHeadHook) {
      params.failBeforeHeadHook();
    }

    for (const [k, v] of stagedRevisions.entries()) {
      this.revisions.set(k, v);
    }
    for (const [k, b] of stagedObjects.entries()) {
      this.objects.set(k, b);
    }
    this.heads.set(scope, ev.eventDigest);

    return { ok: true, eventDigest: ev.eventDigest, event: ev.event };
  }
}
