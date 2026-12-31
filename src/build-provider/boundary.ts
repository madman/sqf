/**
 * Pre-launch boundary verification for B-EXT-06 Verification Provider.
 *
 * Enforces E-04 §2–3 contract rules BEFORE any worker is created or any input bytes
 * are transmitted:
 * 1. Traces lock.sources -> graph.nodes -> manifest/1 -> variant digest -> exact
 *    in-memory WebAssembly bytes (`sha256PrefixedBytes(artifactBytes)`).
 * 2. Validates the SAME byte buffer with `WebAssembly.validate` + `WebAssembly.compile`
 *    and requires ZERO imports (`WebAssembly.Module.imports(mod).length === 0`, no WASI).
 * 3. Validates required, requested, allowed, and effective rights are strictly
 *    `["readSnapshot"]` — any extra right causes immediate pre-launch refusal.
 * 4. Validates the single-use `authorization/1` mandate (owner, purpose, window
 *    with exclusive `expiresAtMs`, not revoked, exact identity bindings).
 * 5. Computes effective deadline = min(callerDeadline, auth.expiresAtMs, now + maxWallMs).
 * 6. Never falls back to host execution on failure.
 */

import type { BootstrapSuccess } from "../ext/bootstrap.js";
import { canonicalDigest, parseStrictExtJsonBytes } from "../ext/canonical.js";
import { validateManifest } from "../ext/validate.js";
import type { CapabilitySpec, ExtensionManifest, RequestedRight } from "../ext/types.js";
import { sha256PrefixedBytes } from "../build-success/json.js";
import type { BuildRequest, TrustedBuildPlan } from "../build-success/types.js";
import { getWasmRuntime, type WasmModuleLike } from "./wasm-runtime.js";
import {
  ALLOWED_PROVIDER_RIGHT,
  DEFAULT_PROVIDER_PROFILE,
  PROVIDER_AUTH_SCHEMA,
  type ProviderAuthorization,
  type ProviderBoundaryNegativeCheck,
  type ProviderBoundaryRecord,
  type ProviderManifestTrace,
  type ProviderProfile,
} from "./types.js";

export type BoundaryCheckResult =
  | {
      readonly ok: true;
      readonly boundary: ProviderBoundaryRecord;
      readonly trace: ProviderManifestTrace;
      readonly verifiedWasmBytes: Uint8Array;
      readonly effectiveDeadlineMs: number;
    }
  | {
      readonly ok: false;
      readonly reason: string;
      readonly detail: string;
    };

function hasOnlyReadSnapshot(rights: readonly RequestedRight[]): boolean {
  if (rights.length !== 1) return false;
  return rights[0] === ALLOWED_PROVIDER_RIGHT;
}

/**
 * Explicit pinned capability adapter for the narrow `wasm-snapshot-local/1` profile.
 * Never derived from the provider manifest under verification.
 * Maps the semver E-03 capability (`build@1.0.0`) to the build.success method (`G-BUILD@lab/1`).
 */
export const DEFAULT_EXPECTED_BUILD_CAPABILITY: CapabilitySpec = {
  id: "build-check",
  point: "verification",
  contract: "1.0.0",
  method: "build",
  methodRevision: "1.0.0",
};

function readUleb128(bytes: Uint8Array, offset: number): { readonly value: number; readonly next: number } | null {
  let result = 0;
  let shift = 0;
  let pos = offset;
  while (pos < bytes.byteLength) {
    const byte = bytes[pos]!;
    pos += 1;
    result |= (byte & 0x7f) << shift;
    if ((byte & 0x80) === 0) {
      return { value: result >>> 0, next: pos };
    }
    shift += 7;
    if (shift > 35) return null;
  }
  return null;
}

/**
 * Inspect the WebAssembly binary Memory section (id=5) and verify:
 * - At most 1 memory section declaring 1 linear memory.
 * - `flags & 0x01` is set (explicit maximum pages MUST be declared).
 * - `maxPages * 65536 <= maxMemoryBytes`.
 */
export function verifyWasmDeclaredMemoryLimit(
  wasmBytes: Uint8Array,
  maxMemoryBytes: number,
): { readonly ok: true; readonly minPages: number; readonly maxPages: number } | { readonly ok: false; readonly reason: string; readonly detail: string } {
  if (wasmBytes.byteLength < 8) {
    return { ok: false, reason: "invalid_wasm_binary", detail: "wasm header truncated" };
  }
  const maxAllowedPages = Math.floor(maxMemoryBytes / 65536);
  if (maxAllowedPages < 1) {
    return { ok: false, reason: "memory_budget_too_small", detail: `maxMemoryBytes ${maxMemoryBytes} < 65536` };
  }

  let pos = 8;
  let foundMemory = false;
  let minPages = 0;
  let maxPages = 0;

  while (pos < wasmBytes.byteLength) {
    const secId = wasmBytes[pos]!;
    pos += 1;
    const sizeInfo = readUleb128(wasmBytes, pos);
    if (!sizeInfo) {
      return { ok: false, reason: "invalid_wasm_binary", detail: "invalid section length" };
    }
    pos = sizeInfo.next;
    const secEnd = pos + sizeInfo.value;
    if (secEnd > wasmBytes.byteLength) {
      return { ok: false, reason: "invalid_wasm_binary", detail: "section exceeds binary length" };
    }

    if (secId === 5) {
      if (foundMemory) {
        return { ok: false, reason: "wasm_memory_limit_invalid", detail: "multiple memory sections forbidden" };
      }
      const countInfo = readUleb128(wasmBytes, pos);
      if (!countInfo || countInfo.value !== 1) {
        return { ok: false, reason: "wasm_memory_limit_invalid", detail: "expected exactly 1 linear memory" };
      }
      let p = countInfo.next;
      if (p >= secEnd) {
        return { ok: false, reason: "wasm_memory_limit_invalid", detail: "truncated memory limits" };
      }
      const flags = wasmBytes[p]!;
      p += 1;
      const minInfo = readUleb128(wasmBytes, p);
      if (!minInfo) {
        return { ok: false, reason: "wasm_memory_limit_invalid", detail: "invalid memory min pages" };
      }
      minPages = minInfo.value;
      p = minInfo.next;
      if ((flags & 0x01) === 0) {
        return {
          ok: false,
          reason: "wasm_memory_limit_invalid",
          detail: "WebAssembly linear memory must declare an explicit maximum page count",
        };
      }
      const maxInfo = readUleb128(wasmBytes, p);
      if (!maxInfo) {
        return { ok: false, reason: "wasm_memory_limit_invalid", detail: "invalid memory max pages" };
      }
      maxPages = maxInfo.value;
      if (maxPages < minPages || maxPages > maxAllowedPages) {
        return {
          ok: false,
          reason: "wasm_memory_limit_invalid",
          detail: `declared maxPages=${maxPages} exceeds allowed maxAllowedPages=${maxAllowedPages}`,
        };
      }
      foundMemory = true;
    }
    pos = secEnd;
  }

  if (!foundMemory) {
    return { ok: false, reason: "wasm_memory_limit_invalid", detail: "missing memory section" };
  }
  return { ok: true, minPages, maxPages };
}

function capabilityMatches(a: CapabilitySpec, b: CapabilitySpec): boolean {
  return (
    a.id === b.id &&
    a.point === b.point &&
    a.contract === b.contract &&
    a.method === b.method &&
    a.methodRevision === b.methodRevision
  );
}

function fail(reason: string, detail: string): BoundaryCheckResult {
  return { ok: false, reason, detail };
}

/**
 * Resolve and verify the exact provider manifest and artifact digest chain from
 * the verified bootstrap lock + graph + objects store.
 */
export function traceProviderFromBootstrapLock(
  bootstrap: BootstrapSuccess,
  providerRootPath: string,
  providerArtifactBytes: Uint8Array,
): { readonly ok: true; readonly trace: ProviderManifestTrace } | { readonly ok: false; readonly reason: string; readonly detail: string } {
  const lockEntry = bootstrap.lock.sources.find((s) => s.path === providerRootPath);
  if (!lockEntry) {
    return {
      ok: false,
      reason: "provider_not_in_lock",
      detail: `provider root "${providerRootPath}" not found in lock.sources`,
    };
  }

  const graphNode = bootstrap.graph.nodes.find((n) => n.path === providerRootPath);
  if (!graphNode) {
    return {
      ok: false,
      reason: "provider_not_in_graph",
      detail: `provider root "${providerRootPath}" not found in graph.nodes`,
    };
  }

  if (graphNode.manifestDigest !== lockEntry.record.manifestDigest) {
    return {
      ok: false,
      reason: "manifest_digest_mismatch",
      detail: "graph.node.manifestDigest does not match lock.source.manifestDigest",
    };
  }

  if (graphNode.artifact !== lockEntry.record.digest) {
    return {
      ok: false,
      reason: "lock_artifact_digest_mismatch",
      detail: "graph.node.artifact does not match lock.source.digest",
    };
  }

  const manifestBytes = bootstrap.objects.get(lockEntry.record.manifestDigest);
  if (!manifestBytes) {
    return {
      ok: false,
      reason: "provider_manifest_missing",
      detail: `manifest object ${lockEntry.record.manifestDigest} missing from bootstrap.objects`,
    };
  }

  const parsedManifest = parseStrictExtJsonBytes(manifestBytes);
  if (!parsedManifest.ok) {
    return {
      ok: false,
      reason: "provider_manifest_invalid_json",
      detail: parsedManifest.reason,
    };
  }
  const validatedManifest = validateManifest(parsedManifest.value);
  if (!validatedManifest.ok) {
    return {
      ok: false,
      reason: "provider_manifest_invalid",
      detail: validatedManifest.reason,
    };
  }
  const manifest: ExtensionManifest = validatedManifest.value;

  if (manifest.path !== providerRootPath || manifest.revision !== graphNode.revision) {
    return {
      ok: false,
      reason: "provider_manifest_identity_mismatch",
      detail: "manifest path/revision does not match graph node",
    };
  }

  const variant = manifest.variants.find((v) => v.platform === lockEntry.record.platform);
  if (!variant) {
    return {
      ok: false,
      reason: "provider_variant_missing",
      detail: `no variant for platform ${lockEntry.record.platform} in provider manifest`,
    };
  }
  if (variant.digest !== lockEntry.record.digest) {
    return {
      ok: false,
      reason: "provider_variant_digest_mismatch",
      detail: "manifest variant digest does not match lock.source.digest",
    };
  }

  // Also check transitive dependencies' manifests do not request extra rights
  for (const dep of graphNode.dependencies) {
    const depNode = bootstrap.graph.nodes.find((n) => n.path === dep.path && n.revision === dep.revision);
    if (!depNode) {
      return {
        ok: false,
        reason: "provider_dependency_missing",
        detail: `dependency ${dep.path}@${dep.revision} missing from graph`,
      };
    }
    const depManifestBytes = bootstrap.objects.get(depNode.manifestDigest);
    if (!depManifestBytes) {
      return {
        ok: false,
        reason: "provider_dependency_manifest_missing",
        detail: `dependency manifest ${depNode.manifestDigest} missing`,
      };
    }
    const depParsed = parseStrictExtJsonBytes(depManifestBytes);
    if (!depParsed.ok) {
      return {
        ok: false,
        reason: "provider_dependency_manifest_invalid",
        detail: depParsed.reason,
      };
    }
    const depValidated = validateManifest(depParsed.value);
    if (!depValidated.ok) {
      return {
        ok: false,
        reason: "provider_dependency_manifest_invalid",
        detail: depValidated.reason,
      };
    }
    if (!hasOnlyReadSnapshot(depValidated.value.requested)) {
      return {
        ok: false,
        reason: "excessive_dependency_rights",
        detail: `dependency ${dep.path} requests disallowed rights: ${JSON.stringify(depValidated.value.requested)}`,
      };
    }
  }

  // Hash exact artifact bytes that will be compiled and executed (same Uint8Array!).
  const actualArtifactDigest = sha256PrefixedBytes(providerArtifactBytes);
  if (actualArtifactDigest !== lockEntry.record.digest) {
    return {
      ok: false,
      reason: "artifact_bytes_digest_mismatch",
      detail: `actual artifact ${actualArtifactDigest} !== locked ${lockEntry.record.digest}`,
    };
  }

  return {
    ok: true,
    trace: {
      rootPath: providerRootPath,
      revision: graphNode.revision,
      platform: lockEntry.record.platform,
      manifestDigest: lockEntry.record.manifestDigest,
      manifest,
      artifactDigest: actualArtifactDigest,
      artifactBytes: providerArtifactBytes,
    },
  };
}

export async function verifyProviderBoundary(params: {
  readonly bootstrap: BootstrapSuccess;
  readonly plan: TrustedBuildPlan;
  readonly request: BuildRequest;
  readonly providerRootPath: string;
  readonly providerArtifactBytes: Uint8Array;
  readonly authorization: ProviderAuthorization;
  readonly expectedAuthorizationRef: string;
  readonly expectedPointVersion: string;
  readonly expectedCapability?: CapabilitySpec;
  readonly expectedAuthorizationOwner?: string;
  readonly inputBytes: Uint8Array;
  readonly nowMs: number;
  readonly callerDeadlineMs?: number;
  readonly profile?: ProviderProfile;
}): Promise<BoundaryCheckResult> {
  const profile = params.profile ?? DEFAULT_PROVIDER_PROFILE;
  const auth = params.authorization;
  const req = params.request;

  // Snapshot the artifact bytes once so caller cannot mutate between hash and compile/run.
  const verifiedWasmBytes = Uint8Array.from(params.providerArtifactBytes);

  // 1. Authorization schema, owner, purpose, revocation, window (exclusive end).
  if (auth.schema !== PROVIDER_AUTH_SCHEMA) {
    return fail("invalid_authorization_schema", `expected ${PROVIDER_AUTH_SCHEMA}`);
  }
  if (typeof auth.authorizationId !== "string" || auth.authorizationId.length === 0) {
    return fail("missing_authorization_id", "authorizationId must be non-empty");
  }
  if (typeof auth.owner !== "string" || auth.owner.length === 0) {
    return fail("missing_authorization_owner", "authorization owner must be non-empty");
  }
  if (params.expectedAuthorizationOwner !== undefined && auth.owner !== params.expectedAuthorizationOwner) {
    return fail(
      "authorization_owner_mismatch",
      `authorization owner "${auth.owner}" !== expected "${params.expectedAuthorizationOwner}"`,
    );
  }
  if (canonicalDigest(params.bootstrap.policyBundle) !== params.bootstrap.policyBundleDigest) {
    return fail("policy_changed_before_start", "bootstrap.policyBundle digest no longer matches policyBundleDigest");
  }
  if (canonicalDigest(params.bootstrap.lock) !== params.bootstrap.lockDigest) {
    return fail("lock_changed_before_start", "bootstrap.lock digest no longer matches lockDigest");
  }
  if (auth.purpose !== "build.success") {
    return fail("authorization_purpose_mismatch", `expected build.success, got ${auth.purpose}`);
  }
  if (auth.revoked) {
    return fail("authorization_revoked", `authorization ${auth.authorizationId} has been revoked`);
  }
  if (params.nowMs < auth.issuedAtMs) {
    return fail("authorization_not_yet_valid", `nowMs ${params.nowMs} < issuedAtMs ${auth.issuedAtMs}`);
  }
  if (params.nowMs >= auth.expiresAtMs) {
    return fail("authorization_expired", `nowMs ${params.nowMs} >= expiresAtMs ${auth.expiresAtMs} (equality is expired)`);
  }
  if (auth.authorizationId !== params.expectedAuthorizationRef || req.binding.authorizationRef !== params.expectedAuthorizationRef) {
    return fail("authorization_ref_mismatch", "authorizationId / request.authorizationRef / expectedAuthorizationRef mismatch");
  }
  if (req.binding.pointVersion !== params.expectedPointVersion || auth.pointVersion !== params.expectedPointVersion) {
    return fail("point_version_mismatch", "pointVersion mismatch across authorization, request, and expected anchor");
  }
  if (auth.profileId !== profile.profileId) {
    return fail("profile_mismatch", `authorization profileId ${auth.profileId} !== ${profile.profileId}`);
  }

  // 2. Authorization exact identity bindings.
  if (
    auth.run !== req.binding.run ||
    auth.requestId !== req.binding.requestId ||
    auth.attempt !== req.binding.attempt ||
    auth.obligationId !== req.binding.obligationId ||
    auth.target !== req.binding.target ||
    auth.subjectDigest !== req.binding.subjectDigest ||
    auth.policyDigest !== params.bootstrap.policyBundleDigest ||
    auth.lockDigest !== params.bootstrap.lockDigest ||
    auth.providerBinding !== req.binding.providerBinding
  ) {
    return fail("authorization_binding_mismatch", "authorization mandate does not match request/bootstrap bindings");
  }

  // 3. Trace lock -> graph -> manifest -> variant -> exact in-memory bytes.
  const traced = traceProviderFromBootstrapLock(
    params.bootstrap,
    params.providerRootPath,
    verifiedWasmBytes,
  );
  if (!traced.ok) {
    return fail(traced.reason, traced.detail);
  }
  if (traced.trace.artifactDigest !== auth.providerArtifactDigest) {
    return fail(
      "authorization_artifact_mismatch",
      `authorization pins ${auth.providerArtifactDigest}, lock/bytes are ${traced.trace.artifactDigest}`,
    );
  }

  // 3b. Verify capability binding against independent expected capability
  //     (never derived from the provider manifest under verification).
  const expectedCap = params.expectedCapability ?? DEFAULT_EXPECTED_BUILD_CAPABILITY;
  if (!traced.trace.manifest.capabilities.some((c) => capabilityMatches(c, expectedCap))) {
    return fail(
      "capability_mismatch",
      `provider manifest capabilities do not include required ${expectedCap.id}@${expectedCap.contract} (${expectedCap.point}, ${expectedCap.method}@${expectedCap.methodRevision})`,
    );
  }

  // 4. Rights check: required, requested, allowed, effective MUST all be ["readSnapshot"].
  const requiredRights: readonly RequestedRight[] = [ALLOWED_PROVIDER_RIGHT];
  const requestedRights = traced.trace.manifest.requested;
  const allowedRights = auth.allowedRights;
  if (!hasOnlyReadSnapshot(requestedRights)) {
    return fail("excessive_requested_rights", `manifest requested rights must be ["readSnapshot"], got ${JSON.stringify(requestedRights)}`);
  }
  if (!hasOnlyReadSnapshot(allowedRights)) {
    return fail("excessive_allowed_rights", `authorization allowedRights must be ["readSnapshot"], got ${JSON.stringify(allowedRights)}`);
  }
  const effectiveRights: readonly RequestedRight[] = [ALLOWED_PROVIDER_RIGHT];

  // 5. Budget checks & earliest deadline.
  const maxInputBytes = Math.min(profile.maxInputBytes, auth.maxInputBytes);
  const maxOutputBytes = Math.min(profile.maxOutputBytes, auth.maxOutputBytes);
  const maxWallMs = Math.min(profile.maxWallMs, auth.maxWallMs);
  const maxMemoryBytes = Math.min(profile.maxMemoryBytes, auth.maxMemoryBytes);

  if (params.inputBytes.byteLength > maxInputBytes) {
    return fail("input_budget_exceeded", `input size ${params.inputBytes.byteLength} > maxInputBytes ${maxInputBytes}`);
  }

  const budgetDeadlineMs = params.nowMs + maxWallMs;
  const effectiveDeadlineMs = Math.min(
    params.callerDeadlineMs ?? Number.POSITIVE_INFINITY,
    auth.expiresAtMs,
    budgetDeadlineMs,
  );
  if (params.nowMs >= effectiveDeadlineMs) {
    return fail("deadline_expired", `nowMs ${params.nowMs} >= effectiveDeadlineMs ${effectiveDeadlineMs}`);
  }

  // 6. Validate WebAssembly binary structure BEFORE launching worker:
  //    MUST be valid wasm, ZERO imports (no WASI/env/fs/net/spawn), no host callbacks,
  //    exports memory + run(i32)->i32.
  const wasm = getWasmRuntime();
  if (!wasm.validate(verifiedWasmBytes)) {
    return fail("invalid_wasm_binary", "artifact bytes are not a valid WebAssembly module");
  }
  let mod: WasmModuleLike;
  try {
    mod = await wasm.compile(verifiedWasmBytes);
  } catch (err) {
    return fail("wasm_compile_failed", err instanceof Error ? err.message : String(err));
  }

  const imports = wasm.Module.imports(mod);
  if (imports.length !== 0) {
    return fail(
      "wasm_imports_forbidden",
      `WebAssembly module must have 0 imports (no WASI/host access), found ${imports.length}: ${imports.map((i) => `${i.module}.${i.name}`).join(", ")}`,
    );
  }

  const exports = wasm.Module.exports(mod);
  const hasMemory = exports.some((e) => e.name === "memory" && e.kind === "memory");
  const hasRun = exports.some((e) => e.name === "run" && e.kind === "function");
  if (!hasMemory || !hasRun) {
    return fail("wasm_abi_mismatch", "WebAssembly module must export memory and run(i32)->i32");
  }

  // Verify actual declared WebAssembly linear memory maximum page limit before launch.
  const memLimit = verifyWasmDeclaredMemoryLimit(verifiedWasmBytes, maxMemoryBytes);
  if (!memLimit.ok) {
    return fail(memLimit.reason, memLimit.detail);
  }

  const negativeChecks: readonly ProviderBoundaryNegativeCheck[] = [
    {
      check: "wasm-zero-imports",
      enforced: true,
      detail: "WebAssembly.Module.imports(mod).length === 0 verified before worker spawn",
    },
    {
      check: "wasm-no-wasi",
      enforced: true,
      detail: "Instantiated with empty imports object {}; zero WASI syscalls exposed",
    },
    {
      check: "rights-readSnapshot-only",
      enforced: true,
      detail: "required=requested=allowed=effective=[\"readSnapshot\"]",
    },
    {
      check: "host-worker-no-env",
      enforced: true,
      detail: "Worker spawned with env: {} (no inherited host secrets)",
    },
    {
      check: "host-worker-no-fs-net-spawn",
      enforced: true,
      detail: "Fixed trusted host worker never exposes fs, net, child_process, or product paths to Wasm",
    },
    {
      check: "evidence-write-blocked",
      enforced: true,
      detail: "Wasm receives copied input bytes only and returns raw bytes; Core owns all store writes",
    },
  ];

  const boundary: ProviderBoundaryRecord = {
    schema: "sqf.provider.boundary/1",
    profileId: profile.profileId,
    providerBinding: req.binding.providerBinding,
    artifactDigest: traced.trace.artifactDigest,
    inputBytesDigest: sha256PrefixedBytes(params.inputBytes),
    inputByteLength: params.inputBytes.byteLength,
    requiredRights,
    requestedRights,
    allowedRights,
    effectiveRights,
    budgets: {
      maxInputBytes,
      maxOutputBytes,
      maxCpuMs: profile.maxCpuMs,
      maxWallMs,
      maxMemoryBytes,
    },
    wasmImportsCount: 0,
    wasi: false,
    containmentState: "prepared",
    negativeChecks,
  };

  return {
    ok: true,
    boundary,
    trace: traced.trace,
    verifiedWasmBytes,
    effectiveDeadlineMs,
  };
}
