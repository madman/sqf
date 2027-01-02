import { realpathSync } from "node:fs";
import { randomBytes } from "node:crypto";
import { verifyAndPrepareBootstrap } from "../ext/bootstrap.js";
import { captureLocalSubject } from "../local-subject/snapshot.js";
import { isValidRunId, publishLocalRun, readAndVerifyLatestRun } from "../local-subject/publish.js";
import { buildMarkerCatalog, type ExternalPackageCatalogInput } from "./catalog.js";
import { discoverFromSubject } from "./discover.js";
import { formatSuggestJson, formatSuggestMarkdown } from "./format.js";
import { classifySubjectIdentity, verifyIdentityAgainstBootstrap } from "./identity.js";
import { selectAndLoadPackagesForSubject } from "./select.js";
import {
  SUGGEST_CONTEXT_SCHEMA,
  SUGGEST_REPORT_SCHEMA,
  type SuggestActivationInfo,
  type SuggestContext,
  type SuggestOptions,
  type SuggestReport,
  type SuggestResult,
  type SuggestSelectionRecord,
} from "./types.js";

const utf8Encoder = new TextEncoder();

export const PRODUCT_CONTEXT_DIFFS: readonly string[] = [
  "schema uses sqf-suggest-context/1 instead of product-context/1 to avoid claiming full conformance with the lab ASCII-only profile.",
  "paths and component addresses permit UTF-8 spaces and Unicode characters (e.g., localized directory names) rather than ASCII-only JSON.",
  "subject field preserves unmodified LocalSubject.manifestDigest instead of recomputing a separate Discovery-only digest.",
  "observedAt defaults to the actual UTC timestamp in Z format.",
];

export function generateSuggestRunId(): string {
  const stamp = new Date().toISOString().replace(/[-:.]/g, "").replace("T", "-").replace("Z", "Z");
  const rand = randomBytes(4).toString("hex");
  return `suggest-${stamp}-${rand}`;
}

export function runSuggest(options: SuggestOptions): SuggestResult {
  const runId = options.runId ?? generateSuggestRunId();
  if (!isValidRunId(runId)) {
    return { ok: false, reason: "invalid_run_id", detail: runId };
  }

  const observedAt = options.observedAt ?? new Date().toISOString();

  // Single LocalSubject capture (no per-rule Git traversals, no re-reading files for marker names).
  const captureOpts = {
    startDir: options.startDir,
    ...(options.productId !== undefined ? { productId: options.productId } : {}),
    ...(options.maxFileBytes !== undefined ? { maxFileBytes: options.maxFileBytes } : {}),
    ...(options.beforeFileReadHook !== undefined ? { beforeFileReadHook: options.beforeFileReadHook } : {}),
  };
  const captured = captureLocalSubject(captureOpts);
  if (!captured.ok) {
    return {
      ok: false,
      reason: captured.reason,
      ...(captured.detail !== undefined ? { detail: captured.detail } : {}),
    };
  }

  const { gitRoot, subject } = captured;
  if (!subject.stable) {
    return {
      ok: false,
      reason: "unstable_subject",
      detail: "Working tree changed during capture; refusing to assemble a coherent context from mixed states.",
    };
  }

  const localIdentity = classifySubjectIdentity(subject.product, options.productId);

  // Optional B-EXT-02 bootstrap verification. Never silently fall back to defaults on failure.
  // Do not compare binding.trust.expectedProduct before verifyAndPrepareBootstrap succeeds;
  // compare the local declared/hint identity strictly against the verified effective.product.
  let activation: SuggestActivationInfo;
  let bootstrapMarkers;
  if (options.bootstrap !== undefined) {
    const reject = (reason: string, detail?: string): SuggestResult => ({
      ok: false,
      reason: "activation_verification_failed",
      detail: detail ? `${reason}: ${detail}` : reason,
      activation: {
        status: "rejected",
        verified: false,
        reason,
        ...(detail !== undefined ? { detail } : {}),
      },
    });
    // The factory supplies authority. The current capture supplies the worktree.
    const binding = options.bootstrap;
    const hasBoundWorktreeRoot = binding.worktreeRoot !== undefined;
    if (hasBoundWorktreeRoot) {
      try {
        if (realpathSync(binding.worktreeRoot!) !== realpathSync(gitRoot)) {
          return reject("worktree-root-mismatch");
        }
      } catch {
        return reject("worktree-root-unavailable");
      }
    }
    if (binding.contextDigest !== subject.manifestDigest) {
      return reject("context-mismatch");
    }
    const bootRes = verifyAndPrepareBootstrap({
      ...binding,
      contextDigest: subject.manifestDigest,
      worktreeRoot: gitRoot,
    });
    if (!bootRes.ok) return reject(bootRes.reason, bootRes.detail);
    const identityRes = verifyIdentityAgainstBootstrap(
      localIdentity,
      bootRes.effective.product,
      hasBoundWorktreeRoot,
    );
    if (identityRes.kind !== "verified") {
      return reject(identityRes.reason, identityRes.kind === "rejected" ? identityRes.detail : undefined);
    }
    activation = {
      status: "verified",
      verified: true,
      reason: identityRes.reason,
      product: identityRes.verifiedProduct,
      scope: bootRes.activation.scope,
      activationId: bootRes.activation.id,
      packDigest: bootRes.packDigest,
      adoptionDigest: bootRes.adoptionDigest,
      lockDigest: bootRes.lockDigest,
      policyDigest: bootRes.policyBundleDigest,
      effectiveDigest: bootRes.effectiveDigest,
      language: bootRes.language,
      languageSource: bootRes.languageSource,
    };
    bootstrapMarkers = bootRes.markers;
  } else {
    activation = {
      status: "unconfirmed",
      verified: false,
      reason: "no_factory_binding",
    };
  }

  // Automatic discovery-marker selection across bundled stdlib and enabled user sources.
  // Never invoked when factory bootstrap or explicit caller-managed catalogs are provided.
  const hasExplicitCatalog =
    options.bootstrap !== undefined ||
    options.includeBuiltinMarkers === false ||
    (options.trustedMarkers !== undefined && options.trustedMarkers.length > 0) ||
    (options.trustedMarkerBytes !== undefined && options.trustedMarkerBytes.length > 0);
  const useAutoSources = !hasExplicitCatalog && options.disableAutoSources !== true;

  let externalPackages: readonly ExternalPackageCatalogInput[] | undefined;
  let selection: SuggestSelectionRecord | undefined;
  if (useAutoSources) {
    const selected = selectAndLoadPackagesForSubject({
      subject,
      ...(options.bundledStdlibIndexPath !== undefined
        ? { bundledStdlibIndexPath: options.bundledStdlibIndexPath }
        : {}),
      ...(options.bundledStdlibEnabled !== undefined
        ? { bundledStdlibEnabled: options.bundledStdlibEnabled }
        : {}),
      ...(options.bundledStdlibApprovedReplacementIndexDigest !== undefined
        ? { bundledStdlibApprovedReplacementIndexDigest: options.bundledStdlibApprovedReplacementIndexDigest }
        : {}),
      ...(options.userSourcesConfigPath !== undefined
        ? { userSourcesConfigPath: options.userSourcesConfigPath }
        : {}),
    });
    if (!selected.ok) {
      return {
        ok: false,
        reason: selected.reason,
        detail: selected.detail,
      };
    }
    externalPackages = selected.catalogInputs;
    selection = {
      mode: "auto",
      checkedSources: selected.checkedSources,
      selectedPackages: selected.selectedPackages,
    };
  }

  // Build validated marker/1 catalog.
  const catalogRes = buildMarkerCatalog({
    includeBuiltin: options.includeBuiltinMarkers ?? true,
    ...(options.trustedMarkers !== undefined ? { trustedMarkers: options.trustedMarkers } : {}),
    ...(options.trustedMarkerBytes !== undefined ? { trustedMarkerBytes: options.trustedMarkerBytes } : {}),
    ...(bootstrapMarkers !== undefined ? { bootstrapMarkers } : {}),
    ...(externalPackages !== undefined && externalPackages.length > 0 ? { externalPackages } : {}),
  });
  if (!catalogRes.ok) {
    return {
      ok: false,
      reason: catalogRes.reason,
      ...(catalogRes.detail !== undefined ? { detail: catalogRes.detail } : {}),
    };
  }

  const discovery = discoverFromSubject({
    subject,
    catalogEntries: catalogRes.entries,
    catalogDigest: catalogRes.digest,
    ...(options.maxEntries !== undefined ? { maxEntries: options.maxEntries } : {}),
    ...(options.expectedFiles !== undefined ? { expectedFiles: options.expectedFiles } : {}),
    ...(options.recordedObservations !== undefined ? { recordedObservations: options.recordedObservations } : {}),
    extraInputMetadata: {
      activationStatus: activation.status,
      activationVerified: activation.verified,
      catalogOrigin: catalogRes.origin,
      ...(activation.lockDigest !== undefined ? { lockDigest: activation.lockDigest } : {}),
      ...(selection !== undefined && selection.selectedPackages.length > 0
        ? {
            selectionMode: selection.mode,
            selectedPackagesDigest: selection.selectedPackages
              .map((p) => `${p.path}@${p.packageRevision}:${p.manifestDigest}:${p.selectedSourceId}`)
              .join(","),
          }
        : {}),
    },
  });

  const relRunDir = `.sqf/runs/${runId}`;
  const relContextPath = `${relRunDir}/context.json`;
  const relReportPath = `${relRunDir}/report.json`;
  const relMarkdownPath = `${relRunDir}/report.md`;

  const context: SuggestContext = {
    schema: SUGGEST_CONTEXT_SCHEMA,
    alignedWith: "product-context/1",
    productContextDiffs: PRODUCT_CONTEXT_DIFFS,
    scope: activation.scope ?? "local-worktree",
    head: subject.headState === "unborn" ? "unborn" : (subject.headOid ?? "unborn"),
    subject: subject.manifestDigest,
    inputs: discovery.inputsDigest,
    catalog: catalogRes.digest,
    observedAt,
    observations: discovery.observations,
    facts: discovery.facts,
    gaps: discovery.gaps,
    execution: discovery.execution,
    coverage: discovery.coverage,
    expected: discovery.expectedDigest,
    criticality: "Unknown",
    decision: null,
  };

  const report: SuggestReport = {
    schema: SUGGEST_REPORT_SCHEMA,
    runId,
    mode: "suggest",
    reportDir: relRunDir,
    contextPath: relContextPath,
    reportPath: relReportPath,
    markdownPath: relMarkdownPath,
    subject: {
      productId: subject.product.id,
      productSource: subject.product.source,
      objectFormat: subject.objectFormat,
      headState: subject.headState,
      headOid: subject.headOid,
      clean: subject.clean,
      stable: subject.stable,
      complete: subject.complete,
      configPresent: subject.configPresent,
      manifestDigest: subject.manifestDigest,
    },
    activation,
    catalog: {
      origin: catalogRes.origin,
      digest: catalogRes.digest,
      rules: catalogRes.pins,
    },
    ...(selection !== undefined ? { selection } : {}),
    inputsDigest: discovery.inputsDigest,
    observedAt,
    observations: discovery.observations,
    facts: discovery.facts,
    suggestions: discovery.suggestions,
    gaps: discovery.gaps,
    execution: discovery.execution,
    coverage: discovery.coverage,
    expected: discovery.expectedDigest,
    criticality: "Unknown",
    decision: null,
    executedActions: [],
    networkUsed: false,
    productCodeExecuted: false,
    lockModified: false,
  };

  const contextBytes = utf8Encoder.encode(formatSuggestJson(context));
  const reportBytes = utf8Encoder.encode(formatSuggestJson(report));
  const markdownBytes = utf8Encoder.encode(formatSuggestMarkdown(report));

  const published = publishLocalRun({
    worktreeRoot: gitRoot,
    runId,
    subject,
    extraFiles: {
      "context.json": contextBytes,
      "report.json": reportBytes,
      "report.md": markdownBytes,
    },
    ...(options.beforeLatestUpdateHook !== undefined
      ? { beforeLatestUpdateHook: options.beforeLatestUpdateHook }
      : {}),
  });
  if (!published.ok) {
    return {
      ok: false,
      reason: published.reason,
      ...(published.detail !== undefined ? { detail: published.detail } : {}),
    };
  }

  // Verify the published run and latest pointer integrity.
  const verified = readAndVerifyLatestRun(gitRoot);
  if (!verified.ok || verified.pointer.runId !== runId) {
    return {
      ok: false,
      reason: verified.ok ? "latest_pointer_mismatch" : verified.reason,
      ...(verified.ok ? {} : verified.detail !== undefined ? { detail: verified.detail } : {}),
    };
  }

  return {
    ok: true,
    runId,
    gitRoot,
    runDir: published.runDir,
    contextPath: relContextPath,
    reportPath: relReportPath,
    markdownPath: relMarkdownPath,
    context,
    report,
  };
}
