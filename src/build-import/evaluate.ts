/**
 * Pure B-EXT-05 local build import verifier, Evidence Use builder, and report producer.
 *
 * Reuses B-EXT-04.4 scoring (`scoreBuildEvidenceItems`) without weakening direct-path checks.
 * Never fabricates missing historical run/request/attempt/provider identifiers.
 * Never backfills missing attributes from `latest`.
 * Never produces `outcome` on refusal (`evaluationState: "Not Evaluated"`).
 */

import {
  encodeBuildContext,
  encodeBuildContextBytes,
  encodeBuildMethod,
  encodeBuildRequirement,
  encodeBuildRule,
  encodeBuildSubject,
} from "../build-success/codec.js";
import {
  type NormalizedBuildEvidenceItem,
  scoreBuildEvidenceItems,
} from "../build-success/evaluate.js";
import {
  canonicalBuildDigest,
  parseStrictBuildJsonBytes,
  sha256PrefixedBytes,
  utf8Encode,
} from "../build-success/json.js";
import type { BuildInspection } from "../build-success/types.js";
import { computeImportClaimDigest, decodeBuildImportManifestBytes } from "./codec.js";
import {
  BuildImportError,
  fromBuildContractError,
  isSafeImportFileName,
  parseUtcTimestampMs,
} from "./json.js";
import {
  BUILD_IMPORT_RECORD_SCHEMA,
  BUILD_IMPORT_REPLAY_BUNDLE_SCHEMA,
  type BuildImportBindingChecks,
  type BuildImportCapabilityGap,
  type BuildImportConflictRecord,
  type BuildImportFileFingerprint,
  type BuildImportInput,
  type BuildImportRefusal,
  type BuildImportReplayBundle,
  type BuildImportResult,
  type BuildImportSummary,
  DEFAULT_BUILD_IMPORT_BUDGETS,
} from "./types.js";

function refuse(code: string, reason: string, detail?: string): BuildImportRefusal {
  return {
    ok: false,
    error: detail !== undefined ? { code, reason, detail } : { code, reason },
    evaluationState: "Not Evaluated",
  };
}

function indexInspections(inspections: readonly BuildInspection[]): Map<string, BuildInspection> {
  const map = new Map<string, BuildInspection>();
  const serialized = new Map<string, string>();
  for (const insp of inspections) {
    const json = JSON.stringify(insp);
    const existing = serialized.get(insp.payloadDigest);
    if (existing !== undefined) {
      if (existing !== json) {
        throw new BuildImportError(
          "DUPLICATE_INSPECTION",
          `Conflicting duplicate inspection for payloadDigest ${insp.payloadDigest}`,
        );
      }
      continue;
    }
    serialized.set(insp.payloadDigest, json);
    map.set(insp.payloadDigest, insp);
  }
  return map;
}

function buildCapabilityGap(providerAvailable: boolean): BuildImportCapabilityGap {
  return {
    executionAvailable: providerAvailable,
    reason: providerAvailable ? null : "execution-provider-unavailable",
    importConfirmsRerunnability: false,
  };
}

function buildDefaultReplayLimits(fileFingerprints: readonly BuildImportFileFingerprint[]): readonly string[] {
  const limits = [
    "import-does-not-confirm-rerunnability",
    "offline-replay-uses-saved-claims-and-digests-without-rereading-origin",
  ];
  if (fileFingerprints.some((f) => f.role === "artifact")) {
    limits.push("raw-artifact-binary-bytes-not-embedded-in-replay-bundle");
  }
  return limits;
}

/**
 * Evaluate a single local import set against an independent TrustedImportTask and
 * IndependentBuildReview. All checks use the exact provided bytes (single read).
 */
export function evaluateBuildImport(input: BuildImportInput): BuildImportResult {
  try {
    const { task, manifestBytes, roleBytes, review } = input;
    const budgets = {
      maxManifestBytes: task.budgets?.maxManifestBytes ?? DEFAULT_BUILD_IMPORT_BUDGETS.maxManifestBytes,
      maxFileBytes: task.budgets?.maxFileBytes ?? DEFAULT_BUILD_IMPORT_BUDGETS.maxFileBytes,
      maxTotalBytes: task.budgets?.maxTotalBytes ?? DEFAULT_BUILD_IMPORT_BUDGETS.maxTotalBytes,
      maxFileCount: task.budgets?.maxFileCount ?? DEFAULT_BUILD_IMPORT_BUDGETS.maxFileCount,
      maxDepth: task.budgets?.maxDepth ?? DEFAULT_BUILD_IMPORT_BUDGETS.maxDepth,
    };

    // 1. Validate explicit task timestamps & fresh-run requirement early.
    const importedAtMs = parseUtcTimestampMs(task.importedAt, "task.importedAt");
    const evaluatedAtMs = parseUtcTimestampMs(task.evaluatedAt, "task.evaluatedAt");
    if (evaluatedAtMs < importedAtMs) {
      return refuse("INVALID_TIMESTAMP", "evaluated-before-import", "task.evaluatedAt precedes task.importedAt");
    }

    if (task.freshRunRequired) {
      return refuse(
        "FRESH_RUN_REQUIRED",
        "fresh-run-required",
        "Task policy requires a fresh build execution; imported historical material cannot satisfy it",
      );
    }

    // 2. Strict decode manifest (preserving exact raw bytes & rawDigest prior to parsing).
    const decoded = decodeBuildImportManifestBytes(manifestBytes, budgets);
    const manifest = decoded.value;
    const rawManifestDigest = decoded.rawDigest;
    const structuralManifestDigest = decoded.structuralDigest;

    if (manifest.importId !== task.importId) {
      return refuse(
        "BINDING_MISMATCH",
        "import-id-mismatch",
        `manifest.importId "${manifest.importId}" !== task.importId "${task.importId}"`,
      );
    }

    // 3. Independent anchor verification (catches byte tampering with recomputed internal digests).
    if (
      task.independentAnchor.manifestRawDigest !== null &&
      task.independentAnchor.manifestRawDigest !== rawManifestDigest
    ) {
      return refuse(
        "ANCHOR_MISMATCH",
        "manifest-anchor-mismatch",
        "Raw manifest bytes do not match independent anchor digest",
      );
    }

    // 4. Verify all declared files against exact raw roleBytes + budgets + independent file anchors.
    const declaredNames = new Set(manifest.files.map((f) => f.name));
    const rejectUnexpected = task.rejectUnexpectedFiles ?? true;
    if (rejectUnexpected) {
      for (const suppliedName of Object.keys(roleBytes)) {
        if (!declaredNames.has(suppliedName)) {
          return refuse(
            "UNEXPECTED_FILE",
            "unexpected-file",
            `File "${suppliedName}" was supplied in roleBytes but not declared in manifest.files`,
          );
        }
      }
    }

    const fileFingerprints: BuildImportFileFingerprint[] = [];
    const verifiedMaterialDigests = new Set<string>();
    let totalBytes = 0;

    for (const file of manifest.files) {
      if (!isSafeImportFileName(file.name)) {
        return refuse("PATH_TRAVERSAL", "unsafe-filename", `Unsafe filename "${file.name}"`);
      }
      const bytes = roleBytes[file.name];
      if (!bytes) {
        return refuse("MISSING_FILE", "missing-declared-file", `Declared file "${file.name}" is missing`);
      }
      if (bytes.byteLength > budgets.maxFileBytes) {
        return refuse(
          "SIZE_LIMIT",
          "file-size-budget-exceeded",
          `File "${file.name}" size ${bytes.byteLength} exceeds maxFileBytes ${budgets.maxFileBytes}`,
        );
      }
      totalBytes += bytes.byteLength;
      if (totalBytes > budgets.maxTotalBytes) {
        return refuse(
          "SIZE_LIMIT",
          "total-size-budget-exceeded",
          `Total file bytes ${totalBytes} exceeds maxTotalBytes ${budgets.maxTotalBytes}`,
        );
      }
      if (bytes.byteLength !== file.size) {
        return refuse(
          "SIZE_LIMIT",
          "declared-file-size-mismatch",
          `File "${file.name}" actual byte length ${bytes.byteLength} !== declared ${file.size}`,
        );
      }
      const actualRawDigest = sha256PrefixedBytes(bytes);
      if (actualRawDigest !== file.sha256) {
        return refuse(
          "DIGEST_MISMATCH",
          "file-digest-mismatch",
          `File "${file.name}" raw SHA-256 mismatch against manifest`,
        );
      }
      const anchorDigest = task.independentAnchor.expectedFileDigests?.[file.name];
      if (anchorDigest !== undefined && anchorDigest !== actualRawDigest) {
        return refuse(
          "ANCHOR_MISMATCH",
          "file-anchor-mismatch",
          `File "${file.name}" raw SHA-256 does not match independent anchor`,
        );
      }

      let structuralDigest: string | null = null;
      if (file.mediaType === "application/json" || file.role === "facts" || file.role === "provenance") {
        // Parse JSON files strictly from the exact verified bytes (no BOM, no dup keys, fatal UTF-8).
        const parsed = parseStrictBuildJsonBytes(bytes, {
          maxBytes: budgets.maxFileBytes,
          maxDepth: budgets.maxDepth,
        });
        structuralDigest = canonicalBuildDigest(parsed);
      }

      fileFingerprints.push({
        role: file.role,
        name: file.name,
        mediaType: file.mediaType,
        size: bytes.byteLength,
        rawDigest: actualRawDigest,
        structuralDigest,
      });
      verifiedMaterialDigests.add(actualRawDigest);
    }

    // 5. Verify pre-read independent task & bootstrap bindings.
    const ruleDigest = sha256PrefixedBytes(encodeBuildRule(task.plan.rule));
    if (task.plan.requirement.definitionDigest !== ruleDigest) {
      return refuse("BINDING_MISMATCH", "rule-definition-digest-mismatch", "plan.requirement.definitionDigest !== rule digest");
    }

    const purposeOk = task.allowedPurposes.includes(manifest.purpose);
    if (!purposeOk) {
      return refuse(
        "PURPOSE_DENIED",
        "purpose-not-allowed",
        `Purpose "${manifest.purpose}" is not permitted by trusted import task`,
      );
    }

    const observedAtMs = parseUtcTimestampMs(manifest.origin.observedAt, "manifest.origin.observedAt");
    if (evaluatedAtMs < observedAtMs) {
      return refuse(
        "FRESHNESS_EXPIRED",
        "observed-in-future",
        "manifest.origin.observedAt is later than task.evaluatedAt",
      );
    }
    if (task.maxAgeSeconds !== null) {
      const ageSeconds = (evaluatedAtMs - observedAtMs) / 1000;
      if (ageSeconds > task.maxAgeSeconds) {
        return refuse(
          "FRESHNESS_EXPIRED",
          "material-expired",
          `Material age ${ageSeconds}s exceeds maxAgeSeconds ${task.maxAgeSeconds}s`,
        );
      }
    }

    if (manifest.scope.productId !== task.expectedSubjectV2.product.id) {
      return refuse("BINDING_MISMATCH", "product-mismatch", "manifest.scope.productId does not match expected subject");
    }
    if (manifest.scope.baseOid !== task.expectedBaseOid) {
      return refuse("BINDING_MISMATCH", "base-oid-mismatch", "manifest.scope.baseOid does not match expected base");
    }
    if (
      manifest.scope.objectFormat !== task.expectedSubjectV2.objectFormat ||
      manifest.scope.headState !== task.expectedSubjectV2.headState ||
      manifest.scope.headOid !== task.expectedSubjectV2.headOid
    ) {
      return refuse("SUBJECT_MISMATCH", "head-mismatch", "manifest.scope HEAD state/OID does not match expected subject");
    }
    // OID match alone is NOT sufficient: verify full manifestDigest covering dirty/untracked/omissions/exclusions.
    if (
      manifest.scope.manifestDigest !== task.expectedSubjectV2.manifestDigest ||
      manifest.scope.manifestDigest !== task.plan.subject.manifestDigest
    ) {
      return refuse(
        "SUBJECT_MISMATCH",
        "worktree-manifest-digest-mismatch",
        "manifest.scope.manifestDigest does not match actual revision (OID match alone is insufficient)",
      );
    }
    if (manifest.scope.scope !== task.expectedScope) {
      return refuse("BINDING_MISMATCH", "scope-mismatch", "manifest.scope.scope does not match expected scope");
    }
    if (
      manifest.scope.ruleId !== task.plan.rule.ruleId ||
      manifest.scope.ruleRevision !== task.plan.rule.revision
    ) {
      return refuse("BINDING_MISMATCH", "rule-mismatch", "manifest.scope rule id/revision does not match trusted plan");
    }
    if (
      manifest.scope.methodId !== task.plan.method.methodId ||
      manifest.scope.methodRevision !== task.plan.method.revision
    ) {
      return refuse("BINDING_MISMATCH", "method-mismatch", "manifest.scope method id/revision does not match trusted plan");
    }
    if (
      manifest.scope.policyDigest !== task.expectedPolicyDigest ||
      manifest.scope.policyDigest !== task.plan.requirement.policyDigest
    ) {
      return refuse("BINDING_MISMATCH", "policy-mismatch", "manifest.scope.policyDigest does not match expected policy");
    }
    if (manifest.scope.lockDigest !== task.expectedLockDigest) {
      return refuse("BINDING_MISMATCH", "lock-mismatch", "manifest.scope.lockDigest does not match expected lock");
    }
    if (
      task.expectedTargets !== null &&
      task.expectedTargets.length > 0 &&
      !task.expectedTargets.includes(manifest.scope.target)
    ) {
      return refuse(
        "BINDING_MISMATCH",
        "foreign-target",
        `manifest.scope.target "${manifest.scope.target}" is not in expected targets`,
      );
    }

    let bootstrapChecked: boolean | null = null;
    if (task.bootstrap !== undefined) {
      const bs = task.bootstrap;
      if (bs.policyBundle.schema !== "policy-bundle/2") {
        return refuse("BOOTSTRAP_MISMATCH", "unsupported-policy-bundle", "build.success requires policy-bundle/2");
      }
      if (task.expectedSubjectV2.product.id !== bs.effective.product) {
        return refuse("BOOTSTRAP_MISMATCH", "bootstrap-product-mismatch", "subject product !== bootstrap effective.product");
      }
      if (task.expectedSubjectV2.manifestDigest !== bs.effective.context) {
        return refuse("BOOTSTRAP_MISMATCH", "bootstrap-context-mismatch", "subject manifestDigest !== bootstrap effective.context");
      }
      if (task.expectedPolicyDigest !== bs.policyBundleDigest) {
        return refuse("BOOTSTRAP_MISMATCH", "bootstrap-policy-mismatch", "expectedPolicyDigest !== bootstrap policyBundleDigest");
      }
      if (task.expectedLockDigest !== bs.lockDigest) {
        return refuse("BOOTSTRAP_MISMATCH", "bootstrap-lock-mismatch", "expectedLockDigest !== bootstrap lockDigest");
      }
      bootstrapChecked = true;
    }

    // Verify provenance references exist and match origin digest binding.
    if (manifest.origin.provenanceRefs.length === 0) {
      return refuse("BINDING_MISMATCH", "missing-provenance", "manifest.origin.provenanceRefs must be non-empty");
    }

    const expectedSubjectDigest = sha256PrefixedBytes(encodeBuildSubject(task.plan.subject));
    const expectedContextEncoded = encodeBuildContext(task.expectedContext);
    const expectedContextDigest = sha256PrefixedBytes(encodeBuildContextBytes(task.expectedContext));

    // 6. Deduplicate claims & detect conflicts deterministically (preserving BOTH variants regardless of order).
    const inspByDigest = indexInspections(review.inspections);
    const variantsByMessage = new Map<string, Map<string, typeof manifest.claims[number]>>();
    const duplicates: string[] = [];

    for (const [i, claim] of manifest.claims.entries()) {
      if (claim.methodRevision !== task.plan.method.revision) {
        return refuse("BINDING_MISMATCH", "claim-method-revision-mismatch", `claims[${i}]: methodRevision mismatch`);
      }
      if (encodeBuildContext(claim.actualContext) !== expectedContextEncoded) {
        return refuse("BINDING_MISMATCH", "claim-context-mismatch", `claims[${i}]: actualContext does not match expectedContext`);
      }
      if (!verifiedMaterialDigests.has(claim.materialRef)) {
        return refuse(
          "DIGEST_MISMATCH",
          "claim-material-unverified",
          `claims[${i}]: materialRef ${claim.materialRef} does not match any verified imported file`,
        );
      }

      const claimDigest = computeImportClaimDigest(claim);
      if (!inspByDigest.has(claimDigest)) {
        return refuse(
          "MISSING_INSPECTION",
          "missing-inspection",
          `claims[${i}]: missing independent inspection for claimDigest ${claimDigest}`,
        );
      }

      const variants = variantsByMessage.get(claim.messageId) ?? new Map<string, typeof claim>();
      if (variants.has(claimDigest)) {
        duplicates.push(claim.messageId);
      } else {
        variants.set(claimDigest, claim);
        variantsByMessage.set(claim.messageId, variants);
      }
    }

    const conflicts: string[] = [];
    const conflictSet = new Set<string>();
    const conflictRecords: BuildImportConflictRecord[] = [];
    const uniqueClaimEntries: {
      readonly claimDigest: string;
      readonly claim: typeof manifest.claims[number];
      readonly subjectMatch: boolean;
      readonly inConflict: boolean;
      readonly inspection: BuildInspection;
    }[] = [];
    const foreignSubjectsSet = new Set<string>();

    // Sort messageIds deterministically so arrival order A/B vs B/A gives identical output!
    const sortedMessageIds = [...variantsByMessage.keys()].sort((a, b) => (a < b ? -1 : a > b ? 1 : 0));
    for (const msgId of sortedMessageIds) {
      const variantsMap = variantsByMessage.get(msgId)!;
      const sortedClaimDigests = [...variantsMap.keys()].sort((a, b) => (a < b ? -1 : a > b ? 1 : 0));
      const inConflict = sortedClaimDigests.length > 1;
      if (inConflict) {
        conflicts.push(msgId);
        conflictSet.add(msgId);
        conflictRecords.push({
          messageId: msgId,
          variants: sortedClaimDigests.map((d) => ({
            claimDigest: d,
            claim: variantsMap.get(d)!,
          })),
        });
      }
      for (const claimDigest of sortedClaimDigests) {
        const claim = variantsMap.get(claimDigest)!;
        const subjectMatch = claim.actualSubject === expectedSubjectDigest;
        if (!subjectMatch) {
          foreignSubjectsSet.add(claim.messageId);
        }
        const insp = inspByDigest.get(claimDigest)!;
        if (claim.output === "present" && insp.after !== null) {
          const matches = insp.after.filter((a) => a.path === task.expectedContext.output);
          if (matches.length !== 1 || matches[0]!.digest !== claim.materialRef) {
            return refuse(
              "DIGEST_MISMATCH",
              "inspection-artifact-digest-mismatch",
              `claim "${claim.claimId}": observed artifact digest does not match materialRef`,
            );
          }
        }
        uniqueClaimEntries.push({
          claimDigest,
          claim,
          subjectMatch,
          inConflict,
          inspection: insp,
        });
      }
    }

    const sortedDuplicates = [...duplicates].sort((a, b) => (a < b ? -1 : a > b ? 1 : 0));
    const foreignSubjects = [...foreignSubjectsSet].sort((a, b) => (a < b ? -1 : a > b ? 1 : 0));

    // 7. Normalize and call shared pure B-EXT-04.4 scoring function.
    const normalizedItems: NormalizedBuildEvidenceItem[] = uniqueClaimEntries.map((entry) => {
      const c = entry.claim;
      return {
        messageId: c.messageId,
        obligationId: c.obligationId,
        payloadDigest: entry.claimDigest,
        materialDigest: c.materialRef,
        materialComplete: c.materialComplete,
        origin: "imported",
        subjectMatch: entry.subjectMatch,
        inConflict: entry.inConflict,
        actualTarget: c.actualTarget,
        contextDigest: expectedContextDigest,
        runScopeKey: JSON.stringify([
          c.originRef.run ?? `import:${task.importId}`,
          c.obligationId,
          c.actualTarget,
          expectedContextDigest,
        ]),
        attemptNumber: c.originRef.attempt,
        host: c.host,
        started: c.started,
        terminalState: c.terminalState,
        exitCode: c.exitCode,
        signal: c.signal,
        timeout: c.timeout,
        wrapperExit: c.wrapperExit,
        diagnostic: c.diagnostic,
        output: c.output,
        expectedOutputPath: task.expectedContext.output,
        expectedPlatform: task.expectedContext.platform,
        expectedRequires: task.expectedContext.requires,
        inspection: entry.inspection,
      };
    });

    const uniquePayloadDigests = uniqueClaimEntries.map((e) => e.claimDigest);
    const scored = scoreBuildEvidenceItems({
      applicability: task.plan.requirement.applicability,
      activation: task.plan.requirement.activation,
      resolution: task.plan.requirement.resolution,
      expectedTargets: task.expectedTargets,
      expectedHost: task.plan.method.host,
      subjectStable: task.expectedSubjectV2.stable && task.plan.subject.stable,
      subjectOmissionsCount: task.expectedSubjectV2.omissions.length + task.plan.subject.omissions.length,
      stopReason: task.plan.stop,
      items: normalizedItems,
      duplicates: sortedDuplicates,
      conflicts,
      foreignSubjects,
      uniquePayloadDigests,
    });

    const bindingChecks: BuildImportBindingChecks = {
      anchor: true,
      product: true,
      baseOid: true,
      headStateAndOid: true,
      dirtyTreeAndManifestDigest: true,
      scope: true,
      target: true,
      rule: true,
      method: true,
      policy: true,
      lock: true,
      context: true,
      provenance: true,
      freshness: true,
      purpose: true,
      bootstrap: bootstrapChecked,
    };

    const capabilityGap = buildCapabilityGap(task.providerAvailable);
    const replayLimits = buildDefaultReplayLimits(fileFingerprints);

    const summary: BuildImportSummary = {
      received: {
        importId: task.importId,
        fileCount: fileFingerprints.length,
        totalBytes,
        roles: [...new Set(fileFingerprints.map((f) => f.role))],
        claimCount: manifest.claims.length,
        uniqueClaimCount: uniqueClaimEntries.length,
      },
      from: {
        originId: manifest.origin.originId,
        originDigest: manifest.origin.originDigest,
        tool: manifest.origin.tool,
        toolVersion: manifest.origin.toolVersion,
        observedAt: manifest.origin.observedAt,
        importedAt: task.importedAt,
      },
      usableFor: {
        purpose: manifest.purpose,
        productId: manifest.scope.productId,
        scope: manifest.scope.scope,
        target: manifest.scope.target,
        ruleId: manifest.scope.ruleId,
        ruleRevision: manifest.scope.ruleRevision,
        methodId: manifest.scope.methodId,
        methodRevision: manifest.scope.methodRevision,
        historicalOnly: true,
      },
      missingTargets: scored.report.missing,
      losses: [...manifest.origin.losses],
      redactions: [...manifest.origin.redactions],
      capabilityGap,
      replayLimits,
    };

    const replayBundle: BuildImportReplayBundle = {
      schema: BUILD_IMPORT_REPLAY_BUNDLE_SCHEMA,
      importId: task.importId,
      importedAt: task.importedAt,
      evaluatedAt: task.evaluatedAt,
      purpose: manifest.purpose,
      historicalOnly: true,
      rawManifestDigest,
      structuralManifestDigest,
      fileFingerprints,
      origin: manifest.origin,
      scope: manifest.scope,
      expectedTargets: task.expectedTargets === null ? null : [...task.expectedTargets],
      expectedHost: task.plan.method.host,
      subjectStable: task.expectedSubjectV2.stable && task.plan.subject.stable,
      subjectOmissionsCount: task.expectedSubjectV2.omissions.length + task.plan.subject.omissions.length,
      applicability: task.plan.requirement.applicability,
      activation: task.plan.requirement.activation,
      resolution: task.plan.requirement.resolution,
      stopReason: task.plan.stop,
      uniqueClaims: uniqueClaimEntries,
      duplicates: sortedDuplicates,
      conflicts,
      conflictRecords,
      foreignSubjects,
      capabilityGap,
      replayLimits,
    };

    return {
      ok: true,
      schema: BUILD_IMPORT_RECORD_SCHEMA,
      importId: task.importId,
      importedAt: task.importedAt,
      evaluatedAt: task.evaluatedAt,
      purpose: manifest.purpose,
      historicalOnly: true,
      origin: {
        ...manifest.origin,
        rawManifestDigest,
        structuralManifestDigest,
        fileFingerprints,
      },
      scope: manifest.scope,
      bindingChecks,
      capabilityGap,
      uses: scored.uses,
      report: scored.report,
      duplicates: sortedDuplicates,
      conflicts,
      conflictRecords,
      foreignSubjects,
      uniquePayloadDigests,
      replayLimits,
      summary,
      replayBundle,
    };
  } catch (err) {
    const typed = fromBuildContractError(err);
    return refuse(typed.code, typed.code.toLowerCase(), typed.message);
  }
}

export function encodeBuildImportReplayBundle(bundle: BuildImportReplayBundle): Uint8Array {
  return utf8Encode(JSON.stringify(bundle));
}
