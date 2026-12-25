import { createHash } from "node:crypto";
import { lstatSync, readFileSync } from "node:fs";
import { join } from "node:path";
import { JsonParseError, parseStrictJsonBytes } from "../json/parse.js";
import {
  ARTIFACT_ROLES,
  B9_VERSION,
  PREPARE_CI_VERSION,
  type ArchiveCheckResult,
  type ArtifactRole,
  type Expectation,
  type ExtractedFile,
  type FieldDifference,
  type Inventory,
  type InventoryArtifact,
  type InventoryRun,
  type PrepareCiCaseOutput,
  type PrepareCiControlOutput,
  type PrepareCiReceipt,
  type PrepareCiResult,
  type PrepareCiStatus,
} from "./types.js";
import { ZipExtractError, extractZipBuffer } from "./zip.js";

const PRIMARY_PREFIX = "observations/observations/";
const REPEAT_PREFIX = "observations/observations-repeat/";

export function sha256Hex(bytes: Uint8Array): string {
  return createHash("sha256").update(bytes).digest("hex");
}

function makeFailure(
  expectation: Expectation,
  inventory: Inventory,
  expectationSha256: string,
  inventorySha256: string,
  status: Exclude<PrepareCiStatus, "ready">,
  reason: string,
  opts: {
    readonly run_id?: string | null;
    readonly attempt?: string | null;
    readonly differences?: readonly FieldDifference[];
    readonly archives?: readonly ArchiveCheckResult[];
  } = {},
): PrepareCiResult {
  const receipt: PrepareCiReceipt = {
    version: PREPARE_CI_VERSION,
    status,
    reason,
    output_pair: false,
    import_required: false,
    decision: null,
    executed_actions: [],
    source: inventory.source,
    expectation_id: expectation.expectation_id,
    expectation_sha256: expectationSha256,
    inventory_sha256: inventorySha256,
    run_id: opts.run_id ?? null,
    attempt: opts.attempt ?? null,
    differences: opts.differences ?? [],
    archives: opts.archives ?? [],
  };
  return {
    receipt,
    control: null,
    caseOutput: null,
    extractedFiles: [],
  };
}

function compareRunToExpectation(run: InventoryRun, exp: Expectation): FieldDifference[] {
  const diffs: FieldDifference[] = [];
  const check = (field: string, expected: string, actual: string): void => {
    if (actual !== expected) {
      diffs.push({
        run_id: run.run_id,
        attempt: run.attempt,
        field,
        expected,
        actual,
      });
    }
  };
  check("mode", exp.mode, run.mode);
  check("candidate_sha", exp.candidate_sha, run.candidate_sha);
  check("control_sha", exp.control_sha, run.control_sha);
  // For this pilot, workflow_sha is required to equal control_sha.
  check("workflow_sha", exp.control_sha, run.workflow_sha);
  return diffs;
}

function sortDifferences(diffs: readonly FieldDifference[]): FieldDifference[] {
  return [...diffs].sort((a, b) => {
    const ar = a.run_id ?? "";
    const br = b.run_id ?? "";
    if (ar !== br) return ar < br ? -1 : 1;
    const aa = a.attempt ?? "";
    const ba = b.attempt ?? "";
    if (aa !== ba) return aa < ba ? -1 : 1;
    return a.field < b.field ? -1 : a.field > b.field ? 1 : 0;
  });
}

interface ObservationCheckIssue {
  readonly status: "invalid" | "incomplete";
  readonly reason: string;
  readonly differences: readonly FieldDifference[];
}

function checkObservationPresence(
  fileMap: ReadonlyMap<string, ExtractedFile>,
  prefix: string,
  expectedIds: readonly string[],
  kind: "primary" | "repeat",
  run_id: string,
  attempt: string,
): ObservationCheckIssue | null {
  for (const id of expectedIds) {
    const expectedPath = `${prefix}${id}.json`;
    if (!fileMap.has(expectedPath)) {
      return {
        status: "incomplete",
        reason: `${kind}_missing:${id}`,
        differences: [
          {
            run_id,
            attempt,
            field: expectedPath,
            expected: id,
            actual: "missing",
          },
        ],
      };
    }
  }
  return null;
}

function validateObservationContents(
  fileMap: ReadonlyMap<string, ExtractedFile>,
  prefix: string,
  expectedIds: readonly string[],
  kind: "primary" | "repeat",
): ObservationCheckIssue | null {
  // Check for extra/unexpected files under the prefix.
  const expectedPathSet = new Set<string>(expectedIds.map((id) => `${prefix}${id}.json`));
  const sortedPaths = [...fileMap.keys()].sort((a, b) => (a < b ? -1 : a > b ? 1 : 0));
  for (const p of sortedPaths) {
    if (!p.startsWith(prefix)) continue;
    if (!expectedPathSet.has(p)) {
      const rest = p.slice(prefix.length);
      const label = rest.endsWith(".json") ? rest.slice(0, -".json".length) : rest;
      return {
        status: "invalid",
        reason: `${kind}_extra:${label}`,
        differences: [],
      };
    }
  }

  // Parse every record strictly and verify case_id / uniqueness / scenario separation.
  const seenCaseIds = new Set<string>();
  for (const id of expectedIds) {
    const filePath = `${prefix}${id}.json`;
    const entry = fileMap.get(filePath);
    if (entry === undefined) {
      return {
        status: "incomplete",
        reason: `${kind}_missing:${id}`,
        differences: [],
      };
    }
    let parsed;
    try {
      parsed = parseStrictJsonBytes(entry.bytes);
    } catch (err: unknown) {
      if (err instanceof JsonParseError) {
        return { status: "invalid", reason: `${kind}_json_invalid:${id}`, differences: [] };
      }
      throw err;
    }
    if (!(parsed instanceof Map)) {
      return { status: "invalid", reason: `${kind}_schema_invalid:${id}`, differences: [] };
    }
    const caseId = parsed.get("case_id");
    if (typeof caseId !== "string" || caseId.length === 0) {
      return { status: "invalid", reason: `${kind}_schema_invalid:${id}`, differences: [] };
    }
    if (caseId !== id) {
      return { status: "invalid", reason: `case_id_mismatch:${id}`, differences: [] };
    }
    if (seenCaseIds.has(caseId)) {
      return { status: "invalid", reason: `duplicate_id:${caseId}`, differences: [] };
    }
    seenCaseIds.add(caseId);

    const scenario = parsed.get("scenario");
    if (kind === "repeat" && scenario !== "demo_repeat") {
      return { status: "invalid", reason: `repeat_scenario_invalid:${id}`, differences: [] };
    }
    if (kind === "primary" && scenario === "demo_repeat") {
      return { status: "invalid", reason: `repeat_in_primary:${id}`, differences: [] };
    }
  }

  return null;
}

export function evaluatePrepareCi(
  expectation: Expectation,
  inventory: Inventory,
  expectationSha256: string,
  inventorySha256: string,
  archivesDir: string,
): PrepareCiResult {
  // Step 1a: Snapshot completeness and capture time.
  if (!inventory.complete) {
    return makeFailure(
      expectation,
      inventory,
      expectationSha256,
      inventorySha256,
      "unresolved",
      "inventory_incomplete",
      {
        differences: [
          {
            run_id: null,
            attempt: null,
            field: "complete",
            expected: "true",
            actual: "false",
          },
        ],
      },
    );
  }

  if (inventory.captured_at.nanos < expectation.end.nanos) {
    return makeFailure(
      expectation,
      inventory,
      expectationSha256,
      inventorySha256,
      "unresolved",
      "inventory_captured_before_end",
      {
        differences: [
          {
            run_id: null,
            attempt: null,
            field: "captured_at",
            expected: `>= ${expectation.end.raw}`,
            actual: inventory.captured_at.raw,
          },
        ],
      },
    );
  }

  // Step 1b: Filter runs by repository, workflow, ref, event, and created_at in [start, end).
  const inWindow = inventory.runs.filter(
    (run) =>
      run.repository === expectation.repository &&
      run.workflow === expectation.workflow &&
      run.ref === expectation.ref &&
      run.event === expectation.event &&
      run.created_at.nanos >= expectation.start.nanos &&
      run.created_at.nanos < expectation.end.nanos,
  );

  if (inWindow.length === 0) {
    return makeFailure(
      expectation,
      inventory,
      expectationSha256,
      inventorySha256,
      "missing",
      "no_matching_run",
    );
  }

  // Step 1c: Compare mode, candidate_sha, control_sha, workflow_sha against expectation.
  const matched: InventoryRun[] = [];
  const allDiffs: FieldDifference[] = [];

  for (const run of inWindow) {
    const diffs = compareRunToExpectation(run, expectation);
    if (diffs.length === 0) {
      matched.push(run);
    } else {
      allDiffs.push(...diffs);
    }
  }

  if (matched.length > 1) {
    return makeFailure(
      expectation,
      inventory,
      expectationSha256,
      inventorySha256,
      "ambiguous",
      "multiple_matching_runs",
    );
  }

  if (matched.length === 0) {
    const sortedDiffs = sortDifferences(allDiffs);
    const distinctFields = new Set<string>(sortedDiffs.map((d) => d.field));
    const reason =
      inWindow.length === 1 || distinctFields.size === 1
        ? `${sortedDiffs[0]?.field ?? "run"}_mismatch`
        : "run_mismatch";
    const singleRun = inWindow.length === 1 ? inWindow[0] : undefined;
    return makeFailure(
      expectation,
      inventory,
      expectationSha256,
      inventorySha256,
      "mismatch",
      reason,
      {
        run_id: singleRun?.run_id ?? null,
        attempt: singleRun?.attempt ?? null,
        differences: sortedDiffs,
      },
    );
  }

  const selectedRun = matched[0]!;

  // Step 2a: Validate artifact roles, distinct IDs, run_id, attempt, and exact names.
  const roleSet = new Set<string>(ARTIFACT_ROLES);
  for (const role of ARTIFACT_ROLES) {
    if (!selectedRun.artifacts.has(role)) {
      return makeFailure(
        expectation,
        inventory,
        expectationSha256,
        inventorySha256,
        "invalid",
        `artifact_missing:${role}`,
        { run_id: selectedRun.run_id, attempt: selectedRun.attempt },
      );
    }
  }
  for (const role of selectedRun.artifacts.keys()) {
    if (!roleSet.has(role)) {
      return makeFailure(
        expectation,
        inventory,
        expectationSha256,
        inventorySha256,
        "invalid",
        `artifact_unexpected:${role}`,
        { run_id: selectedRun.run_id, attempt: selectedRun.attempt },
      );
    }
  }

  const seenArtifactIds = new Set<string>();
  const roleArtifacts = new Map<ArtifactRole, InventoryArtifact>();
  for (const role of ARTIFACT_ROLES) {
    const art = selectedRun.artifacts.get(role)!;
    if (seenArtifactIds.has(art.id)) {
      return makeFailure(
        expectation,
        inventory,
        expectationSha256,
        inventorySha256,
        "invalid",
        "artifact_duplicate_id",
        {
          run_id: selectedRun.run_id,
          attempt: selectedRun.attempt,
          differences: [
            {
              run_id: selectedRun.run_id,
              attempt: selectedRun.attempt,
              field: `artifacts.${role}.id`,
              expected: "distinct artifact id",
              actual: art.id,
            },
          ],
        },
      );
    }
    seenArtifactIds.add(art.id);

    if (art.run_id !== selectedRun.run_id) {
      return makeFailure(
        expectation,
        inventory,
        expectationSha256,
        inventorySha256,
        "invalid",
        "artifact_run_id_mismatch",
        {
          run_id: selectedRun.run_id,
          attempt: selectedRun.attempt,
          differences: [
            {
              run_id: selectedRun.run_id,
              attempt: selectedRun.attempt,
              field: `artifacts.${role}.run_id`,
              expected: selectedRun.run_id,
              actual: art.run_id,
            },
          ],
        },
      );
    }

    if (art.attempt !== selectedRun.attempt) {
      return makeFailure(
        expectation,
        inventory,
        expectationSha256,
        inventorySha256,
        "invalid",
        "artifact_attempt_mismatch",
        {
          run_id: selectedRun.run_id,
          attempt: selectedRun.attempt,
          differences: [
            {
              run_id: selectedRun.run_id,
              attempt: selectedRun.attempt,
              field: `artifacts.${role}.attempt`,
              expected: selectedRun.attempt,
              actual: art.attempt,
            },
          ],
        },
      );
    }

    const expectedName = `sqf-pilot-${role}-${selectedRun.run_id}-${selectedRun.attempt}`;
    if (art.name !== expectedName) {
      return makeFailure(
        expectation,
        inventory,
        expectationSha256,
        inventorySha256,
        "invalid",
        "artifact_name_mismatch",
        {
          run_id: selectedRun.run_id,
          attempt: selectedRun.attempt,
          differences: [
            {
              run_id: selectedRun.run_id,
              attempt: selectedRun.attempt,
              field: `artifacts.${role}.name`,
              expected: expectedName,
              actual: art.name,
            },
          ],
        },
      );
    }

    roleArtifacts.set(role, art);
  }

  // Step 2b: Verify SHA-256 of ALL three archives/<id>.zip BEFORE extracting any zip.
  const archiveChecks: ArchiveCheckResult[] = [];
  const archiveBuffers = new Map<ArtifactRole, Uint8Array>();
  const zipDiffs: FieldDifference[] = [];
  let firstZipError: string | null = null;

  for (const role of ARTIFACT_ROLES) {
    const art = roleArtifacts.get(role)!;
    const zipPath = join(archivesDir, `${art.id}.zip`);
    let stat;
    try {
      stat = lstatSync(zipPath);
    } catch {
      archiveChecks.push({
        role,
        id: art.id,
        name: art.name,
        run_id: art.run_id,
        attempt: art.attempt,
        expected_sha256: art.sha256,
        actual_sha256: null,
        verified: false,
      });
      if (firstZipError === null) {
        firstZipError = `zip_missing:${art.id}`;
      }
      zipDiffs.push({
        run_id: selectedRun.run_id,
        attempt: selectedRun.attempt,
        field: `archives.${role}`,
        expected: `${art.id}.zip`,
        actual: "missing",
      });
      continue;
    }

    if (stat.isSymbolicLink() || !stat.isFile()) {
      archiveChecks.push({
        role,
        id: art.id,
        name: art.name,
        run_id: art.run_id,
        attempt: art.attempt,
        expected_sha256: art.sha256,
        actual_sha256: null,
        verified: false,
      });
      if (firstZipError === null) {
        firstZipError = `zip_not_regular_file:${art.id}`;
      }
      zipDiffs.push({
        run_id: selectedRun.run_id,
        attempt: selectedRun.attempt,
        field: `archives.${role}`,
        expected: "regular_file",
        actual: stat.isSymbolicLink() ? "symlink" : "special",
      });
      continue;
    }

    const bytes = readFileSync(zipPath);
    const actualSha = sha256Hex(bytes);
    const verified = actualSha === art.sha256;
    archiveChecks.push({
      role,
      id: art.id,
      name: art.name,
      run_id: art.run_id,
      attempt: art.attempt,
      expected_sha256: art.sha256,
      actual_sha256: actualSha,
      verified,
    });
    if (!verified) {
      if (firstZipError === null) {
        firstZipError = "zip_digest_mismatch";
      }
      zipDiffs.push({
        run_id: selectedRun.run_id,
        attempt: selectedRun.attempt,
        field: `archives.${role}.sha256`,
        expected: art.sha256,
        actual: actualSha,
      });
    } else {
      archiveBuffers.set(role, bytes);
    }
  }

  if (firstZipError !== null) {
    return makeFailure(
      expectation,
      inventory,
      expectationSha256,
      inventorySha256,
      "invalid",
      firstZipError,
      {
        run_id: selectedRun.run_id,
        attempt: selectedRun.attempt,
        differences: zipDiffs,
        archives: archiveChecks,
      },
    );
  }

  // Step 3: Safely extract all three ZIPs in memory by role, preserving exact bytes.
  const extractedFiles: ExtractedFile[] = [];
  const fileMap = new Map<string, ExtractedFile>();
  let totalExtractedBytes = 0;

  for (const role of ARTIFACT_ROLES) {
    const zipBytes = archiveBuffers.get(role)!;
    let result;
    try {
      result = extractZipBuffer(zipBytes, {}, totalExtractedBytes);
    } catch (err: unknown) {
      if (err instanceof ZipExtractError) {
        return makeFailure(
          expectation,
          inventory,
          expectationSha256,
          inventorySha256,
          "invalid",
          err.code,
          {
            run_id: selectedRun.run_id,
            attempt: selectedRun.attempt,
            archives: archiveChecks,
          },
        );
      }
      throw err;
    }
    totalExtractedBytes = result.totalBytes;

    for (const entry of result.entries) {
      const deliveryRelPath = `${role}/${entry.path}`;
      const extracted: ExtractedFile = {
        path: deliveryRelPath,
        sha256: sha256Hex(entry.bytes),
        bytes: entry.bytes,
      };
      extractedFiles.push(extracted);
      fileMap.set(deliveryRelPath, extracted);
    }
  }

  // Sort deterministically by POSIX path
  extractedFiles.sort((a, b) => (a.path < b.path ? -1 : a.path > b.path ? 1 : 0));

  // Step 4: Check presence of ALL required primary AND repeat paths first,
  // so a corrupt primary record never masks a missing repeat record.
  const primaryMissing = checkObservationPresence(
    fileMap,
    PRIMARY_PREFIX,
    expectation.primary_ids,
    "primary",
    selectedRun.run_id,
    selectedRun.attempt,
  );
  if (primaryMissing !== null) {
    return makeFailure(
      expectation,
      inventory,
      expectationSha256,
      inventorySha256,
      primaryMissing.status,
      primaryMissing.reason,
      {
        run_id: selectedRun.run_id,
        attempt: selectedRun.attempt,
        differences: primaryMissing.differences,
        archives: archiveChecks,
      },
    );
  }

  const repeatMissing = checkObservationPresence(
    fileMap,
    REPEAT_PREFIX,
    expectation.repeat_ids,
    "repeat",
    selectedRun.run_id,
    selectedRun.attempt,
  );
  if (repeatMissing !== null) {
    return makeFailure(
      expectation,
      inventory,
      expectationSha256,
      inventorySha256,
      repeatMissing.status,
      repeatMissing.reason,
      {
        run_id: selectedRun.run_id,
        attempt: selectedRun.attempt,
        differences: repeatMissing.differences,
        archives: archiveChecks,
      },
    );
  }

  // Validate extras, JSON syntax, case_id, uniqueness, and scenario separation.
  const primaryIssue = validateObservationContents(
    fileMap,
    PRIMARY_PREFIX,
    expectation.primary_ids,
    "primary",
  );
  if (primaryIssue !== null) {
    return makeFailure(
      expectation,
      inventory,
      expectationSha256,
      inventorySha256,
      primaryIssue.status,
      primaryIssue.reason,
      {
        run_id: selectedRun.run_id,
        attempt: selectedRun.attempt,
        differences: primaryIssue.differences,
        archives: archiveChecks,
      },
    );
  }

  const repeatIssue = validateObservationContents(
    fileMap,
    REPEAT_PREFIX,
    expectation.repeat_ids,
    "repeat",
  );
  if (repeatIssue !== null) {
    return makeFailure(
      expectation,
      inventory,
      expectationSha256,
      inventorySha256,
      repeatIssue.status,
      repeatIssue.reason,
      {
        run_id: selectedRun.run_id,
        attempt: selectedRun.attempt,
        differences: repeatIssue.differences,
        archives: archiveChecks,
      },
    );
  }

  // Step 5: Build B9.2-v1 control.json, case.json, and ready receipt.
  const filesManifest = new Map<string, string>();
  for (const f of extractedFiles) {
    filesManifest.set(f.path, f.sha256);
  }

  const controlOutput: PrepareCiControlOutput = {
    version: B9_VERSION,
    repository: expectation.repository,
    mode: expectation.mode,
    input_set_version: expectation.input_set_version,
    primary_ids: expectation.primary_ids,
    run_order: [selectedRun.run_id],
    run_id: selectedRun.run_id,
    candidate_sha: expectation.candidate_sha,
    control_sha: expectation.control_sha,
    attempt: selectedRun.attempt,
    archives: {
      build: {
        id: roleArtifacts.get("build")!.id,
        sha256: roleArtifacts.get("build")!.sha256,
      },
      observations: {
        id: roleArtifacts.get("observations")!.id,
        sha256: roleArtifacts.get("observations")!.sha256,
      },
      report: {
        id: roleArtifacts.get("report")!.id,
        sha256: roleArtifacts.get("report")!.sha256,
      },
    },
    files: filesManifest,
  };

  const caseOutput: PrepareCiCaseOutput = {
    version: B9_VERSION,
    task_id: expectation.expectation_id,
    delivery_id: "D1",
    run_id: selectedRun.run_id,
    attempt: selectedRun.attempt,
    directory: `sources/${selectedRun.run_id}`,
  };

  const receipt: PrepareCiReceipt = {
    version: PREPARE_CI_VERSION,
    status: "ready",
    reason: null,
    output_pair: true,
    import_required: true,
    decision: null,
    executed_actions: [],
    source: inventory.source,
    expectation_id: expectation.expectation_id,
    expectation_sha256: expectationSha256,
    inventory_sha256: inventorySha256,
    run_id: selectedRun.run_id,
    attempt: selectedRun.attempt,
    differences: [],
    archives: archiveChecks,
  };

  return {
    receipt,
    control: controlOutput,
    caseOutput,
    extractedFiles,
  };
}
