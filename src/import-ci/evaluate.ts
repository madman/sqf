import {
  JsonParseError,
  parseStrictJsonBytes,
  type JsonObject,
  type JsonValue,
} from "../json/parse.js";
import { ROUTE_TABLE } from "../route/route.js";
import {
  IMPORT_CI_VERSION,
  type BehaviorStatus,
  type ImportCiControl,
  type ImportCiCounts,
  type ImportCiIssue,
  type ImportCiReport,
  type ImportCiStep,
  type IntegrityStatus,
  type LoadedDelivery,
  type RecordStatus,
  type RunControl,
} from "./types.js";

const PRIMARY_PREFIX = "observations/observations/";
const REPEAT_PREFIX = "observations/observations-repeat/";

interface DiagnosticBag {
  readonly invalidCodes: Set<string>;
  readonly missingCodes: Set<string>;
  readonly softCodes: Set<string>; // e.g. report_disagrees: does not escalate incomplete -> invalid
}

function createDiagnosticBag(): DiagnosticBag {
  return {
    invalidCodes: new Set<string>(),
    missingCodes: new Set<string>(),
    softCodes: new Set<string>(),
  };
}

function allDiagnostics(bag: DiagnosticBag): string[] {
  const merged = new Set<string>([
    ...bag.invalidCodes,
    ...bag.missingCodes,
    ...bag.softCodes,
  ]);
  return [...merged].sort((a, b) => (a < b ? -1 : a > b ? 1 : 0));
}

function makeRouteIssue(
  reason: "self_test_failed" | "unknown_cause" | "pending",
  target: string,
): ImportCiIssue {
  const spec = ROUTE_TABLE[reason];
  return {
    reason,
    role: spec.role,
    next_action: spec.next_action,
    target,
  };
}

function makeIntegrityIssue(): ImportCiIssue {
  return {
    reason: "integrity",
    role: "CIOwner",
    next_action: "reconcile_artifacts",
    target: "bundle",
  };
}

function parseObject(bytes: Uint8Array, bag: DiagnosticBag): JsonObject | null {
  let val: JsonValue;
  try {
    val = parseStrictJsonBytes(bytes);
  } catch (err: unknown) {
    if (err instanceof JsonParseError) {
      bag.invalidCodes.add("json_invalid");
      return null;
    }
    throw err;
  }
  if (!(val instanceof Map)) {
    bag.invalidCodes.add("schema_invalid");
    return null;
  }
  return val;
}

function getString(obj: JsonObject, key: string): string | null {
  const v = obj.get(key);
  return typeof v === "string" && v.length > 0 ? v : null;
}

function getNullableString(obj: JsonObject, key: string): string | null | undefined {
  if (!obj.has(key)) return undefined;
  const v = obj.get(key);
  if (v === null) return null;
  return typeof v === "string" ? v : undefined;
}

function getStringArray(obj: JsonObject, key: string): string[] | null {
  const v = obj.get(key);
  if (!Array.isArray(v)) return null;
  const out: string[] = [];
  for (const item of v) {
    if (typeof item !== "string" || item.length === 0) return null;
    out.push(item);
  }
  return out;
}

function getBoolean(obj: JsonObject, key: string): boolean | null {
  const v = obj.get(key);
  return typeof v === "boolean" ? v : null;
}

function checkStringField(
  obj: JsonObject,
  key: string,
  expected: string,
  mismatchCode: string,
  bag: DiagnosticBag,
): void {
  const val = getString(obj, key);
  if (val === null) {
    bag.invalidCodes.add("schema_invalid");
  } else if (val !== expected) {
    bag.invalidCodes.add(mismatchCode);
  }
}

function computeFileFingerprint(files: ReadonlyMap<string, { readonly sha256: string }>): string {
  const entries = [...files.entries()]
    .map(([path, entry]) => `${JSON.stringify(path)}:${JSON.stringify(entry.sha256)}`)
    .sort((a, b) => (a < b ? -1 : a > b ? 1 : 0));
  return `{${entries.join(",")}}`;
}

function classifyMissingPath(relPath: string): string {
  if (relPath === "build/build-manifest.json") return "build_missing";
  if (relPath === "observations/manifest.json") return "observations_manifest_missing";
  if (relPath === "report/report.json") return "report_missing";
  if (relPath.startsWith(PRIMARY_PREFIX) && relPath.endsWith(".json")) {
    const id = relPath.slice(PRIMARY_PREFIX.length, -".json".length);
    return `primary_missing:${id}`;
  }
  if (relPath.startsWith(REPEAT_PREFIX) && relPath.endsWith(".json")) {
    const id = relPath.slice(REPEAT_PREFIX.length, -".json".length);
    return `repeat_missing:${id}`;
  }
  if (relPath.startsWith("build/") && relPath.endsWith(".tgz")) {
    return "tgz_missing";
  }
  return `missing_file:${relPath}`;
}

function findExpectedTgzPath(runControl: RunControl): string | null {
  for (const relPath of runControl.files.keys()) {
    if (relPath.startsWith("build/") && relPath.endsWith(".tgz")) {
      return relPath;
    }
  }
  return null;
}

interface DeliveryEvaluation {
  readonly integrity: IntegrityStatus;
  readonly cause: string | null;
  readonly diagnostics: readonly string[];
  readonly counts: ImportCiCounts;
  readonly usable_for_cli: boolean;
  readonly behavior: BehaviorStatus;
  readonly issues: readonly ImportCiIssue[];
  readonly fingerprint: string;
}

function evaluateDelivery(
  delivery: LoadedDelivery,
  control: ImportCiControl,
  runControl: RunControl,
): DeliveryEvaluation {
  const bag = createDiagnosticBag();
  const runId = delivery.spec.run_id;
  const expectedPrimarySet = new Set<string>(control.primary_ids);

  // 1. Compare file inventory & SHA-256 against control.runs[run_id].files
  for (const [relPath, expectedSha] of runControl.files.entries()) {
    const actual = delivery.files.get(relPath);
    if (actual === undefined) {
      bag.missingCodes.add(classifyMissingPath(relPath));
    } else if (actual.sha256 !== expectedSha) {
      if (relPath.startsWith("build/") && relPath.endsWith(".tgz")) {
        bag.invalidCodes.add("tgz_digest_mismatch");
      } else {
        bag.invalidCodes.add("digest_mismatch");
      }
    }
  }
  for (const relPath of delivery.files.keys()) {
    if (!runControl.files.has(relPath)) {
      bag.invalidCodes.add("unexpected_file");
    }
  }

  const expectedTgzPath = findExpectedTgzPath(runControl);
  const expectedTgzSha = expectedTgzPath !== null ? (runControl.files.get(expectedTgzPath) ?? null) : null;
  const actualTgzSha =
    expectedTgzPath !== null ? (delivery.files.get(expectedTgzPath)?.sha256 ?? null) : null;

  // 2. Parse and cross-check build/build-manifest.json
  let buildObj: JsonObject | null = null;
  let buildFailureReason: string | null = null;
  let buildStatus: string | null = null;
  let buildSelfCheckStatus: string | null = null;
  let buildPackageSha: string | null = null;
  let buildGithubSha: string | null = null;
  let buildGithubWorkflowSha: string | null = null;
  let buildWorkflowSha: string | null = null;

  const buildFile = delivery.files.get("build/build-manifest.json");
  if (buildFile !== undefined) {
    buildObj = parseObject(buildFile.bytes, bag);
    if (buildObj !== null) {
      checkStringField(buildObj, "repository", control.repository, "repository_mismatch", bag);
      checkStringField(buildObj, "mode", control.mode, "mode_mismatch", bag);
      checkStringField(
        buildObj,
        "requested_candidate_sha",
        runControl.candidate_sha,
        "candidate_sha_mismatch",
        bag,
      );
      checkStringField(
        buildObj,
        "actual_candidate_sha",
        runControl.candidate_sha,
        "candidate_sha_mismatch",
        bag,
      );
      checkStringField(buildObj, "control_sha", runControl.control_sha, "control_sha_mismatch", bag);
      checkStringField(buildObj, "baseline_sha", runControl.control_sha, "control_sha_mismatch", bag);
      checkStringField(buildObj, "verifier_sha", runControl.control_sha, "control_sha_mismatch", bag);
      checkStringField(buildObj, "run_id", runId, "run_id_mismatch", bag);
      checkStringField(buildObj, "attempt", runControl.attempt, "attempt_mismatch", bag);

      // Keep github_sha and github_workflow_sha separate from candidate head; validate presence
      // and cross-check across the three documents later.
      buildGithubSha = getString(buildObj, "github_sha");
      buildGithubWorkflowSha = getString(buildObj, "github_workflow_sha");
      buildWorkflowSha = getString(buildObj, "workflow_sha");
      if (buildGithubSha === null || buildGithubWorkflowSha === null) {
        bag.invalidCodes.add("schema_invalid");
      }

      buildStatus = getString(buildObj, "build_status");
      buildSelfCheckStatus = getString(buildObj, "self_check_status");
      const rawFailureReason = getNullableString(buildObj, "failure_reason");
      if (rawFailureReason === undefined) {
        bag.invalidCodes.add("schema_invalid");
      } else {
        buildFailureReason = rawFailureReason;
      }

      const pkgRaw = buildObj.get("package");
      if (pkgRaw === null) {
        buildPackageSha = null;
      } else if (pkgRaw instanceof Map) {
        buildPackageSha = getString(pkgRaw, "sha256");
        if (buildPackageSha === null) {
          bag.invalidCodes.add("schema_invalid");
        } else if (actualTgzSha !== null && buildPackageSha !== actualTgzSha) {
          bag.invalidCodes.add("tgz_digest_mismatch");
        } else if (expectedTgzSha !== null && buildPackageSha !== expectedTgzSha) {
          bag.invalidCodes.add("tgz_digest_mismatch");
        }
      } else {
        bag.invalidCodes.add("schema_invalid");
      }
    }
  }

  // 3. Parse and cross-check observations/manifest.json
  let obsManifestObj: JsonObject | null = null;
  let obsManifestRunId: string | null = null;
  let obsGithubSha: string | null = null;
  let obsGithubWorkflowSha: string | null = null;
  let obsWorkflowSha: string | null = null;
  let obsExecutionStatus: string | null = null;
  let primaryCliRunId: string | null = null;
  let repeatCliRunId: string | null = null;
  let obsExpectedTgzSha: string | null = null;
  let obsActualTgzSha: string | null = null;

  const obsManifestFile = delivery.files.get("observations/manifest.json");
  if (obsManifestFile !== undefined) {
    obsManifestObj = parseObject(obsManifestFile.bytes, bag);
    if (obsManifestObj !== null) {
      checkStringField(obsManifestObj, "repository", control.repository, "repository_mismatch", bag);
      checkStringField(obsManifestObj, "mode", control.mode, "mode_mismatch", bag);
      checkStringField(
        obsManifestObj,
        "input_set_version",
        control.input_set_version,
        "input_set_version_mismatch",
        bag,
      );
      checkStringField(
        obsManifestObj,
        "requested_candidate_sha",
        runControl.candidate_sha,
        "candidate_sha_mismatch",
        bag,
      );
      checkStringField(
        obsManifestObj,
        "actual_candidate_sha",
        runControl.candidate_sha,
        "candidate_sha_mismatch",
        bag,
      );
      checkStringField(
        obsManifestObj,
        "control_sha",
        runControl.control_sha,
        "control_sha_mismatch",
        bag,
      );
      checkStringField(
        obsManifestObj,
        "baseline_sha",
        runControl.control_sha,
        "control_sha_mismatch",
        bag,
      );
      checkStringField(
        obsManifestObj,
        "verifier_sha",
        runControl.control_sha,
        "control_sha_mismatch",
        bag,
      );
      obsManifestRunId = getString(obsManifestObj, "run_id");
      checkStringField(obsManifestObj, "run_id", runId, "run_id_mismatch", bag);
      checkStringField(obsManifestObj, "attempt", runControl.attempt, "attempt_mismatch", bag);

      obsGithubSha = getString(obsManifestObj, "github_sha");
      obsGithubWorkflowSha = getString(obsManifestObj, "github_workflow_sha");
      obsWorkflowSha = getString(obsManifestObj, "workflow_sha");
      if (obsGithubSha === null || obsGithubWorkflowSha === null) {
        bag.invalidCodes.add("schema_invalid");
      }

      obsExecutionStatus = getString(obsManifestObj, "execution_status");
      if (obsExecutionStatus === null) {
        bag.invalidCodes.add("schema_invalid");
      }
      primaryCliRunId = getString(obsManifestObj, "primary_cli_run_id");
      const rawRepeatId = getNullableString(obsManifestObj, "repeat_cli_run_id");
      if (primaryCliRunId === null || rawRepeatId === undefined) {
        bag.invalidCodes.add("schema_invalid");
      } else {
        repeatCliRunId = rawRepeatId;
      }

      const rawExpTgz = getNullableString(obsManifestObj, "expected_tgz_sha256");
      const rawActTgz = getNullableString(obsManifestObj, "actual_tgz_sha256");
      if (rawExpTgz === undefined || rawActTgz === undefined) {
        bag.invalidCodes.add("schema_invalid");
      } else {
        obsExpectedTgzSha = rawExpTgz;
        obsActualTgzSha = rawActTgz;
        if (actualTgzSha !== null && obsActualTgzSha !== actualTgzSha) {
          bag.invalidCodes.add("tgz_digest_mismatch");
        }
        if (buildPackageSha !== null && obsExpectedTgzSha !== buildPackageSha) {
          bag.invalidCodes.add("tgz_digest_mismatch");
        }
        if (obsExpectedTgzSha !== null && obsActualTgzSha !== obsExpectedTgzSha) {
          bag.invalidCodes.add("tgz_digest_mismatch");
        }
      }
    }
  }

  // 4. Parse and cross-check report/report.json (binding)
  let reportObj: JsonObject | null = null;
  let reportEvidenceUsable: boolean | null = null;
  let reportCandidateBehavior: string | null = null;
  let reportReceivedIds: string[] | null = null;
  let reportMissingIds: string[] | null = null;
  let reportPrimaryCliRunId: string | null = null;
  let reportRepeatCliRunId: string | null = null;
  let reportGithubSha: string | null = null;
  let reportGithubWorkflowSha: string | null = null;
  let reportWorkflowSha: string | null = null;

  const reportFile = delivery.files.get("report/report.json");
  if (reportFile !== undefined) {
    reportObj = parseObject(reportFile.bytes, bag);
    if (reportObj !== null) {
      checkStringField(reportObj, "mode", control.mode, "mode_mismatch", bag);
      reportEvidenceUsable = getBoolean(reportObj, "evidence_usable");
      reportCandidateBehavior = getString(reportObj, "candidate_behavior");
      reportReceivedIds = getStringArray(reportObj, "received_ids");
      reportMissingIds = getStringArray(reportObj, "missing_ids");
      if (reportReceivedIds === null || reportMissingIds === null) {
        bag.invalidCodes.add("schema_invalid");
      }

      const bindingRaw = reportObj.get("binding");
      if (!(bindingRaw instanceof Map)) {
        bag.invalidCodes.add("schema_invalid");
      } else {
        checkStringField(
          bindingRaw,
          "requested_candidate_sha",
          runControl.candidate_sha,
          "candidate_sha_mismatch",
          bag,
        );
        checkStringField(
          bindingRaw,
          "actual_candidate_sha",
          runControl.candidate_sha,
          "candidate_sha_mismatch",
          bag,
        );
        checkStringField(
          bindingRaw,
          "control_sha",
          runControl.control_sha,
          "control_sha_mismatch",
          bag,
        );
        checkStringField(
          bindingRaw,
          "baseline_sha",
          runControl.control_sha,
          "control_sha_mismatch",
          bag,
        );
        checkStringField(
          bindingRaw,
          "verifier_sha",
          runControl.control_sha,
          "control_sha_mismatch",
          bag,
        );
        checkStringField(
          bindingRaw,
          "input_set_version",
          control.input_set_version,
          "input_set_version_mismatch",
          bag,
        );
        checkStringField(bindingRaw, "run_id", runId, "run_id_mismatch", bag);
        checkStringField(bindingRaw, "attempt", runControl.attempt, "attempt_mismatch", bag);

        reportGithubSha = getString(bindingRaw, "github_sha");
        reportGithubWorkflowSha = getString(bindingRaw, "github_workflow_sha");
        reportWorkflowSha = getString(bindingRaw, "workflow_sha");
        if (reportGithubSha === null || reportGithubWorkflowSha === null) {
          bag.invalidCodes.add("schema_invalid");
        }

        reportPrimaryCliRunId = getString(bindingRaw, "primary_cli_run_id");
        const rawRepCli = getNullableString(bindingRaw, "repeat_cli_run_id");
        if (reportPrimaryCliRunId === null || rawRepCli === undefined) {
          bag.invalidCodes.add("schema_invalid");
        } else {
          reportRepeatCliRunId = rawRepCli;
          // Only cross-check cli_run_id between report and observations/manifest when
          // observations/manifest itself belongs to the expected run_id; otherwise the
          // foreign observations/ directory is already reported as run_id_mismatch.
          if (obsManifestObj !== null && obsManifestRunId === runId) {
            if (primaryCliRunId !== null && reportPrimaryCliRunId !== primaryCliRunId) {
              bag.invalidCodes.add("cli_run_id_mismatch");
            }
            if (reportRepeatCliRunId !== repeatCliRunId) {
              bag.invalidCodes.add("cli_run_id_mismatch");
            }
          }
        }

        const repExpTgz = getNullableString(bindingRaw, "expected_tgz_sha256");
        const repActTgz = getNullableString(bindingRaw, "actual_tgz_sha256");
        if (repExpTgz === undefined || repActTgz === undefined) {
          bag.invalidCodes.add("schema_invalid");
        } else {
          if (actualTgzSha !== null && repActTgz !== actualTgzSha) {
            bag.invalidCodes.add("tgz_digest_mismatch");
          }
          if (buildPackageSha !== null && repExpTgz !== buildPackageSha) {
            bag.invalidCodes.add("tgz_digest_mismatch");
          }
        }
      }
    }
  }

  // 4b. Cross-check workflow / github SHAs across documents (independent of candidate_sha/head).
  // Skip when observations/manifest belongs to a foreign run_id to avoid spurious secondary codes.
  const obsBelongsToRun = obsManifestObj !== null && obsManifestRunId === runId;
  const checkCrossDocSha = (values: readonly (string | null)[], code: string): void => {
    const present = values.filter((v): v is string => v !== null);
    if (present.length >= 2 && new Set(present).size > 1) {
      bag.invalidCodes.add(code);
    }
  };
  checkCrossDocSha(
    [buildGithubSha, obsBelongsToRun ? obsGithubSha : null, reportGithubSha],
    "github_sha_mismatch",
  );
  checkCrossDocSha(
    [buildGithubWorkflowSha, obsBelongsToRun ? obsGithubWorkflowSha : null, reportGithubWorkflowSha],
    "workflow_sha_mismatch",
  );
  checkCrossDocSha(
    [buildWorkflowSha, obsBelongsToRun ? obsWorkflowSha : null, reportWorkflowSha],
    "workflow_sha_mismatch",
  );

  // 5. Parse and validate primary observations
  interface DemoRecordCheck {
    readonly ok: boolean;
    readonly inputSha: string;
    readonly tgzSha: string | null;
    readonly exitCode: bigint | null;
    readonly stdout: string | null;
    readonly stdoutTruncated: boolean | null;
    readonly cliRunId: string | null;
  }

  let demoRecords = 0;
  let demoExecuted = 0;
  let reconcileRecords = 0;
  let acceptanceRecords = 0;
  const primarySeenIds = new Set<string>();
  const primaryInputSha = new Map<string, string>();
  const primaryDemoChecks = new Map<string, DemoRecordCheck>();
  const nonDemoRecordChecks = new Map<string, boolean>();
  const expectedCliRunId = primaryCliRunId ?? reportPrimaryCliRunId;
  const expectedRecordTgzSha = buildPackageSha ?? expectedTgzSha;

  const sortedPaths = [...delivery.files.keys()].sort((a, b) => (a < b ? -1 : a > b ? 1 : 0));

  for (const relPath of sortedPaths) {
    if (!relPath.startsWith(PRIMARY_PREFIX) || !relPath.endsWith(".json")) {
      continue;
    }
    const fileEntry = delivery.files.get(relPath);
    if (fileEntry === undefined) continue;
    const obj = parseObject(fileEntry.bytes, bag);
    if (obj === null) continue;

    const stem = relPath.slice(PRIMARY_PREFIX.length, -".json".length);
    const scenario = getString(obj, "scenario");
    const caseId = getString(obj, "case_id");
    const inputSha = getString(obj, "input_sha256");

    if (scenario === null || caseId === null || inputSha === null) {
      bag.invalidCodes.add("schema_invalid");
    } else {
      if (caseId !== stem) {
        bag.invalidCodes.add("case_id_mismatch");
      }
      if (primarySeenIds.has(caseId)) {
        bag.invalidCodes.add("duplicate_id");
      } else {
        primarySeenIds.add(caseId);
        primaryInputSha.set(caseId, inputSha);
      }
      if (!expectedPrimarySet.has(caseId)) {
        bag.invalidCodes.add("extra_id");
      }

      if (scenario === "demo") {
        demoRecords += 1;
        const techStatus = getString(obj, "technical_status");
        const exitCode = obj.get("exit_code");
        const stdout = obj.get("stdout");
        const stdoutTrunc = getBoolean(obj, "stdout_truncated");
        const incompleteData = getBoolean(obj, "incomplete_data");
        const recTgzVal = getNullableString(obj, "tgz_sha256");
        const ok =
          techStatus === "ok" &&
          exitCode === 0n &&
          typeof stdout === "string" &&
          stdout.length > 0 &&
          stdoutTrunc === false &&
          incompleteData === false;
        if (ok) {
          demoExecuted += 1;
        }
        primaryDemoChecks.set(caseId, {
          ok,
          inputSha,
          tgzSha: recTgzVal === undefined ? null : recTgzVal,
          exitCode: typeof exitCode === "bigint" ? exitCode : null,
          stdout: typeof stdout === "string" ? stdout : null,
          stdoutTruncated: stdoutTrunc,
          cliRunId: getString(obj, "cli_run_id"),
        });
      } else if (scenario === "reconcile" || scenario === "acceptance") {
        if (scenario === "reconcile") {
          reconcileRecords += 1;
        } else {
          acceptanceRecords += 1;
        }
        const techStatus = getString(obj, "technical_status");
        const exitCode = obj.get("exit_code");
        const stdout = obj.get("stdout");
        const stdoutTrunc = getBoolean(obj, "stdout_truncated");
        const incompleteData = getBoolean(obj, "incomplete_data");
        const ok =
          techStatus === "ok" &&
          exitCode === 0n &&
          typeof stdout === "string" &&
          stdout.length > 0 &&
          stdoutTrunc === false &&
          incompleteData === false;
        nonDemoRecordChecks.set(caseId, ok);
      } else {
        bag.invalidCodes.add("schema_invalid");
      }
    }

    checkStringField(obj, "run_id", runId, "run_id_mismatch", bag);
    checkStringField(obj, "attempt", runControl.attempt, "attempt_mismatch", bag);
    checkStringField(
      obj,
      "candidate_sha",
      runControl.candidate_sha,
      "candidate_sha_mismatch",
      bag,
    );
    checkStringField(
      obj,
      "input_set_version",
      control.input_set_version,
      "input_set_version_mismatch",
      bag,
    );

    if (expectedCliRunId !== null) {
      checkStringField(obj, "cli_run_id", expectedCliRunId, "cli_run_id_mismatch", bag);
    }

    const recTgz = getNullableString(obj, "tgz_sha256");
    if (recTgz === undefined) {
      bag.invalidCodes.add("schema_invalid");
    } else if (expectedRecordTgzSha !== null && recTgz !== expectedRecordTgzSha) {
      bag.invalidCodes.add("tgz_digest_mismatch");
    } else if (expectedRecordTgzSha === null && recTgz !== null) {
      bag.invalidCodes.add("tgz_digest_mismatch");
    }
  }

  // 6. Parse and validate repeat observations
  let repeatRecords = 0;
  const repeatSeenIds = new Set<string>();
  const repeatDemoChecks = new Map<string, DemoRecordCheck>();
  const expectedRepeatCliRunId = repeatCliRunId ?? reportRepeatCliRunId;

  for (const relPath of sortedPaths) {
    if (!relPath.startsWith(REPEAT_PREFIX) || !relPath.endsWith(".json")) {
      continue;
    }
    const fileEntry = delivery.files.get(relPath);
    if (fileEntry === undefined) continue;
    const obj = parseObject(fileEntry.bytes, bag);
    if (obj === null) continue;

    repeatRecords += 1;
    const stem = relPath.slice(REPEAT_PREFIX.length, -".json".length);
    const scenario = getString(obj, "scenario");
    const caseId = getString(obj, "case_id");
    const inputSha = getString(obj, "input_sha256");

    if (scenario !== "demo_repeat" || caseId === null || inputSha === null) {
      bag.invalidCodes.add("schema_invalid");
    } else {
      if (caseId !== stem) {
        bag.invalidCodes.add("case_id_mismatch");
      }
      if (repeatSeenIds.has(caseId)) {
        bag.invalidCodes.add("duplicate_id");
      } else {
        repeatSeenIds.add(caseId);
      }
      const techStatus = getString(obj, "technical_status");
      const exitCode = obj.get("exit_code");
      const stdout = obj.get("stdout");
      const stdoutTrunc = getBoolean(obj, "stdout_truncated");
      const incompleteData = getBoolean(obj, "incomplete_data");
      const recTgzVal = getNullableString(obj, "tgz_sha256");
      const ok =
        techStatus === "ok" &&
        exitCode === 0n &&
        typeof stdout === "string" &&
        stdout.length > 0 &&
        stdoutTrunc === false &&
        incompleteData === false;
      repeatDemoChecks.set(caseId, {
        ok,
        inputSha,
        tgzSha: recTgzVal === undefined ? null : recTgzVal,
        exitCode: typeof exitCode === "bigint" ? exitCode : null,
        stdout: typeof stdout === "string" ? stdout : null,
        stdoutTruncated: stdoutTrunc,
        cliRunId: getString(obj, "cli_run_id"),
      });

      const pSha = primaryInputSha.get(caseId);
      if (pSha !== undefined && pSha !== inputSha) {
        bag.invalidCodes.add("repeat_mismatch");
      }
    }

    checkStringField(obj, "run_id", runId, "run_id_mismatch", bag);
    checkStringField(obj, "attempt", runControl.attempt, "attempt_mismatch", bag);
    checkStringField(
      obj,
      "candidate_sha",
      runControl.candidate_sha,
      "candidate_sha_mismatch",
      bag,
    );
    checkStringField(
      obj,
      "input_set_version",
      control.input_set_version,
      "input_set_version_mismatch",
      bag,
    );

    if (expectedRepeatCliRunId !== null) {
      checkStringField(obj, "cli_run_id", expectedRepeatCliRunId, "cli_run_id_mismatch", bag);
    }

    const recTgz = getNullableString(obj, "tgz_sha256");
    if (recTgz === undefined) {
      bag.invalidCodes.add("schema_invalid");
    } else if (expectedRecordTgzSha !== null && recTgz !== expectedRecordTgzSha) {
      bag.invalidCodes.add("tgz_digest_mismatch");
    }
  }

  // 6b. For successful builds (non-H2), verify execution_status, every primary demo record
  // (plus matching repeat stdout/exit_code/cli_run_id), and every non-demo record (reconcile/acceptance).
  // Do not hardcode any fixed count.
  const buildSucceeded = buildStatus === "succeeded" && buildSelfCheckStatus === "passed";
  let allDemosVerifiedWithRepeat = demoRecords > 0;
  let allNonDemosExecuted = true;
  if (buildSucceeded) {
    if (obsManifestObj !== null && obsExecutionStatus !== "ok") {
      bag.invalidCodes.add("execution_not_ok");
    }
    for (const [caseId, ok] of nonDemoRecordChecks.entries()) {
      if (!ok) {
        bag.invalidCodes.add(`record_not_executed:${caseId}`);
        allNonDemosExecuted = false;
      }
    }
    for (const [caseId, pInfo] of primaryDemoChecks.entries()) {
      if (!pInfo.ok) {
        bag.invalidCodes.add(`demo_not_executed:${caseId}`);
        allDemosVerifiedWithRepeat = false;
      }
      const rInfo = repeatDemoChecks.get(caseId);
      if (rInfo === undefined) {
        bag.missingCodes.add(`repeat_missing:${caseId}`);
        allDemosVerifiedWithRepeat = false;
      } else {
        if (!rInfo.ok) {
          bag.invalidCodes.add(`repeat_not_executed:${caseId}`);
          allDemosVerifiedWithRepeat = false;
        }
        if (
          rInfo.inputSha !== pInfo.inputSha ||
          rInfo.tgzSha !== pInfo.tgzSha ||
          rInfo.exitCode !== pInfo.exitCode ||
          rInfo.stdout !== pInfo.stdout ||
          rInfo.stdoutTruncated !== pInfo.stdoutTruncated
        ) {
          bag.invalidCodes.add("repeat_mismatch");
          allDemosVerifiedWithRepeat = false;
        }
        if (
          pInfo.cliRunId !== null &&
          rInfo.cliRunId !== null &&
          pInfo.cliRunId === rInfo.cliRunId
        ) {
          bag.invalidCodes.add("cli_run_id_mismatch");
          allDemosVerifiedWithRepeat = false;
        }
      }
    }
    for (const caseId of repeatDemoChecks.keys()) {
      if (!primaryDemoChecks.has(caseId)) {
        // Only treat as extra_id if it is not an expected primary ID missing from disk (e.g. I-07).
        if (!expectedPrimarySet.has(caseId)) {
          bag.invalidCodes.add("extra_id");
        }
        allDemosVerifiedWithRepeat = false;
      }
    }
  }

  // 7. Cross-check received_ids / missing_ids in report.json for uniqueness and bidirectional agreement
  if (reportReceivedIds !== null && reportMissingIds !== null) {
    const reportRecSet = new Set<string>(reportReceivedIds);
    const reportMissSet = new Set<string>(reportMissingIds);

    // Duplicates inside report arrays are internal contradictions (invalid).
    if (reportRecSet.size !== reportReceivedIds.length || reportMissSet.size !== reportMissingIds.length) {
      bag.invalidCodes.add("report_disagrees");
    }
    // Same ID listed as both received and missing is an internal contradiction (invalid).
    for (const id of reportRecSet) {
      if (reportMissSet.has(id)) {
        bag.invalidCodes.add("report_disagrees");
      }
    }
    // Disagreements between report and observed files stay in softCodes so a plain
    // missing file with a stale green report (e.g. I-07) remains 'incomplete', not 'invalid'.
    for (const id of reportRecSet) {
      if (!primarySeenIds.has(id) || !expectedPrimarySet.has(id)) {
        bag.softCodes.add("report_disagrees");
      }
    }
    for (const id of primarySeenIds) {
      if (!reportRecSet.has(id) || reportMissSet.has(id)) {
        bag.softCodes.add("report_disagrees");
      }
    }
    for (const id of reportMissSet) {
      if (!expectedPrimarySet.has(id)) {
        bag.softCodes.add("report_disagrees");
      }
    }
    for (const id of expectedPrimarySet) {
      if (!primarySeenIds.has(id) && !reportMissSet.has(id)) {
        bag.softCodes.add("report_disagrees");
      }
    }
  }

  // 8. Determine integrity (invalid > incomplete > verified)
  // A report disagreement without any missing file indicates contradiction, not loss.
  let integrity: IntegrityStatus;
  if (bag.invalidCodes.size > 0 || (bag.softCodes.size > 0 && bag.missingCodes.size === 0)) {
    integrity = "invalid";
  } else if (bag.missingCodes.size > 0) {
    integrity = "incomplete";
  } else {
    integrity = "verified";
  }

  const diagnostics = allDiagnostics(bag);

  // 9. Determine cause
  let cause: string | null = null;
  if (integrity === "invalid") {
    const invalidPriority = [
      "tgz_digest_mismatch",
      "run_id_mismatch",
      "attempt_mismatch",
      "candidate_sha_mismatch",
      "control_sha_mismatch",
      "cli_run_id_mismatch",
      "workflow_sha_mismatch",
      "github_sha_mismatch",
      "repository_mismatch",
      "mode_mismatch",
      "input_set_version_mismatch",
    ];
    for (const code of invalidPriority) {
      if (bag.invalidCodes.has(code)) {
        cause = code;
        break;
      }
    }
    if (cause === null) {
      const sortedInvalid = [...bag.invalidCodes].sort((a, b) => (a < b ? -1 : a > b ? 1 : 0));
      const sortedSoft = [...bag.softCodes].sort((a, b) => (a < b ? -1 : a > b ? 1 : 0));
      cause = sortedInvalid[0] ?? sortedSoft[0] ?? null;
    }
  } else if (integrity === "incomplete") {
    if (bag.missingCodes.has("build_missing")) {
      cause = "unknown_cause";
    } else {
      const sortedMissing = [...bag.missingCodes].sort((a, b) => (a < b ? -1 : a > b ? 1 : 0));
      const primaryMissing = sortedMissing.find((c) => c.startsWith("primary_missing:"));
      cause = primaryMissing ?? sortedMissing[0] ?? null;
    }
  } else if (buildFailureReason === "self_test_failed") {
    cause = "self_test_failed";
  }

  // 10. Determine usable_for_cli, behavior, and issues
  const allPrimaryPresent = control.primary_ids.every((id) => primarySeenIds.has(id));
  const usable_for_cli =
    integrity === "verified" &&
    bag.softCodes.size === 0 &&
    buildSucceeded &&
    reportEvidenceUsable === true &&
    reportCandidateBehavior === "matches_expected" &&
    allPrimaryPresent &&
    allDemosVerifiedWithRepeat &&
    allNonDemosExecuted &&
    obsExecutionStatus === "ok" &&
    demoExecuted === demoRecords &&
    demoExecuted > 0;

  let behavior: BehaviorStatus;
  if (usable_for_cli) {
    behavior = "matches_expected";
  } else if (integrity === "verified" && buildFailureReason === "self_test_failed") {
    behavior = "not_observed";
  } else {
    behavior = "unconfirmed";
  }

  let issues: ImportCiIssue[];
  if (usable_for_cli) {
    issues = [];
  } else if (integrity === "verified" && cause === "self_test_failed") {
    issues = [makeRouteIssue("self_test_failed", "build"), makeRouteIssue("pending", "independent_cli")];
  } else if (integrity === "incomplete" && bag.missingCodes.has("build_missing")) {
    issues = [makeRouteIssue("unknown_cause", "build"), makeRouteIssue("pending", "independent_cli")];
  } else if (integrity === "incomplete" && buildFailureReason === "self_test_failed") {
    // Preserve confirmed Build root cause alongside bundle incompleteness (e.g. missing summary.md).
    issues = [
      makeRouteIssue("self_test_failed", "build"),
      makeIntegrityIssue(),
      makeRouteIssue("pending", "independent_cli"),
    ];
  } else {
    issues = [makeIntegrityIssue(), makeRouteIssue("pending", "independent_cli")];
  }

  return {
    integrity,
    cause,
    diagnostics,
    counts: {
      demo_records: demoRecords,
      demo_executed: demoExecuted,
      reconcile_records: reconcileRecords,
      acceptance_records: acceptanceRecords,
      repeat_records: repeatRecords,
    },
    usable_for_cli,
    behavior,
    issues,
    fingerprint: computeFileFingerprint(delivery.files),
  };
}

export function evaluateImportCi(
  control: ImportCiControl,
  taskId: string,
  deliveries: readonly LoadedDelivery[],
): ImportCiReport {
  const rankMap = new Map<string, number>();
  for (let i = 0; i < control.run_order.length; i += 1) {
    const id = control.run_order[i];
    if (id !== undefined) {
      rankMap.set(id, i);
    }
  }

  let activeRank = -1;
  let activeRunId = "";
  let activeRevision = "";
  let activeBehavior: BehaviorStatus = "unconfirmed";
  let activeIssues: readonly ImportCiIssue[] = [];
  let activeAttempt = "";
  let activeFingerprint = "";

  const steps: ImportCiStep[] = [];

  for (const delivery of deliveries) {
    const runControl = control.runs.get(delivery.spec.run_id);
    if (runControl === undefined) {
      throw new Error(`internal: missing control entry for run_id '${delivery.spec.run_id}'`);
    }
    const rank = rankMap.get(delivery.spec.run_id);
    if (rank === undefined) {
      throw new Error(`internal: missing run_order entry for run_id '${delivery.spec.run_id}'`);
    }

    const evaluation = evaluateDelivery(delivery, control, runControl);

    let record: RecordStatus;
    if (activeRank === -1 || rank > activeRank) {
      record = "current";
      activeRank = rank;
      activeRunId = delivery.spec.run_id;
      activeRevision = runControl.candidate_sha;
      activeBehavior = evaluation.behavior;
      activeIssues = evaluation.issues;
      activeAttempt = delivery.spec.attempt;
      activeFingerprint = evaluation.fingerprint;
    } else if (rank < activeRank) {
      record = "historical";
      // Do not modify active state.
    } else if (
      delivery.spec.attempt === activeAttempt &&
      evaluation.fingerprint === activeFingerprint
    ) {
      record = "duplicate";
      // Keep active state unchanged.
    } else {
      // Content or attempt changed for the same active run_id: re-evaluate as current.
      record = "current";
      activeRevision = runControl.candidate_sha;
      activeBehavior = evaluation.behavior;
      activeIssues = evaluation.issues;
      activeAttempt = delivery.spec.attempt;
      activeFingerprint = evaluation.fingerprint;
    }

    steps.push({
      delivery_id: delivery.spec.delivery_id,
      run_id: delivery.spec.run_id,
      attempt: delivery.spec.attempt,
      candidate_sha: runControl.candidate_sha,
      record,
      integrity: evaluation.integrity,
      cause: evaluation.cause,
      diagnostics: evaluation.diagnostics,
      counts: evaluation.counts,
      usable_for_cli: evaluation.usable_for_cli,
      active_run_id: activeRunId,
      active_revision: activeRevision,
      active_behavior: activeBehavior,
      issues: activeIssues.map((i) => ({ ...i })),
      decision: null,
      executed_actions: [],
    });
  }

  return {
    version: IMPORT_CI_VERSION,
    task_id: taskId,
    steps,
  };
}
