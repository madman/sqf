#!/usr/bin/env node
import {
  lstatSync,
  mkdirSync,
  mkdtempSync,
  readFileSync,
  renameSync,
  rmSync,
  writeFileSync,
} from "node:fs";
import { dirname, join, resolve } from "node:path";
import { assess } from "./assessment/assess.js";
import { DemoDecodeError, decodeDemoInputBytes } from "./demo/decode.js";
import { loadDeliveryBundle } from "./import-ci/adapter.js";
import {
  ImportCiDecodeError,
  decodeCaseBytes,
  decodeControlBytes,
} from "./import-ci/decode.js";
import { evaluateImportCi } from "./import-ci/evaluate.js";
import { formatImportCiReportJson } from "./import-ci/report.js";
import {
  PrepareCiDecodeError,
  decodeExpectationBytes,
  decodeInventoryBytes,
} from "./prepare-ci/decode.js";
import { evaluatePrepareCi, sha256Hex } from "./prepare-ci/evaluate.js";
import {
  formatCaseJson,
  formatControlJson,
  formatReceiptJson,
} from "./prepare-ci/report.js";
import { ReconcileDecodeError, decodeReconcileInputBytes } from "./reconcile/decode.js";
import { reconcile } from "./reconcile/reconcile.js";
import { formatReconcileReportJson } from "./reconcile/report.js";
import { formatPlanCliResultJson, runCollectCiPlan } from "./collect-ci/cli-plan.js";
import {
  formatRunCliResultJson,
  parseCollectCiRunArgs,
  runCollectCiRun,
} from "./collect-ci/cli-run.js";
import {
  formatRecoverCliResultJson,
  formatRecoveryReplayReportJson,
  isRecoverySupplementDir,
  parseCollectCiRecoverArgs,
  replayRecoverySupplement,
  runCollectCiRecover,
} from "./collect-ci/recover.js";
import { isCollectionPackageDir, replayCollectionPackage } from "./collect-ci/replay.js";
import { formatCollectionReportJson } from "./collect-ci/report.js";
import { replayCiPackage } from "./replay-ci/replay.js";
import { formatReplayCiReportJson } from "./replay-ci/report.js";
import { EXIT_CODE_BY_STATUS } from "./replay-ci/types.js";
import { formatReportJson } from "./report/json.js";
import { RouteDecodeError, decodeRouteInputBytes } from "./route/decode.js";
import { formatRouteReportJson } from "./route/report.js";
import { route } from "./route/route.js";
import { formatSuggestTerminal } from "./suggest/format.js";
import { runSuggest } from "./suggest/run.js";
import {
  formatValidationResultJson,
  validateExternalFiles,
} from "./validate-external/validate.js";

function writeStderr(message: string): void {
  process.stderr.write(`sqf: ${message}\n`);
}

function writeStdoutAll(data: string): Promise<void> {
  return new Promise((resolve, reject) => {
    process.stdout.write(data, "utf8", (err) => {
      if (err) {
        reject(err);
      } else {
        resolve();
      }
    });
  });
}

function parseImportCiArgs(
  args: readonly string[],
): { controlPath: string; casePath: string } | null {
  if (args.length !== 5) {
    return null;
  }
  let controlPath: string | null = null;
  let casePath: string | null = null;
  for (let i = 1; i < args.length; i += 2) {
    const flag = args[i];
    const value = args[i + 1];
    if (value === undefined || value.length === 0) {
      return null;
    }
    if (flag === "--control" && controlPath === null) {
      controlPath = value;
    } else if (flag === "--case" && casePath === null) {
      casePath = value;
    } else {
      return null;
    }
  }
  if (controlPath === null || casePath === null) {
    return null;
  }
  return { controlPath, casePath };
}

async function runImportCi(args: readonly string[]): Promise<number> {
  const parsed = parseImportCiArgs(args);
  if (parsed === null) {
    writeStderr("usage: sqf import-ci --control CONTROL.json --case CASE.json");
    return 2;
  }

  let controlBytes: Uint8Array;
  try {
    controlBytes = readFileSync(parsed.controlPath);
  } catch (err: unknown) {
    const detail = err instanceof Error ? err.message : String(err);
    writeStderr(`cannot read control file '${parsed.controlPath}': ${detail}`);
    return 1;
  }

  let caseBytes: Uint8Array;
  try {
    caseBytes = readFileSync(parsed.casePath);
  } catch (err: unknown) {
    const detail = err instanceof Error ? err.message : String(err);
    writeStderr(`cannot read case file '${parsed.casePath}': ${detail}`);
    return 1;
  }

  let output: string;
  try {
    const control = decodeControlBytes(controlBytes);
    const caseInput = decodeCaseBytes(caseBytes, control);
    const loadedDeliveries = caseInput.deliveries.map((spec) =>
      loadDeliveryBundle(parsed.controlPath, spec),
    );
    const report = evaluateImportCi(control, caseInput.task_id, loadedDeliveries);
    output = formatImportCiReportJson(report);
  } catch (err: unknown) {
    if (err instanceof ImportCiDecodeError) {
      writeStderr(`invalid input: ${err.message}`);
      return 2;
    }
    const detail = err instanceof Error ? err.message : String(err);
    writeStderr(`internal import-ci error: ${detail}`);
    return 1;
  }

  try {
    await writeStdoutAll(output);
  } catch (err: unknown) {
    const detail = err instanceof Error ? err.message : String(err);
    writeStderr(`cannot write output: ${detail}`);
    return 1;
  }

  return 0;
}

function parsePrepareCiArgs(
  args: readonly string[],
): { expectationPath: string; inventoryPath: string; archivesPath: string; outPath: string } | null {
  if (args.length !== 9) {
    return null;
  }
  let expectationPath: string | null = null;
  let inventoryPath: string | null = null;
  let archivesPath: string | null = null;
  let outPath: string | null = null;
  for (let i = 1; i < args.length; i += 2) {
    const flag = args[i];
    const value = args[i + 1];
    if (value === undefined || value.length === 0) {
      return null;
    }
    if (flag === "--expectation" && expectationPath === null) {
      expectationPath = value;
    } else if (flag === "--inventory" && inventoryPath === null) {
      inventoryPath = value;
    } else if (flag === "--archives" && archivesPath === null) {
      archivesPath = value;
    } else if (flag === "--out" && outPath === null) {
      outPath = value;
    } else {
      return null;
    }
  }
  if (
    expectationPath === null ||
    inventoryPath === null ||
    archivesPath === null ||
    outPath === null
  ) {
    return null;
  }
  return { expectationPath, inventoryPath, archivesPath, outPath };
}

function pathExistsNoFollow(p: string): boolean {
  try {
    lstatSync(p);
    return true;
  } catch (err: unknown) {
    const code = (err as NodeJS.ErrnoException | null)?.code;
    if (code === "ENOENT") {
      return false;
    }
    throw err;
  }
}

async function runPrepareCi(args: readonly string[]): Promise<number> {
  const parsed = parsePrepareCiArgs(args);
  if (parsed === null) {
    writeStderr(
      "usage: sqf prepare-ci --expectation EXPECTATION.json --inventory INVENTORY.json --archives ARCHIVES_DIR --out OUT_DIR",
    );
    return 2;
  }

  const outAbs = resolve(parsed.outPath);
  try {
    if (pathExistsNoFollow(outAbs)) {
      writeStderr(`output path already exists: '${parsed.outPath}'`);
      return 2;
    }
  } catch (err: unknown) {
    const detail = err instanceof Error ? err.message : String(err);
    writeStderr(`cannot inspect output path '${parsed.outPath}': ${detail}`);
    return 1;
  }

  let expectationBytes: Uint8Array;
  try {
    expectationBytes = readFileSync(parsed.expectationPath);
  } catch (err: unknown) {
    const detail = err instanceof Error ? err.message : String(err);
    writeStderr(`cannot read expectation file '${parsed.expectationPath}': ${detail}`);
    return 1;
  }

  let inventoryBytes: Uint8Array;
  try {
    inventoryBytes = readFileSync(parsed.inventoryPath);
  } catch (err: unknown) {
    const detail = err instanceof Error ? err.message : String(err);
    writeStderr(`cannot read inventory file '${parsed.inventoryPath}': ${detail}`);
    return 1;
  }

  let receiptOutput: string;
  let stagingDir: string | null = null;
  let renamed = false;

  try {
    const expectation = decodeExpectationBytes(expectationBytes);
    const inventory = decodeInventoryBytes(inventoryBytes);
    const expectationSha = sha256Hex(expectationBytes);
    const inventorySha = sha256Hex(inventoryBytes);

    const result = evaluatePrepareCi(
      expectation,
      inventory,
      expectationSha,
      inventorySha,
      parsed.archivesPath,
    );

    receiptOutput = formatReceiptJson(result.receipt);

    const outParent = dirname(outAbs);
    mkdirSync(outParent, { recursive: true });
    stagingDir = mkdtempSync(join(outParent, ".sqf-prepare-ci-staging-"));

    writeFileSync(join(stagingDir, "receipt.json"), receiptOutput, "utf8");

    if (
      result.receipt.status === "ready" &&
      result.control !== null &&
      result.caseOutput !== null
    ) {
      writeFileSync(join(stagingDir, "control.json"), formatControlJson(result.control), "utf8");
      writeFileSync(join(stagingDir, "case.json"), formatCaseJson(result.caseOutput), "utf8");
      const deliveryRoot = join(stagingDir, "sources", result.caseOutput.run_id);
      for (const file of result.extractedFiles) {
        const destPath = join(deliveryRoot, ...file.path.split("/"));
        mkdirSync(dirname(destPath), { recursive: true });
        writeFileSync(destPath, file.bytes);
      }
    }

    if (pathExistsNoFollow(outAbs)) {
      writeStderr(`output path already exists: '${parsed.outPath}'`);
      return 2;
    }

    renameSync(stagingDir, outAbs);
    renamed = true;
  } catch (err: unknown) {
    if (err instanceof PrepareCiDecodeError) {
      writeStderr(`invalid input: ${err.message}`);
      return 2;
    }
    const detail = err instanceof Error ? err.message : String(err);
    writeStderr(`internal prepare-ci error: ${detail}`);
    return 1;
  } finally {
    if (stagingDir !== null && !renamed) {
      try {
        rmSync(stagingDir, { recursive: true, force: true });
      } catch {
        // Best-effort cleanup of staging directory.
      }
    }
  }

  try {
    await writeStdoutAll(receiptOutput);
  } catch (err: unknown) {
    const detail = err instanceof Error ? err.message : String(err);
    writeStderr(`cannot write output: ${detail}`);
    return 1;
  }

  return 0;
}

function parseValidateExternalArgs(
  args: readonly string[],
): {
  controlPath: string;
  deliveryPath: string;
  reportPath: string;
  evidencePath: string;
} | null {
  if (args.length !== 9) {
    return null;
  }
  let controlPath: string | null = null;
  let deliveryPath: string | null = null;
  let reportPath: string | null = null;
  let evidencePath: string | null = null;
  for (let i = 1; i < args.length; i += 2) {
    const flag = args[i];
    const value = args[i + 1];
    if (value === undefined || value.length === 0) {
      return null;
    }
    if (flag === "--control" && controlPath === null) {
      controlPath = value;
    } else if (flag === "--delivery" && deliveryPath === null) {
      deliveryPath = value;
    } else if (flag === "--report" && reportPath === null) {
      reportPath = value;
    } else if (flag === "--evidence" && evidencePath === null) {
      evidencePath = value;
    } else {
      return null;
    }
  }
  if (
    controlPath === null ||
    deliveryPath === null ||
    reportPath === null ||
    evidencePath === null
  ) {
    return null;
  }
  return { controlPath, deliveryPath, reportPath, evidencePath };
}

async function runValidateExternal(args: readonly string[]): Promise<number> {
  const parsed = parseValidateExternalArgs(args);
  if (parsed === null) {
    writeStderr(
      "usage: sqf validate-external --control CONTROL.json --delivery DELIVERY.json --report REPORT.json --evidence DIR",
    );
    return 2;
  }

  let outcome;
  try {
    outcome = validateExternalFiles(
      parsed.controlPath,
      parsed.deliveryPath,
      parsed.reportPath,
      parsed.evidencePath,
    );
  } catch (err: unknown) {
    const detail = err instanceof Error ? err.message : String(err);
    writeStderr(`internal validate-external error: ${detail}`);
    return 2;
  }

  if (outcome.errorMessage !== undefined) {
    writeStderr(outcome.errorMessage);
  }

  try {
    await writeStdoutAll(formatValidationResultJson(outcome.result));
  } catch (err: unknown) {
    const detail = err instanceof Error ? err.message : String(err);
    writeStderr(`cannot write output: ${detail}`);
    return 2;
  }

  return outcome.exitCode;
}

async function runReplayCi(args: readonly string[]): Promise<number> {
  const dirPath = args[1];
  if (args.length !== 2 || dirPath === undefined || dirPath.length === 0) {
    writeStderr("usage: sqf replay-ci DIR");
    return 3;
  }

  let output: string;
  let exitCode: number;
  try {
    if (isRecoverySupplementDir(dirPath)) {
      const recReport = replayRecoverySupplement(dirPath);
      output = formatRecoveryReplayReportJson(recReport);
      exitCode = EXIT_CODE_BY_STATUS[recReport.result];
    } else if (isCollectionPackageDir(dirPath)) {
      const colReport = replayCollectionPackage(dirPath);
      output = formatCollectionReportJson(colReport);
      exitCode = EXIT_CODE_BY_STATUS[colReport.result];
    } else {
      const report = replayCiPackage(dirPath);
      output = formatReplayCiReportJson(report);
      exitCode = EXIT_CODE_BY_STATUS[report.result];
    }
  } catch (err: unknown) {
    const detail = err instanceof Error ? err.message : String(err);
    writeStderr(`internal replay-ci error: ${detail}`);
    return 3;
  }

  try {
    await writeStdoutAll(output);
  } catch (err: unknown) {
    const detail = err instanceof Error ? err.message : String(err);
    writeStderr(`cannot write output: ${detail}`);
    return 3;
  }

  return exitCode;
}

async function runCollectCi(args: readonly string[]): Promise<number> {
  if (args.length === 2 && args[1] === "plan") {
    let result;
    try {
      result = await runCollectCiPlan({
        worktreeRoot: process.cwd(),
        env: process.env,
      });
    } catch {
      writeStderr("internal collect-ci error");
      return 1;
    }

    try {
      await writeStdoutAll(formatPlanCliResultJson(result));
    } catch {
      writeStderr("cannot write output");
      return 1;
    }

    return result.ok ? 0 : 1;
  }

  if (args[1] === "run") {
    const parsed = parseCollectCiRunArgs(args);
    if (parsed === null) {
      writeStderr("usage: sqf collect-ci plan | sqf collect-ci run REQUEST_ID --approve PLAN_SHA256 | sqf collect-ci recover REQUEST_ID --source-sha256 SOURCE_COMPLETE_SHA256");
      return 2;
    }

    let result;
    try {
      result = await runCollectCiRun({
        worktreeRoot: process.cwd(),
        requestId: parsed.requestId,
        approvedPlanSha256: parsed.approvedPlanSha256,
        env: process.env,
      });
    } catch {
      writeStderr("internal collect-ci error");
      return 1;
    }

    try {
      await writeStdoutAll(formatRunCliResultJson(result));
    } catch {
      writeStderr("cannot write output");
      return 3;
    }

    return result.exit_code;
  }

  if (args[1] === "recover") {
    const parsed = parseCollectCiRecoverArgs(args);
    if (parsed === null) {
      writeStderr("usage: sqf collect-ci plan | sqf collect-ci run REQUEST_ID --approve PLAN_SHA256 | sqf collect-ci recover REQUEST_ID --source-sha256 SOURCE_COMPLETE_SHA256");
      return 2;
    }

    let result;
    try {
      result = await runCollectCiRecover({
        worktreeRoot: process.cwd(),
        requestId: parsed.requestId,
        sourceCompleteSha256: parsed.sourceCompleteSha256,
        env: process.env,
      });
    } catch {
      writeStderr("internal collect-ci error");
      return 1;
    }

    try {
      await writeStdoutAll(formatRecoverCliResultJson(result));
    } catch {
      writeStderr("cannot write output");
      return 3;
    }

    return result.exit_code;
  }

  writeStderr("usage: sqf collect-ci plan | sqf collect-ci run REQUEST_ID --approve PLAN_SHA256 | sqf collect-ci recover REQUEST_ID --source-sha256 SOURCE_COMPLETE_SHA256");
  return 2;
}

function parseSuggestArgs(args: readonly string[]): { readonly goPackPath?: string } | null {
  let goPackPath: string | undefined;
  for (let i = 1; i < args.length; i += 1) {
    const token = args[i];
    if (token === "--go-pack") {
      if (goPackPath !== undefined) return null;
      const value = args[i + 1];
      if (value === undefined || value.length === 0 || value.startsWith("-")) return null;
      goPackPath = value;
      i += 1;
      continue;
    }
    return null;
  }
  return goPackPath !== undefined ? { goPackPath } : {};
}

async function runSuggestCli(args: readonly string[]): Promise<number> {
  const parsed = parseSuggestArgs(args);
  if (parsed === null) {
    writeStderr("usage: sqf suggest [--go-pack ABS_PATH_TO_PACKS_GO]");
    return 2;
  }

  let result;
  try {
    result = runSuggest({
      startDir: process.cwd(),
      ...(parsed.goPackPath !== undefined ? { goPackPath: parsed.goPackPath } : {}),
    });
  } catch (err: unknown) {
    const detail = err instanceof Error ? err.message : String(err);
    writeStderr(`internal suggest error: ${detail}`);
    return 1;
  }

  if (!result.ok) {
    const detail = result.detail !== undefined ? `: ${result.detail}` : "";
    writeStderr(`suggest failed (${result.reason})${detail}`);
    return 1;
  }

  try {
    await writeStdoutAll(formatSuggestTerminal(result));
  } catch (err: unknown) {
    const detail = err instanceof Error ? err.message : String(err);
    writeStderr(`cannot write output: ${detail}`);
    return 1;
  }

  return 0;
}

async function main(): Promise<number> {
  const args = process.argv.slice(2);
  const command = args[0];
  if (command === "suggest") {
    return runSuggestCli(args);
  }
  if (command === "collect-ci") {
    return runCollectCi(args);
  }
  if (command === "import-ci") {
    return runImportCi(args);
  }
  if (command === "prepare-ci") {
    return runPrepareCi(args);
  }
  if (command === "validate-external") {
    return runValidateExternal(args);
  }
  if (command === "replay-ci") {
    return runReplayCi(args);
  }
  const filePath = args[1];
  if (
    args.length !== 2 ||
    (command !== "demo" && command !== "reconcile" && command !== "route") ||
    filePath === undefined ||
    filePath.length === 0
  ) {
    writeStderr(
      "usage: sqf <demo|reconcile|route> FILE | sqf suggest [--go-pack ABS_PATH_TO_PACKS_GO] | sqf import-ci --control CONTROL.json --case CASE.json | sqf prepare-ci --expectation EXPECTATION.json --inventory INVENTORY.json --archives ARCHIVES_DIR --out OUT_DIR | sqf validate-external --control CONTROL.json --delivery DELIVERY.json --report REPORT.json --evidence DIR | sqf replay-ci DIR | sqf collect-ci plan | sqf collect-ci run REQUEST_ID --approve PLAN_SHA256 | sqf collect-ci recover REQUEST_ID --source-sha256 SOURCE_COMPLETE_SHA256",
    );
    return 2;
  }

  let bytes: Uint8Array;
  try {
    bytes = readFileSync(filePath);
  } catch (err: unknown) {
    const detail = err instanceof Error ? err.message : String(err);
    writeStderr(`cannot read input file: ${detail}`);
    return 1;
  }

  let output: string;
  if (command === "demo") {
    let input;
    try {
      input = decodeDemoInputBytes(bytes);
    } catch (err: unknown) {
      if (err instanceof DemoDecodeError) {
        writeStderr(`invalid input: ${err.message}`);
        return 2;
      }
      const detail = err instanceof Error ? err.message : String(err);
      writeStderr(`internal decode error: ${detail}`);
      return 1;
    }
    const result = assess(input);
    output = formatReportJson(input, result);
  } else if (command === "reconcile") {
    let input;
    try {
      input = decodeReconcileInputBytes(bytes);
    } catch (err: unknown) {
      if (err instanceof ReconcileDecodeError) {
        writeStderr(`invalid input: ${err.message}`);
        return 2;
      }
      const detail = err instanceof Error ? err.message : String(err);
      writeStderr(`internal decode error: ${detail}`);
      return 1;
    }
    const report = reconcile(input);
    output = formatReconcileReportJson(report);
  } else {
    let input;
    try {
      input = decodeRouteInputBytes(bytes);
    } catch (err: unknown) {
      if (err instanceof RouteDecodeError) {
        writeStderr(`invalid input: ${err.message}`);
        return 2;
      }
      const detail = err instanceof Error ? err.message : String(err);
      writeStderr(`internal decode error: ${detail}`);
      return 1;
    }
    const report = route(input);
    output = formatRouteReportJson(report);
  }

  try {
    await writeStdoutAll(output);
  } catch (err: unknown) {
    const detail = err instanceof Error ? err.message : String(err);
    writeStderr(`cannot write output: ${detail}`);
    return 1;
  }

  return 0;
}

main()
  .then((code) => {
    process.exitCode = code;
  })
  .catch((err: unknown) => {
    const detail = err instanceof Error ? err.message : String(err);
    writeStderr(`internal error: ${detail}`);
    process.exitCode = 1;
  });
