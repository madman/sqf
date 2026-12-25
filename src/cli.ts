#!/usr/bin/env node
import { readFileSync } from "node:fs";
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
import { ReconcileDecodeError, decodeReconcileInputBytes } from "./reconcile/decode.js";
import { reconcile } from "./reconcile/reconcile.js";
import { formatReconcileReportJson } from "./reconcile/report.js";
import { formatReportJson } from "./report/json.js";
import { RouteDecodeError, decodeRouteInputBytes } from "./route/decode.js";
import { formatRouteReportJson } from "./route/report.js";
import { route } from "./route/route.js";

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

async function main(): Promise<number> {
  const args = process.argv.slice(2);
  const command = args[0];
  if (command === "import-ci") {
    return runImportCi(args);
  }
  const filePath = args[1];
  if (
    args.length !== 2 ||
    (command !== "demo" && command !== "reconcile" && command !== "route") ||
    filePath === undefined ||
    filePath.length === 0
  ) {
    writeStderr(
      "usage: sqf <demo|reconcile|route> FILE | sqf import-ci --control CONTROL.json --case CASE.json",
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
