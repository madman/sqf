#!/usr/bin/env node
import { readFileSync } from "node:fs";
import { assess } from "./assessment/assess.js";
import { DemoDecodeError, decodeDemoInputBytes } from "./demo/decode.js";
import { formatReportJson } from "./report/json.js";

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

async function main(): Promise<number> {
  const args = process.argv.slice(2);
  if (args.length !== 2 || args[0] !== "demo" || args[1] === undefined || args[1].length === 0) {
    writeStderr("usage: sqf demo FILE");
    return 2;
  }

  const filePath = args[1];
  let bytes: Uint8Array;
  try {
    bytes = readFileSync(filePath);
  } catch (err: unknown) {
    const detail = err instanceof Error ? err.message : String(err);
    writeStderr(`cannot read input file: ${detail}`);
    return 1;
  }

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
  const output = formatReportJson(input, result);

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
