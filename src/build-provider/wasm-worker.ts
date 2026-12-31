/**
 * Fixed trusted host worker for executing a single verified zero-import
 * WebAssembly verification provider module inside a dedicated worker_threads Worker.
 *
 * Security notes:
 * - Does NOT import any SQF Core modules, fs, net, or child_process.
 * - Does NOT execute arbitrary JavaScript supplied by a provider.
 * - Compiles and instantiates ONLY the exact verified Uint8Array with `{}` imports
 *   after asserting zero imports inside the worker as defense-in-depth.
 * - Copies only the allowed input bytes into linear memory and bounds output length
 *   BEFORE allocating or transferring the result buffer.
 */

import { parentPort, workerData } from "node:worker_threads";
import { getWasmRuntime, type WasmMemoryLike } from "./wasm-runtime.js";

const WASM_INPUT_OFFSET = 0;
const WASM_OUTPUT_OFFSET = 32768;
const WASM_MAX_INPUT_BYTES = 16384;

interface WorkerInput {
  readonly wasmBytes: Uint8Array;
  readonly inputBytes: Uint8Array;
  readonly maxOutputBytes: number;
  readonly simulateResponseDelayMs?: number;
}

async function main(): Promise<void> {
  if (!parentPort) {
    throw new Error("wasm-worker must be executed via worker_threads");
  }
  const data = workerData as WorkerInput;
  const wasmBytes = data.wasmBytes;
  const inputBytes = data.inputBytes;
  const maxOutputBytes = data.maxOutputBytes;

  if (inputBytes.byteLength > WASM_MAX_INPUT_BYTES) {
    parentPort.postMessage({ ok: false, reason: "input_too_large" });
    return;
  }

  const wasm = getWasmRuntime();
  const mod = await wasm.compile(wasmBytes);
  if (wasm.Module.imports(mod).length !== 0) {
    parentPort.postMessage({ ok: false, reason: "wasm_imports_forbidden" });
    return;
  }

  const instance = await wasm.instantiate(mod, {});
  const exports = instance.exports as {
    memory?: WasmMemoryLike;
    run?: (inputLen: number) => number;
  };

  if (!(exports.memory instanceof wasm.Memory) || typeof exports.run !== "function") {
    parentPort.postMessage({ ok: false, reason: "wasm_abi_mismatch" });
    return;
  }

  const memView = new Uint8Array(exports.memory.buffer);
  memView.fill(0);
  memView.set(inputBytes, WASM_INPUT_OFFSET);

  let outputLen: number;
  try {
    outputLen = exports.run(inputBytes.byteLength) | 0;
  } catch (err) {
    parentPort.postMessage({
      ok: false,
      reason: "provider-trap",
      detail: err instanceof Error ? err.message : String(err),
    });
    return;
  }

  if (outputLen < 0) {
    parentPort.postMessage({ ok: false, reason: "malformed-output", detail: "negative output length" });
    return;
  }
  if (outputLen > maxOutputBytes) {
    parentPort.postMessage({
      ok: false,
      reason: "output-limit-exceeded",
      detail: `output length ${outputLen} exceeds budget ${maxOutputBytes}`,
    });
    return;
  }
  if (WASM_OUTPUT_OFFSET + outputLen > memView.byteLength) {
    parentPort.postMessage({
      ok: false,
      reason: "malformed-output",
      detail: "output range exceeds linear memory",
    });
    return;
  }

  const rawOutput = memView.slice(WASM_OUTPUT_OFFSET, WASM_OUTPUT_OFFSET + outputLen);

  if (data.simulateResponseDelayMs !== undefined && data.simulateResponseDelayMs > 0) {
    await new Promise((resolve) => setTimeout(resolve, data.simulateResponseDelayMs));
  }

  parentPort.postMessage({
    ok: true,
    rawOutput,
  });
}

main().catch((err: unknown) => {
  parentPort?.postMessage({
    ok: false,
    reason: "worker-error",
    detail: err instanceof Error ? err.message : String(err),
  });
});
