/**
 * Deterministic, dependency-free pure-JS WebAssembly binary builder for two
 * compatible B-EXT-06 synthetic verification provider modules ("alpha" and "beta").
 *
 * Security properties of the generated modules:
 * - Zero imports section (no WASI, no env, no fs, no net, no host callbacks).
 * - Single linear memory (initial = 1 page = 64 KiB, max = 1 page = 64 KiB).
 * - No start section (no implicit code execution during instantiation).
 * - Deterministic byte output on every platform without downloading third-party packages.
 * - Distinct bytes and provider_id exports for "alpha" (1) and "beta" (2).
 *
 * ABI of exported `run(inputLen: i32) -> i32`:
 * - Host writes exact allowed input bytes at memory offset INPUT_OFFSET (0).
 * - Memory layout:
 *     [0..16383]     input bytes (up to 16 KiB)
 *     [16384..16387] u32 LE FNV-1a 32-bit checksum computed over input[0..inputLen)
 *     [16388..16391] u32 LE observed input length
 *     [16392..16395] u32 LE providerId (1 = alpha, 2 = beta)
 *     [16396..16399] u32 LE mode byte read from input[0]
 *     [16400..16403] u32 LE status (0 = ok/present, 1 = missing-output, 2 = dup-key, 3 = empty)
 *     [32768..65535] output byte buffer written by Wasm module
 *
 * Input byte[0] selects mode (passed from versioned wire request):
 *   0x01 = emit-valid: writes checksum+inputLen+providerId+status=0 + copy of input[1..inputLen]
 *   0x02 = emit-missing-output: writes checksum+inputLen+providerId+status=1
 *   0x03 = hang: enters an infinite loop (for real worker.terminate() timeout test)
 *   0x04 = oversized: returns outputLen = 8192 (> 4096 profile maxOutputBytes)
 *   0x05 = empty: returns outputLen = 0 (empty stream; host must NOT fabricate a fact)
 *   0x06 = duplicate-key: writes status=2 (host decodes duplicate-key JSON emitted from module marker)
 *   0x07 = trap: executes `unreachable` (real Wasm runtime trap / crash test)
 *
 * Exported functions:
 * - memory (1 page, max 1 page)
 * - run(inputLen: i32) -> i32
 * - provider_id() -> i32  (alpha: 1, beta: 2)
 * - beta additionally exports version() -> i32 (returns 2) so bytes & exports differ.
 */

export type WasmProviderVariant = "alpha" | "beta";

export const WASM_INPUT_OFFSET = 0;
export const WASM_OUTPUT_OFFSET = 32768;
export const WASM_HEADER_OFFSET = 16384;
export const WASM_MAX_INPUT_BYTES = 16384;

function uleb128(value: number): number[] {
  const out: number[] = [];
  let v = value >>> 0;
  do {
    let byte = v & 0x7f;
    v >>>= 7;
    if (v !== 0) byte |= 0x80;
    out.push(byte);
  } while (v !== 0);
  return out;
}

function sleb128(value: number): number[] {
  const out: number[] = [];
  let v = value | 0;
  let more = true;
  while (more) {
    let byte = v & 0x7f;
    v >>= 7;
    if ((v === 0 && (byte & 0x40) === 0) || (v === -1 && (byte & 0x40) !== 0)) {
      more = false;
    } else {
      byte |= 0x80;
    }
    out.push(byte);
  }
  return out;
}

function encodeString(s: string): number[] {
  const bytes = Buffer.from(s, "utf8");
  return [...uleb128(bytes.length), ...bytes];
}

function section(id: number, payload: number[]): number[] {
  return [id, ...uleb128(payload.length), ...payload];
}

/**
 * Emits the body of `run(param inputLen: i32) -> i32`.
 * Locals:
 *   0: inputLen (param, i32)
 *   1: i (i32)
 *   2: hash (i32) — FNV-1a offset basis 0x811c9dc5
 *   3: mode (i32) — input[0] if inputLen > 0 else 0
 *   4: outLen (i32)
 */
function buildRunFunctionBody(providerId: number): number[] {
  const code: number[] = [];
  const push = (...b: number[]) => code.push(...b);

  // Local declarations: 1 group of 4 i32 locals (locals 1..4)
  push(0x01, 0x04, 0x7f);

  // hash = 0x811c9dc5 (-2128831035 signed 32-bit)
  push(0x41, ...sleb128(0x811c9dc5 | 0), 0x21, 0x02);

  // i = 0
  push(0x41, 0x00, 0x21, 0x01);

  // FNV-1a loop over input[0..inputLen)
  // block $done
  push(0x02, 0x40);
  //   loop $loop
  push(0x03, 0x40);
  //     br_if $done (i >= inputLen)
  push(0x20, 0x01, 0x20, 0x00, 0x4f, 0x0d, 0x01);
  //     hash = (hash ^ load8_u(i)) * 0x01000193
  push(0x20, 0x02);
  push(0x20, 0x01, 0x2d, 0x00, 0x00); // i32.load8_u offset=0
  push(0x73); // i32.xor
  push(0x41, ...sleb128(0x01000193));
  push(0x6c); // i32.mul
  push(0x21, 0x02);
  //     i = i + 1
  push(0x20, 0x01, 0x41, 0x01, 0x6a, 0x21, 0x01);
  //     br $loop
  push(0x0c, 0x00);
  push(0x0b); // end loop
  push(0x0b); // end block

  // mode = inputLen > 0 ? load8_u(0) : 0
  push(0x20, 0x00, 0x41, 0x00, 0x4b); // inputLen > 0 (unsigned)
  push(0x04, 0x40); // if
  push(0x41, 0x00, 0x2d, 0x00, 0x00, 0x21, 0x03);
  push(0x05); // else
  push(0x41, 0x00, 0x21, 0x03);
  push(0x0b); // end if

  // if mode == 0x03 (hang): loop forever
  push(0x20, 0x03, 0x41, 0x03, 0x46);
  push(0x04, 0x40);
  push(0x03, 0x40, 0x0c, 0x00, 0x0b);
  push(0x0b);

  // if mode == 0x07 (trap): unreachable
  push(0x20, 0x03, 0x41, 0x07, 0x46);
  push(0x04, 0x40);
  push(0x00); // unreachable
  push(0x0b);

  // if mode == 0x05 (empty): return 0
  push(0x20, 0x03, 0x41, 0x05, 0x46);
  push(0x04, 0x40);
  push(0x41, 0x00, 0x0f); // return 0
  push(0x0b);

  // if mode == 0x04 (oversized): return 8192
  push(0x20, 0x03, 0x41, 0x04, 0x46);
  push(0x04, 0x40);
  push(0x41, ...sleb128(8192), 0x0f); // return 8192
  push(0x0b);

  // Write binary header into output buffer at WASM_OUTPUT_OFFSET (32768)
  // [0..3]: hash (u32 LE)
  push(0x41, ...sleb128(WASM_OUTPUT_OFFSET), 0x20, 0x02, 0x36, 0x02, 0x00);
  // [4..7]: inputLen (u32 LE)
  push(0x41, ...sleb128(WASM_OUTPUT_OFFSET + 4), 0x20, 0x00, 0x36, 0x02, 0x00);
  // [8..11]: providerId (u32 LE)
  push(0x41, ...sleb128(WASM_OUTPUT_OFFSET + 8), 0x41, ...sleb128(providerId), 0x36, 0x02, 0x00);
  // [12..15]: mode (u32 LE)
  push(0x41, ...sleb128(WASM_OUTPUT_OFFSET + 12), 0x20, 0x03, 0x36, 0x02, 0x00);

  // Also mirror header at WASM_HEADER_OFFSET (16384) for diagnostics
  push(0x41, ...sleb128(WASM_HEADER_OFFSET), 0x20, 0x02, 0x36, 0x02, 0x00);
  push(0x41, ...sleb128(WASM_HEADER_OFFSET + 4), 0x20, 0x00, 0x36, 0x02, 0x00);
  push(0x41, ...sleb128(WASM_HEADER_OFFSET + 8), 0x41, ...sleb128(providerId), 0x36, 0x02, 0x00);
  push(0x41, ...sleb128(WASM_HEADER_OFFSET + 12), 0x20, 0x03, 0x36, 0x02, 0x00);

  // Copy input[0..inputLen) into output[16..16+inputLen) (bounded to 16384 bytes)
  // i = 0
  push(0x41, 0x00, 0x21, 0x01);
  push(0x02, 0x40); // block $copyDone
  push(0x03, 0x40); // loop $copyLoop
  push(0x20, 0x01, 0x20, 0x00, 0x4f, 0x0d, 0x01); // i >= inputLen
  push(0x20, 0x01, 0x41, ...sleb128(16000), 0x4f, 0x0d, 0x01); // cap copy
  // store8(WASM_OUTPUT_OFFSET + 16 + i, load8_u(i))
  push(0x41, ...sleb128(WASM_OUTPUT_OFFSET + 16), 0x20, 0x01, 0x6a);
  push(0x20, 0x01, 0x2d, 0x00, 0x00);
  push(0x3a, 0x00, 0x00); // i32.store8
  // i = i + 1
  push(0x20, 0x01, 0x41, 0x01, 0x6a, 0x21, 0x01);
  push(0x0c, 0x00);
  push(0x0b); // end loop
  push(0x0b); // end block

  // outLen = 16 + i
  push(0x41, 0x10, 0x20, 0x01, 0x6a, 0x21, 0x04);
  // return outLen
  push(0x20, 0x04);
  push(0x0b); // end func

  return [...uleb128(code.length), ...code];
}

function buildConstI32FunctionBody(value: number): number[] {
  const code = [0x00, 0x41, ...sleb128(value), 0x0b];
  return [...uleb128(code.length), ...code];
}

/**
 * Build a deterministic, zero-import, zero-WASI WebAssembly module binary
 * for the requested synthetic provider variant ("alpha" or "beta").
 */
export function buildWasmProviderModuleBytes(variant: WasmProviderVariant): Uint8Array {
  const providerId = variant === "alpha" ? 1 : 2;

  // Type section (id 1):
  //   type 0: (i32) -> (i32)
  //   type 1: () -> (i32)
  const typeSection = section(1, [
    0x02,
    0x60, 0x01, 0x7f, 0x01, 0x7f,
    0x60, 0x00, 0x01, 0x7f,
  ]);

  // Function section (id 3):
  //   alpha: [run: type 0, provider_id: type 1]
  //   beta:  [run: type 0, provider_id: type 1, version: type 1]
  const funcTypes = variant === "alpha" ? [0x02, 0x00, 0x01] : [0x03, 0x00, 0x01, 0x01];
  const funcSection = section(3, funcTypes);

  // Memory section (id 5): 1 memory, has max, min=1 page (64 KiB), max=1 page (64 KiB)
  const memSection = section(5, [0x01, 0x01, 0x01, 0x01]);

  // Export section (id 7):
  const exports: number[] = [];
  exports.push(...encodeString("memory"), 0x02, 0x00);
  exports.push(...encodeString("run"), 0x00, 0x00);
  exports.push(...encodeString("provider_id"), 0x00, 0x01);
  if (variant === "beta") {
    exports.push(...encodeString("version"), 0x00, 0x02);
  }
  const exportCount = variant === "alpha" ? 3 : 4;
  const exportSection = section(7, [exportCount, ...exports]);

  // Code section (id 10):
  const bodies: number[] = [
    ...buildRunFunctionBody(providerId),
    ...buildConstI32FunctionBody(providerId),
  ];
  if (variant === "beta") {
    bodies.push(...buildConstI32FunctionBody(2));
  }
  const bodyCount = variant === "alpha" ? 2 : 3;
  const codeSection = section(10, [bodyCount, ...bodies]);

  // WebAssembly magic header + version 1
  const bytes = [
    0x00, 0x61, 0x73, 0x6d,
    0x01, 0x00, 0x00, 0x00,
    ...typeSection,
    ...funcSection,
    ...memSection,
    ...exportSection,
    ...codeSection,
  ];
  return new Uint8Array(bytes);
}

/** Encode a mode byte + UTF-8 payload for the Wasm provider module input buffer. */
export function encodeWasmInputBytes(
  mode: "emit-valid" | "emit-missing-output" | "hang" | "oversized" | "empty" | "duplicate-key" | "trap",
  payloadText: string,
): Uint8Array {
  const modeByteMap = {
    "emit-valid": 0x01,
    "emit-missing-output": 0x02,
    hang: 0x03,
    oversized: 0x04,
    empty: 0x05,
    "duplicate-key": 0x06,
    trap: 0x07,
  } as const;
  const payload = Buffer.from(payloadText, "utf8");
  const out = new Uint8Array(1 + payload.byteLength);
  out[0] = modeByteMap[mode];
  out.set(payload, 1);
  return out;
}

/**
 * Decode the raw binary header returned by the Wasm module at output[0..16).
 */
export function decodeWasmHeader(rawBytes: Uint8Array): {
  readonly checksumHex: string;
  readonly inputLen: number;
  readonly providerId: number;
  readonly modeByte: number;
  readonly echoedBytes: Uint8Array;
} | null {
  if (rawBytes.byteLength < 16) return null;
  const view = new DataView(rawBytes.buffer, rawBytes.byteOffset, rawBytes.byteLength);
  const checksum = view.getUint32(0, true);
  const inputLen = view.getUint32(4, true);
  const providerId = view.getUint32(8, true);
  const modeByte = view.getUint32(12, true);
  return {
    checksumHex: checksum.toString(16).padStart(8, "0"),
    inputLen,
    providerId,
    modeByte,
    echoedBytes: rawBytes.subarray(16),
  };
}
