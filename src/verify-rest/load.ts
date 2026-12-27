import { lstatSync, readdirSync, readFileSync } from "node:fs";
import { resolve } from "node:path";
import { isSafeCaptureFileName } from "./schema.js";
import {
  B138_LIMITS,
  type B138CaptureBytes,
  type B138ControlBytes,
  type B138DispatchBytes,
} from "./types.js";

function readRegularFileBytes(filePath: string, maxBytes: number): Uint8Array {
  const st = lstatSync(filePath);
  if (st.isSymbolicLink() || !st.isFile()) {
    throw new Error(`Expected regular non-symlink file: ${filePath}`);
  }
  if (st.size > maxBytes) {
    throw new Error(`File exceeds size limit (${st.size} > ${maxBytes}): ${filePath}`);
  }
  return new Uint8Array(readFileSync(filePath));
}

export interface B138LoadPaths {
  readonly trustedDir: string;
  readonly captureDir: string;
  readonly channelPath?: string;
}

export interface B138LoadedRaw {
  readonly control: B138ControlBytes;
  readonly dispatch: B138DispatchBytes;
  readonly capture: B138CaptureBytes;
  readonly channel: Uint8Array;
}

/**
 * Reads exact raw bytes from separate trusted and capture directories.
 * Refuses symlinks, subdirectories, unsafe filenames, and inputs exceeding limits.
 * Never reads expected, facts, catalog, history, or SHA256SUMS.
 */
export function loadB138RawInput(paths: B138LoadPaths): B138LoadedRaw {
  const c0 = readRegularFileBytes(resolve(paths.trustedDir, "c0.json"), B138_LIMITS.MAX_FILE_BYTES);
  const plan = readRegularFileBytes(resolve(paths.trustedDir, "plan.json"), B138_LIMITS.MAX_FILE_BYTES);
  const request = readRegularFileBytes(resolve(paths.trustedDir, "request.json"), B138_LIMITS.MAX_FILE_BYTES);
  const dispatch = readRegularFileBytes(resolve(paths.trustedDir, "dispatch.json"), B138_LIMITS.MAX_FILE_BYTES);
  const response = readRegularFileBytes(resolve(paths.trustedDir, "response.bin"), B138_LIMITS.MAX_FILE_BYTES);
  const channelPath = paths.channelPath ?? resolve(paths.trustedDir, "channel.json");
  const channel = readRegularFileBytes(channelPath, B138_LIMITS.MAX_FILE_BYTES);

  const index = readRegularFileBytes(resolve(paths.captureDir, "index.json"), B138_LIMITS.MAX_FILE_BYTES);
  const entries = readdirSync(paths.captureDir, { withFileTypes: true });

  if (entries.length > B138_LIMITS.MAX_CAPTURE_FILES + 1) {
    throw new Error(`Capture directory exceeds max file count (${B138_LIMITS.MAX_CAPTURE_FILES})`);
  }

  const files = new Map<string, Uint8Array>();
  const actualFileNames: string[] = [];
  const unsafeFilePaths: string[] = [];
  const duplicateFilePaths: string[] = [];
  let totalBytes = index.byteLength;

  for (const entry of entries) {
    const name = entry.name;
    if (name === "index.json") {
      continue;
    }
    const full = resolve(paths.captureDir, name);
    const st = lstatSync(full);
    if (st.isSymbolicLink() || !st.isFile()) {
      throw new Error(`Capture entry must be a regular non-symlink file: ${name}`);
    }
    actualFileNames.push(name);
    if (!isSafeCaptureFileName(name)) {
      unsafeFilePaths.push(name);
      continue;
    }
    if (files.has(name)) {
      duplicateFilePaths.push(name);
      continue;
    }
    if (st.size > B138_LIMITS.MAX_FILE_BYTES) {
      throw new Error(`Capture file exceeds size limit (${st.size}): ${name}`);
    }
    totalBytes += st.size;
    if (totalBytes > B138_LIMITS.MAX_TOTAL_BYTES) {
      throw new Error(`Capture directory exceeds total size limit (${B138_LIMITS.MAX_TOTAL_BYTES})`);
    }
    files.set(name, new Uint8Array(readFileSync(full)));
  }

  return {
    control: { c0, plan },
    dispatch: { request, dispatch, response },
    capture: {
      index,
      files,
      actualFileNames,
      ...(duplicateFilePaths.length > 0 ? { duplicateFilePaths } : {}),
      ...(unsafeFilePaths.length > 0 ? { unsafeFilePaths } : {}),
    },
    channel,
  };
}
