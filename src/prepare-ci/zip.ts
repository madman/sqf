import { crc32, inflateRawSync } from "node:zlib";

export const DEFAULT_MAX_ENTRIES_PER_ARCHIVE = 500;
export const DEFAULT_MAX_ENTRY_BYTES = 50 * 1024 * 1024; // 50 MiB
export const DEFAULT_MAX_TOTAL_BYTES = 100 * 1024 * 1024; // 100 MiB

const EOCD_SIGNATURE = 0x06054b50;
const CDH_SIGNATURE = 0x02014b50;
const LFH_SIGNATURE = 0x04034b50;

const UNIX_FILE_TYPE_MASK = 0o170000;
const UNIX_SYMLINK = 0o120000;
const UNIX_REG_FILE = 0o100000;
const UNIX_DIR = 0o040000;

const utf8Fatal = new TextDecoder("utf-8", { fatal: true });

export interface ZipEntry {
  readonly path: string;
  readonly bytes: Uint8Array;
}

export interface ZipExtractLimits {
  readonly maxEntries?: number;
  readonly maxEntryBytes?: number;
  readonly maxTotalBytes?: number;
}

export class ZipExtractError extends Error {
  readonly code: string;

  constructor(code: string, message: string) {
    super(message);
    this.name = "ZipExtractError";
    this.code = code;
  }
}

function findEocdOffset(buf: Buffer): number {
  const minOffset = Math.max(0, buf.length - 65557);
  for (let i = buf.length - 22; i >= minOffset; i -= 1) {
    if (buf.readUInt32LE(i) === EOCD_SIGNATURE) {
      const commentLen = buf.readUInt16LE(i + 20);
      if (i + 22 + commentLen === buf.length) {
        return i;
      }
    }
  }
  throw new ZipExtractError("zip_corrupt", "End of central directory record not found");
}

function validateAndNormalizeEntryPath(rawName: string): { path: string; isDir: boolean } {
  if (rawName.length === 0) {
    throw new ZipExtractError("unsafe_zip_path", "Empty entry name in archive");
  }
  if (rawName.includes("\0")) {
    throw new ZipExtractError("unsafe_zip_path", `NUL byte in archive path '${rawName}'`);
  }
  if (rawName.includes("\\")) {
    throw new ZipExtractError("unsafe_zip_path", `Backslash in archive path '${rawName}'`);
  }
  if (rawName.startsWith("/")) {
    throw new ZipExtractError("unsafe_zip_path", `Absolute archive path '${rawName}'`);
  }
  if (/^[A-Za-z]:/.test(rawName)) {
    throw new ZipExtractError("unsafe_zip_path", `Drive-prefixed archive path '${rawName}'`);
  }

  const isDir = rawName.endsWith("/");
  const trimmed = isDir ? rawName.slice(0, -1) : rawName;
  if (trimmed.length === 0) {
    throw new ZipExtractError("unsafe_zip_path", `Root directory entry in archive '${rawName}'`);
  }

  const segments = trimmed.split("/");
  for (const seg of segments) {
    if (seg.length === 0 || seg === "." || seg === "..") {
      throw new ZipExtractError("unsafe_zip_path", `Unsafe path segment in archive '${rawName}'`);
    }
  }

  return { path: trimmed, isDir };
}

/**
 * Safely parses and extracts regular file entries from a ZIP archive buffer.
 * Rejects symlinks, special files, absolute/traversal paths, duplicates,
 * case-insensitive/prefix collisions, encryption, ZIP64, multi-disk archives,
 * CRC mismatches, and decompression bombs.
 */
export function extractZipBuffer(
  data: Uint8Array,
  limits: ZipExtractLimits = {},
  initialTotalBytes = 0,
): { entries: ZipEntry[]; totalBytes: number } {
  const maxEntries = limits.maxEntries ?? DEFAULT_MAX_ENTRIES_PER_ARCHIVE;
  const maxEntryBytes = limits.maxEntryBytes ?? DEFAULT_MAX_ENTRY_BYTES;
  const maxTotalBytes = limits.maxTotalBytes ?? DEFAULT_MAX_TOTAL_BYTES;

  const buf = Buffer.from(data.buffer, data.byteOffset, data.byteLength);
  if (buf.length < 22) {
    throw new ZipExtractError("zip_corrupt", "Archive is shorter than minimum ZIP size");
  }

  const eocdOffset = findEocdOffset(buf);
  const diskNumber = buf.readUInt16LE(eocdOffset + 4);
  const cdDiskNumber = buf.readUInt16LE(eocdOffset + 6);
  const entriesOnDisk = buf.readUInt16LE(eocdOffset + 8);
  const totalEntries = buf.readUInt16LE(eocdOffset + 10);
  const cdSize = buf.readUInt32LE(eocdOffset + 12);
  const cdOffset = buf.readUInt32LE(eocdOffset + 16);

  if (diskNumber !== 0 || cdDiskNumber !== 0 || entriesOnDisk !== totalEntries) {
    throw new ZipExtractError("zip_unsupported", "Multi-disk ZIP archives are not supported");
  }
  if (
    totalEntries === 0xffff ||
    cdSize === 0xffffffff ||
    cdOffset === 0xffffffff
  ) {
    throw new ZipExtractError("zip_unsupported", "ZIP64 archives are not supported");
  }
  if (totalEntries > maxEntries) {
    throw new ZipExtractError(
      "zip_size_limit_exceeded",
      `Archive contains ${totalEntries} entries (limit: ${maxEntries})`,
    );
  }
  if (cdOffset + cdSize > eocdOffset) {
    throw new ZipExtractError("zip_corrupt", "Central directory exceeds archive bounds");
  }

  const seenExact = new Set<string>();
  const seenLower = new Set<string>();
  const filePaths = new Set<string>();
  const dirPrefixes = new Set<string>();

  const out: ZipEntry[] = [];
  let runningTotal = initialTotalBytes;
  let offset = cdOffset;

  for (let i = 0; i < totalEntries; i += 1) {
    if (offset + 46 > cdOffset + cdSize) {
      throw new ZipExtractError("zip_corrupt", "Truncated central directory header");
    }
    const sig = buf.readUInt32LE(offset);
    if (sig !== CDH_SIGNATURE) {
      throw new ZipExtractError("zip_corrupt", "Invalid central directory header signature");
    }

    const versionMadeBy = buf.readUInt16LE(offset + 4);
    const generalPurposeFlag = buf.readUInt16LE(offset + 8);
    const method = buf.readUInt16LE(offset + 10);
    const expectedCrc = buf.readUInt32LE(offset + 16);
    const compressedSize = buf.readUInt32LE(offset + 20);
    const uncompressedSize = buf.readUInt32LE(offset + 24);
    const fileNameLen = buf.readUInt16LE(offset + 28);
    const extraLen = buf.readUInt16LE(offset + 30);
    const commentLen = buf.readUInt16LE(offset + 32);
    const externalAttrs = buf.readUInt32LE(offset + 38);
    const localHeaderOffset = buf.readUInt32LE(offset + 42);

    const headerEnd = offset + 46 + fileNameLen + extraLen + commentLen;
    if (headerEnd > cdOffset + cdSize) {
      throw new ZipExtractError("zip_corrupt", "Central directory entry exceeds directory bounds");
    }

    if ((generalPurposeFlag & 0x0001) !== 0) {
      throw new ZipExtractError("zip_unsupported", "Encrypted ZIP entries are not supported");
    }
    if (compressedSize === 0xffffffff || uncompressedSize === 0xffffffff || localHeaderOffset === 0xffffffff) {
      throw new ZipExtractError("zip_unsupported", "ZIP64 entries are not supported");
    }

    const rawNameBytes = buf.subarray(offset + 46, offset + 46 + fileNameLen);
    let rawName: string;
    try {
      rawName = utf8Fatal.decode(rawNameBytes);
    } catch {
      throw new ZipExtractError("unsafe_zip_path", "Invalid UTF-8 in archive entry filename");
    }

    const { path: normPath, isDir } = validateAndNormalizeEntryPath(rawName);

    // Check Unix file type bits when created on Unix (host OS = 3) or if mode bits are present.
    const hostOs = versionMadeBy >>> 8;
    const unixMode = externalAttrs >>> 16;
    const unixType = unixMode & UNIX_FILE_TYPE_MASK;
    if (hostOs === 3 || unixType !== 0) {
      if (unixType === UNIX_SYMLINK) {
        throw new ZipExtractError("zip_symlink_rejected", `Symbolic link rejected: '${normPath}'`);
      }
      if (unixType !== 0 && unixType !== UNIX_REG_FILE && unixType !== UNIX_DIR) {
        throw new ZipExtractError("zip_unsupported", `Special file rejected: '${normPath}'`);
      }
      if (unixType === UNIX_DIR && !isDir) {
        throw new ZipExtractError("zip_corrupt", `Directory mode on non-directory entry: '${normPath}'`);
      }
      if (unixType === UNIX_REG_FILE && isDir) {
        throw new ZipExtractError("zip_corrupt", `File mode on directory entry: '${normPath}'`);
      }
    }

    // Duplicate & collision checks
    if (seenExact.has(normPath)) {
      throw new ZipExtractError("zip_duplicate_entry", `Duplicate entry in archive: '${normPath}'`);
    }
    const lowerPath = normPath.toLowerCase();
    if (seenLower.has(lowerPath)) {
      throw new ZipExtractError(
        "zip_path_collision",
        `Case-insensitive path collision in archive: '${normPath}'`,
      );
    }
    seenExact.add(normPath);
    seenLower.add(lowerPath);

    // Check file vs directory prefix collisions
    const segments = normPath.split("/");
    for (let s = 1; s < segments.length; s += 1) {
      const parent = segments.slice(0, s).join("/");
      if (filePaths.has(parent)) {
        throw new ZipExtractError(
          "zip_path_collision",
          `Path collision between file '${parent}' and '${normPath}'`,
        );
      }
      dirPrefixes.add(parent);
    }
    if (isDir) {
      if (filePaths.has(normPath)) {
        throw new ZipExtractError(
          "zip_path_collision",
          `Path collision between file and directory '${normPath}'`,
        );
      }
      dirPrefixes.add(normPath);
      offset = headerEnd;
      continue;
    }
    if (dirPrefixes.has(normPath)) {
      throw new ZipExtractError(
        "zip_path_collision",
        `Path collision between directory and file '${normPath}'`,
      );
    }
    filePaths.add(normPath);

    // Enforce declared size limits
    if (uncompressedSize > maxEntryBytes) {
      throw new ZipExtractError(
        "zip_size_limit_exceeded",
        `Entry '${normPath}' exceeds per-entry size limit (${uncompressedSize} > ${maxEntryBytes})`,
      );
    }
    if (runningTotal + uncompressedSize > maxTotalBytes) {
      throw new ZipExtractError(
        "zip_size_limit_exceeded",
        `Archive exceeds total extraction size limit (${maxTotalBytes})`,
      );
    }

    // Validate local file header
    if (localHeaderOffset + 30 > buf.length) {
      throw new ZipExtractError("zip_corrupt", `Local header out of bounds for '${normPath}'`);
    }
    if (buf.readUInt32LE(localHeaderOffset) !== LFH_SIGNATURE) {
      throw new ZipExtractError("zip_corrupt", `Invalid local header signature for '${normPath}'`);
    }
    const localNameLen = buf.readUInt16LE(localHeaderOffset + 26);
    const localExtraLen = buf.readUInt16LE(localHeaderOffset + 28);
    const localNameStart = localHeaderOffset + 30;
    const localNameEnd = localNameStart + localNameLen;
    if (localNameEnd > buf.length) {
      throw new ZipExtractError("zip_corrupt", `Local header filename out of bounds for '${normPath}'`);
    }
    const localNameBytes = buf.subarray(localNameStart, localNameEnd);
    if (!localNameBytes.equals(rawNameBytes)) {
      throw new ZipExtractError(
        "zip_corrupt",
        `Local header filename does not match central directory entry '${normPath}'`,
      );
    }
    const dataOffset = localNameEnd + localExtraLen;
    if (dataOffset + compressedSize > buf.length) {
      throw new ZipExtractError("zip_corrupt", `Compressed data out of bounds for '${normPath}'`);
    }

    const compressed = buf.subarray(dataOffset, dataOffset + compressedSize);
    let extracted: Buffer;

    if (method === 0) {
      if (compressedSize !== uncompressedSize) {
        throw new ZipExtractError("zip_corrupt", `Stored size mismatch for '${normPath}'`);
      }
      extracted = Buffer.from(compressed);
    } else if (method === 8) {
      const remaining = Math.min(maxEntryBytes, maxTotalBytes - runningTotal);
      try {
        extracted = inflateRawSync(compressed, { maxOutputLength: remaining });
      } catch (err: unknown) {
        const code = (err as NodeJS.ErrnoException | null)?.code;
        if (code === "ERR_BUFFER_TOO_LARGE") {
          throw new ZipExtractError(
            "zip_size_limit_exceeded",
            `Inflated entry '${normPath}' exceeded size limit (${remaining})`,
          );
        }
        const detail = err instanceof Error ? err.message : String(err);
        throw new ZipExtractError("zip_corrupt", `Failed to inflate '${normPath}': ${detail}`);
      }
    } else {
      throw new ZipExtractError(
        "zip_unsupported",
        `Unsupported compression method ${method} for '${normPath}'`,
      );
    }

    if (extracted.length !== uncompressedSize) {
      throw new ZipExtractError("zip_corrupt", `Uncompressed size mismatch for '${normPath}'`);
    }

    const actualCrc = crc32(extracted) >>> 0;
    if (actualCrc !== expectedCrc) {
      throw new ZipExtractError("zip_corrupt", `CRC-32 mismatch for '${normPath}'`);
    }

    runningTotal += extracted.length;
    out.push({ path: normPath, bytes: new Uint8Array(extracted) });
    offset = headerEnd;
  }

  return { entries: out, totalBytes: runningTotal };
}
