import { createHash } from "node:crypto";
import { lstatSync, readdirSync, readFileSync } from "node:fs";
import { join, resolve } from "node:path";
import { crc32, inflateRawSync } from "node:zlib";

export const SAFE_REL_PATH_RE = /^[A-Za-z0-9_-][A-Za-z0-9._-]*(?:\/[A-Za-z0-9_-][A-Za-z0-9._-]*)*$/;

const EOCD_SIGNATURE = 0x06054b50;
const CDH_SIGNATURE = 0x02014b50;
const LFH_SIGNATURE = 0x04034b50;
const UNIX_FILE_TYPE_MASK = 0o170000;
const UNIX_SYMLINK = 0o120000;
const UNIX_REG_FILE = 0o100000;
const UNIX_DIR = 0o040000;

const utf8Fatal = new TextDecoder("utf-8", { fatal: true });

export const MAX_ZIP_ENTRIES = 1000;
export const MAX_ZIP_ENTRY_BYTES = 50 * 1024 * 1024;
export const MAX_ZIP_TOTAL_BYTES = 100 * 1024 * 1024;

export function sha256Hex(bytes: Uint8Array): string {
  return createHash("sha256").update(bytes).digest("hex");
}

export function isSafeRelativePath(path: string): boolean {
  if (!SAFE_REL_PATH_RE.test(path)) {
    return false;
  }
  const segs = path.split("/");
  for (const seg of segs) {
    if (seg.length === 0 || seg === "." || seg === "..") {
      return false;
    }
  }
  return true;
}

export interface EvidenceError {
  readonly code: string;
  readonly message: string;
}

export interface DirScanResult {
  readonly files: Map<string, Uint8Array>;
  readonly errors: EvidenceError[];
}

/**
 * Reads all regular files under `rootDir` without following symlinks.
 * Rejects symlinks, special files, and unsafe relative paths.
 */
export function scanEvidenceDirectory(rootDir: string): DirScanResult {
  const files = new Map<string, Uint8Array>();
  const errors: EvidenceError[] = [];

  const rootAbs = resolve(rootDir);
  let rootStat;
  try {
    rootStat = lstatSync(rootAbs);
  } catch (err: unknown) {
    errors.push({
      code: "evidence_root_unavailable",
      message: `Недоступний каталог доказів: ${err instanceof Error ? err.message : String(err)}`,
    });
    return { files, errors };
  }

  if (rootStat.isSymbolicLink()) {
    errors.push({
      code: "symlink_rejected",
      message: "Кореневий каталог доказів не може бути симлінком",
    });
    return { files, errors };
  }
  if (!rootStat.isDirectory()) {
    errors.push({
      code: "evidence_root_not_directory",
      message: "Шлях доказів не є каталогом",
    });
    return { files, errors };
  }

  function walk(dirAbs: string, relPrefix: string): void {
    const entries = readdirSync(dirAbs).sort();
    for (const name of entries) {
      const childAbs = join(dirAbs, name);
      const rel = relPrefix.length === 0 ? name : `${relPrefix}/${name}`;
      let st;
      try {
        st = lstatSync(childAbs);
      } catch {
        errors.push({
          code: "evidence_stat_failed",
          message: `Не вдалося прочитати метадані файла '${rel}'`,
        });
        continue;
      }
      if (st.isSymbolicLink()) {
        errors.push({
          code: "symlink_rejected",
          message: `Симлінк у каталозі доказів заборонено: '${rel}'`,
        });
        continue;
      }
      if (st.isDirectory()) {
        walk(childAbs, rel);
      } else if (st.isFile()) {
        if (!isSafeRelativePath(rel)) {
          errors.push({
            code: "unsafe_path",
            message: `Небезпечний шлях у каталозі доказів: '${rel}'`,
          });
          continue;
        }
        try {
          files.set(rel, new Uint8Array(readFileSync(childAbs)));
        } catch {
          errors.push({
            code: "evidence_read_failed",
            message: `Не вдалося прочитати файл '${rel}'`,
          });
        }
      } else {
        errors.push({
          code: "special_file_rejected",
          message: `Спеціальний файл у каталозі доказів заборонено: '${rel}'`,
        });
      }
    }
  }

  walk(rootAbs, "");
  return { files, errors };
}

interface ZipCdhEntry {
  readonly path: string;
  readonly method: number;
  readonly expectedCrc: number;
  readonly compressedSize: number;
  readonly uncompressedSize: number;
  readonly localHeaderOffset: number;
}

export interface SelectiveZipResult {
  readonly files: Map<string, Uint8Array>;
  readonly allPaths: Set<string>;
  readonly errors: EvidenceError[];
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
  throw new Error("End of central directory record not found");
}

function validateZipEntryName(rawName: string): { path: string; isDir: boolean } {
  if (rawName.length === 0 || rawName.includes("\0") || rawName.includes("\\") || rawName.startsWith("/") || /^[A-Za-z]:/.test(rawName)) {
    throw new Error(`Unsafe archive entry path '${rawName}'`);
  }
  const isDir = rawName.endsWith("/");
  const trimmed = isDir ? rawName.slice(0, -1) : rawName;
  if (trimmed.length === 0) {
    throw new Error(`Root directory entry '${rawName}'`);
  }
  const segs = trimmed.split("/");
  for (const seg of segs) {
    if (seg.length === 0 || seg === "." || seg === "..") {
      throw new Error(`Unsafe path segment in archive '${rawName}'`);
    }
  }
  return { path: trimmed, isDir };
}

/**
 * Selectively reads only `wantedPaths` from a ZIP buffer while enforcing entry count,
 * size, CRC-32, symlink, traversal, duplicate, and ZIP64/encryption safety limits.
 */
export function readSelectedZipEntries(
  zipBytes: Uint8Array,
  wantedPaths: ReadonlySet<string>,
): SelectiveZipResult {
  const files = new Map<string, Uint8Array>();
  const allPaths = new Set<string>();
  const errors: EvidenceError[] = [];

  const buf = Buffer.from(zipBytes.buffer, zipBytes.byteOffset, zipBytes.byteLength);
  if (buf.length < 22) {
    errors.push({ code: "zip_corrupt", message: "Архів коротший за мінімальний розмір ZIP" });
    return { files, allPaths, errors };
  }

  let eocdOffset: number;
  try {
    eocdOffset = findEocdOffset(buf);
  } catch {
    errors.push({ code: "zip_corrupt", message: "Не знайдено EOCD у ZIP-архіві" });
    return { files, allPaths, errors };
  }

  const diskNumber = buf.readUInt16LE(eocdOffset + 4);
  const cdDiskNumber = buf.readUInt16LE(eocdOffset + 6);
  const entriesOnDisk = buf.readUInt16LE(eocdOffset + 8);
  const totalEntries = buf.readUInt16LE(eocdOffset + 10);
  const cdSize = buf.readUInt32LE(eocdOffset + 12);
  const cdOffset = buf.readUInt32LE(eocdOffset + 16);

  if (diskNumber !== 0 || cdDiskNumber !== 0 || entriesOnDisk !== totalEntries) {
    errors.push({ code: "zip_unsupported", message: "Багатотомні ZIP-архіви не підтримуються" });
    return { files, allPaths, errors };
  }
  if (totalEntries === 0xffff || cdSize === 0xffffffff || cdOffset === 0xffffffff) {
    errors.push({ code: "zip_unsupported", message: "ZIP64 не підтримується" });
    return { files, allPaths, errors };
  }
  if (totalEntries > MAX_ZIP_ENTRIES) {
    errors.push({
      code: "zip_limit_exceeded",
      message: `Кількість записів ZIP (${totalEntries}) перевищує ліміт (${MAX_ZIP_ENTRIES})`,
    });
    return { files, allPaths, errors };
  }
  if (cdOffset + cdSize > eocdOffset) {
    errors.push({ code: "zip_corrupt", message: "Центральний каталог ZIP виходить за межі файла" });
    return { files, allPaths, errors };
  }

  const cdEntries: ZipCdhEntry[] = [];
  const seenExact = new Set<string>();
  let offset = cdOffset;

  for (let i = 0; i < totalEntries; i += 1) {
    if (offset + 46 > cdOffset + cdSize) {
      errors.push({ code: "zip_corrupt", message: "Обрізаний заголовок центрального каталогу ZIP" });
      return { files, allPaths, errors };
    }
    if (buf.readUInt32LE(offset) !== CDH_SIGNATURE) {
      errors.push({ code: "zip_corrupt", message: "Невірна сигнатура центрального каталогу ZIP" });
      return { files, allPaths, errors };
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
      errors.push({ code: "zip_corrupt", message: "Запис центрального каталогу виходить за межі" });
      return { files, allPaths, errors };
    }
    if ((generalPurposeFlag & 0x0001) !== 0) {
      errors.push({ code: "zip_unsupported", message: "Зашифровані записи ZIP не підтримуються" });
      return { files, allPaths, errors };
    }
    if (compressedSize === 0xffffffff || uncompressedSize === 0xffffffff || localHeaderOffset === 0xffffffff) {
      errors.push({ code: "zip_unsupported", message: "Записи ZIP64 не підтримуються" });
      return { files, allPaths, errors };
    }

    const rawNameBytes = buf.subarray(offset + 46, offset + 46 + fileNameLen);
    let rawName: string;
    try {
      rawName = utf8Fatal.decode(rawNameBytes);
    } catch {
      errors.push({ code: "unsafe_zip_path", message: "Некоректний UTF-8 в імені файла ZIP" });
      offset = headerEnd;
      continue;
    }

    let parsedName: { path: string; isDir: boolean };
    try {
      parsedName = validateZipEntryName(rawName);
    } catch {
      errors.push({ code: "unsafe_zip_path", message: `Небезпечний шлях у ZIP: '${rawName}'` });
      offset = headerEnd;
      continue;
    }

    const hostOs = versionMadeBy >>> 8;
    const unixMode = externalAttrs >>> 16;
    const unixType = unixMode & UNIX_FILE_TYPE_MASK;
    if (hostOs === 3 || unixType !== 0) {
      if (unixType === UNIX_SYMLINK) {
        errors.push({ code: "symlink_rejected", message: `Симлінк у ZIP заборонено: '${parsedName.path}'` });
        offset = headerEnd;
        continue;
      }
      if (unixType !== 0 && unixType !== UNIX_REG_FILE && unixType !== UNIX_DIR) {
        errors.push({ code: "zip_unsupported", message: `Спеціальний файл у ZIP: '${parsedName.path}'` });
        offset = headerEnd;
        continue;
      }
    }

    if (seenExact.has(parsedName.path)) {
      errors.push({ code: "zip_duplicate_entry", message: `Дублікат запису в ZIP: '${parsedName.path}'` });
      offset = headerEnd;
      continue;
    }
    seenExact.add(parsedName.path);

    if (!parsedName.isDir) {
      allPaths.add(parsedName.path);
      if (wantedPaths.has(parsedName.path)) {
        cdEntries.push({
          path: parsedName.path,
          method,
          expectedCrc,
          compressedSize,
          uncompressedSize,
          localHeaderOffset,
        });
      }
    }
    offset = headerEnd;
  }

  let totalRead = 0;
  for (const entry of cdEntries) {
    if (entry.uncompressedSize > MAX_ZIP_ENTRY_BYTES) {
      errors.push({
        code: "zip_limit_exceeded",
        message: `Запис '${entry.path}' перевищує ліміт розміру`,
      });
      continue;
    }
    if (totalRead + entry.uncompressedSize > MAX_ZIP_TOTAL_BYTES) {
      errors.push({
        code: "zip_limit_exceeded",
        message: "Сумарний розмір читання із ZIP перевищує ліміт",
      });
      break;
    }
    if (entry.localHeaderOffset + 30 > buf.length) {
      errors.push({ code: "zip_corrupt", message: `Локальний заголовок ZIP поза межами: '${entry.path}'` });
      continue;
    }
    if (buf.readUInt32LE(entry.localHeaderOffset) !== LFH_SIGNATURE) {
      errors.push({ code: "zip_corrupt", message: `Невірна сигнатура локального заголовка ZIP: '${entry.path}'` });
      continue;
    }
    const localNameLen = buf.readUInt16LE(entry.localHeaderOffset + 26);
    const localExtraLen = buf.readUInt16LE(entry.localHeaderOffset + 28);
    const dataOffset = entry.localHeaderOffset + 30 + localNameLen + localExtraLen;
    if (dataOffset + entry.compressedSize > buf.length) {
      errors.push({ code: "zip_corrupt", message: `Стиснені дані поза межами для '${entry.path}'` });
      continue;
    }

    const compressed = buf.subarray(dataOffset, dataOffset + entry.compressedSize);
    let extracted: Buffer;
    if (entry.method === 0) {
      if (entry.compressedSize !== entry.uncompressedSize) {
        errors.push({ code: "zip_corrupt", message: `Розбіжність розмірів для '${entry.path}'` });
        continue;
      }
      extracted = Buffer.from(compressed);
    } else if (entry.method === 8) {
      const remaining = Math.min(MAX_ZIP_ENTRY_BYTES, MAX_ZIP_TOTAL_BYTES - totalRead);
      try {
        extracted = inflateRawSync(compressed, { maxOutputLength: remaining });
      } catch {
        errors.push({ code: "zip_corrupt", message: `Не вдалося розпакувати '${entry.path}'` });
        continue;
      }
    } else {
      errors.push({
        code: "zip_unsupported",
        message: `Непідтримуваний метод стиснення ${entry.method} для '${entry.path}'`,
      });
      continue;
    }

    if (extracted.length !== entry.uncompressedSize) {
      errors.push({ code: "zip_corrupt", message: `Розбіжність розпакованого розміру '${entry.path}'` });
      continue;
    }
    const actualCrc = crc32(extracted) >>> 0;
    if (actualCrc !== entry.expectedCrc) {
      errors.push({ code: "zip_corrupt", message: `Помилка CRC-32 для '${entry.path}'` });
      continue;
    }
    totalRead += extracted.length;
    files.set(entry.path, new Uint8Array(extracted));
  }

  return { files, allPaths, errors };
}

/**
 * Extracts `vcs.revision` and `vcs.modified` from `go version -m` text output.
 */
export function parseGoVersionM(text: string): { revision: string | null; modified: string | null } {
  let revision: string | null = null;
  let modified: string | null = null;
  for (const rawLine of text.split(/\r?\n/)) {
    const line = rawLine.trim();
    if (line.startsWith("build\t")) {
      const kv = line.slice("build\t".length).trim();
      if (kv.startsWith("vcs.revision=")) {
        revision = kv.slice("vcs.revision=".length).trim();
      } else if (kv.startsWith("vcs.modified=")) {
        modified = kv.slice("vcs.modified=".length).trim();
      }
    }
  }
  return { revision, modified };
}

/**
 * Extracts first-column lowercase SHA-256 hex digest from a sha256sum file.
 */
export function parseSha256FileFirstColumn(text: string): string | null {
  const firstLine = text.split(/\r?\n/)[0]?.trim() ?? "";
  const token = firstLine.split(/\s+/)[0] ?? "";
  return /^[a-f0-9]{64}$/.test(token) ? token : null;
}
