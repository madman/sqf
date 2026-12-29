import { constants, closeSync, fstatSync, lstatSync, openSync, readdirSync, readFileSync } from "node:fs";
import { join } from "node:path";

export type SafeReadResult =
  | { readonly ok: true; readonly bytes: Uint8Array }
  | { readonly ok: false; readonly kind: "missing" | "invalid"; readonly reason: string };

export type SafeDirCheck =
  | { readonly ok: true }
  | { readonly ok: false; readonly kind: "missing" | "invalid"; readonly reason: string };

function checkNoSymlinkComponents(dirPath: string, label: string): SafeDirCheck {
  const isAbs = dirPath.startsWith("/");
  const rawParts = dirPath.split("/");
  const parts: string[] = [];
  for (const part of rawParts) {
    if (part === "" || part === ".") {
      continue;
    }
    parts.push(part);
  }
  if (parts.length === 0) {
    return { ok: true };
  }

  let current = isAbs ? "/" : "";
  for (let i = 0; i < parts.length; i += 1) {
    const part = parts[i]!;
    current = isAbs ? (current === "/" ? `/${part}` : `${current}/${part}`) : current === "" ? part : `${current}/${part}`;
    if (part === "..") {
      continue;
    }
    let st;
    try {
      st = lstatSync(current);
    } catch (err: unknown) {
      const code = (err as NodeJS.ErrnoException | null)?.code;
      if (code === "ENOENT") {
        return { ok: false, kind: "missing", reason: `${label}_missing` };
      }
      return { ok: false, kind: "invalid", reason: `${label}_unreadable` };
    }
    if (st.isSymbolicLink()) {
      // On macOS, /tmp, /var, and /etc are OS-level symlinks into /private/*.
      const isDarwinSystemAlias =
        process.platform === "darwin" &&
        isAbs &&
        i === 0 &&
        (part === "tmp" || part === "var" || part === "etc");
      if (!isDarwinSystemAlias) {
        return { ok: false, kind: "invalid", reason: `${label}_symlink` };
      }
    }
  }
  return { ok: true };
}

function stripTrailingSlashAndDot(dirPath: string): string {
  const isAbs = dirPath.startsWith("/");
  const rawParts = dirPath.split("/");
  const parts: string[] = [];
  for (const part of rawParts) {
    if (part === "" || part === ".") {
      continue;
    }
    parts.push(part);
  }
  if (parts.length === 0) {
    return isAbs ? "/" : ".";
  }
  return isAbs ? `/${parts.join("/")}` : parts.join("/");
}

export function checkSafeDirectory(dirPath: string, label: string): SafeDirCheck {
  const componentCheck = checkNoSymlinkComponents(dirPath, label);
  if (!componentCheck.ok) {
    return componentCheck;
  }

  const target = stripTrailingSlashAndDot(dirPath);
  let st;
  try {
    st = lstatSync(target);
  } catch (err: unknown) {
    const code = (err as NodeJS.ErrnoException | null)?.code;
    if (code === "ENOENT") {
      return { ok: false, kind: "missing", reason: `${label}_missing` };
    }
    return { ok: false, kind: "invalid", reason: `${label}_unreadable` };
  }
  if (st.isSymbolicLink()) {
    return { ok: false, kind: "invalid", reason: `${label}_symlink` };
  }
  if (!st.isDirectory()) {
    return { ok: false, kind: "invalid", reason: `${label}_not_directory` };
  }
  return { ok: true };
}

export function readSafeRegularFile(
  filePath: string,
  maxBytes: number,
  label: string,
): SafeReadResult {
  let st;
  try {
    st = lstatSync(filePath);
  } catch (err: unknown) {
    const code = (err as NodeJS.ErrnoException | null)?.code;
    if (code === "ENOENT") {
      return { ok: false, kind: "missing", reason: `${label}_missing` };
    }
    return { ok: false, kind: "invalid", reason: `${label}_unreadable` };
  }
  if (st.isSymbolicLink()) {
    return { ok: false, kind: "invalid", reason: `${label}_symlink` };
  }
  if (!st.isFile()) {
    return { ok: false, kind: "invalid", reason: `${label}_not_regular_file` };
  }
  if (st.size > maxBytes) {
    return { ok: false, kind: "invalid", reason: `${label}_size_exceeded` };
  }

  const openFlags = constants.O_RDONLY | (constants.O_NOFOLLOW ?? 0);
  let fd: number | null = null;
  try {
    fd = openSync(filePath, openFlags);
    const fst = fstatSync(fd);
    if (!fst.isFile()) {
      return { ok: false, kind: "invalid", reason: `${label}_not_regular_file` };
    }
    if (fst.size > maxBytes) {
      return { ok: false, kind: "invalid", reason: `${label}_size_exceeded` };
    }
    const buf = readFileSync(fd);
    if (buf.byteLength > maxBytes) {
      return { ok: false, kind: "invalid", reason: `${label}_size_exceeded` };
    }
    return { ok: true, bytes: new Uint8Array(buf.buffer, buf.byteOffset, buf.byteLength) };
  } catch (err: unknown) {
    const code = (err as NodeJS.ErrnoException | null)?.code;
    if (code === "ELOOP") {
      return { ok: false, kind: "invalid", reason: `${label}_symlink` };
    }
    if (code === "ENOENT") {
      return { ok: false, kind: "missing", reason: `${label}_missing` };
    }
    return { ok: false, kind: "invalid", reason: `${label}_unreadable` };
  } finally {
    if (fd !== null) {
      try {
        closeSync(fd);
      } catch {
        // ignore close error
      }
    }
  }
}

export interface SafeDirEntry {
  readonly name: string;
  readonly isFile: boolean;
  readonly isSymbolicLink: boolean;
}

export type SafeListResult =
  | { readonly ok: true; readonly entries: readonly SafeDirEntry[] }
  | { readonly ok: false; readonly kind: "missing" | "invalid"; readonly reason: string };

export function listSafeDirectory(dirPath: string, label: string): SafeListResult {
  const dirCheck = checkSafeDirectory(dirPath, label);
  if (!dirCheck.ok) {
    return dirCheck;
  }
  let names: string[];
  try {
    names = readdirSync(dirPath);
  } catch {
    return { ok: false, kind: "invalid", reason: `${label}_unreadable` };
  }
  names.sort();
  const entries: SafeDirEntry[] = [];
  for (const name of names) {
    let st;
    try {
      st = lstatSync(join(dirPath, name));
    } catch {
      return { ok: false, kind: "invalid", reason: `${label}_entry_unreadable` };
    }
    entries.push({
      name,
      isFile: st.isFile(),
      isSymbolicLink: st.isSymbolicLink(),
    });
  }
  return { ok: true, entries };
}
