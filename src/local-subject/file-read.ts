import { closeSync, constants, fstatSync, lstatSync, openSync, readSync, type BigIntStats } from "node:fs";
import { sha256Hex } from "../replay-ci/checks.js";
import type { OmissionReason } from "./inventory-types.js";

export function formatMode(mode: number | bigint): string {
  const masked = Number(BigInt(mode) & 0o7777n);
  return masked.toString(8).padStart(4, "0");
}

function sameFileIdentityAndMeta(a: BigIntStats, b: BigIntStats): boolean {
  return (
    a.dev === b.dev &&
    a.ino === b.ino &&
    a.size === b.size &&
    a.mode === b.mode &&
    a.mtimeNs === b.mtimeNs &&
    a.ctimeNs === b.ctimeNs
  );
}

export function mapErrnoToOmission(err: unknown): OmissionReason {
  const code = (err as NodeJS.ErrnoException | null)?.code;
  if (code === "EACCES" || code === "EPERM") return "permission_denied";
  if (code === "ELOOP") return "symlink_not_followed";
  if (code === "ENOENT") return "disappeared_during_read";
  return "unreadable";
}

interface ReadStableResult {
  readonly ok: true;
  readonly bytes: Uint8Array;
  readonly sha256: string;
  readonly size: number;
  readonly mode: string;
}

interface ReadStableError {
  readonly ok: false;
  readonly reason: OmissionReason;
}

export function readRegularFileStable(
  absPath: string,
  maxBytes: number,
): ReadStableResult | ReadStableError {
  let before: BigIntStats;
  try {
    before = lstatSync(absPath, { bigint: true });
  } catch (err) {
    return { ok: false, reason: mapErrnoToOmission(err) };
  }
  if (before.isSymbolicLink()) {
    return { ok: false, reason: "symlink_not_followed" };
  }
  if (!before.isFile()) {
    return { ok: false, reason: "non_regular_file" };
  }
  if (before.size > BigInt(maxBytes)) {
    return { ok: false, reason: "size_limit_exceeded" };
  }

  let fd: number | null = null;
  try {
    fd = openSync(absPath, constants.O_RDONLY | (constants.O_NOFOLLOW ?? 0));
    const opened = fstatSync(fd, { bigint: true });
    if (!opened.isFile()) {
      return { ok: false, reason: "non_regular_file" };
    }
    if (!sameFileIdentityAndMeta(before, opened)) {
      return { ok: false, reason: "changed_during_read" };
    }

    const expectedSize = Number(opened.size);
    const chunks: Uint8Array[] = [];
    let total = 0;
    const buf = Buffer.allocUnsafe(Math.min(64 * 1024, Math.max(1024, expectedSize + 1)));
    while (true) {
      const remaining = maxBytes + 1 - total;
      if (remaining <= 0) {
        return { ok: false, reason: "size_limit_exceeded" };
      }
      const n = readSync(fd, buf, 0, Math.min(buf.byteLength, remaining), null);
      if (n === 0) break;
      total += n;
      if (total > maxBytes) {
        return { ok: false, reason: "size_limit_exceeded" };
      }
      const copy = new Uint8Array(n);
      copy.set(buf.subarray(0, n));
      chunks.push(copy);
    }

    const after = fstatSync(fd, { bigint: true });
    if (!sameFileIdentityAndMeta(opened, after) || total !== expectedSize) {
      return { ok: false, reason: "changed_during_read" };
    }

    const out = new Uint8Array(total);
    let offset = 0;
    for (const chunk of chunks) {
      out.set(chunk, offset);
      offset += chunk.byteLength;
    }

    return {
      ok: true,
      bytes: out,
      sha256: `sha256:${sha256Hex(out)}`,
      size: total,
      mode: formatMode(opened.mode),
    };
  } catch (err) {
    return { ok: false, reason: mapErrnoToOmission(err) };
  } finally {
    if (fd !== null) {
      try {
        closeSync(fd);
      } catch {
        // ignore
      }
    }
  }
}
