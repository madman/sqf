import { createHash } from "node:crypto";
import { lstatSync, readdirSync, readFileSync, realpathSync } from "node:fs";
import { dirname, join, relative, resolve, sep } from "node:path";
import { ImportCiDecodeError, isSafeRelativePath } from "./decode.js";
import type { DeliveryFileEntry, DeliverySpec, LoadedDelivery } from "./types.js";

function sha256Hex(bytes: Uint8Array): string {
  return createHash("sha256").update(bytes).digest("hex");
}

function isInsideRoot(rootReal: string, targetReal: string): boolean {
  const rel = relative(rootReal, targetReal);
  return rel === "" || (!rel.startsWith("..") && !rel.startsWith(sep));
}

function verifyNoSymlinkSegments(baseDir: string, relPath: string, label: string): string {
  const segments = relPath.split("/");
  let current = baseDir;
  for (const seg of segments) {
    current = join(current, seg);
    let stat;
    try {
      stat = lstatSync(current);
    } catch (err: unknown) {
      const code = (err as NodeJS.ErrnoException | null)?.code;
      if (code === "ENOENT") {
        // Directory does not exist; caller will treat as missing bundle.
        return current;
      }
      const detail = err instanceof Error ? err.message : String(err);
      throw new ImportCiDecodeError(`${label}: cannot stat path '${relPath}': ${detail}`);
    }
    if (stat.isSymbolicLink()) {
      throw new ImportCiDecodeError(`${label}: symbolic link not allowed in path '${relPath}'`);
    }
  }
  return current;
}

function collectFilesRecursive(
  baseReal: string,
  currentDir: string,
  deliveryDirReal: string,
  out: Map<string, DeliveryFileEntry>,
  label: string,
): void {
  const entries = readdirSync(currentDir, { withFileTypes: true }).sort((a, b) =>
    a.name < b.name ? -1 : a.name > b.name ? 1 : 0,
  );
  for (const entry of entries) {
    const fullPath = join(currentDir, entry.name);
    const stat = lstatSync(fullPath);
    if (stat.isSymbolicLink()) {
      throw new ImportCiDecodeError(
        `${label}: symbolic link not allowed inside delivery directory: '${entry.name}'`,
      );
    }
    if (stat.isDirectory()) {
      collectFilesRecursive(baseReal, fullPath, deliveryDirReal, out, label);
    } else if (stat.isFile()) {
      const fileReal = realpathSync(fullPath);
      if (!isInsideRoot(baseReal, fileReal) || !isInsideRoot(deliveryDirReal, fileReal)) {
        throw new ImportCiDecodeError(`${label}: file escapes delivery root: '${entry.name}'`);
      }
      const relPosix = relative(deliveryDirReal, fullPath).split(sep).join("/");
      if (!isSafeRelativePath(relPosix)) {
        throw new ImportCiDecodeError(`${label}: unsafe relative file path '${relPosix}'`);
      }
      const bytes = readFileSync(fullPath);
      out.set(relPosix, {
        path: relPosix,
        sha256: sha256Hex(bytes),
        bytes,
      });
    } else {
      throw new ImportCiDecodeError(
        `${label}: unsupported special file inside delivery directory: '${entry.name}'`,
      );
    }
  }
}

export function loadDeliveryBundle(controlPath: string, spec: DeliverySpec): LoadedDelivery {
  const label = `delivery '${spec.delivery_id}' (${spec.directory})`;
  if (!isSafeRelativePath(spec.directory)) {
    throw new ImportCiDecodeError(`${label}: unsafe directory path '${spec.directory}'`);
  }

  const controlAbs = resolve(controlPath);
  const controlDir = realpathSync(dirname(controlAbs));
  const candidatePath = verifyNoSymlinkSegments(controlDir, spec.directory, label);

  let dirStat;
  try {
    dirStat = lstatSync(candidatePath);
  } catch (err: unknown) {
    const code = (err as NodeJS.ErrnoException | null)?.code;
    if (code === "ENOENT") {
      return {
        spec,
        directoryExists: false,
        files: new Map<string, DeliveryFileEntry>(),
      };
    }
    const detail = err instanceof Error ? err.message : String(err);
    throw new ImportCiDecodeError(`${label}: cannot access directory: ${detail}`);
  }

  if (!dirStat.isDirectory()) {
    throw new ImportCiDecodeError(`${label}: path is not a directory`);
  }

  const deliveryDirReal = realpathSync(candidatePath);
  if (!isInsideRoot(controlDir, deliveryDirReal)) {
    throw new ImportCiDecodeError(`${label}: directory escapes control root`);
  }

  const files = new Map<string, DeliveryFileEntry>();
  collectFilesRecursive(controlDir, deliveryDirReal, deliveryDirReal, files, label);

  return {
    spec,
    directoryExists: true,
    files,
  };
}
