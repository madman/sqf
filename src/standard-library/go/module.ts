// Compatibility reader for the original local subject. This hint confers no authority.
import { lstatSync } from "node:fs";
import { join } from "node:path";
import { mapErrnoToOmission, readRegularFileStable } from "../../local-subject/file-read.js";

export interface GoModInfo {
  readonly present: boolean;
  readonly path: "go.mod";
  readonly readable: boolean;
  readonly module: string | null;
  readonly sha256: string | null;
  readonly reason?: string;
}

function parseGoModModule(bytes: Uint8Array): string | null {
  let text: string;
  try {
    text = new TextDecoder("utf-8", { fatal: true }).decode(bytes);
  } catch {
    return null;
  }
  for (const rawLine of text.split(/\r?\n/)) {
    const line = rawLine.trim();
    if (line === "" || line.startsWith("//")) continue;
    const match = /^module\s+(\S+)/.exec(line);
    if (match && match[1]) {
      return match[1].replace(/^"(.*)"$/, "$1");
    }
  }
  return null;
}

export function inspectGoMod(gitRoot: string, maxBytes: number): GoModInfo {
  const goModPath = join(gitRoot, "go.mod");
  let st;
  try {
    st = lstatSync(goModPath);
  } catch (err) {
    const code = (err as NodeJS.ErrnoException | null)?.code;
    if (code === "ENOENT") {
      return {
        present: false,
        path: "go.mod",
        readable: false,
        module: null,
        sha256: null,
      };
    }
    return {
      present: true,
      path: "go.mod",
      readable: false,
      module: null,
      sha256: null,
      reason: mapErrnoToOmission(err),
    };
  }
  if (st.isSymbolicLink() || !st.isFile()) {
    return {
      present: true,
      path: "go.mod",
      readable: false,
      module: null,
      sha256: null,
      reason: st.isSymbolicLink() ? "symlink_not_followed" : "non_regular_file",
    };
  }
  const read = readRegularFileStable(goModPath, maxBytes);
  if (!read.ok) {
    return {
      present: true,
      path: "go.mod",
      readable: false,
      module: null,
      sha256: null,
      reason: read.reason,
    };
  }
  return {
    present: true,
    path: "go.mod",
    readable: true,
    module: parseGoModModule(read.bytes),
    sha256: read.sha256,
  };
}
