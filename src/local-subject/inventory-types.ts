export type GitObjectFormat = "sha1" | "sha256";
export type HeadState = "commit" | "unborn";

export type FileChangeState =
  | "tracked"
  | "staged"
  | "unstaged"
  | "deleted"
  | "untracked";

export type ManifestEntryKind = "file" | "symlink" | "missing" | "other";

export type OmissionReason =
  | "unreadable"
  | "permission_denied"
  | "symlink_not_followed"
  | "non_regular_file"
  | "size_limit_exceeded"
  | "changed_during_read"
  | "disappeared_during_read";

export interface ManifestEntry {
  readonly path: string;
  readonly state: FileChangeState;
  readonly kind: ManifestEntryKind;
  readonly mode: string | null;
  readonly size: number | null;
  readonly sha256: string | null;
}

export interface OmittedEntry {
  readonly path: string;
  readonly reason: OmissionReason;
}

export interface ExcludedEntry {
  readonly path: string;
  readonly reason: "service_path" | "local_ignore_file";
}

/** Internal snapshot data only. No product binding or wire-format version. */
export interface Inventory {
  readonly objectFormat: GitObjectFormat;
  readonly headState: HeadState;
  /** Full Git OID matching objectFormat, or null when repository has no commits yet. */
  readonly headOid: string | null;
  readonly configPresent: boolean;
  readonly clean: boolean;
  readonly stable: boolean;
  readonly complete: boolean;
  readonly manifestDigest: string;
  readonly entries: readonly ManifestEntry[];
  readonly omissions: readonly OmittedEntry[];
  readonly exclusions: readonly ExcludedEntry[];
}

export interface InventoryOptions {
  readonly startDir: string;
  readonly maxFileBytes?: number;
  /** Test hook invoked right before reading each file to simulate concurrent mutation. */
  readonly beforeFileReadHook?: (relPath: string) => void;
}

export type CaptureResult<T> =
  | {
      readonly ok: true;
      readonly gitRoot: string;
      readonly subject: T;
    }
  | {
      readonly ok: false;
      readonly reason: string;
      readonly detail?: string;
    };
