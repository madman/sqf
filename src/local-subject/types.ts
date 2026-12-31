export const LOCAL_SUBJECT_SCHEMA = "sqf-local-subject/1" as const;
export const LOCAL_RUN_COMPLETE_SCHEMA = "sqf-local-run-complete/1" as const;
export const LOCAL_LATEST_SCHEMA = "sqf-local-latest/1" as const;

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

export interface GoModInfo {
  readonly present: boolean;
  readonly path: "go.mod";
  readonly readable: boolean;
  readonly module: string | null;
  readonly sha256: string | null;
  readonly reason?: string;
}

export interface ProductIdentity {
  readonly id: string;
  readonly source: "caller" | "go-mod" | "directory-name";
}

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

export interface LocalSubject {
  readonly schema: typeof LOCAL_SUBJECT_SCHEMA;
  readonly product: ProductIdentity;
  readonly objectFormat: GitObjectFormat;
  readonly headState: HeadState;
  /** Full Git OID matching objectFormat, or null when repository has no commits yet. */
  readonly headOid: string | null;
  readonly configPresent: boolean;
  readonly goMod: GoModInfo;
  readonly clean: boolean;
  readonly stable: boolean;
  readonly complete: boolean;
  readonly manifestDigest: string;
  readonly entries: readonly ManifestEntry[];
  readonly omissions: readonly OmittedEntry[];
  readonly exclusions: readonly ExcludedEntry[];
}

export interface SnapshotOptions {
  readonly startDir: string;
  readonly productId?: string;
  readonly maxFileBytes?: number;
  /** Test hook invoked right before reading each file to simulate concurrent mutation. */
  readonly beforeFileReadHook?: (relPath: string) => void;
}

export type SnapshotResult =
  | {
      readonly ok: true;
      readonly gitRoot: string;
      readonly subject: LocalSubject;
    }
  | {
      readonly ok: false;
      readonly reason: string;
      readonly detail?: string;
    };

export interface RunCompleteFileEntry {
  readonly path: string;
  readonly size: number;
  readonly sha256: string;
}

export interface LocalRunComplete {
  readonly schema: typeof LOCAL_RUN_COMPLETE_SCHEMA;
  readonly runId: string;
  readonly subjectDigest: string;
  readonly manifestDigest: string;
  readonly complete: boolean;
  readonly stable: boolean;
  readonly files: readonly RunCompleteFileEntry[];
}

export interface LocalLatestPointer {
  readonly schema: typeof LOCAL_LATEST_SCHEMA;
  readonly runId: string;
  readonly completeDigest: string;
  readonly subjectDigest: string;
  readonly manifestDigest: string;
}

export interface PublishRunOptions {
  readonly worktreeRoot: string;
  readonly runId: string;
  readonly subject: LocalSubject;
  readonly extraFiles?: Readonly<Record<string, Uint8Array>>;
  /** Test hook to simulate failure/interruption before updating latest pointer. */
  readonly beforeLatestUpdateHook?: (runDir: string) => void;
}

export type PublishRunResult =
  | {
      readonly ok: true;
      readonly runDir: string;
      readonly latestPath: string;
      readonly complete: LocalRunComplete;
      readonly pointer: LocalLatestPointer;
    }
  | {
      readonly ok: false;
      readonly reason: string;
      readonly detail?: string;
    };

export type VerifyRunResult =
  | {
      readonly ok: true;
      readonly complete: LocalRunComplete;
      readonly completeDigest: string;
    }
  | {
      readonly ok: false;
      readonly reason: string;
      readonly detail?: string;
    };
