import type { GoModInfo } from "../standard-library/go/module.js";
import type { CaptureResult, Inventory, InventoryOptions } from "./inventory-types.js";

export type { GoModInfo };
export type {
  GitObjectFormat, HeadState, FileChangeState, ManifestEntryKind, OmissionReason,
  ManifestEntry, OmittedEntry, ExcludedEntry,
} from "./inventory-types.js";

export const LOCAL_SUBJECT_SCHEMA = "sqf-local-subject/1" as const;
export const LOCAL_RUN_COMPLETE_SCHEMA = "sqf-local-run-complete/1" as const;
export const LOCAL_LATEST_SCHEMA = "sqf-local-latest/1" as const;

export interface ProductIdentity {
  readonly id: string;
  readonly source: "caller" | "go-mod" | "directory-name";
}

export interface LocalSubject extends Inventory {
  readonly schema: typeof LOCAL_SUBJECT_SCHEMA;
  readonly product: ProductIdentity;
  readonly goMod: GoModInfo;
}

export interface SnapshotOptions extends InventoryOptions {
  readonly productId?: string;
}

export type SnapshotResult = CaptureResult<LocalSubject>;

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
