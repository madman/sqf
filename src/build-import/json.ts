/**
 * Typed error class and validation helpers for B-EXT-05 local build import.
 */

import { BuildContractError } from "../build-success/json.js";

export type BuildImportErrorCode =
  | "INVALID_UTF8"
  | "BOM_FORBIDDEN"
  | "SIZE_LIMIT"
  | "COUNT_LIMIT"
  | "DEPTH_LIMIT"
  | "INVALID_JSON"
  | "DUPLICATE_KEY"
  | "SCHEMA_VERSION"
  | "UNKNOWN_FIELD"
  | "MISSING_FIELD"
  | "TYPE_ERROR"
  | "ENUM_ERROR"
  | "FORBIDDEN_FIELD"
  | "PATH_TRAVERSAL"
  | "SYMLINK_FORBIDDEN"
  | "NON_REGULAR_FILE"
  | "ANCHOR_MISMATCH"
  | "DIGEST_MISMATCH"
  | "ROLE_MISMATCH"
  | "MISSING_FILE"
  | "DUPLICATE_FILE"
  | "UNEXPECTED_FILE"
  | "BINDING_MISMATCH"
  | "BOOTSTRAP_MISMATCH"
  | "SUBJECT_MISMATCH"
  | "PURPOSE_DENIED"
  | "FRESHNESS_EXPIRED"
  | "FRESH_RUN_REQUIRED"
  | "INVALID_TIMESTAMP"
  | "SENSITIVE_DATA"
  | "MISSING_INSPECTION"
  | "DUPLICATE_INSPECTION"
  | "STORE_ERROR"
  | "REPLAY_ERROR"
  | "UNSUPPORTED_HISTORICAL_FORMAT";

export class BuildImportError extends Error {
  readonly code: BuildImportErrorCode;

  constructor(code: BuildImportErrorCode, message: string) {
    super(message);
    this.name = "BuildImportError";
    this.code = code;
  }
}

export function fromBuildContractError(err: unknown): BuildImportError {
  if (err instanceof BuildImportError) return err;
  if (err instanceof BuildContractError) {
    const map: Record<string, BuildImportErrorCode> = {
      INVALID_UTF8: "INVALID_UTF8",
      BOM_FORBIDDEN: "BOM_FORBIDDEN",
      SIZE_LIMIT: "SIZE_LIMIT",
      DEPTH_LIMIT: "DEPTH_LIMIT",
      INVALID_JSON: "INVALID_JSON",
      DUPLICATE_KEY: "DUPLICATE_KEY",
      SCHEMA_VERSION: "SCHEMA_VERSION",
      UNKNOWN_FIELD: "UNKNOWN_FIELD",
      MISSING_FIELD: "MISSING_FIELD",
      TYPE_ERROR: "TYPE_ERROR",
      ENUM_ERROR: "ENUM_ERROR",
      FORBIDDEN_METRIC_FIELD: "FORBIDDEN_FIELD",
      BINDING_MISMATCH: "BINDING_MISMATCH",
      BOOTSTRAP_MISMATCH: "BOOTSTRAP_MISMATCH",
      PAYLOAD_DIGEST: "DIGEST_MISMATCH",
      MATERIAL_DIGEST: "DIGEST_MISMATCH",
      MATERIAL_SIZE: "SIZE_LIMIT",
      MATERIAL_REF: "DIGEST_MISMATCH",
      INSPECTION_DIGEST: "DIGEST_MISMATCH",
      DUPLICATE_INSPECTION: "DUPLICATE_INSPECTION",
      MISSING_INSPECTION: "MISSING_INSPECTION",
    };
    return new BuildImportError(map[err.code] ?? "BINDING_MISMATCH", err.message);
  }
  return new BuildImportError("INVALID_JSON", err instanceof Error ? err.message : String(err));
}

const ISO_UTC_Z_RE = /^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:\.\d{1,3})?Z$/;

export function parseUtcTimestampMs(value: string, ctx: string): number {
  if (!ISO_UTC_Z_RE.test(value)) {
    throw new BuildImportError("INVALID_TIMESTAMP", `${ctx}: expected UTC ISO-8601 timestamp ending with Z`);
  }
  const ms = Date.parse(value);
  if (!Number.isFinite(ms)) {
    throw new BuildImportError("INVALID_TIMESTAMP", `${ctx}: invalid calendar timestamp "${value}"`);
  }
  return ms;
}

const SAFE_ENTRY_NAME_RE = /^[A-Za-z0-9][A-Za-z0-9._-]{0,127}$/;

export function isSafeImportFileName(name: string): boolean {
  if (!SAFE_ENTRY_NAME_RE.test(name)) return false;
  if (name.includes("..")) return false;
  if (name.includes("/") || name.includes("\\")) return false;
  return true;
}

const PRIVATE_PATH_RE = /(?:^|[\s"'=:])(?:\/Users\/|\/home\/|\/private\/var\/|C:\\Users\\|[A-Za-z]:\\)/;

export function assertNoPrivatePath(value: string, ctx: string): void {
  if (PRIVATE_PATH_RE.test(value)) {
    throw new BuildImportError(
      "SENSITIVE_DATA",
      `${ctx}: private absolute path is forbidden in portable import records`,
    );
  }
}

export function assertNoSecretLikeString(value: string, ctx: string): void {
  if (
    /(?:-----BEGIN [A-Z ]*PRIVATE KEY-----|gh[pousr]_[A-Za-z0-9]{20,}|AKIA[0-9A-Z]{16}|sk-[A-Za-z0-9]{20,})/.test(
      value,
    )
  ) {
    throw new BuildImportError(
      "SENSITIVE_DATA",
      `${ctx}: secret-like token is forbidden in portable import records`,
    );
  }
}
