import {
  type ExtJsonObject,
  type ExtJsonValue,
  ExtJsonParseError,
  isJsonObject,
  parseExtJsonBytes,
} from "./json.js";
import type {
  ControlEvidence,
  ControlInput,
  ControlSource,
  OperationMode,
  Origin,
} from "./types.js";

const SHA256_RE = /^[a-f0-9]{64}$/;

const CONTROL_ALLOWED_KEYS = new Set([
  "version",
  "origin",
  "expectation_sha256",
  "profile_sha256",
  "archive_sha256",
  "source",
  "run_id",
  "attempt_id",
  "operation",
  "reconciled_ids",
  "evidence",
]);

const SOURCE_CI_KEYS = new Set([
  "kind",
  "provider",
  "repository_id",
  "workflow",
  "event",
  "ref",
  "mode",
]);

const SOURCE_LOCAL_KEYS = new Set(["kind", "collector"]);

const EVIDENCE_KEYS = new Set([
  "trusted_receipt_sources",
  "expected_package_sha256",
  "expected_exec_pkg_sha256",
  "expected_binary_sha256",
  "expected_adapter_sha256",
  "expected_measure_sha256",
  "notes",
]);

export class ControlDecodeError extends Error {
  readonly code: string;

  constructor(code: string, message: string) {
    super(message);
    this.name = "ControlDecodeError";
    this.code = code;
  }
}

function rejectUnknownKeys(obj: ExtJsonObject, allowed: Set<string>, prefix: string): void {
  for (const key of obj.keys()) {
    if (!allowed.has(key)) {
      const path = prefix.length > 0 ? `${prefix}.${key}` : key;
      throw new ControlDecodeError(
        "control_unknown_field",
        `Невідоме поле в контрольному файлі: ${path}`,
      );
    }
  }
}

function requireNonEmptyString(
  obj: ExtJsonObject,
  key: string,
  prefix: string,
): string {
  const val = obj.get(key);
  if (typeof val !== "string" || val.trim().length === 0) {
    const path = prefix.length > 0 ? `${prefix}.${key}` : key;
    throw new ControlDecodeError(
      "control_invalid_field",
      `Поле ${path} має бути непорожнім рядком`,
    );
  }
  return val;
}

function requireNullableNonEmptyString(
  obj: ExtJsonObject,
  key: string,
  prefix: string,
): string | null {
  if (!obj.has(key)) {
    const path = prefix.length > 0 ? `${prefix}.${key}` : key;
    throw new ControlDecodeError(
      "control_missing_field",
      `Відсутнє обов'язкове поле ${path}`,
    );
  }
  const val = obj.get(key);
  if (val === null) {
    return null;
  }
  if (typeof val !== "string" || val.trim().length === 0) {
    const path = prefix.length > 0 ? `${prefix}.${key}` : key;
    throw new ControlDecodeError(
      "control_invalid_field",
      `Поле ${path} має бути непорожнім рядком або null`,
    );
  }
  return val;
}

function requireNullableSha256(
  obj: ExtJsonObject,
  key: string,
  prefix: string,
): string | null {
  const val = requireNullableNonEmptyString(obj, key, prefix);
  if (val !== null && !SHA256_RE.test(val)) {
    const path = prefix.length > 0 ? `${prefix}.${key}` : key;
    throw new ControlDecodeError(
      "control_invalid_sha256",
      `Поле ${path} має містити 64 lowercase hex-символи або null`,
    );
  }
  return val;
}

function optionalNullableSha256(
  obj: ExtJsonObject,
  key: string,
  prefix: string,
): string | null | undefined {
  if (!obj.has(key)) {
    return undefined;
  }
  return requireNullableSha256(obj, key, prefix);
}

function decodeSource(val: ExtJsonValue | undefined): ControlSource {
  if (!isJsonObject(val)) {
    throw new ControlDecodeError("control_invalid_field", "Поле source має бути об'єктом");
  }
  const kind = val.get("kind");
  if (kind === "local") {
    rejectUnknownKeys(val, SOURCE_LOCAL_KEYS, "source");
    return {
      kind: "local",
      collector: requireNonEmptyString(val, "collector", "source"),
    };
  }
  if (kind === "ci") {
    rejectUnknownKeys(val, SOURCE_CI_KEYS, "source");
    return {
      kind: "ci",
      provider: requireNonEmptyString(val, "provider", "source"),
      repository_id: requireNonEmptyString(val, "repository_id", "source"),
      workflow: requireNonEmptyString(val, "workflow", "source"),
      event: requireNonEmptyString(val, "event", "source"),
      ref: requireNonEmptyString(val, "ref", "source"),
      mode: requireNonEmptyString(val, "mode", "source"),
    };
  }
  throw new ControlDecodeError(
    "control_invalid_field",
    "source.kind має бути 'local' або 'ci'",
  );
}

function decodeEvidence(val: ExtJsonValue | undefined): ControlEvidence {
  if (!isJsonObject(val)) {
    throw new ControlDecodeError("control_invalid_field", "Поле evidence має бути об'єктом");
  }
  rejectUnknownKeys(val, EVIDENCE_KEYS, "evidence");

  let trustedReceiptSources: string[] | undefined;
  if (val.has("trusted_receipt_sources")) {
    const raw = val.get("trusted_receipt_sources");
    if (!Array.isArray(raw)) {
      throw new ControlDecodeError(
        "control_invalid_field",
        "evidence.trusted_receipt_sources має бути масивом рядків",
      );
    }
    trustedReceiptSources = [];
    for (const item of raw) {
      if (typeof item !== "string" || item.trim().length === 0) {
        throw new ControlDecodeError(
          "control_invalid_field",
          "Кожен елемент evidence.trusted_receipt_sources має бути непорожнім рядком",
        );
      }
      trustedReceiptSources.push(item);
    }
  }

  let notes: string | undefined;
  if (val.has("notes")) {
    const raw = val.get("notes");
    if (typeof raw !== "string") {
      throw new ControlDecodeError(
        "control_invalid_field",
        "evidence.notes має бути рядком",
      );
    }
    notes = raw;
  }

  const out: {
    trusted_receipt_sources?: readonly string[];
    expected_package_sha256?: string | null;
    expected_exec_pkg_sha256?: string | null;
    expected_binary_sha256?: string | null;
    expected_adapter_sha256?: string | null;
    expected_measure_sha256?: string | null;
    notes?: string;
  } = {};

  if (trustedReceiptSources !== undefined) {
    out.trusted_receipt_sources = trustedReceiptSources;
  }
  const pkg = optionalNullableSha256(val, "expected_package_sha256", "evidence");
  if (pkg !== undefined) out.expected_package_sha256 = pkg;
  const execPkg = optionalNullableSha256(val, "expected_exec_pkg_sha256", "evidence");
  if (execPkg !== undefined) out.expected_exec_pkg_sha256 = execPkg;
  const bin = optionalNullableSha256(val, "expected_binary_sha256", "evidence");
  if (bin !== undefined) out.expected_binary_sha256 = bin;
  const adapter = optionalNullableSha256(val, "expected_adapter_sha256", "evidence");
  if (adapter !== undefined) out.expected_adapter_sha256 = adapter;
  const measure = optionalNullableSha256(val, "expected_measure_sha256", "evidence");
  if (measure !== undefined) out.expected_measure_sha256 = measure;
  if (notes !== undefined) out.notes = notes;

  return out;
}

export function decodeControlBytes(bytes: Uint8Array): ControlInput {
  let parsed: ExtJsonValue;
  try {
    parsed = parseExtJsonBytes(bytes, { allowFloats: false, allowNegative: false });
  } catch (err: unknown) {
    if (err instanceof ExtJsonParseError) {
      throw new ControlDecodeError(err.code, `Помилка розбору контролю: ${err.message}`);
    }
    throw err;
  }

  if (!isJsonObject(parsed)) {
    throw new ControlDecodeError("control_invalid_type", "Контрольний файл має бути JSON-об'єктом");
  }
  rejectUnknownKeys(parsed, CONTROL_ALLOWED_KEYS, "");

  const version = parsed.get("version");
  if (version !== "b12.3-control-v1") {
    throw new ControlDecodeError(
      "control_invalid_version",
      "control.version має дорівнювати 'b12.3-control-v1'",
    );
  }

  const origin = parsed.get("origin");
  if (origin !== "native" && origin !== "legacy" && origin !== "fixture") {
    throw new ControlDecodeError(
      "control_invalid_origin",
      "control.origin має бути 'native', 'legacy' або 'fixture'",
    );
  }

  const expectationSha = requireNullableSha256(parsed, "expectation_sha256", "");
  const profileSha = requireNullableSha256(parsed, "profile_sha256", "");
  const archiveSha = requireNullableSha256(parsed, "archive_sha256", "");

  if (origin === "legacy" && archiveSha === null) {
    throw new ControlDecodeError(
      "control_missing_archive_sha256",
      "Для origin='legacy' поле archive_sha256 є обов'язковим",
    );
  }
  if (origin !== "legacy" && archiveSha !== null) {
    throw new ControlDecodeError(
      "control_unexpected_archive_sha256",
      "Для origin!='legacy' поле archive_sha256 має бути null",
    );
  }
  if ((expectationSha === null || profileSha === null) && origin !== "legacy") {
    throw new ControlDecodeError(
      "control_missing_plan_hashes",
      "expectation_sha256 і profile_sha256 можуть бути null лише для історичної зупинки legacy без плану",
    );
  }

  const source = decodeSource(parsed.get("source"));
  const runId = requireNullableNonEmptyString(parsed, "run_id", "");
  const attemptId = requireNullableNonEmptyString(parsed, "attempt_id", "");

  const operation = parsed.get("operation");
  if (operation !== "assessment" && operation !== "reconciliation_only") {
    throw new ControlDecodeError(
      "control_invalid_operation",
      "control.operation має бути 'assessment' або 'reconciliation_only'",
    );
  }

  let reconciledIds: string[] | null = null;
  if (operation === "reconciliation_only") {
    if (!parsed.has("reconciled_ids")) {
      throw new ControlDecodeError(
        "control_missing_reconciled_ids",
        "Для operation='reconciliation_only' обов'язковий перелік reconciled_ids (може бути порожнім)",
      );
    }
    const rawIds = parsed.get("reconciled_ids");
    if (!Array.isArray(rawIds)) {
      throw new ControlDecodeError(
        "control_invalid_reconciled_ids",
        "reconciled_ids має бути масивом рядків",
      );
    }
    const seen = new Set<string>();
    reconciledIds = [];
    for (const item of rawIds) {
      if (typeof item !== "string" || item.trim().length === 0) {
        throw new ControlDecodeError(
          "control_invalid_reconciled_ids",
          "Кожен ID у reconciled_ids має бути непорожнім рядком",
        );
      }
      if (seen.has(item)) {
        throw new ControlDecodeError(
          "control_duplicate_reconciled_id",
          `Дублікат ID у reconciled_ids: ${item}`,
        );
      }
      seen.add(item);
      reconciledIds.push(item);
    }
  } else if (parsed.has("reconciled_ids") && parsed.get("reconciled_ids") !== null) {
    throw new ControlDecodeError(
      "control_unexpected_reconciled_ids",
      "Для operation='assessment' поле reconciled_ids має бути відсутнім або null",
    );
  }

  const evidence = parsed.has("evidence") ? decodeEvidence(parsed.get("evidence")) : {};

  return {
    version: "b12.3-control-v1",
    origin: origin as Origin,
    expectation_sha256: expectationSha,
    profile_sha256: profileSha,
    archive_sha256: archiveSha,
    source,
    run_id: runId,
    attempt_id: attemptId,
    operation: operation as OperationMode,
    reconciled_ids: reconciledIds,
    evidence,
  };
}
