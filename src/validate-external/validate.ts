import { lstatSync, readFileSync } from "node:fs";
import { join } from "node:path";
import {
  type ExtJsonObject,
  type ExtJsonValue,
  ExtJsonParseError,
  extJsonDeepEqual,
  isJsonObject,
  parseExtJsonBytes,
  resolveJsonPointer,
} from "./json.js";
import { decodeControlBytes, ControlDecodeError } from "./control.js";
import {
  isSafeRelativePath,
  parseGoVersionM,
  parseSha256FileFirstColumn,
  readSelectedZipEntries,
  scanEvidenceDirectory,
  sha256Hex,
} from "./evidence.js";
import {
  ceilDivMs,
  evaluateFixtureP95,
  evaluateGoShortPreflight,
  evaluateGoShortSeries,
  type GoShortTimingConstraints,
  parseDurationNsString,
} from "./profiles.js";

const B11_14_WARMUP_TIMING: GoShortTimingConstraints = {
  phase: "warmup",
  spacingNs: 100_000_000n,
  maxDurationNs: 2_000_000_000n,
};

const B11_14_MAIN_TIMING: GoShortTimingConstraints = {
  phase: "main",
  spacingNs: 100_000_000n,
  maxDurationNs: 2_000_000_000n,
};
import { validateDocumentByKind } from "./schema.js";
import { compareExactUtc, parseExactUtcDateTime } from "./time.js";
import type {
  CheckId,
  CheckResult,
  CheckStatus,
  ControlInput,
  Finding,
  Origin,
  PriorDeliveryRecord,
  ValidateExternalOptions,
  ValidationResult,
  ValidationStatus,
} from "./types.js";

const CHECK_ORDER: readonly CheckId[] = [
  "S01",
  "S02",
  "S03",
  "S04",
  "S05",
  "S06",
  "S07",
  "S08",
];

function getStr(obj: ExtJsonObject, key: string): string | null {
  const v = obj.get(key);
  return typeof v === "string" ? v : null;
}

function getBig(obj: ExtJsonObject, key: string): bigint | null {
  const v = obj.get(key);
  return typeof v === "bigint" ? v : null;
}

function getArr(obj: ExtJsonObject, key: string): readonly ExtJsonValue[] | null {
  const v = obj.get(key);
  return Array.isArray(v) ? v : null;
}

function getObj(obj: ExtJsonObject, key: string): ExtJsonObject | null {
  const v = obj.get(key);
  return isJsonObject(v) ? v : null;
}

function reasonSetsEqual(actual: readonly string[], expected: readonly string[]): boolean {
  const a = [...actual].sort();
  const e = [...expected].sort();
  return a.length === e.length && a.every((v, idx) => v === e[idx]);
}

function sortFindings(findings: Finding[]): Finding[] {
  return [...findings].sort((a, b) => {
    if (a.stage !== b.stage) return a.stage < b.stage ? -1 : 1;
    if (a.field !== b.field) return a.field < b.field ? -1 : 1;
    if (a.code !== b.code) return a.code < b.code ? -1 : 1;
    return a.message < b.message ? -1 : a.message > b.message ? 1 : 0;
  });
}

function makeChecks(
  map: Map<CheckId, { status: CheckStatus; reason: string | null }>,
): CheckResult[] {
  return CHECK_ORDER.map((id) => {
    const entry = map.get(id) ?? { status: "not_applicable" as const, reason: "skipped_due_to_prior_error" };
    return { id, status: entry.status, reason: entry.reason };
  });
}

function buildResult(
  origin: Origin | null,
  deliverySha: string | null,
  reportSha: string | null,
  checksMap: Map<CheckId, { status: CheckStatus; reason: string | null }>,
  findings: Finding[],
  limitations: string[],
): ValidationResult {
  const sortedFindings = sortFindings(findings);
  const uniqueLimitations = [...new Set(limitations)].sort();
  const hasError = sortedFindings.some((f) => f.severity === "error");
  const checks = makeChecks(checksMap);
  const hasFailedCheck = checks.some((c) => c.status === "failed");
  let status: ValidationStatus;
  if (hasError || hasFailedCheck) {
    status = "invalid";
  } else if (
    uniqueLimitations.length > 0 ||
    checks.some((c) => c.status === "unverified")
  ) {
    status = "valid_with_limitations";
  } else {
    status = "valid";
  }

  return {
    version: "b12.3-validation-v1",
    status,
    origin,
    delivery_sha256: deliverySha,
    report_sha256: reportSha,
    checks,
    findings: sortedFindings,
    limitations: uniqueLimitations,
    decision: null,
    executed_actions: [],
    product_completeness: "not_established",
  };
}

export interface RunSelectionOutcome {
  readonly status: "selected" | "missing_run" | "ambiguous_run" | "selection_unverified";
  readonly selectedRunId: string | null;
  readonly matchedRunIds: readonly string[];
  readonly reason: string;
}

/**
 * Deterministic CI run selector over paginated `page.json` records.
 * Exported for standalone unit testing as required by B12.3 §4.3.
 */
export function selectRunFromPages(
  pages: readonly ExtJsonValue[],
  expectedRunId: string,
): RunSelectionOutcome {
  if (pages.length === 0) {
    return {
      status: "selection_unverified",
      selectedRunId: null,
      matchedRunIds: [],
      reason: "Немає жодної сторінки вибірки запусків",
    };
  }
  const seenRuns = new Set<string>();
  const matched: string[] = [];
  for (let i = 0; i < pages.length; i += 1) {
    const page = pages[i];
    if (!isJsonObject(page)) {
      return {
        status: "selection_unverified",
        selectedRunId: null,
        matchedRunIds: matched,
        reason: `Сторінка ${i} має невірний формат`,
      };
    }
    const runs = page.get("runs");
    if (!Array.isArray(runs)) {
      return {
        status: "selection_unverified",
        selectedRunId: null,
        matchedRunIds: matched,
        reason: `Сторінка ${i} не містить масиву runs`,
      };
    }
    for (const r of runs) {
      if (typeof r !== "string") {
        return {
          status: "selection_unverified",
          selectedRunId: null,
          matchedRunIds: matched,
          reason: `Сторінка ${i} містить некоректний ID запуску`,
        };
      }
      if (!seenRuns.has(r)) {
        seenRuns.add(r);
        if (r === expectedRunId) {
          matched.push(r);
        }
      } else if (r === expectedRunId) {
        // Duplicate occurrence of expectedRunId across pages indicates ambiguous/unstable listing
        matched.push(r);
      }
    }
    const next = page.get("next");
    if (next === undefined) {
      return {
        status: "selection_unverified",
        selectedRunId: null,
        matchedRunIds: matched,
        reason: `Сторінка ${i} не містить поля next`,
      };
    }
    if (i === pages.length - 1 && next !== null) {
      return {
        status: "selection_unverified",
        selectedRunId: null,
        matchedRunIds: matched,
        reason: "Вибірка сторінок неповна: остання сторінка має next != null",
      };
    }
    if (i < pages.length - 1 && next === null) {
      return {
        status: "selection_unverified",
        selectedRunId: null,
        matchedRunIds: matched,
        reason: "Передчасний кінець вибірки сторінок (next == null до останньої сторінки)",
      };
    }
  }

  if (matched.length === 0) {
    return {
      status: "missing_run",
      selectedRunId: null,
      matchedRunIds: [],
      reason: `Запуск '${expectedRunId}' відсутній у повній вибірці сторінок`,
    };
  }
  if (matched.length > 1) {
    return {
      status: "ambiguous_run",
      selectedRunId: null,
      matchedRunIds: matched,
      reason: `Знайдено кілька збігів для запуску '${expectedRunId}'`,
    };
  }
  return {
    status: "selected",
    selectedRunId: matched[0]!,
    matchedRunIds: matched,
    reason: "Однозначно обрано запуск із повної вибірки сторінок",
  };
}

function makeDeliveryKey(control: ControlInput, delivery: ExtJsonObject): string {
  const attempt = getObj(delivery, "attempt");
  const runId = attempt ? getStr(attempt, "run_id") ?? "null" : "null";
  const attemptId = attempt ? getStr(attempt, "attempt_id") ?? "null" : "null";
  if (control.source.kind === "ci") {
    return `ci:${control.source.provider}:${control.source.repository_id}:${runId}:${attemptId}`;
  }
  return `local:${control.source.collector}:${runId}:${attemptId}`;
}

export function validateExternalBytes(
  control: ControlInput,
  deliveryBytes: Uint8Array,
  reportBytes: Uint8Array,
  evidenceDirOrZipPath: string,
  options: ValidateExternalOptions = {},
): ValidationResult {
  const deliverySha = sha256Hex(deliveryBytes);
  const reportSha = sha256Hex(reportBytes);
  const checks = new Map<CheckId, { status: CheckStatus; reason: string | null }>();
  const findings: Finding[] = [];
  const limitations: string[] = [];

  for (const id of CHECK_ORDER) {
    checks.set(id, { status: "not_applicable", reason: "skipped_due_to_prior_error" });
  }

  // Stage 0: Strict UTF-8 / JSON parsing for delivery & report
  let deliveryVal: ExtJsonValue | null = null;
  let reportVal: ExtJsonValue | null = null;
  try {
    deliveryVal = parseExtJsonBytes(deliveryBytes, { allowFloats: false, allowNegative: false });
  } catch (err: unknown) {
    const code = err instanceof ExtJsonParseError ? err.code : "invalid_json";
    const msg = err instanceof Error ? err.message : String(err);
    findings.push({
      code,
      stage: "structure",
      field: "delivery",
      severity: "error",
      message: `Помилка розбору delivery.json: ${msg}`,
    });
  }
  try {
    reportVal = parseExtJsonBytes(reportBytes, { allowFloats: false, allowNegative: false });
  } catch (err: unknown) {
    const code = err instanceof ExtJsonParseError ? err.code : "invalid_json";
    const msg = err instanceof Error ? err.message : String(err);
    findings.push({
      code,
      stage: "structure",
      field: "report",
      severity: "error",
      message: `Помилка розбору report.json: ${msg}`,
    });
  }

  if (deliveryVal === null || reportVal === null) {
    checks.set("S01", { status: "failed", reason: "structural_parse_error" });
    return buildResult(control.origin, deliverySha, reportSha, checks, findings, limitations);
  }

  // Stage 0b: Draft 2020-12 Schema validation by kind
  const deliverySchemaErrors = validateDocumentByKind(deliveryVal, "delivery");
  for (const err of deliverySchemaErrors) {
    findings.push({
      code: err.code,
      stage: "schema",
      field: `delivery.${err.field}`,
      severity: "error",
      message: err.message,
    });
  }
  const reportSchemaErrors = validateDocumentByKind(reportVal, "report");
  for (const err of reportSchemaErrors) {
    findings.push({
      code: err.code,
      stage: "schema",
      field: `report.${err.field}`,
      severity: "error",
      message: err.message,
    });
  }

  if (deliverySchemaErrors.length > 0 || reportSchemaErrors.length > 0) {
    checks.set("S01", { status: "failed", reason: "schema_validation_failed" });
    // Still report report.delivery_sha256 mismatch if obvious and structurally string
    if (isJsonObject(reportVal)) {
      const refSha = getStr(reportVal, "delivery_sha256");
      if (refSha !== null && refSha !== deliverySha) {
        findings.push({
          code: "delivery_sha256_mismatch",
          stage: "S08",
          field: "report.delivery_sha256",
          severity: "error",
          message: "report.delivery_sha256 не збігається з фактичним SHA-256 delivery.json",
        });
        checks.set("S08", { status: "failed", reason: "delivery_sha256_mismatch" });
      }
    }
    return buildResult(control.origin, deliverySha, reportSha, checks, findings, limitations);
  }

  const delivery = deliveryVal as ExtJsonObject;
  const report = reportVal as ExtJsonObject;
  const deliveryOrigin = getStr(delivery, "origin") as Origin;
  const plan = getObj(delivery, "plan");
  const attempt = getObj(delivery, "attempt")!;
  const binding = getObj(delivery, "binding")!;
  const inventoryArr = getArr(delivery, "inventory")!;
  const observedArr = getArr(delivery, "observed")!;
  const reportResults = getArr(report, "results")!;
  const reportStatus = getStr(report, "status")!;

  // Track S01–S08 status independently
  let s01Failed = false;
  let s02Failed = false;
  let s03Failed = false;
  let s04Failed = false;
  let s04Verified = false;
  let s05Failed = false;
  let s06Failed = false;
  let s07Failed = false;
  let s08Failed = false;

  // =========================================================================
  // S01: Origin, Inventory, Safe Paths, Hashes, References, Evidence Store
  // =========================================================================
  if (deliveryOrigin !== control.origin) {
    s01Failed = true;
    findings.push({
      code: "origin_mismatch",
      stage: "S01",
      field: "delivery.origin",
      severity: "error",
      message: `delivery.origin='${deliveryOrigin}' не відповідає control.origin='${control.origin}' (зниження вимог заборонено)`,
    });
  }

  const inventoryMap = new Map<string, { size: bigint; sha256: string; role: string }>();
  for (let i = 0; i < inventoryArr.length; i += 1) {
    const item = inventoryArr[i];
    if (!isJsonObject(item)) continue;
    const p = getStr(item, "path")!;
    const sz = getBig(item, "size")!;
    const h = getStr(item, "sha256")!;
    const role = getStr(item, "role")!;
    if (!isSafeRelativePath(p)) {
      s01Failed = true;
      findings.push({
        code: "unsafe_path",
        stage: "S01",
        field: `delivery.inventory.${i}.path`,
        severity: "error",
        message: `Небезпечний шлях в інвентарі: '${p}'`,
      });
      continue;
    }
    if (inventoryMap.has(p)) {
      s01Failed = true;
      findings.push({
        code: "duplicate_inventory_path",
        stage: "S01",
        field: `delivery.inventory.${i}.path`,
        severity: "error",
        message: `Дублікат шляху в інвентарі: '${p}'`,
      });
      continue;
    }
    inventoryMap.set(p, { size: sz, sha256: h, role });
  }

  // Collect all referenced file paths
  const referencedPaths: { field: string; path: string }[] = [];
  if (plan !== null) {
    referencedPaths.push({ field: "delivery.plan.original", path: getStr(plan, "original")! });
    const prof = getObj(plan, "profile")!;
    referencedPaths.push({ field: "delivery.plan.profile.file", path: getStr(prof, "file")! });
  }
  referencedPaths.push({ field: "delivery.attempt.log", path: getStr(attempt, "log")! });
  const attSource = getObj(attempt, "source")!;
  if (getStr(attSource, "kind") === "ci") {
    referencedPaths.push({ field: "delivery.attempt.source.metadata", path: getStr(attSource, "metadata")! });
    const pages = getArr(attSource, "pages")!;
    for (let i = 0; i < pages.length; i += 1) {
      if (typeof pages[i] === "string") {
        referencedPaths.push({ field: `delivery.attempt.source.pages.${i}`, path: pages[i] as string });
      }
    }
  }
  if (getStr(binding, "status") === "verified") {
    referencedPaths.push({ field: "delivery.binding.receipt", path: getStr(binding, "receipt")! });
  }
  for (let i = 0; i < observedArr.length; i += 1) {
    const fact = observedArr[i];
    if (isJsonObject(fact)) {
      referencedPaths.push({ field: `delivery.observed.${i}.file`, path: getStr(fact, "file")! });
    }
  }
  for (let i = 0; i < reportResults.length; i += 1) {
    const r = reportResults[i];
    if (isJsonObject(r)) {
      const ev = getArr(r, "evidence") ?? [];
      for (let j = 0; j < ev.length; j += 1) {
        if (typeof ev[j] === "string") {
          referencedPaths.push({ field: `report.results.${i}.evidence.${j}`, path: ev[j] as string });
        }
      }
    }
  }

  for (const ref of referencedPaths) {
    if (!inventoryMap.has(ref.path)) {
      s01Failed = true;
      findings.push({
        code: "unindexed_reference",
        stage: "S01",
        field: ref.field,
        severity: "error",
        message: `Посилання '${ref.path}' відсутнє в інвентарі`,
      });
    }
  }

  // Track all entry paths in the legacy ZIP central directory (independent of delivery.inventory!)
  const allLegacyArchivePaths = new Set<string>();
  // Load evidence files from either directory (fixture/native) or ZIP (legacy)
  const loadedFiles = new Map<string, Uint8Array>();
  if (control.origin === "legacy") {
    const archiveObj = getObj(delivery, "archive");
    if (archiveObj === null) {
      s01Failed = true;
      findings.push({
        code: "missing_archive_ref",
        stage: "S01",
        field: "delivery.archive",
        severity: "error",
        message: "Для legacy-поставки обов'язкове посилання на архів ZIP",
      });
    } else {
      const archiveShaRef = getStr(archiveObj, "sha256")!;
      if (control.archive_sha256 !== null && archiveShaRef !== control.archive_sha256) {
        s01Failed = true;
        findings.push({
          code: "archive_sha256_mismatch",
          stage: "S01",
          field: "delivery.archive.sha256",
          severity: "error",
          message: "delivery.archive.sha256 не збігається з control.archive_sha256",
        });
      }
      let resolvedZipPath: string | null = null;
      const archiveName = getStr(archiveObj, "name")!;
      try {
        const st = lstatSync(evidenceDirOrZipPath);
        if (st.isSymbolicLink()) {
          s01Failed = true;
          findings.push({
            code: "symlink_rejected",
            stage: "S01",
            field: "evidence",
            severity: "error",
            message: "Шлях доказів для legacy не може бути симлінком",
          });
        } else if (st.isDirectory()) {
          if (
            archiveName.length === 0 ||
            archiveName.includes("/") ||
            archiveName.includes("\\") ||
            archiveName === "." ||
            archiveName === ".." ||
            !isSafeRelativePath(archiveName)
          ) {
            s01Failed = true;
            findings.push({
              code: "unsafe_path",
              stage: "S01",
              field: "delivery.archive.name",
              severity: "error",
              message: `Небезпечне ім'я архіву: '${archiveName}'`,
            });
          } else {
            const candidate = join(evidenceDirOrZipPath, archiveName);
            const cst = lstatSync(candidate);
            if (cst.isSymbolicLink()) {
              s01Failed = true;
              findings.push({
                code: "symlink_rejected",
                stage: "S01",
                field: "evidence.archive",
                severity: "error",
                message: "Архів ZIP у каталозі доказів не може бути симлінком",
              });
            } else if (!cst.isFile()) {
              s01Failed = true;
              findings.push({
                code: "archive_unreadable",
                stage: "S01",
                field: "evidence.archive",
                severity: "error",
                message: `Архів '${archiveName}' у каталозі доказів не є звичайним файлом`,
              });
            } else {
              resolvedZipPath = candidate;
            }
          }
        } else if (st.isFile()) {
          resolvedZipPath = evidenceDirOrZipPath;
        } else {
          s01Failed = true;
          findings.push({
            code: "archive_unreadable",
            stage: "S01",
            field: "evidence",
            severity: "error",
            message: "Недопустимий тип шляху доказів для legacy",
          });
        }
      } catch {
        s01Failed = true;
        findings.push({
          code: "archive_unreadable",
          stage: "S01",
          field: "evidence",
          severity: "error",
          message: "Не вдалося знайти або прочитати оригінальний ZIP-архів для legacy",
        });
      }

      let zipBytes: Uint8Array | null = null;
      if (resolvedZipPath !== null) {
        try {
          zipBytes = new Uint8Array(readFileSync(resolvedZipPath));
        } catch {
          s01Failed = true;
          findings.push({
            code: "archive_unreadable",
            stage: "S01",
            field: "evidence",
            severity: "error",
            message: "Не вдалося прочитати оригінальний ZIP-архів для legacy",
          });
        }
      }
      if (zipBytes !== null) {
        const actualZipSha = sha256Hex(zipBytes);
        if (actualZipSha !== control.archive_sha256) {
          s01Failed = true;
          findings.push({
            code: "archive_sha256_mismatch",
            stage: "S01",
            field: "evidence.archive",
            severity: "error",
            message: "Фактичний SHA-256 ZIP-архіву не збігається з control.archive_sha256",
          });
        }
        const wanted = new Set(inventoryMap.keys());
        const zipRes = readSelectedZipEntries(zipBytes, wanted);
        for (const zErr of zipRes.errors) {
          s01Failed = true;
          findings.push({
            code: zErr.code,
            stage: "S01",
            field: "evidence.archive",
            severity: "error",
            message: zErr.message,
          });
        }
        for (const [k, v] of zipRes.files.entries()) {
          loadedFiles.set(k, v);
        }
        for (const ap of zipRes.allPaths) {
          allLegacyArchivePaths.add(ap);
        }
        const unindexedCount = [...zipRes.allPaths].filter((p) => !inventoryMap.has(p)).length;
        if (unindexedCount > 0) {
          limitations.push(`legacy_unindexed_archive_entries:${unindexedCount}`);
        }
      }
    }
  } else {
    const dirRes = scanEvidenceDirectory(evidenceDirOrZipPath);
    for (const dErr of dirRes.errors) {
      s01Failed = true;
      findings.push({
        code: dErr.code,
        stage: "S01",
        field: "evidence",
        severity: "error",
        message: dErr.message,
      });
    }
    for (const [k, v] of dirRes.files.entries()) {
      loadedFiles.set(k, v);
    }
    // For fixture/native, reject any extra unindexed file in DIR
    for (const actualPath of loadedFiles.keys()) {
      if (!inventoryMap.has(actualPath)) {
        s01Failed = true;
        findings.push({
          code: "extra_unindexed_file",
          stage: "S01",
          field: `evidence.${actualPath}`,
          severity: "error",
          message: `Зайвий неврахований файл у каталозі поставки: '${actualPath}'`,
        });
      }
    }
  }

  // Verify sizes and SHA-256 for every inventory entry
  for (const [path, meta] of inventoryMap.entries()) {
    const bytes = loadedFiles.get(path);
    if (bytes === undefined) {
      s01Failed = true;
      findings.push({
        code: "missing_inventory_file",
        stage: "S01",
        field: `delivery.inventory.${path}`,
        severity: "error",
        message: `Відсутній заявлений файл поставки: '${path}'`,
      });
      continue;
    }
    if (BigInt(bytes.length) !== meta.size) {
      s01Failed = true;
      findings.push({
        code: "file_size_mismatch",
        stage: "S01",
        field: `delivery.inventory.${path}.size`,
        severity: "error",
        message: `Розмір файла '${path}' (${bytes.length}) не збігається з інвентарем (${meta.size})`,
      });
    }
    const actualSha = sha256Hex(bytes);
    if (actualSha !== meta.sha256) {
      s01Failed = true;
      findings.push({
        code: "file_sha256_mismatch",
        stage: "S01",
        field: `delivery.inventory.${path}.sha256`,
        severity: "error",
        message: `SHA-256 файла '${path}' не збігається з інвентарем`,
      });
    }
  }

  // Reject unsupported native source explicitly (B12.3 §4.5)
  if (control.origin === "native") {
    const srcKind = getStr(attSource, "kind");
    if (srcKind === "ci") {
      s01Failed = true;
      findings.push({
        code: "unsupported_source",
        stage: "S05",
        field: "delivery.attempt.source",
        severity: "error",
        message: "Живі зовнішні джерела CI для origin='native' не підтримуються у B12.3",
      });
      s05Failed = true;
    }
  }

  checks.set("S01", {
    status: s01Failed ? "failed" : "passed",
    reason: s01Failed ? "inventory_or_integrity_failed" : null,
  });

  // Helper to safely parse JSON from loaded file
  const parsedFileCache = new Map<string, ExtJsonValue | null>();
  function readJsonFile(path: string, allowFloats = true): ExtJsonValue | null {
    if (parsedFileCache.has(path)) {
      return parsedFileCache.get(path) ?? null;
    }
    const bytes = loadedFiles.get(path);
    if (bytes === undefined) {
      parsedFileCache.set(path, null);
      return null;
    }
    try {
      const val = parseExtJsonBytes(bytes, { allowFloats, allowNegative: allowFloats });
      parsedFileCache.set(path, val);
      return val;
    } catch {
      parsedFileCache.set(path, null);
      return null;
    }
  }

  // B12.10-01: Single shared helper for legacy-B11.2 expected path.
  // Requires an indexed, readable, valid raw/setup.json with a non-empty string `code`.
  function resolveB112ExpectedPath(stage: "S06" | "S07"): { path: string | null; finding: Finding | null } {
    if (!inventoryMap.has("raw/setup.json")) {
      return {
        path: null,
        finding: {
          code: "missing_setup",
          stage,
          field: "raw/setup.json",
          severity: "error",
          message: "Для перевірки шляху B11.2 файл raw/setup.json має бути присутній в inventory",
        },
      };
    }
    if (!loadedFiles.has("raw/setup.json")) {
      return {
        path: null,
        finding: {
          code: "missing_setup",
          stage,
          field: "raw/setup.json",
          severity: "error",
          message: "Файл raw/setup.json відсутній у перевіреному архіві B11.2",
        },
      };
    }
    const setupVal = readJsonFile("raw/setup.json", true);
    if (!isJsonObject(setupVal)) {
      return {
        path: null,
        finding: {
          code: "invalid_setup",
          stage,
          field: "raw/setup.json",
          severity: "error",
          message: "Файл raw/setup.json має бути валідним JSON-об'єктом",
        },
      };
    }
    const code = getStr(setupVal, "code");
    if (code === null || code.trim().length === 0) {
      return {
        path: null,
        finding: {
          code: "missing_setup_code",
          stage,
          field: "raw/setup.json.code",
          severity: "error",
          message: "У raw/setup.json відсутній або порожній рядок code",
        },
      };
    }
    return { path: `/${code}`, finding: null };
  }

  // =========================================================================
  // S02: Plan, Expectation Hash, Profile Hash, Obligation Sets
  // =========================================================================
  let expectedProfileId: string | null = null;
  let expectedProfileVersion: string | null = null;
  let expectedProductOid: string | null = null;
  let expectedProductRepo: ExtJsonObject | null = null;
  let expectedSqfRepo: ExtJsonObject | null = null;
  const obligations = new Map<
    string,
    { id: string; target: string; rule: string; revision: string; rps: bigint; limit_ms: bigint }
  >();
  let legacyPlanJson: ExtJsonObject | null = null;

  if (plan === null) {
    if (control.expectation_sha256 !== null || control.profile_sha256 !== null) {
      s02Failed = true;
      findings.push({
        code: "unexpected_null_plan",
        stage: "S02",
        field: "delivery.plan",
        severity: "error",
        message: "Контроль очікує план, але delivery.plan=null",
      });
    }
    const attExpSha = getStr(attempt, "expectation_sha256");
    if (attExpSha !== null) {
      s02Failed = true;
      findings.push({
        code: "expectation_sha256_mismatch",
        stage: "S02",
        field: "delivery.attempt.expectation_sha256",
        severity: "error",
        message: "За відсутності плану attempt.expectation_sha256 має бути null",
      });
    }
    limitations.push("historical_stop_without_plan");
    checks.set("S02", {
      status: s02Failed ? "failed" : "not_applicable",
      reason: s02Failed ? "plan_mismatch" : "historical_stop_without_plan",
    });
  } else {
    const planSha = getStr(plan, "sha256")!;
    const planOrigPath = getStr(plan, "original")!;
    const attExpSha = getStr(attempt, "expectation_sha256");
    const profObj = getObj(plan, "profile")!;
    expectedProfileId = getStr(profObj, "id");
    expectedProfileVersion = getStr(profObj, "version");
    const profFile = getStr(profObj, "file")!;
    const profSha = getStr(profObj, "sha256")!;
    expectedProductRepo = getObj(plan, "product");
    expectedSqfRepo = getObj(plan, "sqf");
    expectedProductOid = expectedProductRepo
      ? getStr(getObj(expectedProductRepo, "revision")!, "oid")
      : null;

    if (control.expectation_sha256 !== null && planSha !== control.expectation_sha256) {
      s02Failed = true;
      findings.push({
        code: "expectation_sha256_mismatch",
        stage: "S02",
        field: "delivery.plan.sha256",
        severity: "error",
        message: "delivery.plan.sha256 не збігається з control.expectation_sha256",
      });
    }
    if (attExpSha !== planSha) {
      s02Failed = true;
      findings.push({
        code: "plan_mismatch",
        stage: "S02",
        field: "delivery.attempt.expectation_sha256",
        severity: "error",
        message: "attempt.expectation_sha256 не збігається з plan.sha256",
      });
    }
    if (control.expectation_sha256 !== null && attExpSha !== control.expectation_sha256) {
      s02Failed = true;
      findings.push({
        code: "plan_mismatch",
        stage: "S02",
        field: "delivery.attempt.expectation_sha256",
        severity: "error",
        message: "attempt.expectation_sha256 не збігається з control.expectation_sha256",
      });
    }
    if (control.profile_sha256 !== null && profSha !== control.profile_sha256) {
      s02Failed = true;
      findings.push({
        code: "profile_sha256_mismatch",
        stage: "S02",
        field: "delivery.plan.profile.sha256",
        severity: "error",
        message: "delivery.plan.profile.sha256 не збігається з control.profile_sha256",
      });
    }

    const origBytes = loadedFiles.get(planOrigPath);
    if (origBytes !== undefined) {
      if (sha256Hex(origBytes) !== planSha) {
        s02Failed = true;
        findings.push({
          code: "plan_original_sha256_mismatch",
          stage: "S02",
          field: "delivery.plan.original",
          severity: "error",
          message: "SHA-256 файла плану не збігається з plan.sha256",
        });
      }
      const origJson = readJsonFile(planOrigPath, true);
      if (isJsonObject(origJson)) {
        if (control.origin === "legacy") {
          legacyPlanJson = origJson;
          const legRunId = getStr(origJson, "run_id");
          if (legRunId === null || legRunId !== getStr(plan, "id")) {
            s02Failed = true;
            findings.push({
              code: "plan_projection_mismatch",
              stage: "S02",
              field: "delivery.plan.id",
              severity: "error",
              message: "plan.id не збігається з run_id в історичному плані",
            });
          }
          const legWin = getObj(origJson, "time_window_utc");
          if (!legWin || getStr(legWin, "not_before") !== getStr(plan, "start")) {
            s02Failed = true;
            findings.push({
              code: "plan_projection_mismatch",
              stage: "S02",
              field: "delivery.plan.start",
              severity: "error",
              message: "plan.start не збігається з time_window_utc.not_before в історичному плані",
            });
          }
          if (!legWin || getStr(legWin, "not_after") !== getStr(plan, "end")) {
            s02Failed = true;
            findings.push({
              code: "plan_projection_mismatch",
              stage: "S02",
              field: "delivery.plan.end",
              severity: "error",
              message: "plan.end не збігається з time_window_utc.not_after в історичному плані",
            });
          }
          const legRevs = getObj(origJson, "revisions");
          if (!legRevs || expectedProductOid !== getStr(legRevs, "goshort")) {
            s02Failed = true;
            findings.push({
              code: "plan_projection_mismatch",
              stage: "S02",
              field: "delivery.plan.product.revision.oid",
              severity: "error",
              message: "Проєкція ревізії product не збігається з історичним планом",
            });
          }
          const sqfOid = expectedSqfRepo ? getStr(getObj(expectedSqfRepo, "revision")!, "oid") : null;
          if (!legRevs || sqfOid !== getStr(legRevs, "sqf")) {
            s02Failed = true;
            findings.push({
              code: "plan_projection_mismatch",
              stage: "S02",
              field: "delivery.plan.sqf.revision.oid",
              severity: "error",
              message: "Проєкція ревізії sqf не збігається з історичним планом",
            });
          }
          const legSel = getObj(plan, "selector");
          if (!legSel || getStr(legSel, "kind") !== "local") {
            s02Failed = true;
            findings.push({
              code: "plan_projection_mismatch",
              stage: "S02",
              field: "delivery.plan.selector",
              severity: "error",
              message: "Для історичного локального плану selector.kind має бути 'local'",
            });
          }
          const legLoad = getObj(origJson, "load_profile");
          const hasPreflight = legLoad !== null && legLoad.has("preflight");
          const expectedLegVersion = hasPreflight ? "legacy-B11.14" : "legacy-B11.2";
          if (expectedProfileId !== "goshort-redirect" || expectedProfileVersion !== expectedLegVersion) {
            s02Failed = true;
            findings.push({
              code: "plan_projection_mismatch",
              stage: "S02",
              field: "delivery.plan.profile",
              severity: "error",
              message: `Профіль не відповідає історичному плану (очікується goshort-redirect@${expectedLegVersion})`,
            });
          }
          // B12.5-03: Verify canonical repository identity (host + name) for legacy GoShort/SQF profiles
          if (expectedProductRepo !== null) {
            if (getStr(expectedProductRepo, "host") !== "github.com") {
              s02Failed = true;
              findings.push({
                code: "repo_identity_mismatch",
                stage: "S02",
                field: "delivery.plan.product.host",
                severity: "error",
                message: `Канонічний host product для історичного профілю має бути 'github.com', отримано '${getStr(expectedProductRepo, "host")}'`,
              });
            }
            if (getStr(expectedProductRepo, "name") !== "madman/goshort") {
              s02Failed = true;
              findings.push({
                code: "repo_identity_mismatch",
                stage: "S02",
                field: "delivery.plan.product.name",
                severity: "error",
                message: `Канонічне ім'я product для історичного профілю має бути 'madman/goshort', отримано '${getStr(expectedProductRepo, "name")}'`,
              });
            }
          }
          if (expectedSqfRepo !== null) {
            if (getStr(expectedSqfRepo, "host") !== "github.com") {
              s02Failed = true;
              findings.push({
                code: "repo_identity_mismatch",
                stage: "S02",
                field: "delivery.plan.sqf.host",
                severity: "error",
                message: `Канонічний host sqf для історичного профілю має бути 'github.com', отримано '${getStr(expectedSqfRepo, "host")}'`,
              });
            }
            if (getStr(expectedSqfRepo, "name") !== "madman/sqf") {
              s02Failed = true;
              findings.push({
                code: "repo_identity_mismatch",
                stage: "S02",
                field: "delivery.plan.sqf.name",
                severity: "error",
                message: `Канонічне ім'я sqf для історичного профілю має бути 'madman/sqf', отримано '${getStr(expectedSqfRepo, "name")}'`,
              });
            }
          }
          // Strictly reconstruct obligations from original pilot-plan.json (never trust projection!)
          const legObs = getArr(origJson, "obligations");
          const projObs = getArr(plan, "obligations")!;
          if (!legObs || legObs.length !== projObs.length) {
            s02Failed = true;
            findings.push({
              code: "plan_projection_mismatch",
              stage: "S02",
              field: "delivery.plan.obligations",
              severity: "error",
              message: "Кількість обов'язків у проєкції не збігається з історичним планом",
            });
          } else {
            const projMap = new Map<string, ExtJsonObject>();
            for (const po of projObs) {
              if (isJsonObject(po)) {
                const pid = getStr(po, "id");
                if (pid !== null) projMap.set(pid, po);
              }
            }
            for (let oi = 0; oi < legObs.length; oi += 1) {
              const lo = legObs[oi];
              if (!isJsonObject(lo)) continue;
              const lid = getStr(lo, "obligation_id");
              const lsubj = getStr(lo, "subject");
              const lrev = getStr(lo, "revision");
              const ltgt = getStr(lo, "target");
              const lrule = getStr(lo, "rule");
              const lrrev = getStr(lo, "rule_revision");
              const lrps = getBig(lo, "rps");
              const llimit = getBig(lo, "limit_ms");
              if (
                lid === null ||
                ltgt === null ||
                lrule === null ||
                lrrev === null ||
                lrps === null ||
                llimit === null
              ) {
                s02Failed = true;
                findings.push({
                  code: "plan_projection_mismatch",
                  stage: "S02",
                  field: `delivery.plan.obligations.${oi}`,
                  severity: "error",
                  message: "Оригінальний історичний план не містить обов'язкових параметрів вимоги",
                });
                continue;
              }
              const po = projMap.get(lid);
              if (!po) {
                s02Failed = true;
                findings.push({
                  code: "plan_projection_mismatch",
                  stage: "S02",
                  field: `delivery.plan.obligations.${oi}.id`,
                  severity: "error",
                  message: `Обов'язок '${lid}' з оригіналу відсутній у проєкції`,
                });
                continue;
              }
              if (expectedProductRepo && lsubj !== null && getStr(expectedProductRepo, "name") !== lsubj) {
                s02Failed = true;
                findings.push({
                  code: "plan_projection_mismatch",
                  stage: "S02",
                  field: "delivery.plan.product.name",
                  severity: "error",
                  message: `subject '${lsubj}' не збігається з plan.product.name`,
                });
              }
              if (lrev !== null && expectedProductOid !== lrev) {
                s02Failed = true;
                findings.push({
                  code: "plan_projection_mismatch",
                  stage: "S02",
                  field: "delivery.plan.product.revision.oid",
                  severity: "error",
                  message: "Ревізія product не збігається з revision вимоги в оригінальному плані",
                });
              }
              if (getStr(po, "target") !== ltgt) {
                s02Failed = true;
                findings.push({
                  code: "plan_projection_mismatch",
                  stage: "S02",
                  field: `delivery.plan.obligations.${oi}.target`,
                  severity: "error",
                  message: `target '${getStr(po, "target")}' не збігається з оригіналом '${ltgt}'`,
                });
              }
              if (getStr(po, "rule") !== lrule) {
                s02Failed = true;
                findings.push({
                  code: "plan_projection_mismatch",
                  stage: "S02",
                  field: `delivery.plan.obligations.${oi}.rule`,
                  severity: "error",
                  message: `rule '${getStr(po, "rule")}' не збігається з оригіналом '${lrule}'`,
                });
              }
              if (getStr(po, "revision") !== lrrev) {
                s02Failed = true;
                findings.push({
                  code: "plan_projection_mismatch",
                  stage: "S02",
                  field: `delivery.plan.obligations.${oi}.revision`,
                  severity: "error",
                  message: `rule revision '${getStr(po, "revision")}' не збігається з оригіналом '${lrrev}'`,
                });
              }
              const pparams = getObj(po, "parameters");
              const prps = pparams ? getBig(pparams, "rps") : null;
              const plimit = pparams ? getBig(pparams, "limit_ms") : null;
              if (prps !== lrps) {
                s02Failed = true;
                findings.push({
                  code: "plan_projection_mismatch",
                  stage: "S02",
                  field: `delivery.plan.obligations.${oi}.parameters.rps`,
                  severity: "error",
                  message: `parameters.rps=${prps} не збігається з оригіналом ${lrps}`,
                });
              }
              if (plimit !== llimit) {
                s02Failed = true;
                findings.push({
                  code: "plan_projection_mismatch",
                  stage: "S02",
                  field: `delivery.plan.obligations.${oi}.parameters.limit_ms`,
                  severity: "error",
                  message: `parameters.limit_ms=${plimit} не збігається з оригіналом ${llimit}`,
                });
              }
            }
          }
          const projRepeat = getArr(plan, "repeat")!;
          if (projRepeat.length > 0) {
            s02Failed = true;
            findings.push({
              code: "plan_projection_mismatch",
              stage: "S02",
              field: "delivery.plan.repeat",
              severity: "error",
              message: "Для історичного плану B11.2/B11.14 список repeat має бути порожнім",
            });
          }
        } else {
          // For fixture/native: every key in plan except original & sha256 must match plan.json
          for (const [k, v] of plan.entries()) {
            if (k === "original" || k === "sha256") continue;
            const ov = origJson.get(k);
            if (ov === undefined || !extJsonDeepEqual(v, ov)) {
              s02Failed = true;
              findings.push({
                code: "plan_projection_mismatch",
                stage: "S02",
                field: `delivery.plan.${k}`,
                severity: "error",
                message: `Поле plan.${k} не збігається з оригінальним plan.json`,
              });
            }
          }
          for (const k of origJson.keys()) {
            if (!plan.has(k)) {
              s02Failed = true;
              findings.push({
                code: "plan_projection_mismatch",
                stage: "S02",
                field: `delivery.plan.${k}`,
                severity: "error",
                message: `Оригінальний plan.json містить додаткове поле '${k}'`,
              });
            }
          }
        }
      }
    }

    const profBytes = loadedFiles.get(profFile);
    if (profBytes !== undefined && sha256Hex(profBytes) !== profSha) {
      s02Failed = true;
      findings.push({
        code: "profile_file_sha256_mismatch",
        stage: "S02",
        field: "delivery.plan.profile.file",
        severity: "error",
        message: "SHA-256 файла профілю не збігається з plan.profile.sha256",
      });
    }

    // Obligations, primary, repeat consistency
    const obArr = getArr(plan, "obligations")!;
    const primaryArr = getArr(plan, "primary")!;
    const repeatArr = getArr(plan, "repeat")!;
    const primarySet = new Set<string>();
    for (const p of primaryArr) {
      if (typeof p === "string") primarySet.add(p);
    }

    for (const ob of obArr) {
      if (!isJsonObject(ob)) continue;
      const id = getStr(ob, "id")!;
      if (obligations.has(id)) {
        s02Failed = true;
        findings.push({
          code: "duplicate_obligation_id",
          stage: "S02",
          field: "delivery.plan.obligations",
          severity: "error",
          message: `Дублікат obligation.id: '${id}'`,
        });
        continue;
      }
      const params = getObj(ob, "parameters")!;
      const rps = getBig(params, "rps");
      const limitMs = getBig(params, "limit_ms");
      if (rps === null || limitMs === null) {
        s02Failed = true;
        findings.push({
          code: "missing_obligation_parameter",
          stage: "S02",
          field: `delivery.plan.obligations.${id}.parameters`,
          severity: "error",
          message: "Обов'язкові цілочисельні параметри rps і limit_ms не можуть бути відсутні",
        });
        continue;
      }
      // For legacy plans, ALWAYS prefer authoritative values from the original pilot-plan.json!
      let authRps = rps;
      let authLimitMs = limitMs;
      let authTarget = getStr(ob, "target")!;
      let authRule = getStr(ob, "rule")!;
      let authRuleRev = getStr(ob, "revision")!;
      if (legacyPlanJson !== null) {
        const legObs = getArr(legacyPlanJson, "obligations") ?? [];
        const matchLeg = legObs.find(
          (lo) => isJsonObject(lo) && getStr(lo, "obligation_id") === id,
        );
        if (isJsonObject(matchLeg)) {
          authRps = getBig(matchLeg, "rps") ?? authRps;
          authLimitMs = getBig(matchLeg, "limit_ms") ?? authLimitMs;
          authTarget = getStr(matchLeg, "target") ?? authTarget;
          authRule = getStr(matchLeg, "rule") ?? authRule;
          authRuleRev = getStr(matchLeg, "rule_revision") ?? authRuleRev;
        }
      }
      obligations.set(id, {
        id,
        target: authTarget,
        rule: authRule,
        revision: authRuleRev,
        rps: authRps,
        limit_ms: authLimitMs,
      });
    }

    const obIds = new Set(obligations.keys());
    if (
      obIds.size !== primarySet.size ||
      ![...obIds].every((id) => primarySet.has(id))
    ) {
      s02Failed = true;
      findings.push({
        code: "primary_set_mismatch",
        stage: "S02",
        field: "delivery.plan.primary",
        severity: "error",
        message: "Множина primary має точно дорівнювати множині obligations[].id",
      });
    }
    for (const rep of repeatArr) {
      if (typeof rep === "string" && !primarySet.has(rep)) {
        s02Failed = true;
        findings.push({
          code: "repeat_not_subset_of_primary",
          stage: "S02",
          field: "delivery.plan.repeat",
          severity: "error",
          message: `Повторюване зобов'язання '${rep}' відсутнє у primary`,
        });
      }
    }

    // Supported profile check
    const isSupportedProfile =
      (expectedProfileId === "fixture.p95" && expectedProfileVersion === "1") ||
      (expectedProfileId === "goshort-redirect" &&
        (expectedProfileVersion === "legacy-B11.2" ||
          expectedProfileVersion === "legacy-B11.14"));
    if (!isSupportedProfile) {
      s02Failed = true;
      findings.push({
        code: "unsupported_profile",
        stage: "S02",
        field: "delivery.plan.profile",
        severity: "error",
        message: `Непідтримуваний профіль: ${expectedProfileId}@${expectedProfileVersion}`,
      });
    }

    checks.set("S02", {
      status: s02Failed ? "failed" : "passed",
      reason: s02Failed ? "plan_or_profile_mismatch" : null,
    });
  }

  // =========================================================================
  // S03: Source Selector, Run/Attempt Identity, CI Pages, Time Window [start, end)
  // =========================================================================
  let s03Unverified = false;
  const attRunId = getStr(attempt, "run_id");
  const attAttemptId = getStr(attempt, "attempt_id");
  if (control.run_id !== null && attRunId !== control.run_id) {
    s03Failed = true;
    findings.push({
      code: "run_id_mismatch",
      stage: "S03",
      field: "delivery.attempt.run_id",
      severity: "error",
      message: `attempt.run_id='${attRunId}' не збігається з control.run_id='${control.run_id}'`,
    });
  }
  if (control.attempt_id !== null && attAttemptId !== control.attempt_id) {
    s03Failed = true;
    findings.push({
      code: "attempt_id_mismatch",
      stage: "S03",
      field: "delivery.attempt.attempt_id",
      severity: "error",
      message: `attempt.attempt_id='${attAttemptId}' не збігається з control.attempt_id='${control.attempt_id}'`,
    });
  }

  const attSrcKind = getStr(attSource, "kind")!;
  if (attSrcKind !== control.source.kind) {
    s03Failed = true;
    findings.push({
      code: "source_kind_mismatch",
      stage: "S03",
      field: "delivery.attempt.source.kind",
      severity: "error",
      message: "Тип джерела delivery.attempt.source не збігається з control.source",
    });
  } else if (control.source.kind === "ci") {
    for (const field of ["provider", "repository_id", "workflow", "event", "ref", "mode"] as const) {
      if (getStr(attSource, field) !== control.source[field]) {
        s03Failed = true;
        findings.push({
          code: "source_selector_mismatch",
          stage: "S03",
          field: `delivery.attempt.source.${field}`,
          severity: "error",
          message: `Селектор source.${field} не збігається з control.source.${field}`,
        });
      }
      if (plan !== null) {
        const planSel = getObj(plan, "selector")!;
        if (getStr(planSel, "kind") !== "ci" || getStr(planSel, field) !== control.source[field]) {
          s03Failed = true;
          findings.push({
            code: "source_selector_mismatch",
            stage: "S03",
            field: `delivery.plan.selector.${field}`,
            severity: "error",
            message: `Селектор plan.selector.${field} не збігається з control.source.${field}`,
          });
        }
      }
    }

    // Check CI pages completeness & selection
    const pagePaths = (getArr(attSource, "pages") ?? []).filter((x): x is string => typeof x === "string");
    const pageValues: ExtJsonValue[] = [];
    for (const p of pagePaths) {
      const pv = readJsonFile(p, true);
      if (pv !== null) {
        pageValues.push(pv);
      }
    }
    if (attRunId !== null) {
      const sel = selectRunFromPages(pageValues, attRunId);
      if (sel.status !== "selected") {
        s03Failed = true;
        findings.push({
          code: sel.status,
          stage: "S03",
          field: "delivery.attempt.source.pages",
          severity: "error",
          message: sel.reason,
        });
      }
    }

    // Check run.json metadata matches attempt
    const metaPath = getStr(attSource, "metadata");
    if (metaPath !== null) {
      const metaVal = readJsonFile(metaPath, true);
      if (isJsonObject(metaVal)) {
        if (!extJsonDeepEqual(metaVal, attempt)) {
          s03Failed = true;
          findings.push({
            code: "run_metadata_mismatch",
            stage: "S03",
            field: "delivery.attempt.source.metadata",
            severity: "error",
            message: "run.json не збігається з delivery.attempt",
          });
        }
      }
    }
  } else {
    if (getStr(attSource, "collector") !== control.source.collector) {
      s03Failed = true;
      findings.push({
        code: "source_collector_mismatch",
        stage: "S03",
        field: "delivery.attempt.source.collector",
        severity: "error",
        message: "source.collector не збігається з control.source.collector",
      });
    }
  }

  // Time window check: exact UTC [start, end) and ended >= started
  const startedStr = getStr(attempt, "started");
  const endedStr = getStr(attempt, "ended");
  if (startedStr !== null && endedStr !== null) {
    const startedTs = parseExactUtcDateTime(startedStr);
    const endedTs = parseExactUtcDateTime(endedStr);
    if (startedTs !== null && endedTs !== null) {
      if (compareExactUtc(endedTs, startedTs) < 0) {
        s03Failed = true;
        findings.push({
          code: "ended_before_started",
          stage: "S03",
          field: "delivery.attempt.ended",
          severity: "error",
          message: "attempt.ended передує attempt.started",
        });
      }
      if (plan !== null) {
        const winStart = parseExactUtcDateTime(getStr(plan, "start")!);
        const winEnd = parseExactUtcDateTime(getStr(plan, "end")!);
        if (winStart !== null && winEnd !== null) {
          if (compareExactUtc(winEnd, winStart) <= 0) {
            s03Failed = true;
            findings.push({
              code: "invalid_plan_window",
              stage: "S03",
              field: "delivery.plan.end",
              severity: "error",
              message: "Кінець планового вікна має бути пізнішим за початок",
            });
          } else if (
            compareExactUtc(startedTs, winStart) < 0 ||
            compareExactUtc(startedTs, winEnd) >= 0
          ) {
            s03Failed = true;
            findings.push({
              code: "outside_window",
              stage: "S03",
              field: "delivery.attempt.started",
              severity: "error",
              message: "attempt.started знаходиться поза напіввідкритим вікном [plan.start, plan.end)",
            });
          }
        }
      }
    }
  } else if (control.origin === "legacy") {
    s03Unverified = true;
    limitations.push("attempt_time_bounds_not_collected");
  }

  checks.set("S03", {
    status: s03Failed ? "failed" : s03Unverified ? "unverified" : "passed",
    reason: s03Failed
      ? "selection_or_window_failed"
      : s03Unverified
        ? "attempt_time_bounds_not_collected"
        : null,
  });

  // =========================================================================
  // S04: Time Binding Receipt Verification
  // =========================================================================
  const bindingStatus = getStr(binding, "status")!;
  if (bindingStatus === "unverified") {
    if (control.origin === "legacy" || control.origin === "fixture") {
      limitations.push(`time_binding_unverified:${getStr(binding, "reason") ?? "unknown"}`);
      checks.set("S04", {
        status: "unverified",
        reason: getStr(binding, "reason") ?? "no_independent_receipt",
      });
    } else {
      // Native unverified is a documented limitation (real external TSA out of scope)
      limitations.push(`time_binding_unverified:${getStr(binding, "reason") ?? "unknown"}`);
      checks.set("S04", {
        status: "unverified",
        reason: getStr(binding, "reason") ?? "no_independent_receipt",
      });
    }
  } else {
    // status === "verified": NEVER trust self-declared verified!
    const receiptPath = getStr(binding, "receipt")!;
    const regStr = getStr(binding, "registered")!;
    const dispStr = getStr(binding, "dispatch")!;
    const digest = getStr(binding, "digest")!;
    const regTs = parseExactUtcDateTime(regStr);
    const dispTs = parseExactUtcDateTime(dispStr);

    if (regTs === null || dispTs === null || compareExactUtc(regTs, dispTs) >= 0) {
      s04Failed = true;
      findings.push({
        code: "binding_mismatch",
        stage: "S04",
        field: "delivery.binding.registered",
        severity: "error",
        message: "Час реєстрації квитанції має бути строго раніше за dispatch (registered < dispatch)",
      });
    }
    if (plan !== null && digest !== getStr(plan, "sha256")) {
      s04Failed = true;
      findings.push({
        code: "binding_mismatch",
        stage: "S04",
        field: "delivery.binding.digest",
        severity: "error",
        message: "delivery.binding.digest не збігається з хешем плану",
      });
    }
    const trustedSources = control.evidence.trusted_receipt_sources ?? [];
    // B12.3 R3: A receipt name match alone is NOT independent time-binding proof!
    // Without an external TSA verifier or cryptographic control receipt binding,
    // any self-declared `binding.status === "verified"` must fail with `unsupported_binding`.
    if (trustedSources.length === 0) {
      s04Failed = true;
      findings.push({
        code: "unsupported_binding",
        stage: "S04",
        field: "delivery.binding",
        severity: "error",
        message: "Немає довіреного джерела квитанцій часу для перевірки заявленого verified",
      });
    } else {
      const receiptVal = readJsonFile(receiptPath, false);
      if (!isJsonObject(receiptVal)) {
        s04Failed = true;
        findings.push({
          code: "binding_mismatch",
          stage: "S04",
          field: "delivery.binding.receipt",
          severity: "error",
          message: "Файл квитанції недоступний або не є JSON-об'єктом",
        });
      } else {
        const rcptDigest = getStr(receiptVal, "digest");
        const rcptReg = getStr(receiptVal, "registered");
        const rcptDisp = getStr(receiptVal, "dispatch");
        if (rcptDigest !== digest || rcptReg !== regStr || rcptDisp !== dispStr) {
          s04Failed = true;
          findings.push({
            code: "binding_mismatch",
            stage: "S04",
            field: "delivery.binding.receipt",
            severity: "error",
            message: "Вміст квитанції часу не збігається з delivery.binding",
          });
        }
      }
      // Reject unverified receipt source names as insufficient independent proof
      s04Failed = true;
      findings.push({
        code: "unsupported_binding",
        stage: "S04",
        field: "delivery.binding.receipt",
        severity: "error",
        message: "Назва джерела квитанції у контролі не є незалежним криптографічним підтвердженням часу dispatch",
      });
    }

    checks.set("S04", {
      status: s04Failed ? "failed" : s04Verified ? "passed" : "unverified",
      reason: s04Failed ? "binding_verification_failed" : s04Verified ? null : "unverified",
    });
  }

  // =========================================================================
  // S05: Observed Facts vs Independent Sources & Plan Roles
  // =========================================================================
  let observedProductFound = false;
  let observedExecPkgSha: string | null = null;
  let observedPackageSha: string | null = null;
  let observedBinarySha: string | null = null;
  let observedAdapterSha: string | null = null;
  let observedMeasureSha: string | null = null;

  for (let i = 0; i < observedArr.length; i += 1) {
    const fact = observedArr[i];
    if (!isJsonObject(fact)) continue;
    const role = getStr(fact, "role")!;
    const value = fact.get("value")!;
    const file = getStr(fact, "file")!;
    const locator = getStr(fact, "locator")!;
    const level = getStr(fact, "level")!;
    const invRole = inventoryMap.get(file)?.role ?? null;

    // B12.5-02: Disallow unsubstantiated `level: "verified"` claims without external proof
    if (level === "verified" && (control.origin === "legacy" || control.origin === "fixture")) {
      s05Failed = true;
      findings.push({
        code: "unverified_level_claim",
        stage: "S05",
        field: `delivery.observed.${i}.level`,
        severity: "error",
        message: `Безпідставний рівень 'verified' для observed[${role}] без незалежного зовнішнього підтвердження`,
      });
    }

    // B12.5-02 & B12.6-03: Canonical role-to-artifact provenance rules (NEVER trust renamed inventory.role!)
    if (control.origin === "legacy") {
      if (plan !== null && file === getStr(plan, "original")) {
        s05Failed = true;
        findings.push({
          code: "invalid_fact_source",
          stage: "S05",
          field: `delivery.observed.${i}.file`,
          severity: "error",
          message: `Фактична роль '${role}' не може посилатися на план ('${file}') як джерело факту`,
        });
      }
      if (expectedProfileVersion === "legacy-B11.14") {
        const canonicalSources: Readonly<Record<string, { file: string; locator: string }>> = {
          product: { file: "input/build/goshort-go-version-m.txt", locator: "vcs.revision" },
          package_sha256: { file: "input/build/sqf-0.1.0.tgz", locator: "bytes" },
          adapter_sha256: { file: "input/tools/adapter_v3.py", locator: "bytes" },
          measure_sha256: { file: "input/tools/measure.py", locator: "bytes" },
          binary_sha256: { file: "input/build/manifest.json", locator: "/artifacts/goshort_binary/sha256" },
          exec_pkg_sha256: { file: "pass-1/verification.json", locator: "/hashes_and_linkages/exec_pkg_sha256" },
        };
        const rule = canonicalSources[role];
        if (rule !== undefined) {
          const fileOk = file === rule.file;
          const locOk =
            rule.locator === "vcs.revision"
              ? locator.includes("vcs.revision")
              : locator === rule.locator;
          if (!fileOk || !locOk) {
            s05Failed = true;
            findings.push({
              code: "invalid_fact_source",
              stage: "S05",
              field: `delivery.observed.${i}.${!fileOk ? "file" : "locator"}`,
              severity: "error",
              message: `Для B11.14 роль '${role}' має походити з '${rule.file}' (${rule.locator}), отримано '${file}' (${locator})`,
            });
          }
        }
      } else if (expectedProfileVersion === "legacy-B11.2") {
        const canonicalSources: Readonly<Record<string, { file: string; locator: string }>> = {
          product: { file: "build/goshort-go-version-m.txt", locator: "vcs.revision" },
          package_sha256: { file: "build/sqf-0.1.0.tgz", locator: "bytes" },
          adapter_sha256: { file: "tools/adapter.py", locator: "bytes" },
          measure_sha256: { file: "tools/measure.py", locator: "bytes" },
          binary_sha256: { file: "build/manifest.json", locator: "/artifacts/goshort_binary/sha256" },
        };
        const rule = canonicalSources[role];
        if (rule !== undefined) {
          const fileOk = file === rule.file;
          const locOk =
            rule.locator === "vcs.revision"
              ? locator.includes("vcs.revision")
              : locator === rule.locator;
          if (!fileOk || !locOk) {
            s05Failed = true;
            findings.push({
              code: "invalid_fact_source",
              stage: "S05",
              field: `delivery.observed.${i}.${!fileOk ? "file" : "locator"}`,
              severity: "error",
              message: `Для B11.2 роль '${role}' має походити з '${rule.file}' (${rule.locator}), отримано '${file}' (${locator})`,
            });
          }
        }
      } else if (role === "product" && invRole !== "build") {
        s05Failed = true;
        findings.push({
          code: "invalid_fact_source",
          stage: "S05",
          field: `delivery.observed.${i}.file`,
          severity: "error",
          message: `Для legacy product має походити з артефакту збірки (role='build'), отримано '${invRole}'`,
        });
      }
    }

    const bytes = loadedFiles.get(file);
    if (bytes === undefined) {
      s05Failed = true;
      continue;
    }

    // Verify fact value against file via explicit safe reader (NEVER eval locator!)
    if (locator === "bytes" && typeof value === "string") {
      const actualSha = sha256Hex(bytes);
      if (actualSha !== value) {
        s05Failed = true;
        findings.push({
          code: "observed_value_mismatch",
          stage: "S05",
          field: `delivery.observed.${i}.value`,
          severity: "error",
          message: `SHA-256 файла '${file}' не збігається з observed[${role}]`,
        });
      }
    } else if (locator.startsWith("/")) {
      const doc = readJsonFile(file, true);
      if (doc === null) {
        s05Failed = true;
        findings.push({
          code: "observed_source_unreadable",
          stage: "S05",
          field: `delivery.observed.${i}.file`,
          severity: "error",
          message: `Не вдалося розібрати JSON-джерело '${file}' для observed[${role}]`,
        });
      } else {
        const extracted = resolveJsonPointer(doc, locator);
        if (extracted === undefined) {
          s05Failed = true;
          findings.push({
            code: "observed_locator_missing",
            stage: "S05",
            field: `delivery.observed.${i}.locator`,
            severity: "error",
            message: `Не знайдено поле '${locator}' у '${file}'`,
          });
        } else if (role === "sqf" && isJsonObject(value) && typeof extracted === "string") {
          const revObj = getObj(value, "revision");
          if (!revObj || getStr(revObj, "oid") !== extracted) {
            s05Failed = true;
            findings.push({
              code: "observed_revision_mismatch",
              stage: "S05",
              field: `delivery.observed.${i}.value.revision.oid`,
              severity: "error",
              message: `Ревізія sqf не збігається зі значенням '${locator}' у '${file}'`,
            });
          }
        } else if (!extJsonDeepEqual(extracted, value)) {
          s05Failed = true;
          findings.push({
            code: "observed_value_mismatch",
            stage: "S05",
            field: `delivery.observed.${i}.value`,
            severity: "error",
            message: `Значення observed[${role}] не збігається з '${locator}' у '${file}'`,
          });
        }
      }
    } else if (locator.includes("vcs.revision")) {
      const text = new TextDecoder("utf-8", { fatal: true }).decode(bytes);
      const goInfo = parseGoVersionM(text);
      if (goInfo.revision === null) {
        s05Failed = true;
        findings.push({
          code: "missing_vcs_revision",
          stage: "S05",
          field: `delivery.observed.${i}.file`,
          severity: "error",
          message: `Не знайдено build vcs.revision у '${file}'`,
        });
      } else if (isJsonObject(value)) {
        const revObj = getObj(value, "revision");
        if (!revObj || getStr(revObj, "oid") !== goInfo.revision) {
          s05Failed = true;
          findings.push({
            code: "observed_revision_mismatch",
            stage: "S05",
            field: `delivery.observed.${i}.value.revision.oid`,
            severity: "error",
            message: `Ревізія product не збігається з vcs.revision у '${file}'`,
          });
        }
      }
      if (goInfo.modified !== null && goInfo.modified !== "false") {
        s05Failed = true;
        findings.push({
          code: "dirty_vcs_build",
          stage: "S05",
          field: `delivery.observed.${i}.file`,
          severity: "error",
          message: `Збірка product має vcs.modified=${goInfo.modified}`,
        });
      }
    } else if (locator === "column 1" && typeof value === "string") {
      const text = new TextDecoder("utf-8", { fatal: true }).decode(bytes);
      const col1 = parseSha256FileFirstColumn(text);
      if (col1 !== value) {
        s05Failed = true;
        findings.push({
          code: "observed_value_mismatch",
          stage: "S05",
          field: `delivery.observed.${i}.value`,
          severity: "error",
          message: `Хеш у '${file}' (column 1) не збігається з observed[${role}]`,
        });
      }
    } else {
      // B12.5-02: Unknown/unsupported locator must NEVER pass silently!
      s05Failed = true;
      findings.push({
        code: "unsupported_locator",
        stage: "S05",
        field: `delivery.observed.${i}.locator`,
        severity: "error",
        message: `Невідомий або непідтримуваний locator '${locator}' для '${file}'`,
      });
    }

    // Role checks against plan
    if (role === "product" && isJsonObject(value)) {
      observedProductFound = true;
      if (expectedProductRepo !== null && !extJsonDeepEqual(value, expectedProductRepo)) {
        s05Failed = true;
        findings.push({
          code: "product_revision_mismatch",
          stage: "S05",
          field: `delivery.observed.${i}.value`,
          severity: "error",
          message: "Фактичний product (репозиторій/ревізія) не збігається з планом",
        });
      }
    } else if (role === "sqf" && isJsonObject(value)) {
      if (expectedSqfRepo !== null && !extJsonDeepEqual(value, expectedSqfRepo)) {
        s05Failed = true;
        findings.push({
          code: "sqf_revision_mismatch",
          stage: "S05",
          field: `delivery.observed.${i}.value`,
          severity: "error",
          message: "Фактичний sqf (репозиторій/ревізія) не збігається з планом",
        });
      }
    } else if (role === "package_sha256" && typeof value === "string") {
      observedPackageSha = value;
    } else if (role === "exec_pkg_sha256" && typeof value === "string") {
      observedExecPkgSha = value;
    } else if (role === "binary_sha256" && typeof value === "string") {
      observedBinarySha = value;
    } else if (role === "adapter_sha256" && typeof value === "string") {
      observedAdapterSha = value;
    } else if (role === "measure_sha256" && typeof value === "string") {
      observedMeasureSha = value;
    }
  }

  if (!observedProductFound && plan !== null) {
    s05Failed = true;
    findings.push({
      code: "missing_observed_product",
      stage: "S05",
      field: "delivery.observed",
      severity: "error",
      message: "Відсутній фактичний запис ролі product",
    });
  }

  // R4: Enforce required observed roles by profile & phase, and verify against original artifacts
  if (control.origin === "legacy" && plan !== null) {
    const requiredLegacyRoles: { name: string; actual: string | null }[] = [
      { name: "package_sha256", actual: observedPackageSha },
      { name: "adapter_sha256", actual: observedAdapterSha },
      { name: "measure_sha256", actual: observedMeasureSha },
      { name: "binary_sha256", actual: observedBinarySha },
    ];
    if (expectedProfileVersion === "legacy-B11.14") {
      requiredLegacyRoles.push({ name: "exec_pkg_sha256", actual: observedExecPkgSha });
    }
    for (const rr of requiredLegacyRoles) {
      if (rr.actual === null) {
        s05Failed = true;
        findings.push({
          code: "missing_required_observed_role",
          stage: "S05",
          field: `delivery.observed.${rr.name}`,
          severity: "error",
          message: `Відсутній обов'язковий факт observed для ролі '${rr.name}'`,
        });
      }
    }
    // Cross-check tool digests directly against legacy pilot-plan.json artifacts_sha256
    if (legacyPlanJson !== null) {
      const legArtifacts = getObj(legacyPlanJson, "artifacts_sha256");
      if (legArtifacts !== null) {
        const expPkg = getStr(legArtifacts, "sqf_package_tgz");
        const expBin = getStr(legArtifacts, "goshort_binary");
        const expMeas = getStr(legArtifacts, "measure_py");
        const expAdp =
          expectedProfileVersion === "legacy-B11.14"
            ? getStr(legArtifacts, "adapter_v3_py")
            : getStr(legArtifacts, "adapter_py");
        if (expPkg !== null && observedPackageSha !== null && observedPackageSha !== expPkg) {
          s05Failed = true;
          findings.push({
            code: "package_sha256_mismatch",
            stage: "S05",
            field: "delivery.observed.package_sha256",
            severity: "error",
            message: "package_sha256 не збігається з оригінальним планом",
          });
        }
        if (expBin !== null && observedBinarySha !== null && observedBinarySha !== expBin) {
          s05Failed = true;
          findings.push({
            code: "binary_sha256_mismatch",
            stage: "S05",
            field: "delivery.observed.binary_sha256",
            severity: "error",
            message: "binary_sha256 не збігається з оригінальним планом",
          });
        }
        if (expMeas !== null && observedMeasureSha !== null && observedMeasureSha !== expMeas) {
          s05Failed = true;
          findings.push({
            code: "measure_sha256_mismatch",
            stage: "S05",
            field: "delivery.observed.measure_sha256",
            severity: "error",
            message: "measure_sha256 не збігається з оригінальним планом",
          });
        }
        if (expAdp !== null && observedAdapterSha !== null && observedAdapterSha !== expAdp) {
          s05Failed = true;
          findings.push({
            code: "adapter_sha256_mismatch",
            stage: "S05",
            field: "delivery.observed.adapter_sha256",
            severity: "error",
            message: "adapter_sha256 не збігається з оригінальним планом",
          });
        }
      }
    }
    // For B11.14 REQUIRE pass-1/verification.json in inventory and cross-check exec_pkg_sha256
    if (expectedProfileVersion === "legacy-B11.14") {
      if (!inventoryMap.has("pass-1/verification.json")) {
        s05Failed = true;
        findings.push({
          code: "missing_execution_verification",
          stage: "S05",
          field: "delivery.inventory.pass-1/verification.json",
          severity: "error",
          message: "Для B11.14 файл підтвердження виконання pass-1/verification.json обов'язковий в inventory",
        });
      } else {
        const verJson = readJsonFile("pass-1/verification.json", true);
        if (isJsonObject(verJson)) {
          const execInVer = resolveJsonPointer(verJson, "/hashes_and_linkages/exec_pkg_sha256");
          if (typeof execInVer === "string" && observedExecPkgSha !== null && observedExecPkgSha !== execInVer) {
            s05Failed = true;
            findings.push({
              code: "exec_package_mismatch",
              stage: "S05",
              field: "delivery.observed.exec_pkg_sha256",
              severity: "error",
              message: "exec_pkg_sha256 не збігається з pass-1/verification.json",
            });
          }
        }
      }
    }
  }

  // Check control-supplied expected tool digests (including exec_pkg_sha256!)
  const ev = control.evidence;
  const toolChecks: { name: string; expected: string | null | undefined; actual: string | null }[] = [
    { name: "package_sha256", expected: ev.expected_package_sha256, actual: observedPackageSha },
    { name: "exec_pkg_sha256", expected: ev.expected_exec_pkg_sha256, actual: observedExecPkgSha },
    { name: "binary_sha256", expected: ev.expected_binary_sha256, actual: observedBinarySha },
    { name: "adapter_sha256", expected: ev.expected_adapter_sha256, actual: observedAdapterSha },
    { name: "measure_sha256", expected: ev.expected_measure_sha256, actual: observedMeasureSha },
  ];
  for (const tc of toolChecks) {
    if (tc.expected !== undefined && tc.expected !== null) {
      if (tc.actual !== tc.expected) {
        s05Failed = true;
        findings.push({
          code: tc.name === "exec_pkg_sha256" ? "exec_package_mismatch" : `${tc.name}_mismatch`,
          stage: "S05",
          field: `delivery.observed.${tc.name}`,
          severity: "error",
          message: `Фактичний ${tc.name} не збігається з очікуваним у control.evidence`,
        });
      }
    }
  }

  // If both package_sha256 and exec_pkg_sha256 are present, verify executed == bundled
  if (
    observedPackageSha !== null &&
    observedExecPkgSha !== null &&
    observedPackageSha !== observedExecPkgSha
  ) {
    s05Failed = true;
    findings.push({
      code: "exec_package_mismatch",
      stage: "S05",
      field: "delivery.observed.exec_pkg_sha256",
      severity: "error",
      message: "Хеш реально запущеного пакета SQF не збігається з вкладеним пакетом",
    });
  }

  // Legacy gap note for native: native cannot hide required missing facts in gaps
  if (control.origin === "native") {
    const gapsArr = getArr(delivery, "gaps") ?? [];
    if (gapsArr.length > 0) {
      s05Failed = true;
      findings.push({
        code: "native_incomplete_evidence",
        stage: "S05",
        field: "delivery.gaps",
        severity: "error",
        message: "Поставка native не може приховувати відсутні обов'язкові докази у gaps",
      });
    }
  }

  checks.set("S05", {
    status: s05Failed ? "failed" : "passed",
    reason: s05Failed ? "observed_evidence_mismatch" : null,
  });

  // =========================================================================
  // S06: Independent Profile Recalculation (never trust precomputed flags!)
  // =========================================================================
  interface ComputedObligation {
    usability: "usable" | "unusable" | "not_reached" | "unknown";
    p95_ns: bigint | null;
    p95_ms: bigint | null;
    rps: bigint | null;
    outcome: "Pass" | "Fail" | "Inconclusive" | null;
    reason: "within_limit" | "above_limit" | "missing_observation" | null;
    usability_reasons: readonly string[];
  }
  const computedById = new Map<string, ComputedObligation>();
  let b1114MainErrors: readonly { field: string; code: string; message: string }[] = [];
  let s06Status: CheckStatus = "passed";
  let s06Reason: string | null = null;

  // B12.5-01: Derive true attempt phase independently from primary archive evidence
  const declaredPhase = getStr(attempt, "phase")!;
  const declaredReason = getStr(attempt, "reason");
  const hasFinishedSeriesEvidence =
    (expectedProfileVersion === "legacy-B11.14" &&
      (allLegacyArchivePaths.has("input/raw/main-series.json") ||
        allLegacyArchivePaths.has("pass-1/verification.json"))) ||
    (expectedProfileVersion === "legacy-B11.2" &&
      allLegacyArchivePaths.has("raw/main-series.json"));

  if (plan !== null && hasFinishedSeriesEvidence && declaredPhase !== "finished") {
    s06Failed = true;
    findings.push({
      code: "attempt_phase_mismatch",
      stage: "S06",
      field: "delivery.attempt.phase",
      severity: "error",
      message: `Первинні дані архіву містять завершену серію, але delivery.attempt.phase='${declaredPhase}'`,
    });
  }
  if (declaredPhase === "finished" && declaredReason !== null) {
    s06Failed = true;
    findings.push({
      code: "attempt_reason_mismatch",
      stage: "S06",
      field: "delivery.attempt.reason",
      severity: "error",
      message: `Завершена фаза 'finished' не може мати причину зупинки '${declaredReason}'`,
    });
  }

  if (plan === null) {
    if (reportStatus !== "not_run") {
      s06Failed = true;
      findings.push({
        code: "invalid_status_for_stop",
        stage: "S06",
        field: "report.status",
        severity: "error",
        message: "Для історичної зупинки без плану report.status має бути 'not_run'",
      });
    }
    s06Status = s06Failed ? "failed" : "not_applicable";
    s06Reason = getStr(attempt, "reason") ?? "startup_failed";
  } else if (control.operation === "reconciliation_only") {
    if (reportStatus !== "processed") {
      s06Failed = true;
      findings.push({
        code: "invalid_status_for_operation",
        stage: "S06",
        field: "report.status",
        severity: "error",
        message: "Для operation='reconciliation_only' report.status має бути 'processed'",
      });
    }
    s06Status = s06Failed ? "failed" : "not_applicable";
    s06Reason = "reconciliation_only_no_assessment_synthesis";
  } else if (getStr(attempt, "phase") !== "finished") {
    // R2: Non-finished phase (e.g. startup/startup_failed) cannot produce a processed assessment!
    if (reportStatus === "processed") {
      s06Failed = true;
      findings.push({
        code: "phase_status_mismatch",
        stage: "S06",
        field: "delivery.attempt.phase",
        severity: "error",
        message: `Незавершена фаза '${getStr(attempt, "phase")}' не може мати звіт status='processed' з оцінкою`,
      });
    }
    s06Status = s06Failed ? "failed" : "not_applicable";
    s06Reason = getStr(attempt, "reason") ?? getStr(attempt, "phase");
  } else if (reportStatus !== "processed") {
    // R2: Finished phase with operation=assessment CANNOT be skipped via not_run/rejected!
    s06Failed = true;
    findings.push({
      code: "report_status_mismatch",
      stage: "S06",
      field: "report.status",
      severity: "error",
      message: `Завершена фаза в режимі assessment вимагає report.status='processed', отримано '${reportStatus}'`,
    });
  } else if (expectedProfileId === "fixture.p95" && expectedProfileVersion === "1") {
    const rawVal = readJsonFile("raw.json", false);
    const hasOther = loadedFiles.has("other.json");
    if (hasOther) {
      // R6: Actually parse and compare BOTH datasets — identical data is NOT a conflict!
      const otherVal = readJsonFile("other.json", false);
      if (rawVal === null || otherVal === null) {
        s06Failed = true;
        findings.push({
          code: "invalid_conflict_evidence",
          stage: "S06",
          field: "evidence.other.json",
          severity: "error",
          message: "Обидва набори даних для конфлікту мають бути валідним JSON",
        });
      } else {
        for (const ob of obligations.values()) {
          const evA = evaluateFixtureP95(rawVal, ob.limit_ms, ob.rps);
          const evB = evaluateFixtureP95(otherVal, ob.limit_ms, ob.rps);
          if (!evA.ok || !evB.ok) {
            s06Failed = true;
            findings.push({
              code: "invalid_conflict_evidence",
              stage: "S06",
              field: "evidence",
              severity: "error",
              message: "Обидва набори даних у конфлікті мають відповідати формату fixture.p95@1",
            });
          } else if (
            extJsonDeepEqual(rawVal, otherVal) ||
            (evA.p95_ns === evB.p95_ns && evA.p95_ms === evB.p95_ms && evA.outcome === evB.outcome)
          ) {
            s06Failed = true;
            findings.push({
              code: "not_conflicting_evidence",
              stage: "S06",
              field: "evidence.other.json",
              severity: "error",
              message: "Набори raw.json і other.json не суперечать один одному — conflict не підтверджено",
            });
          } else {
            computedById.set(ob.id, {
              usability: "unknown",
              p95_ns: null,
              p95_ms: null,
              rps: null,
              outcome: null,
              reason: null,
              usability_reasons: ["conflicting_evidence"],
            });
          }
        }
      }
    } else if (rawVal === null) {
      s06Failed = true;
      findings.push({
        code: "missing_raw_series",
        stage: "S06",
        field: "evidence.raw.json",
        severity: "error",
        message: "Відсутній файл raw.json для fixture.p95@1",
      });
    } else {
      for (const ob of obligations.values()) {
        const evalRes = evaluateFixtureP95(rawVal, ob.limit_ms, ob.rps);
        if (!evalRes.ok) {
          s06Failed = true;
          for (const e of evalRes.errors) {
            findings.push({
              code: e.code,
              stage: "S06",
              field: e.field,
              severity: "error",
              message: e.message,
            });
          }
        } else {
          computedById.set(ob.id, {
            usability: evalRes.usability,
            p95_ns: evalRes.p95_ns,
            p95_ms: evalRes.p95_ms,
            rps: evalRes.rps,
            outcome: evalRes.outcome,
            reason: evalRes.reason,
            usability_reasons: evalRes.usability_reasons,
          });
        }
      }
    }
  } else if (
    expectedProfileId === "goshort-redirect" &&
    expectedProfileVersion === "legacy-B11.14"
  ) {
    const preflightVal = readJsonFile("input/raw/preflight.json", true);
    const warmupVal = readJsonFile("input/raw/warmup.json", true);
    const mainVal = readJsonFile("input/raw/main-series.json", true);
    const targetUrl = legacyPlanJson ? getStr(legacyPlanJson, "target_url") : null;

    let expectedPath: string | null = null;
    if (preflightVal === null) {
      s06Failed = true;
      findings.push({
        code: "missing_preflight",
        stage: "S06",
        field: "input/raw/preflight.json",
        severity: "error",
        message: "Відсутній preflight.json для B11.14",
      });
    } else {
      const pf = evaluateGoShortPreflight(preflightVal);
      if (!pf.ok) {
        s06Failed = true;
        for (const e of pf.errors) {
          findings.push({
            code: e.code,
            stage: "S06",
            field: e.field,
            severity: "error",
            message: e.message,
          });
        }
      } else {
        expectedPath = pf.codeA !== null ? `/${pf.codeA}` : null;
        if (targetUrl !== null && pf.targetA !== null && pf.targetA !== targetUrl) {
          s06Failed = true;
          findings.push({
            code: "preflight_plan_target_mismatch",
            stage: "S06",
            field: "input/raw/preflight.json",
            severity: "error",
            message: "Ціль POST A у preflight не збігається з target_url плану",
          });
        }
      }
    }

    if (warmupVal === null || targetUrl === null) {
      s06Failed = true;
      findings.push({
        code: "missing_warmup",
        stage: "S06",
        field: "input/raw/warmup.json",
        severity: "error",
        message: "Відсутній warmup.json для B11.14",
      });
    } else {
      const wu = evaluateGoShortSeries(
        warmupVal,
        50,
        5,
        10,
        expectedPath,
        targetUrl,
        B11_14_WARMUP_TIMING,
      );
      if (!wu.ok) {
        s06Failed = true;
        const detail =
          wu.errors.length > 0
            ? wu.errors.map((e) => e.message).join("; ")
            : wu.usability_reasons.join(", ");
        findings.push({
          code: "warmup_invalid",
          stage: "S06",
          field: "input/raw/warmup.json",
          severity: "error",
          message: `Прогрів не пройшов перевірку (${wu.usability_reasons.join(", ")}): ${detail}`,
        });
      }
    }

    if (mainVal === null || targetUrl === null) {
      s06Failed = true;
      findings.push({
        code: "missing_main_series",
        stage: "S06",
        field: "input/raw/main-series.json",
        severity: "error",
        message: "Відсутній main-series.json для B11.14",
      });
    } else {
      const ms = evaluateGoShortSeries(
        mainVal,
        300,
        30,
        10,
        expectedPath,
        targetUrl,
        B11_14_MAIN_TIMING,
      );
      b1114MainErrors = ms.errors;
      for (const ob of obligations.values()) {
        if (ms.usability === "usable" && ms.p95_ns !== null && ms.p95_ms !== null) {
          const within = ms.p95_ms <= ob.limit_ms;
          computedById.set(ob.id, {
            usability: "usable",
            p95_ns: ms.p95_ns,
            p95_ms: ms.p95_ms,
            rps: ob.rps,
            outcome: within ? "Pass" : "Fail",
            reason: within ? "within_limit" : "above_limit",
            usability_reasons: [],
          });
        } else {
          computedById.set(ob.id, {
            usability: "unusable",
            p95_ns: null,
            p95_ms: null,
            rps: null,
            outcome: "Inconclusive",
            reason: "missing_observation",
            usability_reasons: ms.usability_reasons,
          });
        }
      }
    }
  } else if (
    expectedProfileId === "goshort-redirect" &&
    expectedProfileVersion === "legacy-B11.2"
  ) {
    const setupRes = resolveB112ExpectedPath("S06");
    if (setupRes.finding !== null) {
      s06Failed = true;
      findings.push(setupRes.finding);
    }
    const mainVal = readJsonFile("raw/main-series.json", true);
    const targetUrl = legacyPlanJson ? getStr(legacyPlanJson, "target_url") : null;
    const expectedPath = setupRes.path;

    if (mainVal === null || targetUrl === null) {
      s06Failed = true;
      findings.push({
        code: "missing_main_series",
        stage: "S06",
        field: "raw/main-series.json",
        severity: "error",
        message: "Відсутній main-series.json для B11.2",
      });
    } else if (expectedPath !== null) {
      const ms = evaluateGoShortSeries(mainVal, 300, 30, 10, expectedPath, targetUrl);
      for (const ob of obligations.values()) {
        if (ms.usability === "usable" && ms.p95_ns !== null && ms.p95_ms !== null) {
          const within = ms.p95_ms <= ob.limit_ms;
          computedById.set(ob.id, {
            usability: "usable",
            p95_ns: ms.p95_ns,
            p95_ms: ms.p95_ms,
            rps: ob.rps,
            outcome: within ? "Pass" : "Fail",
            reason: within ? "within_limit" : "above_limit",
            usability_reasons: [],
          });
        } else {
          computedById.set(ob.id, {
            usability: "unusable",
            p95_ns: null,
            p95_ms: null,
            rps: null,
            outcome: "Inconclusive",
            reason: "missing_observation",
            usability_reasons: ms.usability_reasons,
          });
        }
      }
    }
  } else {
    s06Failed = true;
    s06Reason = "unsupported_profile";
  }

  // Compare computed results against report.results (when not reconciliation_only / stop)
  if (!s06Failed && plan !== null && control.operation === "assessment") {
    for (let i = 0; i < reportResults.length; i += 1) {
      const row = reportResults[i];
      if (!isJsonObject(row)) continue;
      const id = getStr(row, "id")!;
      const comp = computedById.get(id);
      if (!comp) continue;

      const repUsability = getStr(row, "usability");
      if (repUsability !== comp.usability) {
        s06Failed = true;
        findings.push({
          code: "usability_mismatch",
          stage: "S06",
          field: `report.results.${i}.usability`,
          severity: "error",
          message: `report usability='${repUsability}' не збігається з перерахованим '${comp.usability}'`,
        });
      }

      const repObs = getObj(row, "observation");
      if (comp.usability === "usable") {
        if (repObs === null) {
          s06Failed = true;
          findings.push({
            code: "observation_missing",
            stage: "S06",
            field: `report.results.${i}.observation`,
            severity: "error",
            message: "Для usable результату обов'язковий об'єкт observation",
          });
        } else {
          const repP95Ns = getStr(repObs, "p95_ns");
          const repP95Ms = getBig(repObs, "p95_ms");
          const repRps = getBig(repObs, "rps");
          if (repP95Ns !== comp.p95_ns?.toString()) {
            s06Failed = true;
            findings.push({
              code: "p95_ns_mismatch",
              stage: "S06",
              field: `report.results.${i}.observation.p95_ns`,
              severity: "error",
              message: `p95_ns='${repP95Ns}' не збігається з перерахованим '${comp.p95_ns}'`,
            });
          }
          if (repP95Ms !== comp.p95_ms) {
            s06Failed = true;
            findings.push({
              code: "p95_ms_mismatch",
              stage: "S06",
              field: `report.results.${i}.observation.p95_ms`,
              severity: "error",
              message: `p95_ms=${repP95Ms} не збігається з перерахованим ${comp.p95_ms}`,
            });
          }
          if (repRps !== comp.rps) {
            s06Failed = true;
            findings.push({
              code: "rps_mismatch",
              stage: "S06",
              field: `report.results.${i}.observation.rps`,
              severity: "error",
              message: `rps=${repRps} не збігається з плановим ${comp.rps}`,
            });
          }
        }
      } else if (repObs !== null) {
        s06Failed = true;
        findings.push({
          code: "unexpected_observation",
          stage: "S06",
          field: `report.results.${i}.observation`,
          severity: "error",
          message: "Для unusable/unknown результату observation має бути null",
        });
      }

      const repAssess = getObj(row, "assessment");
      if (comp.outcome !== null) {
        if (repAssess === null) {
          s06Failed = true;
          findings.push({
            code: "assessment_missing",
            stage: "S06",
            field: `report.results.${i}.assessment`,
            severity: "error",
            message: "Очікується оцінка assessment, але у звіті null",
          });
        } else {
          if (getStr(repAssess, "outcome") !== comp.outcome) {
            s06Failed = true;
            findings.push({
              code: "outcome_mismatch",
              stage: "S06",
              field: `report.results.${i}.assessment.outcome`,
              severity: "error",
              message: `outcome='${getStr(repAssess, "outcome")}' не збігається з перерахованим '${comp.outcome}'`,
            });
          }
          if (getStr(repAssess, "reason") !== comp.reason) {
            s06Failed = true;
            findings.push({
              code: "assessment_reason_mismatch",
              stage: "S06",
              field: `report.results.${i}.assessment.reason`,
              severity: "error",
              message: `reason='${getStr(repAssess, "reason")}' не збігається з перерахованим '${comp.reason}'`,
            });
          }
          // R5: Verify assessment.source matches expected origin provenance
          const expectedSource =
            control.origin === "fixture" ? "fixture" : "synthetic-external";
          const actualSource = getStr(repAssess, "source");
          if (actualSource !== expectedSource) {
            s06Failed = true;
            findings.push({
              code: "assessment_source_mismatch",
              stage: "S06",
              field: `report.results.${i}.assessment.source`,
              severity: "error",
              message: `assessment.source='${actualSource}' не відповідає очікуваному '${expectedSource}'`,
            });
          }
        }
      } else if (repAssess !== null) {
        s06Failed = true;
        findings.push({
          code: "unexpected_assessment",
          stage: "S06",
          field: `report.results.${i}.assessment`,
          severity: "error",
          message: "За конфлікту або відсутності оцінювання assessment має бути null",
        });
      }

      // R5: Verify result.reasons strictly matches recomputed usability_reasons
      const repReasons = (getArr(row, "reasons") ?? []).filter(
        (r): r is string => typeof r === "string",
      );
      if (!reasonSetsEqual(repReasons, comp.usability_reasons)) {
        s06Failed = true;
        findings.push({
          code: "result_reasons_mismatch",
          stage: "S06",
          field: `report.results.${i}.reasons`,
          severity: "error",
          message: `report.reasons=[${[...repReasons].sort().join(",")}] не збігається з перерахованим [${[...comp.usability_reasons].sort().join(",")}]`,
        });
      }

      // R5: Verify result.evidence is non-empty and references the profile's primary raw file
      const repEvidence = (getArr(row, "evidence") ?? []).filter(
        (e): e is string => typeof e === "string",
      );
      if (repEvidence.length === 0) {
        s06Failed = true;
        findings.push({
          code: "missing_result_evidence",
          stage: "S06",
          field: `report.results.${i}.evidence`,
          severity: "error",
          message: "Список evidence у результаті не може бути порожнім",
        });
      } else if (getStr(row, "match") === "matched") {
        const requiredPrimaryEvidence =
          expectedProfileVersion === "legacy-B11.14"
            ? "input/raw/main-series.json"
            : expectedProfileVersion === "legacy-B11.2"
              ? "raw/main-series.json"
              : "raw.json";
        if (!repEvidence.includes(requiredPrimaryEvidence)) {
          s06Failed = true;
          findings.push({
            code: "missing_primary_evidence",
            stage: "S06",
            field: `report.results.${i}.evidence`,
            severity: "error",
            message: `Результат не посилається на первинні дані '${requiredPrimaryEvidence}'`,
          });
        }
      }
    }
    if (s06Failed && b1114MainErrors.length > 0) {
      for (const err of b1114MainErrors) {
        findings.push({
          code: err.code,
          stage: "S06",
          field: err.field,
          severity: "error",
          message: err.message,
        });
      }
    }
  }

  checks.set("S06", {
    status: s06Failed ? "failed" : s06Status,
    reason: s06Failed ? (s06Reason ?? "calculation_mismatch") : s06Reason,
  });

  // =========================================================================
  // S07: Reconciliation Counters, Completeness, Conflict & Missing Control
  // =========================================================================
  if (plan === null || reportStatus === "not_run" || reportStatus === "rejected") {
    if (reportResults.length > 0) {
      s07Failed = true;
      findings.push({
        code: "unexpected_results_for_not_run",
        stage: "S07",
        field: "report.results",
        severity: "error",
        message: "Для not_run/rejected масив results має бути порожнім",
      });
    }
    if (
      plan !== null &&
      control.operation === "assessment" &&
      getStr(attempt, "phase") === "finished"
    ) {
      s07Failed = true;
      findings.push({
        code: "report_status_mismatch",
        stage: "S07",
        field: "report.status",
        severity: "error",
        message: `Звіт зі статусом '${reportStatus}' не може скасувати оцінювання завершеної фази`,
      });
    }
    checks.set("S07", {
      status: s07Failed ? "failed" : "not_applicable",
      reason: s07Failed ? "reconciliation_invalid" : getStr(attempt, "reason") ?? reportStatus,
    });
  } else {
    const summary = getObj(report, "summary");
    const completeness = getStr(report, "list_completeness");
    const seenIds = new Set<string>();
    let matchedCount = 0;
    let missingCount = 0;
    let conflictCount = 0;
    let unmatchedCount = 0;
    let duplicateCount = 0;

    for (let i = 0; i < reportResults.length; i += 1) {
      const row = reportResults[i];
      if (!isJsonObject(row)) continue;
      const id = getStr(row, "id")!;
      const match = getStr(row, "match")!;
      const evArr = getArr(row, "evidence") ?? [];

      if (seenIds.has(id)) {
        duplicateCount += 1;
        s07Failed = true;
        findings.push({
          code: "duplicate_result_id",
          stage: "S07",
          field: `report.results.${i}.id`,
          severity: "error",
          message: `Дублікат підсумкового рядка для obligation_id='${id}'`,
        });
      }
      seenIds.add(id);

      if (!obligations.has(id)) {
        unmatchedCount += 1;
        continue;
      }

      if (match === "matched") {
        matchedCount += 1;
        // In reconciliation_only mode, if control says id is NOT in reconciled_ids, it cannot be matched!
        if (
          control.operation === "reconciliation_only" &&
          control.reconciled_ids !== null &&
          !control.reconciled_ids.includes(id)
        ) {
          s07Failed = true;
          findings.push({
            code: "synthesized_missing_result",
            stage: "S07",
            field: `report.results.${i}.match`,
            severity: "error",
            message: `ID '${id}' не подавався до звірки (control.reconciled_ids), але позначений matched`,
          });
        } else if (
          control.operation === "reconciliation_only" &&
          (expectedProfileVersion === "legacy-B11.14" || expectedProfileVersion === "legacy-B11.2")
        ) {
          // B12.6-01: Verify submitted assessment content (outcome, reason, source, p95_ms, rps)
          // directly against the authoritative saved `pass-1/real/assessment.json` without recomputing P95!
          const savedAssess = readJsonFile("pass-1/real/assessment.json", true);
          if (!isJsonObject(savedAssess)) {
            s07Failed = true;
            findings.push({
              code: "missing_submitted_assessment",
              stage: "S07",
              field: `report.results.${i}.evidence`,
              severity: "error",
              message: "Відсутній збережений файл pass-1/real/assessment.json для звірки поданої оцінки",
            });
          } else {
            const repAssess = getObj(row, "assessment");
            const repObs = getObj(row, "observation");
            const savedOutcome = getStr(savedAssess, "outcome");
            const savedReason = getStr(savedAssess, "reason");
            const savedSource = getStr(savedAssess, "source");
            const savedInput = getObj(savedAssess, "input");
            const savedObsObj = savedInput ? getObj(savedInput, "observation") : null;
            const savedP95Ms = savedObsObj ? getBig(savedObsObj, "p95_ms") : null;
            const savedRps = savedInput ? getBig(savedInput, "rps") : null;

            if (repAssess === null) {
              s07Failed = true;
              findings.push({
                code: "submitted_assessment_mismatch",
                stage: "S07",
                field: `report.results.${i}.assessment`,
                severity: "error",
                message: "У звіті відсутня подана оцінка assessment",
              });
            } else {
              if (getStr(repAssess, "outcome") !== savedOutcome) {
                s07Failed = true;
                findings.push({
                  code: "submitted_assessment_mismatch",
                  stage: "S07",
                  field: `report.results.${i}.assessment.outcome`,
                  severity: "error",
                  message: `outcome='${getStr(repAssess, "outcome")}' не збігається зі збереженим '${savedOutcome}'`,
                });
              }
              if (getStr(repAssess, "reason") !== savedReason) {
                s07Failed = true;
                findings.push({
                  code: "submitted_assessment_mismatch",
                  stage: "S07",
                  field: `report.results.${i}.assessment.reason`,
                  severity: "error",
                  message: `reason='${getStr(repAssess, "reason")}' не збігається зі збереженим '${savedReason}'`,
                });
              }
              if (getStr(repAssess, "source") !== savedSource) {
                s07Failed = true;
                findings.push({
                  code: "submitted_assessment_mismatch",
                  stage: "S07",
                  field: `report.results.${i}.assessment.source`,
                  severity: "error",
                  message: `source='${getStr(repAssess, "source")}' не збігається зі збереженим '${savedSource}'`,
                });
              }
            }
            if (savedP95Ms !== null && repObs !== null && getBig(repObs, "p95_ms") !== savedP95Ms) {
              s07Failed = true;
              findings.push({
                code: "submitted_observation_mismatch",
                stage: "S07",
                field: `report.results.${i}.observation.p95_ms`,
                severity: "error",
                message: `p95_ms=${getBig(repObs, "p95_ms")} не збігається зі збереженим ${savedP95Ms}`,
              });
            }
            if (savedRps !== null && repObs !== null && getBig(repObs, "rps") !== savedRps) {
              s07Failed = true;
              findings.push({
                code: "submitted_observation_mismatch",
                stage: "S07",
                field: `report.results.${i}.observation.rps`,
                severity: "error",
                message: `rps=${getBig(repObs, "rps")} не збігається зі збереженим ${savedRps}`,
              });
            }

            // B12.7-A: Verify exact p95_ns against authoritative saved calculation/verification files
            // (without recomputing percentile from raw), plus rounding invariant, evidence, and reasons!
            if (repObs !== null) {
              const repP95NsStr = getStr(repObs, "p95_ns");
              const repP95Ms = getBig(repObs, "p95_ms");
              const repP95Ns = repP95NsStr !== null ? parseDurationNsString(repP95NsStr) : null;
              if (repP95Ns === null) {
                s07Failed = true;
                findings.push({
                  code: "invalid_duration_value",
                  stage: "S07",
                  field: `report.results.${i}.observation.p95_ns`,
                  severity: "error",
                  message: `Некоректне значення p95_ns='${repP95NsStr}'`,
                });
              } else if (repP95Ms !== null && ceilDivMs(repP95Ns) !== repP95Ms) {
                s07Failed = true;
                findings.push({
                  code: "p95_ms_mismatch",
                  stage: "S07",
                  field: `report.results.${i}.observation.p95_ms`,
                  severity: "error",
                  message: `p95_ms=${repP95Ms} не відповідає точному округленню p95_ns=${repP95Ns} (${ceilDivMs(repP95Ns)})`,
                });
              }

              if (repP95Ns !== null && expectedProfileVersion === "legacy-B11.14") {
                const calcJson = readJsonFile("input/raw/calculation.json", true);
                const calcP95Ns = isJsonObject(calcJson) ? getBig(calcJson, "p95_ns") : null;
                if (calcP95Ns !== null && repP95Ns !== calcP95Ns) {
                  s07Failed = true;
                  findings.push({
                    code: "submitted_p95_ns_mismatch",
                    stage: "S07",
                    field: `report.results.${i}.observation.p95_ns`,
                    severity: "error",
                    message: `p95_ns=${repP95Ns} не збігається зі збереженим calculation.json (${calcP95Ns})`,
                  });
                }
                const verJson = readJsonFile("pass-1/verification.json", true);
                const verP95Ns = isJsonObject(verJson)
                  ? resolveJsonPointer(verJson, "/recomputation/official_p95_ns")
                  : undefined;
                if (typeof verP95Ns === "bigint" && repP95Ns !== verP95Ns) {
                  s07Failed = true;
                  findings.push({
                    code: "submitted_p95_ns_mismatch",
                    stage: "S07",
                    field: `report.results.${i}.observation.p95_ns`,
                    severity: "error",
                    message: `p95_ns=${repP95Ns} не збігається зі збереженим verification.json (${verP95Ns})`,
                  });
                }
              }
            }

            // B12.7-A: Verify evidence is non-empty and references primary raw file
            const repEv = evArr.filter((e): e is string => typeof e === "string");
            if (repEv.length === 0) {
              s07Failed = true;
              findings.push({
                code: "missing_result_evidence",
                stage: "S07",
                field: `report.results.${i}.evidence`,
                severity: "error",
                message: "Список evidence у результаті не може бути порожнім",
              });
            } else {
              const reqEv =
                expectedProfileVersion === "legacy-B11.14"
                  ? "input/raw/main-series.json"
                  : "raw/main-series.json";
              if (!repEv.includes(reqEv)) {
                s07Failed = true;
                findings.push({
                  code: "missing_primary_evidence",
                  stage: "S07",
                  field: `report.results.${i}.evidence`,
                  severity: "error",
                  message: `Результат не посилається на первинні дані '${reqEv}'`,
                });
              }
            }

            // B12.7-A & B12.8-C: Verify reasons consistency for BOTH usable AND unusable saved assessments!
            const savedUsable = savedObsObj ? savedObsObj.get("usable") : undefined;
            const repReasons = (getArr(row, "reasons") ?? []).filter(
              (r): r is string => typeof r === "string",
            );
            if (savedUsable === true && repReasons.length > 0) {
              s07Failed = true;
              findings.push({
                code: "result_reasons_mismatch",
                stage: "S07",
                field: `report.results.${i}.reasons`,
                severity: "error",
                message: `Для придатної серії з оцінкою '${savedOutcome}' список reasons має бути порожнім, отримано [${repReasons.join(",")}]`,
              });
            } else if (savedUsable !== true && savedOutcome === "Inconclusive") {
              // B12.9-01: Derive exact confirmed usability reasons from primary raw records in the verified archive
              // (without creating a new assessment) and require full-set equality via shared helper!
              const targetUrl = legacyPlanJson ? getStr(legacyPlanJson, "target_url") : null;
              let expectedReasons: readonly string[] | null = null;
              if (expectedProfileVersion === "legacy-B11.2" && targetUrl !== null) {
                const setupRes = resolveB112ExpectedPath("S07");
                if (setupRes.finding !== null) {
                  s07Failed = true;
                  findings.push(setupRes.finding);
                }
                const mainVal = readJsonFile("raw/main-series.json", true);
                if (mainVal !== null && setupRes.path !== null) {
                  expectedReasons = evaluateGoShortSeries(
                    mainVal,
                    300,
                    30,
                    10,
                    setupRes.path,
                    targetUrl,
                  ).usability_reasons;
                }
              } else if (expectedProfileVersion === "legacy-B11.14" && targetUrl !== null) {
                const pfVal = readJsonFile("input/raw/preflight.json", true);
                const mainVal = readJsonFile("input/raw/main-series.json", true);
                const pfRes = pfVal !== null ? evaluateGoShortPreflight(pfVal) : null;
                const expectedPath =
                  pfRes !== null && pfRes.ok && pfRes.codeA !== null ? `/${pfRes.codeA}` : null;
                if (mainVal !== null) {
                  expectedReasons = evaluateGoShortSeries(
                    mainVal,
                    300,
                    30,
                    10,
                    expectedPath,
                    targetUrl,
                    B11_14_MAIN_TIMING,
                  ).usability_reasons;
                }
              }

              if (expectedReasons === null) {
                s07Failed = true;
                findings.push({
                  code: "unverified_unusable_reasons",
                  stage: "S07",
                  field: `report.results.${i}.reasons`,
                  severity: "error",
                  message: "Недостатньо первинних даних для підтвердження причин непридатності серії",
                });
              } else if (!reasonSetsEqual(repReasons, expectedReasons)) {
                s07Failed = true;
                findings.push({
                  code: "result_reasons_mismatch",
                  stage: "S07",
                  field: `report.results.${i}.reasons`,
                  severity: "error",
                  message: `report.reasons=[${[...repReasons].sort().join(",")}] не збігається з підтвердженими доказами [${[...expectedReasons].sort().join(",")}]`,
                });
              }
            }
          }
        } else if (control.operation === "reconciliation_only") {
          // B12.7-C: Reject unsupported matched result in reconciliation_only without saved authoritative assessment!
          s07Failed = true;
          findings.push({
            code: "unsupported_reconciliation_match",
            stage: "S07",
            field: `report.results.${i}.match`,
            severity: "error",
            message: `Профіль ${expectedProfileId}@${expectedProfileVersion} не містить збереженої оцінки для перевірки matched у режимі reconciliation_only`,
          });
        }
      } else if (match === "unchecked") {
        // B12.6-02: `processed` report cannot leave an obligation `unchecked`!
        s07Failed = true;
        findings.push({
          code: "invalid_match_status",
          stage: "S07",
          field: `report.results.${i}.match`,
          severity: "error",
          message: `Для звіту status='processed' значення match='unchecked' не допускається`,
        });
      } else if (match === "missing") {
        missingCount += 1;
        // B12.8-A: Enforce complete `missing` row invariants (no synthesized observation, usability, evaluation, or outcome reason!)
        if (getStr(row, "evaluation") !== "not_evaluated") {
          s07Failed = true;
          findings.push({
            code: "missing_invalid_evaluation",
            stage: "S07",
            field: `report.results.${i}.evaluation`,
            severity: "error",
            message: "Для позиції missing поле evaluation має дорівнювати 'not_evaluated'",
          });
        }
        if (getStr(row, "usability") !== "unknown") {
          s07Failed = true;
          findings.push({
            code: "missing_invalid_usability",
            stage: "S07",
            field: `report.results.${i}.usability`,
            severity: "error",
            message: "Для позиції missing поле usability має дорівнювати 'unknown'",
          });
        }
        if (getObj(row, "observation") !== null) {
          s07Failed = true;
          findings.push({
            code: "missing_has_observation",
            stage: "S07",
            field: `report.results.${i}.observation`,
            severity: "error",
            message: "Для позиції missing поле observation має бути null",
          });
        }
        if (getObj(row, "assessment") !== null) {
          s07Failed = true;
          findings.push({
            code: "missing_has_assessment",
            stage: "S07",
            field: `report.results.${i}.assessment`,
            severity: "error",
            message: "Для позиції missing assessment має бути null",
          });
        }
        const missReasons = (getArr(row, "reasons") ?? []).filter(
          (r): r is string => typeof r === "string",
        );
        if (missReasons.length !== 1 || missReasons[0] !== "missing_result") {
          s07Failed = true;
          findings.push({
            code: "missing_invalid_reasons",
            stage: "S07",
            field: `report.results.${i}.reasons`,
            severity: "error",
            message: `Для позиції missing очікується reasons=['missing_result'], отримано [${missReasons.join(",")}]`,
          });
        }
        // In assessment mode, an unexplained missing result when data exists is invalid!
        if (control.operation === "assessment" && computedById.has(id)) {
          s07Failed = true;
          findings.push({
            code: "unjustified_missing_result",
            stage: "S07",
            field: `report.results.${i}.match`,
            severity: "error",
            message: `Необґрунтований пропуск '${id}' у режимі operation='assessment'`,
          });
        }
        // B12.5-04: In reconciliation_only mode, if id WAS submitted in control.reconciled_ids,
        // it cannot be silently reported as missing!
        if (
          control.operation === "reconciliation_only" &&
          control.reconciled_ids !== null &&
          control.reconciled_ids.includes(id)
        ) {
          s07Failed = true;
          findings.push({
            code: "missing_submitted_result",
            stage: "S07",
            field: `report.results.${i}.match`,
            severity: "error",
            message: `ID '${id}' був поданий до звірки у control.reconciled_ids, але позначений як 'missing'`,
          });
        }
      } else if (match === "conflict") {
        conflictCount += 1;
        // B12.8-B: In reconciliation_only mode, fixture.p95@1 has no independently saved conflicting assessments;
        // reject unsupported conflict reconciliation explicitly!
        if (control.operation === "reconciliation_only") {
          s07Failed = true;
          findings.push({
            code: "unsupported_reconciliation_conflict",
            stage: "S07",
            field: `report.results.${i}.match`,
            severity: "error",
            message: `Профіль ${expectedProfileId}@${expectedProfileVersion} не підтримує перевірку conflict у режимі reconciliation_only без окремих збережених оцінок`,
          });
        }
        // B12.8-B: Conflict row must carry reasons=['conflicting_evidence'] (never within_limit/above_limit)!
        const confReasons = (getArr(row, "reasons") ?? []).filter(
          (r): r is string => typeof r === "string",
        );
        if (confReasons.length !== 1 || confReasons[0] !== "conflicting_evidence") {
          s07Failed = true;
          findings.push({
            code: "conflict_invalid_reasons",
            stage: "S07",
            field: `report.results.${i}.reasons`,
            severity: "error",
            message: `Для позиції conflict очікується reasons=['conflicting_evidence'], отримано [${confReasons.join(",")}]`,
          });
        }
        // B12.7-B: Legacy profiles (B11.14 / B11.2) contain only a single authoritative assessment;
        // unverified conflict claims cannot be accepted!
        if (expectedProfileVersion === "legacy-B11.14" || expectedProfileVersion === "legacy-B11.2") {
          s07Failed = true;
          findings.push({
            code: "unsupported_conflict_for_profile",
            stage: "S07",
            field: `report.results.${i}.match`,
            severity: "error",
            message: `Історичний профіль ${expectedProfileId}@${expectedProfileVersion} не містить двох незалежних суперечливих оцінок для підтвердження conflict`,
          });
        }
        // B12.6-02: In reconciliation_only mode, an unsubmitted ID cannot be turned into a conflict!
        if (
          control.operation === "reconciliation_only" &&
          control.reconciled_ids !== null &&
          !control.reconciled_ids.includes(id)
        ) {
          s07Failed = true;
          findings.push({
            code: "unsubmitted_conflict_result",
            stage: "S07",
            field: `report.results.${i}.match`,
            severity: "error",
            message: `ID '${id}' не подавався до звірки (control.reconciled_ids), тому не може мати статус 'conflict'`,
          });
        }
        if (evArr.length < 2) {
          s07Failed = true;
          findings.push({
            code: "conflict_missing_sources",
            stage: "S07",
            field: `report.results.${i}.evidence`,
            severity: "error",
            message: "Для конфлікту потрібно щонайменше 2 незалежних посилання на джерела",
          });
        } else if (expectedProfileId === "fixture.p95" && expectedProfileVersion === "1") {
          // B12.5-05: Evidence must actually reference both conflicting datasets!
          const evStrings = evArr.filter((e): e is string => typeof e === "string");
          if (!evStrings.includes("raw.json") || !evStrings.includes("other.json")) {
            s07Failed = true;
            findings.push({
              code: "conflict_invalid_sources",
              stage: "S07",
              field: `report.results.${i}.evidence`,
              severity: "error",
              message: "Посилання конфлікту для fixture.p95@1 мають вказувати на обидва порівнювані набори ('raw.json' і 'other.json')",
            });
          }
        }
        if (getObj(row, "assessment") !== null) {
          s07Failed = true;
          findings.push({
            code: "conflict_has_assessment",
            stage: "S07",
            field: `report.results.${i}.assessment`,
            severity: "error",
            message: "За конфлікту спільна оцінка assessment має бути null",
          });
        }
      }
    }

    // Check every expected obligation is accounted for
    for (const id of obligations.keys()) {
      if (!seenIds.has(id)) {
        s07Failed = true;
        findings.push({
          code: "missing_obligation_row",
          stage: "S07",
          field: "report.results",
          severity: "error",
          message: `Відсутній рядок звірки для obligation_id='${id}'`,
        });
      }
    }

    // B12.6-02: Any extra ID submitted in control.reconciled_ids that is NOT in plan.obligations
    // must be counted as unmatched (cannot be silently ignored to claim Complete!).
    if (control.operation === "reconciliation_only" && control.reconciled_ids !== null) {
      for (const sid of control.reconciled_ids) {
        if (!obligations.has(sid) && !seenIds.has(sid)) {
          unmatchedCount += 1;
          s07Failed = true;
          findings.push({
            code: "unaccounted_submitted_id",
            stage: "S07",
            field: "report.summary.unmatched",
            severity: "error",
            message: `Поданий сторонній ID '${sid}' не врахований у звіті як unmatched`,
          });
        }
      }
    }

    const expectedTotal = BigInt(obligations.size);
    if (BigInt(matchedCount + missingCount + conflictCount) !== expectedTotal) {
      s07Failed = true;
      findings.push({
        code: "reconciliation_total_invariant",
        stage: "S07",
        field: "report.summary.total",
        severity: "error",
        message: `Порушено інваріант звірки: total (${expectedTotal}) != matched (${matchedCount}) + missing (${missingCount}) + conflict (${conflictCount})`,
      });
    }
    if (summary === null) {
      s07Failed = true;
      findings.push({
        code: "missing_summary",
        stage: "S07",
        field: "report.summary",
        severity: "error",
        message: "Для processed звіту обов'язковий об'єкт summary",
      });
    } else {
      const checksSummary: { field: string; expected: bigint }[] = [
        { field: "total", expected: expectedTotal },
        { field: "matched", expected: BigInt(matchedCount) },
        { field: "missing", expected: BigInt(missingCount) },
        { field: "conflict", expected: BigInt(conflictCount) },
        { field: "duplicates", expected: BigInt(duplicateCount) },
        { field: "unmatched", expected: BigInt(unmatchedCount) },
      ];
      for (const cs of checksSummary) {
        const actual = getBig(summary, cs.field);
        if (actual !== cs.expected) {
          s07Failed = true;
          findings.push({
            code: "summary_counter_mismatch",
            stage: "S07",
            field: `report.summary.${cs.field}`,
            severity: "error",
            message: `summary.${cs.field}=${actual} не збігається з фактичним ${cs.expected}`,
          });
        }
      }
    }

    const shouldBeComplete =
      expectedTotal > 0n &&
      matchedCount === Number(expectedTotal) &&
      missingCount === 0 &&
      conflictCount === 0 &&
      duplicateCount === 0 &&
      unmatchedCount === 0;
    const expectedCompleteness = shouldBeComplete ? "Complete" : "Incomplete";
    if (completeness !== expectedCompleteness) {
      s07Failed = true;
      findings.push({
        code: "list_completeness_mismatch",
        stage: "S07",
        field: "report.list_completeness",
        severity: "error",
        message: `list_completeness='${completeness}' не відповідає очікуваному '${expectedCompleteness}'`,
      });
    }

    checks.set("S07", {
      status: s07Failed ? "failed" : "passed",
      reason: s07Failed ? "reconciliation_mismatch" : null,
    });
  }

  // =========================================================================
  // S08: Report Binding, Reporting Immutability, Prior Delivery History
  // =========================================================================
  const repDeliverySha = getStr(report, "delivery_sha256")!;
  if (repDeliverySha !== deliverySha) {
    s08Failed = true;
    findings.push({
      code: "delivery_sha256_mismatch",
      stage: "S08",
      field: "report.delivery_sha256",
      severity: "error",
      message: "report.delivery_sha256 не збігається з фактичним SHA-256 delivery.json",
    });
  }

  const repTimeBinding = getStr(report, "time_binding")!;
  const expectedTimeBinding = s04Verified ? "verified" : "unverified";
  if (repTimeBinding !== expectedTimeBinding) {
    s08Failed = true;
    findings.push({
      code: "time_binding_mismatch",
      stage: "S08",
      field: "report.time_binding",
      severity: "error",
      message: `report.time_binding='${repTimeBinding}' не збігається з результатом S04 ('${expectedTimeBinding}')`,
    });
  }

  // Check explicit prior delivery history (no global store!)
  let s08Unverified = false;
  const priorList: readonly PriorDeliveryRecord[] | undefined = options.priorDeliveries;
  if (priorList === undefined) {
    s08Unverified = true;
    limitations.push("no_prior_delivery_history");
  } else {
    const key = makeDeliveryKey(control, delivery);
    const matchingPriors = priorList.filter((p) => p.key === key);
    for (const prior of matchingPriors) {
      if (prior.delivery_sha256 !== deliverySha) {
        s08Failed = true;
        findings.push({
          code: "delivery_conflict",
          stage: "S08",
          field: "delivery",
          severity: "error",
          message: `Конфлікт доставки: інші байти під тим самим ключем '${key}'`,
        });
      }
    }
  }

  checks.set("S08", {
    status: s08Failed ? "failed" : s08Unverified ? "unverified" : "passed",
    reason: s08Failed
      ? "report_binding_or_history_conflict"
      : s08Unverified
        ? "no_prior_delivery_history"
        : null,
  });

  return buildResult(control.origin, deliverySha, reportSha, checks, findings, limitations);
}

export function validateExternalFiles(
  controlPath: string,
  deliveryPath: string,
  reportPath: string,
  evidencePath: string,
  options: ValidateExternalOptions = {},
): { result: ValidationResult; exitCode: 0 | 1 | 2; errorMessage?: string } {
  let controlBytes: Uint8Array;
  let deliveryBytes: Uint8Array;
  let reportBytes: Uint8Array;

  try {
    controlBytes = new Uint8Array(readFileSync(controlPath));
  } catch (err: unknown) {
    return {
      result: buildResult(null, null, null, new Map(), [], []),
      exitCode: 2,
      errorMessage: `cannot read control file '${controlPath}': ${err instanceof Error ? err.message : String(err)}`,
    };
  }
  try {
    deliveryBytes = new Uint8Array(readFileSync(deliveryPath));
  } catch (err: unknown) {
    return {
      result: buildResult(null, null, null, new Map(), [], []),
      exitCode: 2,
      errorMessage: `cannot read delivery file '${deliveryPath}': ${err instanceof Error ? err.message : String(err)}`,
    };
  }
  try {
    reportBytes = new Uint8Array(readFileSync(reportPath));
  } catch (err: unknown) {
    return {
      result: buildResult(null, null, null, new Map(), [], []),
      exitCode: 2,
      errorMessage: `cannot read report file '${reportPath}': ${err instanceof Error ? err.message : String(err)}`,
    };
  }

  let control: ControlInput;
  try {
    control = decodeControlBytes(controlBytes);
  } catch (err: unknown) {
    const code = err instanceof ControlDecodeError ? err.code : "control_invalid";
    const msg = err instanceof Error ? err.message : String(err);
    const res = buildResult(
      null,
      sha256Hex(deliveryBytes),
      sha256Hex(reportBytes),
      new Map(),
      [
        {
          code,
          stage: "control",
          field: "control",
          severity: "error",
          message: msg,
        },
      ],
      [],
    );
    return {
      result: res,
      exitCode: 2,
      errorMessage: `invalid control input: ${msg}`,
    };
  }

  const result = validateExternalBytes(
    control,
    deliveryBytes,
    reportBytes,
    evidencePath,
    options,
  );
  const exitCode: 0 | 1 = result.status === "invalid" ? 1 : 0;
  return { result, exitCode };
}

export function formatValidationResultJson(result: ValidationResult): string {
  return `${JSON.stringify(result, null, 2)}\n`;
}
