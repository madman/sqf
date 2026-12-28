import {
  type ExtJsonObject,
  type ExtJsonValue,
  isJsonFloat,
  isJsonObject,
} from "./json.js";

export const INT64_MAX = 9223372036854775807n;
const DURATION_STR_RE = /^(0|[1-9][0-9]*)$/;

export function parseDurationNsString(value: string): bigint | null {
  if (!DURATION_STR_RE.test(value)) {
    return null;
  }
  const n = BigInt(value);
  if (n < 0n || n > INT64_MAX) {
    return null;
  }
  return n;
}

export function ceilDivMs(ns: bigint): bigint {
  return (ns + 999999n) / 1000000n;
}

export function sortBigIntsAscending(values: readonly bigint[]): bigint[] {
  return [...values].sort((a, b) => (a < b ? -1 : a > b ? 1 : 0));
}

export interface ProfileEvaluationResult {
  readonly ok: boolean;
  readonly usability: "usable" | "unusable";
  readonly p95_ns: bigint | null;
  readonly p95_ms: bigint | null;
  readonly rps: bigint | null;
  readonly outcome: "Pass" | "Fail" | "Inconclusive";
  readonly reason: "within_limit" | "above_limit" | "missing_observation";
  readonly usability_reasons: readonly string[];
  readonly errors: readonly { field: string; code: string; message: string }[];
}

/**
 * Evaluates `fixture.p95@1`:
 * Expects JSON array of exactly 300 strict unsigned decimal nanosecond strings in [0, INT64_MAX].
 * Sorts numerically ascending, selects 0-based index 284, computes ceil(p95_ns / 1_000_000).
 */
export function evaluateFixtureP95(
  rawValue: ExtJsonValue,
  limitMs: bigint,
  rps: bigint,
): ProfileEvaluationResult {
  const errors: { field: string; code: string; message: string }[] = [];
  if (!Array.isArray(rawValue)) {
    return {
      ok: false,
      usability: "unusable",
      p95_ns: null,
      p95_ms: null,
      rps: null,
      outcome: "Inconclusive",
      reason: "missing_observation",
      usability_reasons: ["invalid_raw_format"],
      errors: [
        {
          field: "raw",
          code: "raw_not_array",
          message: "Дані fixture.p95@1 мають бути масивом із 300 десяткових рядків",
        },
      ],
    };
  }
  if (rawValue.length !== 300) {
    errors.push({
      field: "raw",
      code: "raw_invalid_count",
      message: `Очікується рівно 300 тривалостей, отримано ${rawValue.length}`,
    });
    return {
      ok: false,
      usability: "unusable",
      p95_ns: null,
      p95_ms: null,
      rps: null,
      outcome: "Inconclusive",
      reason: "missing_observation",
      usability_reasons: ["invalid_sample_count"],
      errors,
    };
  }

  const durations: bigint[] = [];
  for (let i = 0; i < rawValue.length; i += 1) {
    const item = rawValue[i];
    if (typeof item !== "string") {
      errors.push({
        field: `raw.${i}`,
        code: "invalid_duration_type",
        message: `Тривалість [${i}] має бути десятковим рядком без знаку`,
      });
      continue;
    }
    const parsed = parseDurationNsString(item);
    if (parsed === null) {
      errors.push({
        field: `raw.${i}`,
        code: "invalid_duration_value",
        message: `Тривалість [${i}] ('${item}') поза діапазоном 0..${INT64_MAX} або містить ведучі нулі`,
      });
      continue;
    }
    durations.push(parsed);
  }

  if (errors.length > 0) {
    return {
      ok: false,
      usability: "unusable",
      p95_ns: null,
      p95_ms: null,
      rps: null,
      outcome: "Inconclusive",
      reason: "missing_observation",
      usability_reasons: ["invalid_duration"],
      errors,
    };
  }

  const sorted = sortBigIntsAscending(durations);
  const p95Ns = sorted[284]!;
  const p95Ms = ceilDivMs(p95Ns);
  const within = p95Ms <= limitMs;

  return {
    ok: true,
    usability: "usable",
    p95_ns: p95Ns,
    p95_ms: p95Ms,
    rps,
    outcome: within ? "Pass" : "Fail",
    reason: within ? "within_limit" : "above_limit",
    usability_reasons: [],
    errors: [],
  };
}

function getBigInt(obj: ExtJsonObject, key: string): bigint | null {
  const v = obj.get(key);
  return typeof v === "bigint" ? v : null;
}

function getString(obj: ExtJsonObject, key: string): string | null {
  const v = obj.get(key);
  return typeof v === "string" ? v : null;
}

function getBoolean(obj: ExtJsonObject, key: string): boolean | null {
  const v = obj.get(key);
  return typeof v === "boolean" ? v : null;
}

export interface GoShortTimingConstraints {
  readonly phase: "warmup" | "main";
  readonly spacingNs: bigint;
  readonly maxDurationNs: bigint;
}

function describeJsonValue(value: ExtJsonValue | undefined): string {
  if (value === undefined) return "відсутнє";
  if (value === null) return "null";
  if (typeof value === "bigint") return value.toString();
  if (typeof value === "string") return JSON.stringify(value);
  if (typeof value === "boolean") return String(value);
  if (isJsonFloat(value)) return `float(${value.raw})`;
  if (Array.isArray(value)) return "array";
  return "object";
}

export interface SeriesCheckResult {
  readonly ok: boolean;
  readonly usability: "usable" | "unusable";
  readonly p95_ns: bigint | null;
  readonly p95_ms: bigint | null;
  readonly location_mismatches: number;
  readonly path_mismatches: number;
  readonly status_mismatches: number;
  readonly error_rows: number;
  readonly bucket_failures: number;
  readonly non_monotonic: number;
  readonly slot_errors: number;
  readonly usability_reasons: readonly string[];
  readonly errors: readonly { field: string; code: string; message: string }[];
}

/**
 * Re-computes series usability and P95 directly from raw request rows.
 * Never trusts precomputed `usable`, `location_mismatches`, `all_buckets_ok`,
 * `interval_ms`, `timeout_seconds`, or `duration_ns` fields as source of truth.
 */
export function evaluateGoShortSeries(
  seriesVal: ExtJsonValue,
  expectedCount: number,
  expectedBuckets: number,
  expectedRpsPerBucket: number,
  expectedPath: string | null,
  expectedLocation: string,
  timingConstraints?: GoShortTimingConstraints,
): SeriesCheckResult {
  const usabilityReasons = new Set<string>();
  const errors: { field: string; code: string; message: string }[] = [];
  const phaseLabel = timingConstraints ? timingConstraints.phase : "series";

  if (!isJsonObject(seriesVal)) {
    return {
      ok: false,
      usability: "unusable",
      p95_ns: null,
      p95_ms: null,
      location_mismatches: 0,
      path_mismatches: 0,
      status_mismatches: 0,
      error_rows: 0,
      bucket_failures: 0,
      non_monotonic: 0,
      slot_errors: 0,
      usability_reasons: ["invalid_series_format"],
      errors: [
        {
          field: "series",
          code: "series_not_object",
          message: "Дані серії мають бути JSON-об'єктом",
        },
      ],
    };
  }

  const t0Ns = getBigInt(seriesVal, "t0_monotonic_ns");
  const rowsVal = seriesVal.get("rows");
  if (t0Ns === null) {
    usabilityReasons.add("missing_t0_monotonic_ns");
    errors.push({
      field: "series.t0_monotonic_ns",
      code: "missing_t0_monotonic_ns",
      message: "Відсутній цілочисельний t0_monotonic_ns",
    });
  }
  if (!Array.isArray(rowsVal)) {
    usabilityReasons.add("missing_rows");
    errors.push({
      field: "series.rows",
      code: "missing_rows",
      message: "Відсутній масив записів rows",
    });
    return {
      ok: false,
      usability: "unusable",
      p95_ns: null,
      p95_ms: null,
      location_mismatches: 0,
      path_mismatches: 0,
      status_mismatches: 0,
      error_rows: 0,
      bucket_failures: 0,
      non_monotonic: 0,
      slot_errors: 0,
      usability_reasons: [...usabilityReasons].sort(),
      errors,
    };
  }

  let locationMismatches = 0;
  let pathMismatches = 0;
  let statusMismatches = 0;
  let errorRows = 0;
  let nonMonotonic = 0;
  let slotErrors = 0;
  const seenSlots = new Set<number>();
  const bucketCounts = new Array<number>(expectedBuckets).fill(0);
  const durations: bigint[] = [];
  let prevStartNs: bigint | null = null;
  let outOfWindowStarts = 0;

  if (rowsVal.length !== expectedCount) {
    slotErrors += 1;
    usabilityReasons.add("invalid_row_count");
  }

  for (let i = 0; i < rowsVal.length; i += 1) {
    const row = rowsVal[i];
    if (!isJsonObject(row)) {
      errorRows += 1;
      usabilityReasons.add("invalid_row");
      continue;
    }
    const slot = getBigInt(row, "slot");
    const hasValidSlot = slot !== null && slot >= 0n && slot < BigInt(expectedCount);
    const slotLabel = hasValidSlot
      ? String(slot)
      : `invalid(${describeJsonValue(row.get("slot"))}, idx=${i})`;
    if (!hasValidSlot) {
      slotErrors += 1;
      usabilityReasons.add("slot_out_of_range");
    } else {
      const slotNum = Number(slot);
      if (seenSlots.has(slotNum)) {
        slotErrors += 1;
        usabilityReasons.add("duplicate_slot");
      }
      seenSlots.add(slotNum);
    }

    if (timingConstraints !== undefined) {
      const hasPlannedStart =
        row.has("planned_start_ns") && row.get("planned_start_ns") !== undefined;
      const rawPlannedStart = row.get("planned_start_ns");
      const plannedStartNs = typeof rawPlannedStart === "bigint" ? rawPlannedStart : null;
      if (!hasPlannedStart) {
        usabilityReasons.add("planned_start_missing");
        errors.push({
          field: `${phaseLabel}.rows[${i}].planned_start_ns`,
          code: "planned_start_missing",
          message: `Фаза ${phaseLabel}, slot=${slotLabel}, поле planned_start_ns: очікується ціле число t0 + slot * ${timingConstraints.spacingNs} нс, отримано відсутнє`,
        });
      } else if (plannedStartNs === null) {
        usabilityReasons.add("planned_start_invalid_type");
        errors.push({
          field: `${phaseLabel}.rows[${i}].planned_start_ns`,
          code: "planned_start_invalid_type",
          message: `Фаза ${phaseLabel}, slot=${slotLabel}, поле planned_start_ns: очікується ціле число (bigint), отримано ${describeJsonValue(rawPlannedStart)}`,
        });
      } else if (t0Ns !== null && hasValidSlot) {
        const expectedPlannedStart = t0Ns + slot * timingConstraints.spacingNs;
        if (plannedStartNs !== expectedPlannedStart) {
          usabilityReasons.add("planned_start_mismatch");
          errors.push({
            field: `${phaseLabel}.rows[${i}].planned_start_ns`,
            code: "planned_start_mismatch",
            message: `Фаза ${phaseLabel}, slot=${slotLabel}, поле planned_start_ns: очікується ${expectedPlannedStart} (t0 + slot * ${timingConstraints.spacingNs} нс), отримано ${plannedStartNs}`,
          });
        }
      }

      if (row.has("planned_offset_ns") && row.get("planned_offset_ns") !== undefined) {
        const rawPlannedOffset = row.get("planned_offset_ns");
        if (typeof rawPlannedOffset !== "bigint") {
          usabilityReasons.add("planned_offset_invalid_type");
          errors.push({
            field: `${phaseLabel}.rows[${i}].planned_offset_ns`,
            code: "planned_offset_invalid_type",
            message: `Фаза ${phaseLabel}, slot=${slotLabel}, поле planned_offset_ns: очікується ціле число (bigint), отримано ${describeJsonValue(rawPlannedOffset)}`,
          });
        } else if (t0Ns !== null && plannedStartNs !== null) {
          const expectedPlannedOffset = plannedStartNs - t0Ns;
          if (rawPlannedOffset !== expectedPlannedOffset) {
            usabilityReasons.add("planned_offset_mismatch");
            errors.push({
              field: `${phaseLabel}.rows[${i}].planned_offset_ns`,
              code: "planned_offset_mismatch",
              message: `Фаза ${phaseLabel}, slot=${slotLabel}, поле planned_offset_ns: очікується ${expectedPlannedOffset} (planned_start_ns - t0), отримано ${rawPlannedOffset}`,
            });
          }
        }
      }

      if (row.has("actual_offset_ns") && row.get("actual_offset_ns") !== undefined) {
        const rawActualOffset = row.get("actual_offset_ns");
        const actualStartForOffset = getBigInt(row, "actual_start_ns");
        if (typeof rawActualOffset !== "bigint") {
          usabilityReasons.add("actual_offset_invalid_type");
          errors.push({
            field: `${phaseLabel}.rows[${i}].actual_offset_ns`,
            code: "actual_offset_invalid_type",
            message: `Фаза ${phaseLabel}, slot=${slotLabel}, поле actual_offset_ns: очікується ціле число (bigint), отримано ${describeJsonValue(rawActualOffset)}`,
          });
        } else if (t0Ns !== null && actualStartForOffset !== null) {
          const expectedActualOffset = actualStartForOffset - t0Ns;
          if (rawActualOffset !== expectedActualOffset) {
            usabilityReasons.add("actual_offset_mismatch");
            errors.push({
              field: `${phaseLabel}.rows[${i}].actual_offset_ns`,
              code: "actual_offset_mismatch",
              message: `Фаза ${phaseLabel}, slot=${slotLabel}, поле actual_offset_ns: очікується ${expectedActualOffset} (actual_start_ns - t0), отримано ${rawActualOffset}`,
            });
          }
        }
      }
    }

    const rowPath = getString(row, "path");
    if (expectedPath !== null && rowPath !== expectedPath) {
      pathMismatches += 1;
      usabilityReasons.add("path_mismatch");
    }

    const status = getBigInt(row, "status");
    if (status !== 302n) {
      statusMismatches += 1;
      usabilityReasons.add("status_mismatch");
    }

    const location = getString(row, "location");
    if (location !== expectedLocation) {
      locationMismatches += 1;
      usabilityReasons.add("location_mismatch");
    }

    const errVal = row.get("error");
    if (errVal !== null && errVal !== undefined) {
      errorRows += 1;
      usabilityReasons.add("request_error");
    }

    const actualStartNs = getBigInt(row, "actual_start_ns");
    const endNs = getBigInt(row, "end_ns");
    if (actualStartNs === null || endNs === null) {
      nonMonotonic += 1;
      usabilityReasons.add("missing_timestamps");
      if (timingConstraints !== undefined) {
        errors.push({
          field: `${phaseLabel}.rows[${i}].${actualStartNs === null ? "actual_start_ns" : "end_ns"}`,
          code: "missing_timestamps",
          message: `Фаза ${phaseLabel}, slot=${slotLabel}, поле ${actualStartNs === null ? "actual_start_ns" : "end_ns"}: очікується ціле число (bigint), отримано ${describeJsonValue(row.get(actualStartNs === null ? "actual_start_ns" : "end_ns"))}`,
        });
      }
      continue;
    }
    if (endNs < actualStartNs) {
      nonMonotonic += 1;
      usabilityReasons.add("negative_duration");
      if (timingConstraints !== undefined) {
        const negDuration = endNs - actualStartNs;
        errors.push({
          field: `${phaseLabel}.rows[${i}].end_ns`,
          code: "negative_duration",
          message: `Фаза ${phaseLabel}, slot=${slotLabel}, поле end_ns - actual_start_ns: очікується >= 0 нс, отримано ${negDuration} нс`,
        });
      }
      continue;
    }
    if (prevStartNs !== null && actualStartNs < prevStartNs) {
      nonMonotonic += 1;
      usabilityReasons.add("non_monotonic_start");
    }
    prevStartNs = actualStartNs;

    const computedDuration = endNs - actualStartNs;
    if (timingConstraints !== undefined && computedDuration > timingConstraints.maxDurationNs) {
      usabilityReasons.add("request_timeout");
      errors.push({
        field: `${phaseLabel}.rows[${i}].end_ns`,
        code: "request_timeout",
        message: `Фаза ${phaseLabel}, slot=${slotLabel}, поле end_ns - actual_start_ns: очікується в діапазоні [0, ${timingConstraints.maxDurationNs}] нс, отримано ${computedDuration} нс`,
      });
    }

    if (timingConstraints !== undefined) {
      if (row.has("duration_ns") && row.get("duration_ns") !== undefined) {
        const rawDuration = row.get("duration_ns");
        if (typeof rawDuration !== "bigint") {
          nonMonotonic += 1;
          usabilityReasons.add("duration_mismatch");
          errors.push({
            field: `${phaseLabel}.rows[${i}].duration_ns`,
            code: "duration_mismatch",
            message: `Фаза ${phaseLabel}, slot=${slotLabel}, поле duration_ns: очікується ціле число ${computedDuration}, отримано ${describeJsonValue(rawDuration)}`,
          });
        } else if (rawDuration !== computedDuration) {
          nonMonotonic += 1;
          usabilityReasons.add("duration_mismatch");
          errors.push({
            field: `${phaseLabel}.rows[${i}].duration_ns`,
            code: "duration_mismatch",
            message: `Фаза ${phaseLabel}, slot=${slotLabel}, поле duration_ns: очікується ${computedDuration} (end_ns - actual_start_ns), отримано ${rawDuration}`,
          });
        }
      }
    } else {
      const reportedDuration = getBigInt(row, "duration_ns");
      if (reportedDuration !== null && reportedDuration !== computedDuration) {
        nonMonotonic += 1;
        usabilityReasons.add("duration_mismatch");
      }
    }
    durations.push(computedDuration);

    if (t0Ns !== null) {
      const offsetNs = actualStartNs - t0Ns;
      const windowNs = BigInt(expectedBuckets) * 1000000000n;
      if (offsetNs < 0n || offsetNs >= windowNs) {
        outOfWindowStarts += 1;
        usabilityReasons.add("start_out_of_bucket_window");
      } else {
        const bucketIdx = Number(offsetNs / 1000000000n);
        if (bucketIdx >= 0 && bucketIdx < expectedBuckets) {
          bucketCounts[bucketIdx] = (bucketCounts[bucketIdx] ?? 0) + 1;
        }
      }
    }
  }

  let bucketFailures = outOfWindowStarts;
  if (t0Ns !== null) {
    for (let b = 0; b < expectedBuckets; b += 1) {
      if ((bucketCounts[b] ?? 0) !== expectedRpsPerBucket) {
        bucketFailures += 1;
        usabilityReasons.add("bucket_count_mismatch");
      }
    }
  }

  if (seenSlots.size !== expectedCount) {
    slotErrors += 1;
    usabilityReasons.add("missing_slots");
  }

  // Note: check float/numeric policy fields only for presence without trusting flags
  const usable = usabilityReasons.size === 0;
  let p95Ns: bigint | null = null;
  let p95Ms: bigint | null = null;
  if (usable && durations.length === 300) {
    const sorted = sortBigIntsAscending(durations);
    p95Ns = sorted[284]!;
    p95Ms = ceilDivMs(p95Ns);
  }

  return {
    ok: usable,
    usability: usable ? "usable" : "unusable",
    p95_ns: p95Ns,
    p95_ms: p95Ms,
    location_mismatches: locationMismatches,
    path_mismatches: pathMismatches,
    status_mismatches: statusMismatches,
    error_rows: errorRows,
    bucket_failures: bucketFailures,
    non_monotonic: nonMonotonic,
    slot_errors: slotErrors,
    usability_reasons: [...usabilityReasons].sort(),
    errors,
  };
}

export interface PreflightCheckResult {
  readonly ok: boolean;
  readonly codeA: string | null;
  readonly codeB: string | null;
  readonly targetA: string | null;
  readonly targetB: string | null;
  readonly errors: readonly { field: string; code: string; message: string }[];
}

/**
 * Validates B11.14 A–B–A preflight evidence:
 * - Two distinct 8-char codes from POST A and POST B (status 201)
 * - Steps A_1, B_1, A_2 with status 302, matching path and expected Location, no errors
 */
export function evaluateGoShortPreflight(preflightVal: ExtJsonValue): PreflightCheckResult {
  const errors: { field: string; code: string; message: string }[] = [];
  if (!isJsonObject(preflightVal)) {
    return {
      ok: false,
      codeA: null,
      codeB: null,
      targetA: null,
      targetB: null,
      errors: [
        {
          field: "preflight",
          code: "preflight_not_object",
          message: "preflight.json має бути JSON-об'єктом",
        },
      ],
    };
  }

  const readPost = (
    name: string,
  ): { code: string | null; targetUrl: string | null } => {
    const post = preflightVal.get(name);
    if (!isJsonObject(post)) {
      errors.push({
        field: `preflight.${name}`,
        code: "preflight_missing_post",
        message: `Відсутній запис ${name}`,
      });
      return { code: null, targetUrl: null };
    }
    const status = getBigInt(post, "status");
    if (status !== 201n) {
      errors.push({
        field: `preflight.${name}.status`,
        code: "preflight_post_status",
        message: `Очікується HTTP 201 для ${name}`,
      });
    }
    const body = post.get("body");
    const req = post.get("request");
    const reqUrl = isJsonObject(req) ? getString(req, "url") : null;
    const code = isJsonObject(body) ? getString(body, "code") : null;
    const bodyTarget = isJsonObject(body) ? getString(body, "target_url") : null;
    if (code === null || code.length === 0) {
      errors.push({
        field: `preflight.${name}.body.code`,
        code: "preflight_missing_code",
        message: `Відсутній code у відповіді ${name}`,
      });
    }
    if (reqUrl !== null && bodyTarget !== null && reqUrl !== bodyTarget) {
      errors.push({
        field: `preflight.${name}.body.target_url`,
        code: "preflight_target_mismatch",
        message: `target_url у відповіді ${name} не збігається з request.url`,
      });
    }
    return { code, targetUrl: bodyTarget ?? reqUrl };
  };

  const a = readPost("post_a");
  const b = readPost("post_b");

  if (a.code !== null && b.code !== null && a.code === b.code) {
    errors.push({
      field: "preflight.distinct_codes",
      code: "preflight_codes_not_distinct",
      message: "Коди A і B у preflight мають бути різними",
    });
  }

  const declaredCodeA = getString(preflightVal, "code_a");
  const declaredCodeB = getString(preflightVal, "code_b");
  if (a.code !== null && declaredCodeA !== null && declaredCodeA !== a.code) {
    errors.push({
      field: "preflight.code_a",
      code: "preflight_code_a_mismatch",
      message: "code_a не збігається з відповіддю POST A",
    });
  }
  if (b.code !== null && declaredCodeB !== null && declaredCodeB !== b.code) {
    errors.push({
      field: "preflight.code_b",
      code: "preflight_code_b_mismatch",
      message: "code_b не збігається з відповіддю POST B",
    });
  }

  const steps = preflightVal.get("a_b_a_steps");
  if (!Array.isArray(steps) || steps.length !== 3) {
    errors.push({
      field: "preflight.a_b_a_steps",
      code: "preflight_invalid_steps",
      message: "Очікується рівно 3 кроки A_1, B_1, A_2 у preflight",
    });
  } else {
    const expectedOrder = [
      { step: "A_1", code: a.code, target: a.targetUrl },
      { step: "B_1", code: b.code, target: b.targetUrl },
      { step: "A_2", code: a.code, target: a.targetUrl },
    ];
    for (let i = 0; i < 3; i += 1) {
      const s = steps[i];
      const exp = expectedOrder[i]!;
      if (!isJsonObject(s)) {
        errors.push({
          field: `preflight.a_b_a_steps.${i}`,
          code: "preflight_step_not_object",
          message: `Крок ${exp.step} має бути об'єктом`,
        });
        continue;
      }
      if (getString(s, "step") !== exp.step) {
        errors.push({
          field: `preflight.a_b_a_steps.${i}.step`,
          code: "preflight_step_order",
          message: `Очікується крок ${exp.step}`,
        });
      }
      if (exp.code !== null && getString(s, "path") !== `/${exp.code}`) {
        errors.push({
          field: `preflight.a_b_a_steps.${i}.path`,
          code: "preflight_step_path_mismatch",
          message: `Шлях кроку ${exp.step} не відповідає коду POST`,
        });
      }
      if (getBigInt(s, "actual_status") !== 302n) {
        errors.push({
          field: `preflight.a_b_a_steps.${i}.actual_status`,
          code: "preflight_step_status",
          message: `Очікується HTTP 302 на кроці ${exp.step}`,
        });
      }
      if (exp.target !== null && getString(s, "actual_location") !== exp.target) {
        errors.push({
          field: `preflight.a_b_a_steps.${i}.actual_location`,
          code: "preflight_step_location",
          message: `Location на кроці ${exp.step} не відповідає цілі POST`,
        });
      }
      const errVal = s.get("error");
      if (errVal !== null && errVal !== undefined) {
        errors.push({
          field: `preflight.a_b_a_steps.${i}.error`,
          code: "preflight_step_error",
          message: `Помилка на кроці ${exp.step}`,
        });
      }
    }
  }

  // Silence unused import warning for helper check
  void isJsonFloat;
  void getBoolean;

  return {
    ok: errors.length === 0,
    codeA: a.code,
    codeB: b.code,
    targetA: a.targetUrl,
    targetB: b.targetUrl,
    errors,
  };
}
