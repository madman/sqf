const UTC_DATETIME_RE =
  /^([0-9]{4})-([0-9]{2})-([0-9]{2})T([0-9]{2}):([0-9]{2}):([0-9]{2})(?:\.([0-9]+))?Z$/;

export interface ExactUtcTimestamp {
  readonly epochSeconds: bigint;
  readonly fraction: string; // digits after decimal point, stripped of trailing zeros
}

function isLeapYear(year: number): boolean {
  return (year % 4 === 0 && year % 100 !== 0) || year % 400 === 0;
}

function daysInMonth(year: number, month: number): number {
  switch (month) {
    case 1:
    case 3:
    case 5:
    case 7:
    case 8:
    case 10:
    case 12:
      return 31;
    case 4:
    case 6:
    case 9:
    case 11:
      return 30;
    case 2:
      return isLeapYear(year) ? 29 : 28;
    default:
      return 0;
  }
}

/**
 * Parses a strict RFC 3339 UTC timestamp ending in `Z`, rejecting invalid
 * calendar dates (e.g. Feb 30, month 13, hour 24, leap seconds) and preserving
 * arbitrary fractional second precision without floating-point rounding.
 */
export function parseExactUtcDateTime(value: string): ExactUtcTimestamp | null {
  const m = UTC_DATETIME_RE.exec(value);
  if (m === null) {
    return null;
  }
  const year = Number(m[1]);
  const month = Number(m[2]);
  const day = Number(m[3]);
  const hour = Number(m[4]);
  const minute = Number(m[5]);
  const second = Number(m[6]);
  const rawFrac = m[7] ?? "";

  if (month < 1 || month > 12) {
    return null;
  }
  const maxDay = daysInMonth(year, month);
  if (day < 1 || day > maxDay) {
    return null;
  }
  if (hour < 0 || hour > 23 || minute < 0 || minute > 59 || second < 0 || second > 59) {
    return null;
  }

  const ms = Date.UTC(year, month - 1, day, hour, minute, second);
  // Date.UTC maps years 0..99 to 1900..1999; adjust with setUTCFullYear.
  const d = new Date(ms);
  if (year < 100) {
    d.setUTCFullYear(year);
  }
  if (
    d.getUTCFullYear() !== year ||
    d.getUTCMonth() + 1 !== month ||
    d.getUTCDate() !== day ||
    d.getUTCHours() !== hour ||
    d.getUTCMinutes() !== minute ||
    d.getUTCSeconds() !== second
  ) {
    return null;
  }

  const epochSeconds = BigInt(Math.floor(d.getTime() / 1000));
  const fraction = rawFrac.replace(/0+$/, "");
  return { epochSeconds, fraction };
}

/**
 * Compares two exact UTC timestamps: -1 if a < b, 0 if equal, 1 if a > b.
 */
export function compareExactUtc(a: ExactUtcTimestamp, b: ExactUtcTimestamp): -1 | 0 | 1 {
  if (a.epochSeconds < b.epochSeconds) {
    return -1;
  }
  if (a.epochSeconds > b.epochSeconds) {
    return 1;
  }
  const maxLen = Math.max(a.fraction.length, b.fraction.length);
  const fa = a.fraction.padEnd(maxLen, "0");
  const fb = b.fraction.padEnd(maxLen, "0");
  if (fa < fb) {
    return -1;
  }
  if (fa > fb) {
    return 1;
  }
  return 0;
}

export function isValidUtcDateTimeString(value: string): boolean {
  return parseExactUtcDateTime(value) !== null;
}
