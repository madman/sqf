export interface RawJsonFloat {
  readonly __kind: "float";
  readonly raw: string;
  readonly value: number;
}

export type ExtJsonValue =
  | null
  | boolean
  | bigint
  | RawJsonFloat
  | string
  | readonly ExtJsonValue[]
  | ExtJsonObject;

export type ExtJsonObject = ReadonlyMap<string, ExtJsonValue>;

export class ExtJsonParseError extends Error {
  readonly code: string;

  constructor(code: string, message: string) {
    super(message);
    this.name = "ExtJsonParseError";
    this.code = code;
  }
}

const utf8Fatal = new TextDecoder("utf-8", { fatal: true });

export interface ParseOptions {
  readonly allowFloats?: boolean;
  readonly allowNegative?: boolean;
}

/**
 * Strictly parses UTF-8 JSON bytes without BOM, rejecting duplicate object keys,
 * invalid UTF-8 sequences, invalid escapes, and unescaped control characters.
 * Exact integers are preserved as `bigint`.
 */
export function parseExtJsonBytes(
  bytes: Uint8Array,
  options: ParseOptions = {},
): ExtJsonValue {
  if (bytes.length >= 3 && bytes[0] === 0xef && bytes[1] === 0xbb && bytes[2] === 0xbf) {
    throw new ExtJsonParseError("utf8_bom", "UTF-8 BOM is not allowed");
  }
  let text: string;
  try {
    text = utf8Fatal.decode(bytes);
  } catch {
    throw new ExtJsonParseError("invalid_utf8", "Invalid UTF-8 byte sequence");
  }
  return parseExtJsonText(text, options);
}

export function parseExtJsonText(
  text: string,
  options: ParseOptions = {},
): ExtJsonValue {
  const allowFloats = options.allowFloats ?? false;
  const allowNegative = options.allowNegative ?? allowFloats;
  let pos = 0;
  const len = text.length;

  if (len > 0 && text.charCodeAt(0) === 0xfeff) {
    throw new ExtJsonParseError("utf8_bom", "UTF-8 BOM is not allowed");
  }

  function skipWhitespace(): void {
    while (pos < len) {
      const code = text.charCodeAt(pos);
      if (code === 0x20 || code === 0x09 || code === 0x0a || code === 0x0d) {
        pos += 1;
      } else {
        break;
      }
    }
  }

  function parseString(): string {
    const start = pos;
    if (text.charCodeAt(pos) !== 0x22) {
      throw new ExtJsonParseError("invalid_json", `Expected '"' at offset ${pos}`);
    }
    pos += 1;
    while (pos < len) {
      const code = text.charCodeAt(pos);
      if (code === 0x22) {
        pos += 1;
        const raw = text.slice(start, pos);
        try {
          return JSON.parse(raw) as string;
        } catch {
          throw new ExtJsonParseError("invalid_json", `Invalid JSON string at offset ${start}`);
        }
      }
      if (code < 0x20) {
        throw new ExtJsonParseError(
          "invalid_json",
          `Unescaped control character in string at offset ${pos}`,
        );
      }
      if (code === 0x5c) {
        pos += 1;
        if (pos >= len) {
          throw new ExtJsonParseError("invalid_json", `Unterminated escape at offset ${pos}`);
        }
        const esc = text.charCodeAt(pos);
        if (esc === 0x75) {
          if (pos + 4 >= len) {
            throw new ExtJsonParseError("invalid_json", `Incomplete Unicode escape at offset ${pos}`);
          }
          for (let i = 1; i <= 4; i += 1) {
            const hex = text.charCodeAt(pos + i);
            const isHex =
              (hex >= 0x30 && hex <= 0x39) ||
              (hex >= 0x41 && hex <= 0x46) ||
              (hex >= 0x61 && hex <= 0x66);
            if (!isHex) {
              throw new ExtJsonParseError(
                "invalid_json",
                `Invalid hex digit in Unicode escape at offset ${pos + i}`,
              );
            }
          }
          pos += 5;
        } else if (
          esc === 0x22 ||
          esc === 0x5c ||
          esc === 0x2f ||
          esc === 0x62 ||
          esc === 0x66 ||
          esc === 0x6e ||
          esc === 0x72 ||
          esc === 0x74
        ) {
          pos += 1;
        } else {
          throw new ExtJsonParseError("invalid_json", `Invalid escape sequence at offset ${pos}`);
        }
      } else {
        pos += 1;
      }
    }
    throw new ExtJsonParseError("invalid_json", `Unterminated string starting at offset ${start}`);
  }

  function parseNumber(): bigint | RawJsonFloat {
    const start = pos;
    let isNegative = false;
    if (text.charCodeAt(pos) === 0x2d) {
      if (!allowNegative) {
        throw new ExtJsonParseError(
          "invalid_number",
          `Negative numbers and -0 are not allowed at offset ${pos}`,
        );
      }
      isNegative = true;
      pos += 1;
      if (pos >= len) {
        throw new ExtJsonParseError("invalid_number", `Incomplete negative number at offset ${start}`);
      }
    }

    const first = text.charCodeAt(pos);
    if (first === 0x30) {
      pos += 1;
      if (pos < len) {
        const next = text.charCodeAt(pos);
        if (next >= 0x30 && next <= 0x39) {
          throw new ExtJsonParseError("invalid_number", `Leading zero at offset ${start}`);
        }
      }
    } else if (first >= 0x31 && first <= 0x39) {
      pos += 1;
      while (pos < len) {
        const code = text.charCodeAt(pos);
        if (code >= 0x30 && code <= 0x39) {
          pos += 1;
        } else {
          break;
        }
      }
    } else {
      throw new ExtJsonParseError("invalid_number", `Invalid number token at offset ${pos}`);
    }

    let isFloat = false;
    if (pos < len && text.charCodeAt(pos) === 0x2e) {
      if (!allowFloats) {
        throw new ExtJsonParseError(
          "invalid_number",
          `Fractional numbers are not allowed at offset ${pos}`,
        );
      }
      isFloat = true;
      pos += 1;
      if (pos >= len || text.charCodeAt(pos) < 0x30 || text.charCodeAt(pos) > 0x39) {
        throw new ExtJsonParseError("invalid_number", `Missing fractional digits at offset ${pos}`);
      }
      while (pos < len && text.charCodeAt(pos) >= 0x30 && text.charCodeAt(pos) <= 0x39) {
        pos += 1;
      }
    }

    if (pos < len && (text.charCodeAt(pos) === 0x65 || text.charCodeAt(pos) === 0x45)) {
      if (!allowFloats) {
        throw new ExtJsonParseError(
          "invalid_number",
          `Exponential numbers are not allowed at offset ${pos}`,
        );
      }
      isFloat = true;
      pos += 1;
      if (pos < len && (text.charCodeAt(pos) === 0x2b || text.charCodeAt(pos) === 0x2d)) {
        pos += 1;
      }
      if (pos >= len || text.charCodeAt(pos) < 0x30 || text.charCodeAt(pos) > 0x39) {
        throw new ExtJsonParseError("invalid_number", `Missing exponent digits at offset ${pos}`);
      }
      while (pos < len && text.charCodeAt(pos) >= 0x30 && text.charCodeAt(pos) <= 0x39) {
        pos += 1;
      }
    }

    const raw = text.slice(start, pos);
    if (isFloat) {
      return { __kind: "float", raw, value: Number(raw) };
    }
    if (isNegative && raw === "-0") {
      throw new ExtJsonParseError("invalid_number", `-0 is not allowed at offset ${start}`);
    }
    return BigInt(raw);
  }

  function parseObject(): ExtJsonObject {
    pos += 1;
    skipWhitespace();
    const map = new Map<string, ExtJsonValue>();
    if (pos < len && text.charCodeAt(pos) === 0x7d) {
      pos += 1;
      return map;
    }
    while (true) {
      skipWhitespace();
      if (pos >= len || text.charCodeAt(pos) !== 0x22) {
        throw new ExtJsonParseError("invalid_json", `Expected object key at offset ${pos}`);
      }
      const key = parseString();
      if (map.has(key)) {
        throw new ExtJsonParseError("duplicate_key", `Duplicate object key: ${JSON.stringify(key)}`);
      }
      skipWhitespace();
      if (pos >= len || text.charCodeAt(pos) !== 0x3a) {
        throw new ExtJsonParseError("invalid_json", `Expected ':' after key at offset ${pos}`);
      }
      pos += 1;
      skipWhitespace();
      const value = parseValue();
      map.set(key, value);
      skipWhitespace();
      if (pos >= len) {
        throw new ExtJsonParseError("invalid_json", "Unterminated object");
      }
      const ch = text.charCodeAt(pos);
      if (ch === 0x7d) {
        pos += 1;
        return map;
      }
      if (ch === 0x2c) {
        pos += 1;
        continue;
      }
      throw new ExtJsonParseError("invalid_json", `Expected ',' or '}' at offset ${pos}`);
    }
  }

  function parseArray(): readonly ExtJsonValue[] {
    pos += 1;
    skipWhitespace();
    const arr: ExtJsonValue[] = [];
    if (pos < len && text.charCodeAt(pos) === 0x5d) {
      pos += 1;
      return arr;
    }
    while (true) {
      skipWhitespace();
      arr.push(parseValue());
      skipWhitespace();
      if (pos >= len) {
        throw new ExtJsonParseError("invalid_json", "Unterminated array");
      }
      const ch = text.charCodeAt(pos);
      if (ch === 0x5d) {
        pos += 1;
        return arr;
      }
      if (ch === 0x2c) {
        pos += 1;
        continue;
      }
      throw new ExtJsonParseError("invalid_json", `Expected ',' or ']' at offset ${pos}`);
    }
  }

  function parseLiteral(literal: string, value: null | boolean): null | boolean {
    if (text.startsWith(literal, pos)) {
      pos += literal.length;
      return value;
    }
    throw new ExtJsonParseError("invalid_json", `Invalid token at offset ${pos}`);
  }

  function parseValue(): ExtJsonValue {
    skipWhitespace();
    if (pos >= len) {
      throw new ExtJsonParseError("invalid_json", "Unexpected end of JSON input");
    }
    const ch = text.charCodeAt(pos);
    if (ch === 0x7b) {
      return parseObject();
    }
    if (ch === 0x5b) {
      return parseArray();
    }
    if (ch === 0x22) {
      return parseString();
    }
    if (ch === 0x74) {
      return parseLiteral("true", true);
    }
    if (ch === 0x66) {
      return parseLiteral("false", false);
    }
    if (ch === 0x6e) {
      return parseLiteral("null", null);
    }
    if (ch === 0x2d || (ch >= 0x30 && ch <= 0x39)) {
      return parseNumber();
    }
    throw new ExtJsonParseError(
      "invalid_json",
      `Unexpected character '${text[pos] ?? ""}' at offset ${pos}`,
    );
  }

  const value = parseValue();
  skipWhitespace();
  if (pos !== len) {
    throw new ExtJsonParseError("invalid_json", `Unexpected trailing content at offset ${pos}`);
  }
  return value;
}

export function isJsonObject(value: ExtJsonValue | undefined): value is ExtJsonObject {
  return value instanceof Map;
}

export function isJsonFloat(value: ExtJsonValue | undefined): value is RawJsonFloat {
  return (
    typeof value === "object" &&
    value !== null &&
    !Array.isArray(value) &&
    !(value instanceof Map) &&
    "__kind" in value &&
    value.__kind === "float"
  );
}

export function extJsonDeepEqual(a: ExtJsonValue, b: ExtJsonValue): boolean {
  if (a === b) {
    return true;
  }
  if (typeof a !== typeof b) {
    return false;
  }
  if (isJsonFloat(a) || isJsonFloat(b)) {
    if (!isJsonFloat(a) || !isJsonFloat(b)) {
      return false;
    }
    return a.value === b.value;
  }
  if (Array.isArray(a) && Array.isArray(b)) {
    if (a.length !== b.length) {
      return false;
    }
    for (let i = 0; i < a.length; i += 1) {
      const av = a[i];
      const bv = b[i];
      if (av === undefined || bv === undefined || !extJsonDeepEqual(av, bv)) {
        return false;
      }
    }
    return true;
  }
  if (isJsonObject(a) && isJsonObject(b)) {
    if (a.size !== b.size) {
      return false;
    }
    for (const [k, av] of a.entries()) {
      if (!b.has(k)) {
        return false;
      }
      const bv = b.get(k);
      if (bv === undefined || !extJsonDeepEqual(av, bv)) {
        return false;
      }
    }
    return true;
  }
  return false;
}

/**
 * Safely reads a value using an RFC 6901 JSON Pointer (e.g., `/revisions/sqf/clone_head`).
 * Never executes expressions or code.
 */
export function resolveJsonPointer(root: ExtJsonValue, pointer: string): ExtJsonValue | undefined {
  if (pointer === "") {
    return root;
  }
  if (!pointer.startsWith("/")) {
    return undefined;
  }
  const parts = pointer
    .slice(1)
    .split("/")
    .map((p) => p.replace(/~1/g, "/").replace(/~0/g, "~"));
  let current: ExtJsonValue | undefined = root;
  for (const part of parts) {
    if (isJsonObject(current)) {
      if (!current.has(part)) {
        return undefined;
      }
      current = current.get(part);
    } else if (Array.isArray(current)) {
      if (!/^(0|[1-9][0-9]*)$/.test(part)) {
        return undefined;
      }
      const idx = Number(part);
      if (!Number.isSafeInteger(idx) || idx < 0 || idx >= current.length) {
        return undefined;
      }
      current = current[idx];
    } else {
      return undefined;
    }
  }
  return current;
}
