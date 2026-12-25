import { createHash } from "node:crypto";
import { readFileSync } from "node:fs";

const utf8Decoder = new TextDecoder("utf-8", { fatal: true });

export const INT64_MAX = 9223372036854775807n;
export const SHA256_RE = /^[0-9a-f]{64}$/;
export const COMMIT_SHA_RE = /^(?:[0-9a-f]{40}|[0-9a-f]{64})$/;

export function isValidCommitSha(value) {
  return typeof value === "string" && COMMIT_SHA_RE.test(value);
}

export function sha256Bytes(bytes) {
  return createHash("sha256").update(bytes).digest("hex");
}

export function sha256File(filePath) {
  return sha256Bytes(readFileSync(filePath));
}

export function truncateUtf8Safe(text, maxBytes) {
  const buf = Buffer.from(text ?? "", "utf8");
  if (buf.byteLength <= maxBytes) {
    return { text: buf.toString("utf8"), truncated: false, byteLength: buf.byteLength };
  }
  let end = maxBytes;
  // Walk back over UTF-8 continuation bytes (10xxxxxx) to avoid splitting a code point.
  while (end > 0 && (buf[end] & 0xc0) === 0x80) {
    end -= 1;
  }
  return {
    text: buf.subarray(0, end).toString("utf8"),
    truncated: true,
    byteLength: buf.byteLength,
  };
}

// Standalone strict JSON parser preserving exact integers as bigint.
// Does NOT convert integers through Number.
export function parseExactJsonBytes(bytes) {
  const text = utf8Decoder.decode(bytes);
  let pos = 0;
  const len = text.length;

  function skipWs() {
    while (pos < len) {
      const c = text.charCodeAt(pos);
      if (c === 0x20 || c === 0x09 || c === 0x0a || c === 0x0d) pos += 1;
      else break;
    }
  }

  function parseString() {
    const start = pos;
    pos += 1;
    while (pos < len) {
      const c = text.charCodeAt(pos);
      if (c === 0x22) {
        pos += 1;
        return JSON.parse(text.slice(start, pos));
      }
      if (c < 0x20) throw new Error(`Unescaped control character at offset ${pos}`);
      if (c === 0x5c) {
        pos += 1;
        if (pos >= len) throw new Error(`Unterminated escape at offset ${pos}`);
        const esc = text.charCodeAt(pos);
        if (esc === 0x75) {
          if (pos + 4 >= len) throw new Error(`Incomplete unicode escape at offset ${pos}`);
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
          throw new Error(`Invalid escape at offset ${pos}`);
        }
      } else {
        pos += 1;
      }
    }
    throw new Error(`Unterminated string at offset ${start}`);
  }

  function parseInteger() {
    const start = pos;
    const first = text.charCodeAt(pos);
    if (first === 0x2d) {
      pos += 1;
      if (pos >= len) throw new Error(`Invalid negative number at offset ${start}`);
      const next = text.charCodeAt(pos);
      if (next === 0x30) {
        throw new Error(`Negative zero not allowed at offset ${start}`);
      }
      if (next < 0x31 || next > 0x39) {
        throw new Error(`Invalid negative integer at offset ${start}`);
      }
      pos += 1;
      while (pos < len) {
        const c = text.charCodeAt(pos);
        if (c >= 0x30 && c <= 0x39) pos += 1;
        else if (c === 0x2e || c === 0x65 || c === 0x45) {
          throw new Error(`Non-integer token not allowed at offset ${start}`);
        } else break;
      }
      return BigInt(text.slice(start, pos));
    }
    if (first === 0x30) {
      pos += 1;
      if (pos < len) {
        const next = text.charCodeAt(pos);
        if ((next >= 0x30 && next <= 0x39) || next === 0x2e || next === 0x65 || next === 0x45) {
          throw new Error(`Invalid integer token at offset ${start}`);
        }
      }
      return 0n;
    }
    if (first >= 0x31 && first <= 0x39) {
      pos += 1;
      while (pos < len) {
        const c = text.charCodeAt(pos);
        if (c >= 0x30 && c <= 0x39) pos += 1;
        else if (c === 0x2e || c === 0x65 || c === 0x45) {
          throw new Error(`Non-integer token not allowed at offset ${start}`);
        } else break;
      }
      return BigInt(text.slice(start, pos));
    }
    throw new Error(`Invalid number at offset ${pos}`);
  }

  function parseObject() {
    pos += 1;
    skipWs();
    const obj = Object.create(null);
    const seen = new Set();
    if (pos < len && text.charCodeAt(pos) === 0x7d) {
      pos += 1;
      return obj;
    }
    while (true) {
      skipWs();
      if (pos >= len || text.charCodeAt(pos) !== 0x22) {
        throw new Error(`Expected object key at offset ${pos}`);
      }
      const key = parseString();
      if (seen.has(key)) throw new Error(`Duplicate key: ${JSON.stringify(key)}`);
      seen.add(key);
      skipWs();
      if (pos >= len || text.charCodeAt(pos) !== 0x3a) {
        throw new Error(`Expected ':' at offset ${pos}`);
      }
      pos += 1;
      skipWs();
      obj[key] = parseValue();
      skipWs();
      if (pos >= len) throw new Error("Unterminated object");
      const ch = text.charCodeAt(pos);
      if (ch === 0x7d) {
        pos += 1;
        return obj;
      }
      if (ch === 0x2c) {
        pos += 1;
        continue;
      }
      throw new Error(`Expected ',' or '}' at offset ${pos}`);
    }
  }

  function parseArray() {
    pos += 1;
    skipWs();
    const arr = [];
    if (pos < len && text.charCodeAt(pos) === 0x5d) {
      pos += 1;
      return arr;
    }
    while (true) {
      skipWs();
      arr.push(parseValue());
      skipWs();
      if (pos >= len) throw new Error("Unterminated array");
      const ch = text.charCodeAt(pos);
      if (ch === 0x5d) {
        pos += 1;
        return arr;
      }
      if (ch === 0x2c) {
        pos += 1;
        continue;
      }
      throw new Error(`Expected ',' or ']' at offset ${pos}`);
    }
  }

  function parseValue() {
    skipWs();
    if (pos >= len) throw new Error("Unexpected end of JSON");
    const c = text.charCodeAt(pos);
    if (c === 0x7b) return parseObject();
    if (c === 0x5b) return parseArray();
    if (c === 0x22) return parseString();
    if (text.startsWith("true", pos)) {
      pos += 4;
      return true;
    }
    if (text.startsWith("false", pos)) {
      pos += 5;
      return false;
    }
    if (text.startsWith("null", pos)) {
      pos += 4;
      return null;
    }
    if (c === 0x2d || (c >= 0x30 && c <= 0x39)) return parseInteger();
    throw new Error(`Unexpected token at offset ${pos}`);
  }

  const value = parseValue();
  skipWs();
  if (pos !== len) throw new Error(`Trailing content at offset ${pos}`);
  return value;
}

export function serializeExactJson(value, indent = 2, depth = 0) {
  if (value === null) return "null";
  if (typeof value === "boolean") return value ? "true" : "false";
  if (typeof value === "bigint") return value.toString(10);
  if (typeof value === "number") {
    if (!Number.isFinite(value)) return "null";
    if (Number.isInteger(value)) return BigInt(value).toString(10);
    return String(value);
  }
  if (typeof value === "string") return JSON.stringify(value);
  const pad = indent > 0 ? " ".repeat(indent * depth) : "";
  const nextPad = indent > 0 ? " ".repeat(indent * (depth + 1)) : "";
  const sep = indent > 0 ? ",\n" : ",";
  const open = indent > 0 ? "{\n" : "{";
  const close = indent > 0 ? `\n${pad}}` : "}";
  const aOpen = indent > 0 ? "[\n" : "[";
  const aClose = indent > 0 ? `\n${pad}]` : "]";
  const colon = indent > 0 ? ": " : ":";
  if (Array.isArray(value)) {
    if (value.length === 0) return "[]";
    return `${aOpen}${value.map((v) => `${nextPad}${serializeExactJson(v, indent, depth + 1)}`).join(sep)}${aClose}`;
  }
  const keys = Object.keys(value);
  if (keys.length === 0) return "{}";
  return `${open}${keys
    .map((k) => `${nextPad}${JSON.stringify(k)}${colon}${serializeExactJson(value[k], indent, depth + 1)}`)
    .join(sep)}${close}`;
}

export function isPlainObject(val) {
  return val !== null && typeof val === "object" && !Array.isArray(val);
}

export function hasKey(obj, key) {
  return Object.prototype.hasOwnProperty.call(obj, key);
}

export function isNonEmptyString(val) {
  return typeof val === "string" && val.length > 0;
}

export function isInt64InRange(val, min, max) {
  return typeof val === "bigint" && val >= min && val <= max;
}
