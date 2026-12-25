export type JsonValue =
  | null
  | boolean
  | bigint
  | string
  | readonly JsonValue[]
  | JsonObject;

export type JsonObject = ReadonlyMap<string, JsonValue>;

export class JsonParseError extends Error {
  constructor(message: string) {
    super(message);
    this.name = "JsonParseError";
  }
}

const utf8Decoder = new TextDecoder("utf-8", { fatal: true });

export function parseStrictJsonBytes(bytes: Uint8Array): JsonValue {
  let text: string;
  try {
    text = utf8Decoder.decode(bytes);
  } catch {
    throw new JsonParseError("Invalid UTF-8 byte sequence");
  }
  return parseStrictJson(text);
}

export function parseStrictJson(text: string): JsonValue {
  let pos = 0;
  const len = text.length;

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
      throw new JsonParseError(`Expected '"' at offset ${pos}`);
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
          throw new JsonParseError(`Invalid JSON string at offset ${start}`);
        }
      }
      if (code < 0x20) {
        throw new JsonParseError(`Unescaped control character in string at offset ${pos}`);
      }
      if (code === 0x5c) {
        pos += 1;
        if (pos >= len) {
          throw new JsonParseError(`Unterminated escape sequence at offset ${pos}`);
        }
        const esc = text.charCodeAt(pos);
        if (esc === 0x75) {
          // \uXXXX
          if (pos + 4 >= len) {
            throw new JsonParseError(`Incomplete Unicode escape at offset ${pos}`);
          }
          for (let i = 1; i <= 4; i += 1) {
            const hex = text.charCodeAt(pos + i);
            const isHex =
              (hex >= 0x30 && hex <= 0x39) ||
              (hex >= 0x41 && hex <= 0x46) ||
              (hex >= 0x61 && hex <= 0x66);
            if (!isHex) {
              throw new JsonParseError(`Invalid hex digit in Unicode escape at offset ${pos + i}`);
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
          throw new JsonParseError(`Invalid escape sequence at offset ${pos}`);
        }
      } else {
        pos += 1;
      }
    }
    throw new JsonParseError(`Unterminated string starting at offset ${start}`);
  }

  function parseInteger(): bigint {
    const start = pos;
    const first = text.charCodeAt(pos);
    if (first === 0x2d) {
      throw new JsonParseError(`Negative numbers and -0 are not allowed at offset ${pos}`);
    }
    if (first === 0x30) {
      pos += 1;
      if (pos < len) {
        const next = text.charCodeAt(pos);
        if (next >= 0x30 && next <= 0x39) {
          throw new JsonParseError(`Leading zero is not allowed at offset ${start}`);
        }
        if (next === 0x2e || next === 0x65 || next === 0x45) {
          throw new JsonParseError(`Fractional and exponential numbers are not allowed at offset ${start}`);
        }
      }
      return 0n;
    }
    if (first >= 0x31 && first <= 0x39) {
      pos += 1;
      while (pos < len) {
        const code = text.charCodeAt(pos);
        if (code >= 0x30 && code <= 0x39) {
          pos += 1;
        } else if (code === 0x2e || code === 0x65 || code === 0x45) {
          throw new JsonParseError(`Fractional and exponential numbers are not allowed at offset ${start}`);
        } else {
          break;
        }
      }
      return BigInt(text.slice(start, pos));
    }
    throw new JsonParseError(`Invalid number token at offset ${pos}`);
  }

  function parseObject(): JsonObject {
    pos += 1; // skip '{'
    skipWhitespace();
    const map = new Map<string, JsonValue>();
    if (pos < len && text.charCodeAt(pos) === 0x7d) {
      pos += 1;
      return map;
    }
    while (true) {
      skipWhitespace();
      if (pos >= len || text.charCodeAt(pos) !== 0x22) {
        throw new JsonParseError(`Expected object key string at offset ${pos}`);
      }
      const key = parseString();
      if (map.has(key)) {
        throw new JsonParseError(`Duplicate object key: ${JSON.stringify(key)}`);
      }
      skipWhitespace();
      if (pos >= len || text.charCodeAt(pos) !== 0x3a) {
        throw new JsonParseError(`Expected ':' after object key at offset ${pos}`);
      }
      pos += 1;
      skipWhitespace();
      const value = parseValue();
      map.set(key, value);
      skipWhitespace();
      if (pos >= len) {
        throw new JsonParseError("Unterminated object");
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
      throw new JsonParseError(`Expected ',' or '}' in object at offset ${pos}`);
    }
  }

  function parseArray(): readonly JsonValue[] {
    pos += 1; // skip '['
    skipWhitespace();
    const arr: JsonValue[] = [];
    if (pos < len && text.charCodeAt(pos) === 0x5d) {
      pos += 1;
      return arr;
    }
    while (true) {
      skipWhitespace();
      arr.push(parseValue());
      skipWhitespace();
      if (pos >= len) {
        throw new JsonParseError("Unterminated array");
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
      throw new JsonParseError(`Expected ',' or ']' in array at offset ${pos}`);
    }
  }

  function parseLiteral(literal: string, value: null | boolean): null | boolean {
    if (text.startsWith(literal, pos)) {
      pos += literal.length;
      return value;
    }
    throw new JsonParseError(`Invalid token at offset ${pos}`);
  }

  function parseValue(): JsonValue {
    skipWhitespace();
    if (pos >= len) {
      throw new JsonParseError("Unexpected end of JSON input");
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
      return parseInteger();
    }
    throw new JsonParseError(`Unexpected character '${text[pos] ?? ""}' at offset ${pos}`);
  }

  const value = parseValue();
  skipWhitespace();
  if (pos !== len) {
    throw new JsonParseError(`Unexpected trailing content at offset ${pos}`);
  }
  return value;
}
