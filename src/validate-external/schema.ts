import { readFileSync } from "node:fs";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";
import {
  type ExtJsonObject,
  type ExtJsonValue,
  extJsonDeepEqual,
  isJsonFloat,
  isJsonObject,
  parseExtJsonBytes,
  resolveJsonPointer,
} from "./json.js";
import { isValidUtcDateTimeString } from "./time.js";

export interface SchemaError {
  readonly field: string;
  readonly code: string;
  readonly message: string;
}

let cachedSchema: ExtJsonObject | null = null;

export function getBundledSchemaPath(): string {
  const here = dirname(fileURLToPath(import.meta.url));
  return join(here, "external-project.schema.json");
}

export function loadBundledSchema(): ExtJsonObject {
  if (cachedSchema !== null) {
    return cachedSchema;
  }
  const schemaPath = getBundledSchemaPath();
  const bytes = readFileSync(schemaPath);
  const parsed = parseExtJsonBytes(bytes, { allowFloats: false, allowNegative: false });
  if (!isJsonObject(parsed)) {
    throw new Error("Bundled external-project.schema.json must be a JSON object");
  }
  cachedSchema = parsed;
  return parsed;
}

function jsonTypeMatches(value: ExtJsonValue, expectedType: string): boolean {
  switch (expectedType) {
    case "object":
      return isJsonObject(value);
    case "array":
      return Array.isArray(value);
    case "string":
      return typeof value === "string";
    case "boolean":
      return typeof value === "boolean";
    case "null":
      return value === null;
    case "integer":
      return typeof value === "bigint";
    case "number":
      return typeof value === "bigint" || isJsonFloat(value);
    default:
      return false;
  }
}

function formatField(path: string): string {
  return path.length === 0 ? "$" : path;
}

function validateAgainstSubschema(
  rootSchema: ExtJsonObject,
  schema: ExtJsonObject,
  value: ExtJsonValue,
  path: string,
  errors: SchemaError[],
): boolean {
  const startLen = errors.length;

  // $ref (local JSON pointer only — NEVER fetch external URIs)
  const refVal = schema.get("$ref");
  if (typeof refVal === "string") {
    if (!refVal.startsWith("#")) {
      errors.push({
        field: formatField(path),
        code: "unsupported_schema_ref",
        message: `Зовнішнє посилання схеми заборонено: ${refVal}`,
      });
      return false;
    }
    const target = resolveJsonPointer(rootSchema, refVal.slice(1));
    if (!isJsonObject(target)) {
      errors.push({
        field: formatField(path),
        code: "invalid_schema_ref",
        message: `Не знайдено локальне посилання схеми: ${refVal}`,
      });
      return false;
    }
    validateAgainstSubschema(rootSchema, target, value, path, errors);
  }

  // const
  if (schema.has("const")) {
    const expected = schema.get("const")!;
    if (!extJsonDeepEqual(value, expected)) {
      errors.push({
        field: formatField(path),
        code: "schema_const",
        message: `Значення не відповідає очікуваній константі`,
      });
    }
  }

  // enum
  const enumVal = schema.get("enum");
  if (Array.isArray(enumVal)) {
    const ok = enumVal.some((item) => extJsonDeepEqual(value, item));
    if (!ok) {
      errors.push({
        field: formatField(path),
        code: "schema_enum",
        message: `Значення не входить до дозволеного переліку`,
      });
    }
  }

  // type
  const typeVal = schema.get("type");
  if (typeof typeVal === "string") {
    if (!jsonTypeMatches(value, typeVal)) {
      errors.push({
        field: formatField(path),
        code: "schema_type",
        message: `Очікується тип ${typeVal}`,
      });
      return false;
    }
  } else if (Array.isArray(typeVal)) {
    const ok = typeVal.some(
      (t) => typeof t === "string" && jsonTypeMatches(value, t),
    );
    if (!ok) {
      errors.push({
        field: formatField(path),
        code: "schema_type",
        message: `Значення не відповідає дозволеним типам`,
      });
      return false;
    }
  }

  // string keywords
  if (typeof value === "string") {
    const minLength = schema.get("minLength");
    if (typeof minLength === "bigint" && BigInt([...value].length) < minLength) {
      errors.push({
        field: formatField(path),
        code: "schema_min_length",
        message: `Рядок коротший за мінімальну довжину ${minLength}`,
      });
    }
    const pattern = schema.get("pattern");
    if (typeof pattern === "string") {
      const re = new RegExp(pattern, "u");
      if (!re.test(value)) {
        errors.push({
          field: formatField(path),
          code: "schema_pattern",
          message: `Рядок не відповідає шаблону`,
        });
      }
    }
    const format = schema.get("format");
    if (format === "date-time") {
      if (!isValidUtcDateTimeString(value)) {
        errors.push({
          field: formatField(path),
          code: "schema_format_datetime",
          message: `Некоректна календарна дата/час UTC`,
        });
      }
    }
  }

  // integer/number keywords
  if (typeof value === "bigint") {
    const minimum = schema.get("minimum");
    if (typeof minimum === "bigint" && value < minimum) {
      errors.push({
        field: formatField(path),
        code: "schema_minimum",
        message: `Значення менше за мінімальне ${minimum}`,
      });
    }
  }

  // array keywords
  if (Array.isArray(value)) {
    const minItems = schema.get("minItems");
    if (typeof minItems === "bigint" && BigInt(value.length) < minItems) {
      errors.push({
        field: formatField(path),
        code: "schema_min_items",
        message: `Масив містить менше елементів, ніж ${minItems}`,
      });
    }
    const uniqueItems = schema.get("uniqueItems");
    if (uniqueItems === true) {
      for (let i = 0; i < value.length; i += 1) {
        const vi = value[i]!;
        for (let j = i + 1; j < value.length; j += 1) {
          if (extJsonDeepEqual(vi, value[j]!)) {
            errors.push({
              field: formatField(path),
              code: "schema_unique_items",
              message: `Масив містить дублікат елемента (індекси ${i} і ${j})`,
            });
            break;
          }
        }
      }
    }
    const items = schema.get("items");
    if (isJsonObject(items)) {
      for (let i = 0; i < value.length; i += 1) {
        const itemPath = path.length === 0 ? String(i) : `${path}.${i}`;
        validateAgainstSubschema(rootSchema, items, value[i]!, itemPath, errors);
      }
    }
  }

  // object keywords
  if (isJsonObject(value)) {
    const minProperties = schema.get("minProperties");
    if (typeof minProperties === "bigint" && BigInt(value.size) < minProperties) {
      errors.push({
        field: formatField(path),
        code: "schema_min_properties",
        message: `Об'єкт містить менше полів, ніж ${minProperties}`,
      });
    }
    const required = schema.get("required");
    if (Array.isArray(required)) {
      for (const reqKey of required) {
        if (typeof reqKey === "string" && !value.has(reqKey)) {
          const reqPath = path.length === 0 ? reqKey : `${path}.${reqKey}`;
          errors.push({
            field: reqPath,
            code: "schema_required",
            message: `Відсутнє обов'язкове поле`,
          });
        }
      }
    }
    const properties = schema.get("properties");
    const propsMap = isJsonObject(properties) ? properties : null;
    const additional = schema.get("additionalProperties");

    for (const [k, v] of value.entries()) {
      const propPath = path.length === 0 ? k : `${path}.${k}`;
      if (propsMap !== null && propsMap.has(k)) {
        const propSchema = propsMap.get(k);
        if (isJsonObject(propSchema)) {
          validateAgainstSubschema(rootSchema, propSchema, v, propPath, errors);
        }
      } else if (additional === false) {
        errors.push({
          field: propPath,
          code: "schema_additional_property",
          message: `Невідоме поле '${k}' не дозволене схемою`,
        });
      } else if (isJsonObject(additional)) {
        validateAgainstSubschema(rootSchema, additional, v, propPath, errors);
      }
    }
  }

  // allOf
  const allOf = schema.get("allOf");
  if (Array.isArray(allOf)) {
    for (const sub of allOf) {
      if (isJsonObject(sub)) {
        validateAgainstSubschema(rootSchema, sub, value, path, errors);
      }
    }
  }

  // oneOf
  const oneOf = schema.get("oneOf");
  if (Array.isArray(oneOf)) {
    const branchErrors: SchemaError[][] = [];
    let matches = 0;
    for (const sub of oneOf) {
      if (!isJsonObject(sub)) {
        continue;
      }
      const localErrors: SchemaError[] = [];
      const ok = validateAgainstSubschema(rootSchema, sub, value, path, localErrors);
      branchErrors.push(localErrors);
      if (ok && localErrors.length === 0) {
        matches += 1;
      }
    }
    if (matches !== 1) {
      if (matches === 0 && branchErrors.length > 0) {
        // Surface the most specific branch error list (shortest non-empty)
        let best = branchErrors[0]!;
        for (const be of branchErrors) {
          if (be.length > 0 && be.length < best.length) {
            best = be;
          }
        }
        for (const err of best.slice(0, 5)) {
          errors.push(err);
        }
      } else {
        errors.push({
          field: formatField(path),
          code: "schema_one_of",
          message: `Значення повинно відповідати рівно одному варіанту oneOf (збігів: ${matches})`,
        });
      }
    }
  }

  // if / then / else
  const ifSchema = schema.get("if");
  if (isJsonObject(ifSchema)) {
    const condErrors: SchemaError[] = [];
    const matched = validateAgainstSubschema(rootSchema, ifSchema, value, path, condErrors);
    if (matched) {
      const thenSchema = schema.get("then");
      if (isJsonObject(thenSchema)) {
        validateAgainstSubschema(rootSchema, thenSchema, value, path, errors);
      }
    } else {
      const elseSchema = schema.get("else");
      if (isJsonObject(elseSchema)) {
        validateAgainstSubschema(rootSchema, elseSchema, value, path, errors);
      }
    }
  }

  return errors.length === startLen;
}

export function validateDocumentByKind(
  doc: ExtJsonValue,
  expectedKind: "delivery" | "report",
): SchemaError[] {
  const schema = loadBundledSchema();
  const defs = schema.get("$defs");
  if (!isJsonObject(defs)) {
    throw new Error("Bundled schema is missing $defs");
  }
  const targetDef = defs.get(expectedKind);
  if (!isJsonObject(targetDef)) {
    throw new Error(`Bundled schema is missing $defs.${expectedKind}`);
  }
  if (!isJsonObject(doc)) {
    return [
      {
        field: "$",
        code: "schema_type",
        message: `Документ ${expectedKind} має бути JSON-об'єктом`,
      },
    ];
  }
  const actualKind = doc.get("kind");
  if (actualKind !== expectedKind) {
    return [
      {
        field: "kind",
        code: "invalid_kind",
        message: `Очікується kind='${expectedKind}', отримано інше значення`,
      },
    ];
  }
  const errors: SchemaError[] = [];
  validateAgainstSubschema(schema, targetDef, doc, "", errors);
  return errors;
}
