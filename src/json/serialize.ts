export function serializeString(value: string): string {
  return JSON.stringify(value);
}

export function serializeInt64(value: bigint): string {
  return value.toString(10);
}

export function serializeNullableInt64(value: bigint | null): string {
  return value === null ? "null" : value.toString(10);
}

export function serializeBoolean(value: boolean): string {
  return value ? "true" : "false";
}

export function serializeStringArray(values: readonly string[]): string {
  return `[${values.map(serializeString).join(",")}]`;
}
