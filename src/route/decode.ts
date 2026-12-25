import {
  JsonParseError,
  parseStrictJsonBytes,
  type JsonObject,
  type JsonValue,
} from "../json/parse.js";
import {
  ROUTE_VERSION,
  type BudgetEvent,
  type CandidateEvent,
  type CiBuildInfo,
  type CiSnapshotEvent,
  type ImpactEvent,
  type ObservationEvent,
  type ObservationResult,
  type ReferenceEvent,
  type RequestEvent,
  type RouteEvent,
  type RouteInput,
  type TransitionEvent,
} from "./types.js";

const MAX_SAFE_BIGINT = BigInt(Number.MAX_SAFE_INTEGER);

const ROOT_KEYS = ["version", "task_id", "events"] as const;
const BASE_EVENT_KEYS = ["delivery_id", "message_id", "kind", "candidate_id", "revision"] as const;

const IMPACT_KEYS = [...BASE_EVENT_KEYS, "planned", "actual", "requirements"] as const;
const CANDIDATE_KEYS = [...BASE_EVENT_KEYS, "required"] as const;
const OBSERVATION_REQUIRED_KEYS = [
  ...BASE_EVENT_KEYS,
  "check",
  "request_id",
  "attempt",
  "result",
] as const;
const OBSERVATION_OPTIONAL_KEYS = ["cause", "parents"] as const;
const REQUEST_KEYS = [...BASE_EVENT_KEYS, "request_id", "check"] as const;
const BUDGET_KEYS = [...BASE_EVENT_KEYS, "remaining", "check"] as const;
const REFERENCE_KEYS = [
  ...BASE_EVENT_KEYS,
  "baseline_id",
  "changed_by",
  "consumers",
  "claim",
] as const;
const TRANSITION_REQUIRED_KEYS = [
  ...BASE_EVENT_KEYS,
  "transition_id",
  "action",
  "mandate",
  "effect",
] as const;
const TRANSITION_OPTIONAL_KEYS = ["production", "coverage", "gate"] as const;
const CI_SNAPSHOT_KEYS = [
  ...BASE_EVENT_KEYS,
  "run_id",
  "attempt",
  "build",
  "execution_reason",
  "behavior",
  "evidence_usable",
  "records",
] as const;
const CI_BUILD_KEYS = ["failure_reason", "package"] as const;

export class RouteDecodeError extends Error {
  constructor(message: string) {
    super(message);
    this.name = "RouteDecodeError";
  }
}

function assertKeys(
  obj: JsonObject,
  required: readonly string[],
  optional: readonly string[],
  path: string,
): void {
  const allowed = new Set<string>([...required, ...optional]);
  const missing = required.filter((k) => !obj.has(k));
  const extra = [...obj.keys()].filter((k) => !allowed.has(k));
  if (missing.length > 0 || extra.length > 0) {
    const parts: string[] = [];
    if (missing.length > 0) parts.push(`missing: ${missing.join(", ")}`);
    if (extra.length > 0) parts.push(`unexpected: ${extra.join(", ")}`);
    throw new RouteDecodeError(`${path}: invalid fields (${parts.join("; ")})`);
  }
}

function requireObject(value: JsonValue | undefined, path: string): JsonObject {
  if (!(value instanceof Map)) {
    throw new RouteDecodeError(`${path}: must be an object`);
  }
  return value;
}

function requireNonEmptyString(value: JsonValue | undefined, path: string): string {
  if (typeof value !== "string" || value.length === 0) {
    throw new RouteDecodeError(`${path}: must be a non-empty string`);
  }
  return value;
}

function requireBoolean(value: JsonValue | undefined, path: string): boolean {
  if (typeof value !== "boolean") {
    throw new RouteDecodeError(`${path}: must be a boolean`);
  }
  return value;
}

function requireNonNegativeSafeInt(value: JsonValue | undefined, path: string): bigint {
  if (typeof value !== "bigint") {
    throw new RouteDecodeError(`${path}: must be a non-negative safe integer`);
  }
  if (value < 0n || value > MAX_SAFE_BIGINT) {
    throw new RouteDecodeError(`${path}: must be in range [0, ${MAX_SAFE_BIGINT}]`);
  }
  return value;
}

function requireStringArray(value: JsonValue | undefined, path: string): readonly string[] {
  if (!Array.isArray(value)) {
    throw new RouteDecodeError(`${path}: must be an array of non-empty strings`);
  }
  return value.map((item, i) => requireNonEmptyString(item, `${path}[${i}]`));
}

function requireStringMap(value: JsonValue | undefined, path: string): ReadonlyMap<string, string> {
  const obj = requireObject(value, path);
  const map = new Map<string, string>();
  for (const [k, v] of obj.entries()) {
    if (k.length === 0) {
      throw new RouteDecodeError(`${path}: keys must be non-empty strings`);
    }
    map.set(k, requireNonEmptyString(v, `${path}.${k}`));
  }
  return map;
}

function requireStringArrayMap(
  value: JsonValue | undefined,
  path: string,
): ReadonlyMap<string, readonly string[]> {
  const obj = requireObject(value, path);
  const map = new Map<string, readonly string[]>();
  for (const [k, v] of obj.entries()) {
    if (k.length === 0) {
      throw new RouteDecodeError(`${path}: keys must be non-empty strings`);
    }
    map.set(k, requireStringArray(v, `${path}.${k}`));
  }
  return map;
}

function decodeObservationResult(value: JsonValue | undefined, path: string): ObservationResult {
  if (value === "Pass" || value === "Fail" || value === "Not Evaluated") {
    return value;
  }
  throw new RouteDecodeError(`${path}: must be 'Pass', 'Fail', or 'Not Evaluated'`);
}

function decodeEvent(value: JsonValue | undefined, index: number): RouteEvent {
  const path = `events[${index}]`;
  const obj = requireObject(value, path);
  const kindRaw = requireNonEmptyString(obj.get("kind"), `${path}.kind`);
  const delivery_id = requireNonEmptyString(obj.get("delivery_id"), `${path}.delivery_id`);
  const message_id = requireNonEmptyString(obj.get("message_id"), `${path}.message_id`);
  const candidate_id = requireNonEmptyString(obj.get("candidate_id"), `${path}.candidate_id`);
  const revision = requireNonEmptyString(obj.get("revision"), `${path}.revision`);

  const base = { delivery_id, message_id, candidate_id, revision };

  switch (kindRaw) {
    case "impact": {
      assertKeys(obj, IMPACT_KEYS, [], path);
      const planned = requireStringArray(obj.get("planned"), `${path}.planned`);
      const actual = requireStringArray(obj.get("actual"), `${path}.actual`);
      const requirements = requireStringArrayMap(obj.get("requirements"), `${path}.requirements`);
      for (const [listName, components] of [
        ["planned", planned],
        ["actual", actual],
      ] as const) {
        for (let i = 0; i < components.length; i += 1) {
          const comp = components[i];
          if (comp !== undefined && !requirements.has(comp)) {
            throw new RouteDecodeError(
              `${path}.requirements.${comp}: missing requirements mapping for ${listName}[${i}] component '${comp}'`,
            );
          }
        }
      }
      const event: ImpactEvent = {
        ...base,
        kind: "impact",
        planned,
        actual,
        requirements,
      };
      return event;
    }
    case "candidate": {
      assertKeys(obj, CANDIDATE_KEYS, [], path);
      const event: CandidateEvent = {
        ...base,
        kind: "candidate",
        required: requireStringArray(obj.get("required"), `${path}.required`),
      };
      return event;
    }
    case "observation": {
      assertKeys(obj, OBSERVATION_REQUIRED_KEYS, OBSERVATION_OPTIONAL_KEYS, path);
      const result = decodeObservationResult(obj.get("result"), `${path}.result`);
      const hasCause = obj.has("cause");
      const cause = hasCause ? requireNonEmptyString(obj.get("cause"), `${path}.cause`) : undefined;
      if (result === "Not Evaluated") {
        if (cause !== "environment_unavailable") {
          throw new RouteDecodeError(
            `${path}.cause: unsupported combination (result='Not Evaluated' requires cause='environment_unavailable')`,
          );
        }
      } else if (hasCause) {
        throw new RouteDecodeError(
          `${path}.cause: unsupported combination (cause is only allowed when result='Not Evaluated')`,
        );
      }
      const hasParents = obj.has("parents");
      const parents = hasParents
        ? requireStringArray(obj.get("parents"), `${path}.parents`)
        : undefined;
      const event: ObservationEvent = {
        ...base,
        kind: "observation",
        check: requireNonEmptyString(obj.get("check"), `${path}.check`),
        request_id: requireNonEmptyString(obj.get("request_id"), `${path}.request_id`),
        attempt: requireNonEmptyString(obj.get("attempt"), `${path}.attempt`),
        result,
        ...(cause !== undefined ? { cause } : {}),
        ...(parents !== undefined ? { parents } : {}),
      };
      return event;
    }
    case "request": {
      assertKeys(obj, REQUEST_KEYS, [], path);
      const event: RequestEvent = {
        ...base,
        kind: "request",
        request_id: requireNonEmptyString(obj.get("request_id"), `${path}.request_id`),
        check: requireNonEmptyString(obj.get("check"), `${path}.check`),
      };
      return event;
    }
    case "budget": {
      assertKeys(obj, BUDGET_KEYS, [], path);
      const event: BudgetEvent = {
        ...base,
        kind: "budget",
        remaining: requireNonNegativeSafeInt(obj.get("remaining"), `${path}.remaining`),
        check: requireNonEmptyString(obj.get("check"), `${path}.check`),
      };
      return event;
    }
    case "reference": {
      assertKeys(obj, REFERENCE_KEYS, [], path);
      const event: ReferenceEvent = {
        ...base,
        kind: "reference",
        baseline_id: requireNonEmptyString(obj.get("baseline_id"), `${path}.baseline_id`),
        changed_by: requireNonEmptyString(obj.get("changed_by"), `${path}.changed_by`),
        consumers: requireStringArray(obj.get("consumers"), `${path}.consumers`),
        claim: requireNonEmptyString(obj.get("claim"), `${path}.claim`),
      };
      return event;
    }
    case "transition": {
      assertKeys(obj, TRANSITION_REQUIRED_KEYS, TRANSITION_OPTIONAL_KEYS, path);
      const production = obj.has("production")
        ? requireNonEmptyString(obj.get("production"), `${path}.production`)
        : undefined;
      const coverage = obj.has("coverage")
        ? requireNonEmptyString(obj.get("coverage"), `${path}.coverage`)
        : undefined;
      const gate = obj.has("gate")
        ? requireNonEmptyString(obj.get("gate"), `${path}.gate`)
        : undefined;
      const event: TransitionEvent = {
        ...base,
        kind: "transition",
        transition_id: requireNonEmptyString(obj.get("transition_id"), `${path}.transition_id`),
        action: requireNonEmptyString(obj.get("action"), `${path}.action`),
        mandate: requireNonEmptyString(obj.get("mandate"), `${path}.mandate`),
        effect: requireNonEmptyString(obj.get("effect"), `${path}.effect`),
        ...(production !== undefined ? { production } : {}),
        ...(coverage !== undefined ? { coverage } : {}),
        ...(gate !== undefined ? { gate } : {}),
      };
      return event;
    }
    case "ci_snapshot": {
      assertKeys(obj, CI_SNAPSHOT_KEYS, [], path);
      const buildRaw = obj.get("build");
      let build: CiBuildInfo | null;
      if (buildRaw === null) {
        build = null;
      } else {
        const buildObj = requireObject(buildRaw, `${path}.build`);
        assertKeys(buildObj, CI_BUILD_KEYS, [], `${path}.build`);
        const pkgRaw = buildObj.get("package");
        const pkg = pkgRaw === null ? null : requireNonEmptyString(pkgRaw, `${path}.build.package`);
        build = {
          failure_reason: requireNonEmptyString(
            buildObj.get("failure_reason"),
            `${path}.build.failure_reason`,
          ),
          package: pkg,
        };
      }
      const event: CiSnapshotEvent = {
        ...base,
        kind: "ci_snapshot",
        run_id: requireNonEmptyString(obj.get("run_id"), `${path}.run_id`),
        attempt: requireNonEmptyString(obj.get("attempt"), `${path}.attempt`),
        build,
        execution_reason: requireNonEmptyString(
          obj.get("execution_reason"),
          `${path}.execution_reason`,
        ),
        behavior: requireNonEmptyString(obj.get("behavior"), `${path}.behavior`),
        evidence_usable: requireBoolean(obj.get("evidence_usable"), `${path}.evidence_usable`),
        records: requireStringMap(obj.get("records"), `${path}.records`),
      };
      return event;
    }
    default:
      throw new RouteDecodeError(`${path}.kind: unsupported event kind '${kindRaw}'`);
  }
}

export function decodeRouteInputBytes(bytes: Uint8Array): RouteInput {
  let root: JsonValue;
  try {
    root = parseStrictJsonBytes(bytes);
  } catch (err: unknown) {
    if (err instanceof JsonParseError) {
      throw new RouteDecodeError(err.message);
    }
    throw err;
  }

  const rootObj = requireObject(root, "$");
  assertKeys(rootObj, ROOT_KEYS, [], "$");

  const version = requireNonEmptyString(rootObj.get("version"), "version");
  if (version !== ROUTE_VERSION) {
    throw new RouteDecodeError(`version: expected '${ROUTE_VERSION}', got '${version}'`);
  }

  const task_id = requireNonEmptyString(rootObj.get("task_id"), "task_id");
  const eventsRaw = rootObj.get("events");
  if (!Array.isArray(eventsRaw) || eventsRaw.length === 0) {
    throw new RouteDecodeError("events: must be a non-empty array");
  }

  const events: RouteEvent[] = [];
  const seenDeliveries = new Set<string>();
  for (let i = 0; i < eventsRaw.length; i += 1) {
    const event = decodeEvent(eventsRaw[i], i);
    if (seenDeliveries.has(event.delivery_id)) {
      throw new RouteDecodeError(
        `events[${i}].delivery_id: duplicate delivery_id '${event.delivery_id}'`,
      );
    }
    seenDeliveries.add(event.delivery_id);
    events.push(event);
  }

  return {
    version: ROUTE_VERSION,
    task_id,
    events,
  };
}
