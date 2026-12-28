import { createHash } from "node:crypto";
import { compactVerify, importJWK } from "jose";
import {
  decodeStrictUtf8NoBom,
  isPositiveDecimalString,
  isBase64UrlSegment,
  parseStrictJwtJson,
  type JwtJsonValue,
} from "./strict-json.js";
import {
  LOCAL_TEST_ISSUER,
  MAX_JWT_BYTES,
  ReceiverConfigError,
  type JwkPublicInput,
  type PolicyInput,
  type RejectReason,
} from "./types.js";

export function sha256Hex(input: Uint8Array | string): string {
  return createHash("sha256").update(input).digest("hex");
}

const FORBIDDEN_JWK_PRIVATE_FIELDS = new Set(["d", "p", "q", "dp", "dq", "qi", "oth", "k"]);
const FORBIDDEN_HEADER_FIELDS = new Set(["jku", "jwk", "x5u", "x5c", "crit"]);

export interface ValidatedJwk {
  readonly kty: "RSA";
  readonly n: string;
  readonly e: string;
  readonly kid: string;
  readonly alg: "RS256";
  readonly use: "sig";
}

export interface ValidatedPolicy {
  readonly repository: PolicyInput["repository"];
  readonly iss: string;
  readonly sub: string;
  readonly version: string;
  readonly keysByKid: Map<string, ValidatedJwk>;
  readonly refreshKeys: (() => readonly JwkPublicInput[] | Promise<readonly JwkPublicInput[]>) | undefined;
}

function validatePublicJwk(raw: unknown): ValidatedJwk {
  if (raw === null || typeof raw !== "object" || Array.isArray(raw)) {
    throw new ReceiverConfigError("config", "Invalid JWK entry");
  }
  const obj = raw as Record<string, unknown>;
  for (const field of FORBIDDEN_JWK_PRIVATE_FIELDS) {
    if (field in obj) {
      throw new ReceiverConfigError("config", "Private key material is forbidden in policy");
    }
  }
  if (obj.kty !== "RSA") {
    throw new ReceiverConfigError("config", "Only RSA public JWK keys are allowed");
  }
  if (typeof obj.n !== "string" || obj.n.length === 0) {
    throw new ReceiverConfigError("config", "JWK missing modulus");
  }
  if (typeof obj.e !== "string" || obj.e.length === 0) {
    throw new ReceiverConfigError("config", "JWK missing exponent");
  }
  if (typeof obj.kid !== "string" || obj.kid.length === 0) {
    throw new ReceiverConfigError("config", "JWK missing kid");
  }
  if (obj.alg !== undefined && obj.alg !== "RS256") {
    throw new ReceiverConfigError("config", "Only RS256 JWK algorithm is allowed");
  }
  if (obj.use !== undefined && obj.use !== "sig") {
    throw new ReceiverConfigError("config", "Only sig JWK use is allowed");
  }
  return {
    kty: "RSA",
    n: obj.n,
    e: obj.e,
    kid: obj.kid,
    alg: "RS256",
    use: "sig",
  };
}

function buildKeyMap(keys: readonly JwkPublicInput[]): Map<string, ValidatedJwk> {
  if (!Array.isArray(keys) || keys.length === 0) {
    throw new ReceiverConfigError("config", "Policy keys must be a non-empty array");
  }
  const map = new Map<string, ValidatedJwk>();
  for (const rawKey of keys) {
    const validated = validatePublicJwk(rawKey);
    if (map.has(validated.kid)) {
      throw new ReceiverConfigError("config", "Duplicate kid in trusted keyset");
    }
    map.set(validated.kid, validated);
  }
  return map;
}

export function validatePolicy(policy: PolicyInput): ValidatedPolicy {
  if (policy === null || typeof policy !== "object") {
    throw new ReceiverConfigError("config", "Policy must be an object");
  }
  if (policy.mode !== undefined && policy.mode !== "local-test") {
    throw new ReceiverConfigError("config", "Only local-test mode is allowed");
  }
  if (policy.iss !== LOCAL_TEST_ISSUER) {
    throw new ReceiverConfigError("config", "Only local test issuer is allowed");
  }
  if (typeof policy.sub !== "string" || policy.sub.length === 0) {
    throw new ReceiverConfigError("config", "Policy sub must be a non-empty string");
  }
  if (typeof policy.version !== "string" || policy.version.length === 0) {
    throw new ReceiverConfigError("config", "Policy version must be a non-empty string");
  }
  if (policy.refreshKeys !== undefined && typeof policy.refreshKeys !== "function") {
    throw new ReceiverConfigError("config", "Policy refreshKeys must be a function");
  }
  const binding = policy.repository;
  if (!binding || typeof binding !== "object" || Array.isArray(binding)) {
    throw new ReceiverConfigError("config", "Repository binding required");
  }
  const { repository_id, repository_owner_id, format } = binding;
  if (
    !isPositiveDecimalString(repository_id) ||
    !isPositiveDecimalString(repository_owner_id) ||
    (format !== "git-sha1" && format !== "git-sha256")
  ) {
    throw new ReceiverConfigError("config", "Invalid repository binding");
  }
  const keysByKid = buildKeyMap(policy.keys);
  return {
    repository: { repository_id, repository_owner_id, format },
    iss: policy.iss,
    sub: policy.sub,
    version: policy.version,
    keysByKid,
    refreshKeys: policy.refreshKeys,
  };
}

export type JwtVerifyResult =
  | { readonly ok: true; readonly payload: ReadonlyMap<string, JwtJsonValue> }
  | { readonly ok: false; readonly reason: RejectReason };

function decodeJwtSegmentJson(segment: string): ReadonlyMap<string, JwtJsonValue> | null {
  if (!isBase64UrlSegment(segment)) {
    return null;
  }
  const bytes = Buffer.from(segment, "base64url");
  if (bytes.toString("base64url") !== segment) {
    return null;
  }
  try {
    const text = decodeStrictUtf8NoBom(bytes, MAX_JWT_BYTES);
    const parsed = parseStrictJwtJson(text);
    return parsed instanceof Map ? parsed : null;
  } catch {
    return null;
  }
}

export async function verifyJwtWithPolicy(
  jwtRaw: string,
  policy: ValidatedPolicy,
): Promise<JwtVerifyResult> {
  if (typeof jwtRaw !== "string") {
    return { ok: false, reason: "token_format" };
  }
  const jwtBytes = Buffer.from(jwtRaw, "utf8");
  if (jwtBytes.byteLength === 0 || jwtBytes.byteLength > MAX_JWT_BYTES) {
    return { ok: false, reason: "token_format" };
  }
  if (/\s/.test(jwtRaw)) {
    return { ok: false, reason: "token_format" };
  }
  const parts = jwtRaw.split(".");
  if (parts.length !== 3) {
    return { ok: false, reason: "token_format" };
  }
  const [headerSeg, payloadSeg, sigSeg] = parts;
  if (!headerSeg || !payloadSeg || !sigSeg) {
    return { ok: false, reason: "token_format" };
  }
  if (!isBase64UrlSegment(sigSeg)) {
    return { ok: false, reason: "token_format" };
  }

  const header = decodeJwtSegmentJson(headerSeg);
  if (header === null) {
    return { ok: false, reason: "token_format" };
  }
  for (const forbidden of FORBIDDEN_HEADER_FIELDS) {
    if (header.has(forbidden)) {
      return { ok: false, reason: "token_format" };
    }
  }
  const alg = header.get("alg");
  if (typeof alg !== "string") {
    return { ok: false, reason: "token_format" };
  }
  if (alg !== "RS256") {
    return { ok: false, reason: "algorithm" };
  }
  const typ = header.get("typ");
  if (typ !== undefined && typ !== "JWT") {
    return { ok: false, reason: "token_format" };
  }
  const kid = header.get("kid");
  if (typeof kid !== "string" || kid.length === 0) {
    return { ok: false, reason: "key_unknown" };
  }

  const payload = decodeJwtSegmentJson(payloadSeg);
  if (payload === null) {
    return { ok: false, reason: "token_format" };
  }

  let matchedKey = policy.keysByKid.get(kid);
  if (!matchedKey && policy.refreshKeys !== undefined) {
    try {
      const refreshed = await policy.refreshKeys();
      const refreshedMap = buildKeyMap(refreshed);
      policy.keysByKid.clear();
      for (const [k, v] of refreshedMap.entries()) {
        policy.keysByKid.set(k, v);
      }
      matchedKey = policy.keysByKid.get(kid);
    } catch {
      return { ok: false, reason: "key_unknown" };
    }
  }
  if (!matchedKey) {
    return { ok: false, reason: "key_unknown" };
  }

  try {
    const keyLike = await importJWK(
      {
        kty: matchedKey.kty,
        n: matchedKey.n,
        e: matchedKey.e,
        kid: matchedKey.kid,
        alg: matchedKey.alg,
        use: matchedKey.use,
      },
      "RS256",
    );
    await compactVerify(jwtBytes, keyLike, { algorithms: ["RS256"] });
  } catch {
    return { ok: false, reason: "signature" };
  }

  return { ok: true, payload };
}
