import { randomUUID } from "node:crypto";
import { sha256Hex, validatePolicy, verifyJwtWithPolicy } from "./crypto.js";
import {
  parseStatementBytes,
  validateRegistrationInput,
  validateUploads,
} from "./schema.js";
import {
  isSafeUnixSeconds,
  isSha1Hex,
  isSha256Hex,
  isValidChallenge,
  parseJwtIntegerSeconds,
  type JwtJsonValue,
} from "./strict-json.js";
import { ReceiverStore } from "./store.js";
import {
  AUD_PREFIX,
  MAX_BODY_BYTES,
  SUPPORTED_EVENT_NAME,
  SUPPORTED_JOB_STATUS,
  SUPPORTED_RUNNER_ENV,
  type PublisherReceiver,
  type PublisherReceiverOptions,
  type ReceiptKey,
  type RegisterResult,
  type RegistrationInput,
  type RejectReason,
  type SafeReceipt,
  type StoredRegistration,
  type SubmitInput,
  type SubmitResult,
} from "./types.js";

function parseAudience(aud: JwtJsonValue | undefined): {
  readonly challenge: string;
  readonly bodySha256: string;
} | null {
  if (typeof aud !== "string") {
    return null;
  }
  if (!aud.startsWith(AUD_PREFIX)) {
    return null;
  }
  const rest = aud.slice(AUD_PREFIX.length);
  const colonIdx = rest.indexOf(":");
  if (colonIdx === -1 || rest.indexOf(":", colonIdx + 1) !== -1) {
    return null;
  }
  const challenge = rest.slice(0, colonIdx);
  const bodySha256 = rest.slice(colonIdx + 1);
  if (!isValidChallenge(challenge) || !isSha256Hex(bodySha256)) {
    return null;
  }
  return { challenge, bodySha256 };
}

function getStringClaim(
  payload: ReadonlyMap<string, JwtJsonValue>,
  key: string,
): string | null {
  const val = payload.get(key);
  return typeof val === "string" ? val : null;
}

export function createPublisherReceiver(
  options: PublisherReceiverOptions,
): PublisherReceiver {
  const policy = validatePolicy(options.policy);
  if (typeof options.clock !== "function") {
    throw new Error("clock function is required");
  }
  if (typeof options.dbPath !== "string" || options.dbPath.length === 0) {
    throw new Error("dbPath must be a non-empty string");
  }

  const store = new ReceiverStore(options.dbPath, options.busyTimeoutMs ?? 2000);
  const testHooks = options.testHooks;

  const binding = policy.repository;
  const validOid = binding.format === "git-sha1" ? isSha1Hex : isSha256Hex;
  function matchesRepository(reg: StoredRegistration): boolean {
    return reg.repository_id === binding.repository_id &&
      reg.repository_owner_id === binding.repository_owner_id &&
      validOid(reg.workflow_oid);
  }

  function register(input: RegistrationInput): RegisterResult {
    const registrationId = randomUUID();
    const validated = validateRegistrationInput(input, registrationId);
    if (validated === null || !matchesRepository(validated)) {
      return { ok: false, reason: "registration_invalid" };
    }
    return store.insertRegistration(validated);
  }

  function setActive(key: ReceiptKey, active: boolean): RegisterResult {
    return store.setRegistrationActive(key, active, binding);
  }

  function reject(reason: RejectReason): SubmitResult {
    return { outcome: "rejected", reason };
  }

  async function submit(input: SubmitInput): Promise<SubmitResult> {
    // Capture entry clock synchronously BEFORE any await (B13.17-01)
    const nowEntry = options.clock();
    if (!isSafeUnixSeconds(nowEntry)) {
      return reject("token_time");
    }

    if (input === null || typeof input !== "object") {
      return reject("body_format");
    }
    if (!(input.body instanceof Uint8Array)) {
      return reject("body_format");
    }
    // Check body size strictly BEFORE parsing or copying large buffers
    if (input.body.byteLength === 0 || input.body.byteLength > MAX_BODY_BYTES) {
      return reject("body_format");
    }
    // Defensive copy of body bytes so caller mutation during async work cannot alter verified data
    const bodyCopy = new Uint8Array(input.body);
    const bodySha256 = sha256Hex(bodyCopy);

    if (typeof input.jwt !== "string") {
      return reject("token_format");
    }
    const jwtCopy = input.jwt;

    // 1. Verify JWT format, header alg/kid, optional single local refresh, RS256 signature via jose
    const jwtResult = await verifyJwtWithPolicy(jwtCopy, policy);
    if (!jwtResult.ok) {
      return reject(jwtResult.reason);
    }

    if (testHooks?.afterJwtVerify) {
      await testHooks.afterJwtVerify();
    }

    const payload = jwtResult.payload;

    // 2. Check iss, sub, non-empty jti
    const iss = getStringClaim(payload, "iss");
    if (iss !== policy.iss) {
      return reject("issuer");
    }
    const sub = getStringClaim(payload, "sub");
    if (sub !== policy.sub) {
      return reject("subject");
    }
    const jti = getStringClaim(payload, "jti");
    if (jti === null || jti.length === 0) {
      return reject("token_format");
    }
    const jtiSha256 = sha256Hex(jti);

    // 3. Check token time claims (strict integer Unix seconds, zero skew) using entry clock
    const iat = parseJwtIntegerSeconds(payload.get("iat"));
    const nbf = parseJwtIntegerSeconds(payload.get("nbf"));
    const exp = parseJwtIntegerSeconds(payload.get("exp"));
    if (iat === null || nbf === null || exp === null) {
      return reject("token_time");
    }
    if (!(iat <= nowEntry && nbf <= nowEntry && nowEntry < exp)) {
      return reject("token_time");
    }

    // 4. Parse aud strictly as a single string and match exact body SHA-256
    const audParsed = parseAudience(payload.get("aud"));
    if (audParsed === null) {
      return reject("audience");
    }
    if (audParsed.bodySha256 !== bodySha256) {
      return reject("audience");
    }

    // 5. Look up trusted registration by challenge SHA-256
    const challengeSha256 = sha256Hex(audParsed.challenge);
    const regLookup = store.findRegistrationByChallengeSha256(challengeSha256);
    if (!regLookup.ok) {
      return reject(regLookup.reason);
    }
    const reg = regLookup.registration;
    if (reg === null) {
      return reject("audience");
    }

    // A durable registration can predate this receiver configuration.
    if (!matchesRepository(reg)) {
      return reject("binding");
    }

    // 6. Strict body parse (UTF-8 no BOM, no duplicate keys, no extra fields, exact types)
    const stmt = parseStatementBytes(bodyCopy);
    if (stmt === null) {
      return reject("body_format");
    }

    // 7. Check registration active status and time window
    if (!reg.active) {
      return reject("inactive");
    }
    if (!(reg.start_ts <= nowEntry && nowEntry < reg.end_ts)) {
      return reject("window");
    }

    // 8. Check forbidden OIDC claims
    if (payload.has("job_workflow_ref") || payload.has("job_workflow_sha")) {
      return reject("claims");
    }

    // 9. Match JWT claims against trusted plan & registration
    if (
      getStringClaim(payload, "repository_id") !== reg.repository_id ||
      getStringClaim(payload, "repository_owner_id") !== reg.repository_owner_id ||
      getStringClaim(payload, "event_name") !== SUPPORTED_EVENT_NAME ||
      getStringClaim(payload, "ref") !== reg.ref ||
      getStringClaim(payload, "sha") !== reg.workflow_oid ||
      getStringClaim(payload, "workflow_ref") !== reg.workflow_ref ||
      getStringClaim(payload, "workflow_sha") !== reg.workflow_oid ||
      getStringClaim(payload, "run_id") !== reg.run_id ||
      getStringClaim(payload, "run_attempt") !== reg.attempt ||
      getStringClaim(payload, "runner_environment") !== SUPPORTED_RUNNER_ENV
    ) {
      return reject("claims");
    }

    // 10. Match statement fields against trusted plan & registration
    const stmtChallengeSha256 = sha256Hex(stmt.challenge);
    if (
      stmt.profile !== reg.profile ||
      stmt.publisher !== reg.publisher ||
      stmt.request_id !== reg.request_id ||
      stmt.repository_id !== reg.repository_id ||
      stmt.workflow_id !== reg.workflow_id ||
      stmt.workflow_ref !== reg.workflow_ref ||
      stmt.workflow_oid !== reg.workflow_oid ||
      stmt.job_key !== reg.job_key ||
      stmt.subject_mode !== reg.subject_mode ||
      stmt.fixture_id !== reg.fixture_id ||
      stmt.phase !== reg.phase ||
      stmt.manifest_sha256 !== reg.manifest_sha256 ||
      stmt.plan_sha256 !== reg.plan_sha256 ||
      stmtChallengeSha256 !== reg.challenge_sha256 ||
      stmt.run_id !== reg.run_id ||
      stmt.attempt !== reg.attempt
    ) {
      return reject("binding");
    }

    // 11. Verify single active job snapshot
    const activeJob = reg.jobs.length === 1 ? reg.jobs[0] : undefined;
    if (
      !activeJob ||
      activeJob.status !== SUPPORTED_JOB_STATUS ||
      activeJob.job_key !== reg.job_key ||
      activeJob.job_id !== stmt.job_id ||
      activeJob.check_run_id !== stmt.check_run_id
    ) {
      return reject("job");
    }

    // 12. Validate uploads structure (exactly build + raw, distinct artifact_ids, 64-hex sha256)
    const uploads = validateUploads(stmt.uploads);
    if (uploads === null) {
      return reject("uploads");
    }

    // 13. Atomic transaction: re-verify active registration + clock + insert receipt
    const receiptId = randomUUID();
    const commitParams: Parameters<ReceiverStore["atomicAccept"]>[0] = {
      challengeSha256,
      receiptId,
      expectedRegistration: reg,
      policyVersion: policy.version,
      bodySha256,
      jtiSha256,
      issuer: policy.iss,
      subject: policy.sub,
      jobId: stmt.job_id,
      checkRunId: stmt.check_run_id,
      uploads,
      tokenIat: iat,
      tokenNbf: nbf,
      tokenExp: exp,
      clock: options.clock,
    };
    if (testHooks?.beforeCommit) {
      commitParams.beforeCommit = testHooks.beforeCommit;
    }
    const commitResult = store.atomicAccept(commitParams);

    if (!commitResult.ok) {
      return reject(commitResult.reason);
    }

    // Only invoked AFTER durable COMMIT has succeeded
    if (testHooks?.afterCommit) {
      testHooks.afterCommit();
    }

    return { outcome: "accepted", receipt: commitResult.receipt };
  }

  function readReceipt(key: ReceiptKey): SafeReceipt | null {
    return store.readReceipt(key);
  }

  function countReceipts(): number {
    return store.countReceipts();
  }

  function close(): void {
    store.close();
  }

  return {
    register,
    setActive,
    submit,
    readReceipt,
    countReceipts,
    close,
  };
}
