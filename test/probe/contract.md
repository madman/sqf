# SQF Probe Local Decision Contract (`sqf.probe.decision.v1-draft`)

> **Status:** Local draft only (`sqf.probe.decision.v1-draft`). Not a public API, not a CLI command, and not a production authorization policy. Workflow dispatch and artifact upload remain **forbidden** in every state.

## 1. Purpose and Scope

This contract defines a pure, deterministic decision model for a single synthetic probe trial evaluated from an explicit snapshot. It performs **no** network I/O, **no** filesystem I/O, **no** SQLite access, **no** wall-clock reads, and **no** cryptographic signing or verification.

Coordinator execution (locking, `fsync`, OS pipes, durable journals, real receivers) is intentionally deferred to a separate change (PR B). Pure functions in `test/probe/evaluate.mjs` do **not** establish real durability, process locking, or OIDC trust.

## 2. Trust Domains

Each field in an evaluation snapshot belongs to a distinct trust domain and must never be silently promoted or mixed:

| Domain | Field | Trust Role |
|---|---|---|
| Trusted controller expectations | `expectations` | Authoritative pins: `repository`, `repository_id`, `owner_id`, `workflow_id`, `actor_id`, `request_id`, `plan_sha256`, `plan_sha256_kind`, `packet_sha256`, `key_pin`, `job_name`, `receipt_latest_ms`, `start_end_ms`, `close_ms`; optional pins `ref`, `event_name`, `workflow_path`, `workflow_ref`, `sha`, `display_title`, `api_version` (defaults to `"2026-03-10"`). |
| Provenance attestation | `provenance` | Required positive attestation (`provenance_verified: true`) with explicit matching `key_pin`, `plan_sha256`, and `packet_sha256`. Missing fields fail closed. |
| Runner assertions | `runner` | Required whenever `reader` is evaluated. Self-reported environment variables (`REQUEST_ID`, `PLAN_SHA256`, `GITHUB_RUN_ID`, `GITHUB_RUN_ATTEMPT`, `GITHUB_JOB`, `GITHUB_REPOSITORY`, `GITHUB_REPOSITORY_ID`, `GITHUB_REPOSITORY_OWNER_ID`, `CHECK_ID`, and optional `GITHUB_REF`, `GITHUB_EVENT_NAME`, `GITHUB_SHA`, `GITHUB_WORKFLOW_SHA`, `GITHUB_WORKFLOW_REF`). Must **not** contain `job_id`. |
| Independent reader snapshot | `reader` | Read-only REST poll observations and dispatch metadata (`dispatch`, `bind_start_ms`, `polls`). All URLs, completeness flags, pagination flags, REST API version (`"2026-03-10"` when present), actor, `completed_at`, and IDs are verified against `expectations` and `runner`. |
| Bridge state | `bridge` | Local handoff table snapshot: `rows` (count and values), `history_valid` (must be strictly `true`), `updated_rows` (must be strictly `1`). Must contain **exactly one** consistent bound record before any receiver call. |
| Controller permit & latches | `permit`, `latches` | One-shot start capability (`state`: `"unused" | "consumed" | "missing" | "unknown"`) and independent fail-closed latches (`stop`, `quarantine`, `checking`). Absence of `STOP` **never** grants permission. |
| Journal & receiver snapshot | `journal`, `receiver` | Ordered controller events (`INTENT`, `REGISTERED`, `SUBMIT_INTENT`, `CONFIRMED`) and receiver registration/receipt snapshot (`present`, `registration_id`, `receipt_id` as non-empty string when present, `receipt_complete: true`, `accepted_at_s`, `provenance_verified: true`, `key_pin`, `plan_sha256`, `packet_sha256`). |

### Plan Hash Distinction (B13.37 vs B13.38)

- `plan_sha256_kind: "synthetic_placeholder"` — corresponds to B13.37 (`reader37/fixture.json`), where `plan` is a fixed 64-hex placeholder for offline reader tests.
- `plan_sha256_kind: "plan_wire_sha256"` — corresponds to B13.38 (`model/previous/base/bridge.py`), where `pin` is the SHA-256 digest of the canonical serialized plan wire bytes.

These two hash kinds must **not** be treated as interchangeable.

## 3. Identifiers and Raw JSON Precision

- All IDs (`repository_id`, `owner_id`, `workflow_id`, `actor_id`, `run_id`, `job_id`, `check_run_id`) are canonical positive decimal strings matching `^[1-9][0-9]*$`.
- If a caller supplies raw REST JSON text (`raw_json`), `parseStrictDecimalJson` extracts integer tokens directly as decimal strings **before** any conversion to JavaScript `Number`.
- Values beyond `Number.MAX_SAFE_INTEGER` (for example `9007199254740993`, `9007199254740995`, `9007199254740997`) remain distinct decimal strings.
- If a JS `number` is already unsafe (`!Number.isSafeInteger(n)`), it is **rejected** (`STOP_PRECISION`). Lost digits are never reconstructed.
- Duplicate JSON object keys (including collisions via `\uXXXX` escapes) and non-finite constants (`NaN`, `Infinity`) are **rejected** (`STOP_DUPLICATE_KEY` / `STOP_INVALID`).
- Numeric agreement between `job.id` (independent reader) and `runner.CHECK_ID` (runner) is allowed only when each comes from its designated domain.

## 4. Time Sources, Precision, and Units

Every timestamp explicitly specifies its unit and clock state:

- **Pinned API version**: `2026-03-10` (unless overridden in `expectations.api_version`).
- **Dispatch & Reader window** (milliseconds, UTC epoch, `clock_known: true`):
  - `receipt_latest_ms < dispatch.earliest_ms <= dispatch.latest_ms <= bind_start_ms < close_ms`
  - `dispatch.latest_ms < start_end_ms <= close_ms`
  - `start_end_ms - dispatch.earliest_ms <= 900_000` (15 min)
  - `close_ms - dispatch.earliest_ms <= 1_800_000` (30 min)
  - Dispatch send time (`earliest_ms`..`latest_ms`) is distinguished from response receive time (`receive_ms`). Upper bound of dispatch send must satisfy `dispatch.latest_ms <= run_started_at_ms`. When `dispatch.receive_ms` is provided, it must satisfy `dispatch.earliest_ms <= dispatch.receive_ms < close_ms` and `dispatch.receive_ms <= bind_start_ms + polls[0].send_ms` (it does **not** need to precede `run_started_at_ms`).
- **Reader polls** (milliseconds relative to `bind_start_ms`, `clock_known: true`):
  - `0 <= send_ms <= receive_ms`
  - Inter-poll gap: `send_ms - prev_receive_ms >= 5_000` (`4_999` is rejected; `5_000` is accepted).
  - Deadline: `receive_ms < 90_000` and `bind_start_ms + receive_ms < close_ms` (`89_999` is accepted; `90_000` is rejected).
  - Run start: `dispatch.latest_ms <= run_started_at_ms < start_end_ms` and `run_started_at_ms <= bind_start_ms`, constant across polls.
  - Job start: `run_started_at_ms <= job.started_at_ms <= bind_start_ms` and `job.started_at_ms < start_end_ms`.
- **Controller & Receiver lifecycle** (integer seconds, UTC epoch, `precision: "second"`):
  - Required ordering: `SUBMIT_INTENT <= accepted_at <= CONFIRMED <= now < close`.
  - Snapshot `close_s` must not extend trusted `expectations.close_ms`: `now_s * 1000 < expectations.close_ms` and `close_s <= floor(expectations.close_ms / 1000)`.
  - Equality on the shared second scale is allowed.
  - When `CONFIRMED` is absent in recovery (only 3 journal events), the upper bound for `accepted_at` is `now`: `SUBMIT_INTENT <= accepted_at <= now < close`.
  - Clock regression (`now < last_event_stamp`), unknown precision, or `clock_known !== true` halts with `STOP_TIME`.

## 5. Minimal Decision Output

```json
{
  "version": "sqf.probe.decision.v1-draft",
  "decision": "ALLOW_REGISTER | RECORDED | VERIFIED | WAIT | DENIED | LATCHED | STOP",
  "reasons": ["..."],
  "effects": {
    "register": false,
    "submit": false,
    "record_confirmed": false,
    "verify": false,
    "dispatch": false,
    "upload": false
  },
  "binding": null
}
```

### Decision Rules

1. **Unknown version** → `STOP` (`STOP_VERSION`). No effects, `binding: null`.
2. **Latches** (`STOP`, `QUARANTINE`, or `CHECKING` present) → `LATCHED` (`LATCHED`). No effects, `binding: null`.
3. **`start` mode**:
   - Permit must be explicitly `"unused"`. Missing, consumed, or unknown permit → `DENIED` (`PERMIT_<STATE>`). No effects, `binding: null`.
   - `provenance` must be a plain object with `provenance_verified === true` and matching `key_pin`, `plan_sha256`, and `packet_sha256`; otherwise `STOP`.
   - When `reader` is provided, `runner` must be a plain object with valid `CHECK_ID`, no `job_id`, matching bindings (including optional `ref`, `event_name`, `sha`, `workflow_ref` pins), and `reader` must yield `BOUND` with valid precision, URLs, completeness, API version, mandatory `actor` and `triggering_actor` matching `actor_id`, `head_branch` matching `refs/heads/<branch>` when `ref` is pinned, `completed_at === null` (if present), attempt, and time bounds. Empty valid poll with retry slot remaining yields `WAIT`.
   - Bridge must have `history_valid === true`, `rows.length === 1`, `updated_rows === 1`, and a single consistent binding to `request`, `plan`, `repository`, `run`, `attempt`, `job`, and `check`; otherwise `STOP` before any receiver call.
   - Only when every check passes is `ALLOW_REGISTER` returned with `effects.register = true`, `effects.submit = false`, and the complete `binding`.
4. **`recover` mode**:
   - `register` and `submit` are **always** `false`; `binding` is `null`.
   - Missing or malformed journal → `STOP` (`STOP_INVALID`).
   - `now` out of bounds (including against pinned `expectations.close_ms`) or unknown precision → `STOP` (`STOP_TIME`).
   - Receiver must have `provenance_verified === true` and matching `key_pin`, `plan_sha256`, and `packet_sha256`.
   - Missing receipt (`null`, `undefined`, or `""`) with 4 events:
     - same `registration_id` → `STOP` (`STOP_LOST_RECEIPT`).
     - changed `registration_id` → `STOP` (`STOP_LOST_RECEIPT+REG_ID`).
   - Missing receipt with 3 events → `STOP` (`STOP_UNCERTAIN`).
   - Non-string receipt ID (for example boolean) → `STOP` (`STOP_INVALID`).
   - Incomplete receipt (`receipt_complete !== true`) → `STOP` (`STOP_INCOMPLETE_RECEIPT`).
   - Changed `registration_id` → `STOP` (`STOP_REG_ID`).
   - Receipt time outside `SUBMIT_INTENT <= accepted_at <= (CONFIRMED | now) < close` → `STOP` (`STOP_TIME`).
   - Changed `receipt_id` (when 4 events present) → `STOP` (`STOP_RECEIPT_ID`).
   - Valid 3 events + complete receipt → `RECORDED` with `effects.record_confirmed = true`.
   - Valid 4 events + matching complete receipt → `VERIFIED` with `effects.verify = true`.
5. **Global invariants**: `effects.dispatch === false` and `effects.upload === false` for every possible input. Every non-`ALLOW_REGISTER` decision has `binding === null`.
