# Consumer Trust Evaluator (Q04-RC.21 / Q04-RC.22)

Internal, isolated, synchronous TypeScript module implementing the Q04-RC.21
consumer trust evaluation contract for local declarative package revisions.

> **Status:** `R07 OPEN · R08 PARTIAL · R09/R10 OPEN · R11 & B-EXT-08 HOLD`.
> This module is **not** exported from `package.json`, is **not** wired into
> CLI, `ext-sdk`, `factory-host`, `suggest`, `bootstrap`, `resolver`, `lock`,
> `replay`, or `provider`, and grants **no** execution, activation, adoption,
> or publication rights. The sole positive result code is `"lab-review-only"`.

## Boundaries & Host Assumptions

The evaluator is a pure function `evaluate(input: unknown): EvaluationResult`
with zero access to the filesystem, network, environment variables, clock,
randomness, subprocesses, Python, or registries. It does not mutate its input.

The **host** is responsible for:
- Authenticating decision authors and supplying `context.authorized_authorities`
  (authority is never derived from package metadata, level names, or locators).
- Verifying artifact bytes, digests, publisher identity, and mandate state, and
  binding `facts` to the evaluated `request` before calling `evaluate`.
- Supplying the revocation state snapshot and a protected `min_known_version`.
- Rejecting duplicate JSON keys during decoding before passing decoded data to
  `evaluate`.

## Synthetic Usage Example

```ts
import { evaluate } from "./src/consumer-trust/index.js";

const result = evaluate({
  now: 100,
  request: {
    path: "sqf.stdlib/go",
    revision: "0.1.0",
    publisher: "fixture-publisher",
    artifact_digest:
      "sha256:8f54c6ff9c051af27fa825cf3d30f2d5042e16804a07f86c478a91ea757814dc",
    sdk_manifest_digest:
      "sha256:1111111111111111111111111111111111111111111111111111111111111111",
    consumer: "fixture-consumer",
    scope: "lab",
    purpose: "review",
    format_profile: "declarative-no-resolver",
    resolver_digest: null,
    locator: null,
    is_dependency: false,
    parent_revision_id: null,
  },
  facts: {
    artifact_verified: true,
    artifact_digest:
      "sha256:8f54c6ff9c051af27fa825cf3d30f2d5042e16804a07f86c478a91ea757814dc",
    sdk_manifest_digest:
      "sha256:1111111111111111111111111111111111111111111111111111111111111111",
    resolver_digest: null,
    publisher: "fixture-publisher",
    mandate_id: "fixture-mandate",
    mandate_active: true,
    mandate_expiry: null,
    allowed_locators: null,
    historical_replay_only: false,
    evidence_signals: [],
  },
  context: {
    consumer: "fixture-consumer",
    mode: "personal",
    authorized_authorities: [
      {
        authority_id: "auth-user-1",
        level: "user",
        can_allow: true,
        can_deny: true,
        required: false,
        allowed_scopes: ["lab"],
        allowed_purposes: ["review"],
      },
    ],
  },
  decisions: [
    {
      decision_id: "dec-allow-1",
      authority_id: "auth-user-1",
      effect: "allow",
      issued: 0,
      expiry: null,
      path: "sqf.stdlib/go",
      revision: "0.1.0",
      publisher: "fixture-publisher",
      artifact_digest:
        "sha256:8f54c6ff9c051af27fa825cf3d30f2d5042e16804a07f86c478a91ea757814dc",
      sdk_manifest_digest:
        "sha256:1111111111111111111111111111111111111111111111111111111111111111",
      resolver_digest: null,
      consumer: "fixture-consumer",
      scope: "lab",
      purpose: "review",
      format_profile: null,
    },
  ],
  policy: {
    policy_id: "lab-policy-1",
    lifetime: null,
    freshness: null,
    permits: true,
    require_resolver_digest: false,
  },
  revocation_state: {
    known: true,
    state_version: 0,
    min_known_version: 0,
    state_source_verified: true,
    revoked_decisions: [],
    revoked_revisions: [],
    revoked_mandates: [],
    verified_active_at: null,
  },
});

// result.code === "lab-review-only"
```

## Notes

- All arrays in `EvaluationResult` (`reasons`, `applied_decisions`,
  `ignored_decisions`) are deduplicated and sorted strictly by Unicode code
  point order (independent of locale and UTF-16 surrogate ordering).
- Time values are non-negative safe integers in laboratory hours.
- `sha256:` and `zip-sha256:` prefixes require exactly 64 lowercase hex digits
  with no trimming or trailing newline.
