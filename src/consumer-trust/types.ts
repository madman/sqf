/** Q04-RC.21 internal contract types. Explicit fields. No runtime authority. */

export type Digest = `sha256:${string}` | `zip-sha256:${string}`;
export type Profile = "declarative-no-resolver" | "declarative-resolver-required";
export type Code =
  | "invalid-input"
  | "conflict"
  | "stop-and-review"
  | "unconfirmed"
  | "required-input-missing"
  | "denied"
  | "expired"
  | "status-required"
  | "lab-review-only";

export interface RevisionKey {
  readonly path: string;
  readonly revision: string;
  readonly publisher: string;
  readonly artifact_digest: Digest;
}

export interface Request {
  readonly path: string;
  readonly revision: string;
  readonly publisher: string;
  readonly artifact_digest: Digest;
  readonly sdk_manifest_digest: Digest;
  readonly consumer: string;
  readonly scope: string;
  readonly purpose: string;
  readonly format_profile: Profile;
  readonly resolver_digest: Digest | null;
  readonly locator: string | null;
  readonly is_dependency: boolean;
  readonly parent_revision_id: string | null;
}

export interface VerifiedFacts {
  readonly artifact_verified: boolean;
  readonly artifact_digest: Digest | null;
  readonly sdk_manifest_digest: Digest | null;
  readonly resolver_digest: Digest | null;
  readonly publisher: string | null;
  readonly mandate_id: string | null;
  readonly mandate_active: boolean;
  readonly mandate_expiry: number | null;
  readonly allowed_locators: ReadonlyArray<string> | null;
  readonly historical_replay_only: boolean;
  readonly evidence_signals: ReadonlyArray<string>;
}

export interface AuthorityRule {
  readonly authority_id: string;
  readonly level: "distribution" | "user" | "factory";
  readonly can_allow: boolean;
  readonly can_deny: boolean;
  readonly required: boolean;
  readonly allowed_scopes: ReadonlyArray<string>;
  readonly allowed_purposes: ReadonlyArray<string>;
}

export interface ConsumerContext {
  readonly consumer: string;
  readonly mode: string;
  readonly authorized_authorities: ReadonlyArray<AuthorityRule>;
}

export interface Decision {
  readonly decision_id: string;
  readonly authority_id: string;
  readonly effect: "allow" | "deny";
  readonly issued: number;
  readonly expiry: number | null;
  readonly path: string | null;
  readonly revision: string | null;
  readonly publisher: string | null;
  readonly artifact_digest: Digest | null;
  readonly sdk_manifest_digest: Digest | null;
  readonly resolver_digest: Digest | null;
  readonly consumer: string | null;
  readonly scope: string | null;
  readonly purpose: string | null;
  readonly format_profile: Profile | null;
}

export interface Policy {
  readonly policy_id: string;
  readonly lifetime: number | null;
  readonly freshness: number | null;
  readonly permits: boolean;
  readonly require_resolver_digest: boolean;
}

export interface RevocationState {
  readonly known: boolean;
  readonly state_version: number;
  readonly min_known_version: number;
  readonly state_source_verified: boolean;
  readonly revoked_decisions: ReadonlyArray<string>;
  readonly revoked_revisions: ReadonlyArray<RevisionKey>;
  readonly revoked_mandates: ReadonlyArray<string>;
  readonly verified_active_at: number | null;
}

export interface EvaluationResult {
  readonly code: Code;
  readonly reasons: ReadonlyArray<string>;
  readonly applied_decisions: ReadonlyArray<string>;
  readonly ignored_decisions: ReadonlyArray<string>;
  readonly policy_id: string;
  readonly needs_external_state_stamp: boolean;
}

export interface EvaluationInput {
  readonly now: number;
  readonly request: Request;
  readonly facts: VerifiedFacts;
  readonly context: ConsumerContext;
  readonly decisions: ReadonlyArray<Decision>;
  readonly policy: Policy;
  readonly revocation_state: RevocationState;
}
