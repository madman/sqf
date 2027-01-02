/**
 * Internal-only consumer trust evaluator (Q04-RC.21 / Q04-RC.22).
 *
 * Not exported from package.json and not wired into CLI, SDK, or existing routes.
 * The sole positive outcome is "lab-review-only".
 */

export { evaluate } from "./evaluate.js";
export type {
  AuthorityRule,
  Code,
  ConsumerContext,
  Decision,
  Digest,
  EvaluationInput,
  EvaluationResult,
  Policy,
  Profile,
  Request,
  RevocationState,
  RevisionKey,
  VerifiedFacts,
} from "./types.js";
