/** Compile-time type checks for src/consumer-trust (Q04-RC.22). */

import { evaluate } from "../../src/consumer-trust/index.js";
import type {
  Code,
  EvaluationInput,
  EvaluationResult,
} from "../../src/consumer-trust/index.js";

const result: EvaluationResult = evaluate({} as unknown);
const code: Code = result.code;
const reasons: ReadonlyArray<string> = result.reasons;
const applied: ReadonlyArray<string> = result.applied_decisions;
const ignored: ReadonlyArray<string> = result.ignored_decisions;
const policyId: string = result.policy_id;
const needsStamp: boolean = result.needs_external_state_stamp;

// Ensure EvaluationInput accepts explicit fields and evaluate accepts unknown.
const checkInput = (input: EvaluationInput): EvaluationResult => evaluate(input);

void code;
void reasons;
void applied;
void ignored;
void policyId;
void needsStamp;
void checkInput;
