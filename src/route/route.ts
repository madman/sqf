import {
  ROUTE_VERSION,
  type DeliveryRecordStatus,
  type IssueReason,
  type ObservationResult,
  type RouteEvent,
  type RouteInput,
  type RouteIssue,
  type RouteReport,
  type RouteStep,
} from "./types.js";

export interface RouteSpec {
  readonly role: string;
  readonly next_action: string;
  readonly close_when: string;
}

export const ROUTE_TABLE: Record<IssueReason, RouteSpec> = {
  scope: {
    role: "QualityOrchestrator",
    next_action: "review_scope",
    close_when: "scope_confirmed",
  },
  defect: {
    role: "ProductionAgent",
    next_action: "fix_candidate",
    close_when: "fix_verified",
  },
  environment: {
    role: "InfrastructureOwner",
    next_action: "prepare_environment",
    close_when: "check_completed",
  },
  pending: {
    role: "QualityOrchestrator",
    next_action: "obtain_evidence",
    close_when: "usable_result",
  },
  budget: {
    role: "FactoryOrchestrator",
    next_action: "review_budget",
    close_when: "budget_reviewed",
  },
  unknown_effect: {
    role: "TransitionOwner",
    next_action: "reconcile_transition",
    close_when: "effect_confirmed",
  },
  baseline: {
    role: "ControlOwner",
    next_action: "verify_baseline",
    close_when: "independence_confirmed",
  },
  no_mandate: {
    role: "AuthorizedReviewer",
    next_action: "review_request",
    close_when: "review_recorded",
  },
  conflict: {
    role: "FactoryOrchestrator",
    next_action: "resolve_identity",
    close_when: "request_disambiguated",
  },
  self_test_failed: {
    role: "ProductionAgent",
    next_action: "inspect_self_test",
    close_when: "new_candidate_verified",
  },
  unknown_cause: {
    role: "CIOwner",
    next_action: "obtain_build_manifest",
    close_when: "cause_established",
  },
};

function makeIssue(
  revision: string,
  reason: IssueReason,
  target: string,
  basis: readonly string[],
): RouteIssue {
  const spec = ROUTE_TABLE[reason];
  return {
    revision,
    reason,
    target,
    role: spec.role,
    next_action: spec.next_action,
    close_when: spec.close_when,
    status: "open",
    basis: [...basis],
  };
}

interface RequestBinding {
  readonly candidate_id: string;
  readonly revision: string;
  readonly check: string;
  readonly delivery_id: string;
}

interface AttemptRecord {
  readonly result: ObservationResult;
  readonly cause: string | undefined;
  readonly revision: string;
  readonly delivery_id: string;
}

interface CandidateState {
  production: string;
  coverage: string;
  gate: string;
  mandate: string;
  transition: string;
  readonly checkResults: Map<string, ObservationResult>;
  readonly issues: RouteIssue[];
  readonly retryHold: Set<string>;
}

function createCandidateState(): CandidateState {
  return {
    production: "unknown",
    coverage: "unknown",
    gate: "unknown",
    mandate: "unknown",
    transition: "unknown",
    checkResults: new Map(),
    issues: [],
    retryHold: new Set(),
  };
}

function computeAssessment(checkResults: ReadonlyMap<string, ObservationResult>): string {
  if (checkResults.size === 0) {
    return "unknown";
  }
  let hasNotEvaluated = false;
  let hasPass = false;
  for (const result of checkResults.values()) {
    if (result === "Fail") {
      return "Fail";
    }
    if (result === "Not Evaluated") {
      hasNotEvaluated = true;
    } else if (result === "Pass") {
      hasPass = true;
    }
  }
  if (hasNotEvaluated) {
    return "Not Evaluated";
  }
  if (hasPass) {
    return "Pass";
  }
  return "unknown";
}

function sortedEntries(map: ReadonlyMap<string, unknown>): readonly [string, unknown][] {
  return [...map.entries()].sort(([a], [b]) => (a < b ? -1 : a > b ? 1 : 0));
}

function canonicalValue(value: unknown): string {
  if (value === null) return "null";
  if (typeof value === "boolean") return value ? "true" : "false";
  if (typeof value === "bigint") return value.toString(10);
  if (typeof value === "string") return JSON.stringify(value);
  if (Array.isArray(value)) return `[${value.map(canonicalValue).join(",")}]`;
  if (value instanceof Map) {
    const entries = sortedEntries(value).map(
      ([k, v]) => `${JSON.stringify(k)}:${canonicalValue(v)}`,
    );
    return `{${entries.join(",")}}`;
  }
  return JSON.stringify(value);
}

function canonicalEventPayload(event: RouteEvent): string {
  const fields: [string, unknown][] = [
    ["message_id", event.message_id],
    ["kind", event.kind],
    ["candidate_id", event.candidate_id],
    ["revision", event.revision],
  ];
  switch (event.kind) {
    case "impact":
      fields.push(
        ["planned", event.planned],
        ["actual", event.actual],
        ["requirements", event.requirements],
      );
      break;
    case "candidate":
      fields.push(["required", event.required]);
      break;
    case "observation":
      fields.push(
        ["check", event.check],
        ["request_id", event.request_id],
        ["attempt", event.attempt],
        ["result", event.result],
      );
      if (event.cause !== undefined) fields.push(["cause", event.cause]);
      if (event.parents !== undefined) fields.push(["parents", event.parents]);
      break;
    case "request":
      fields.push(["request_id", event.request_id], ["check", event.check]);
      break;
    case "budget":
      fields.push(["remaining", event.remaining], ["check", event.check]);
      break;
    case "reference":
      fields.push(
        ["baseline_id", event.baseline_id],
        ["changed_by", event.changed_by],
        ["consumers", event.consumers],
        ["claim", event.claim],
      );
      break;
    case "transition":
      fields.push(
        ["transition_id", event.transition_id],
        ["action", event.action],
        ["mandate", event.mandate],
        ["effect", event.effect],
      );
      if (event.production !== undefined) fields.push(["production", event.production]);
      if (event.coverage !== undefined) fields.push(["coverage", event.coverage]);
      if (event.gate !== undefined) fields.push(["gate", event.gate]);
      break;
    case "ci_snapshot":
      fields.push(
        ["run_id", event.run_id],
        ["attempt", event.attempt],
        [
          "build",
          event.build === null
            ? null
            : new Map<string, unknown>([
                ["failure_reason", event.build.failure_reason],
                ["package", event.build.package],
              ]),
        ],
        ["execution_reason", event.execution_reason],
        ["behavior", event.behavior],
        ["evidence_usable", event.evidence_usable],
        ["records", event.records],
      );
      break;
  }
  fields.sort(([a], [b]) => (a < b ? -1 : a > b ? 1 : 0));
  return `{${fields.map(([k, v]) => `${JSON.stringify(k)}:${canonicalValue(v)}`).join(",")}}`;
}

function addIssueUnique(issues: RouteIssue[], issue: RouteIssue): void {
  const key = JSON.stringify([issue.revision, issue.reason, issue.target, issue.basis]);
  for (const existing of issues) {
    const existingKey = JSON.stringify([
      existing.revision,
      existing.reason,
      existing.target,
      existing.basis,
    ]);
    if (existingKey === key) {
      return;
    }
  }
  issues.push(issue);
}

function addPendingIssueMerged(
  issues: RouteIssue[],
  revision: string,
  target: string,
  deliveryId: string,
): void {
  for (let i = 0; i < issues.length; i += 1) {
    const existing = issues[i];
    if (
      existing !== undefined &&
      existing.revision === revision &&
      existing.reason === "pending" &&
      existing.target === target
    ) {
      if (!existing.basis.includes(deliveryId)) {
        issues[i] = { ...existing, basis: [...existing.basis, deliveryId] };
      }
      return;
    }
  }
  issues.push(makeIssue(revision, "pending", target, [deliveryId]));
}

function removeCheckIssues(issues: RouteIssue[], check: string): void {
  for (let i = issues.length - 1; i >= 0; i -= 1) {
    const issue = issues[i];
    if (
      issue !== undefined &&
      issue.target === check &&
      (issue.reason === "pending" || issue.reason === "defect" || issue.reason === "environment")
    ) {
      issues.splice(i, 1);
    }
  }
}

export function route(input: RouteInput): RouteReport {
  const history: RouteEvent[] = [];
  const steps: RouteStep[] = [];

  const seenMessages = new Map<string, { payload: string; event: RouteEvent }>();
  const requestBindings = new Map<string, RequestBinding>();
  const attemptRecords = new Map<string, AttemptRecord>();
  const seenCandidates = new Set<string>();
  const conflictIssues: RouteIssue[] = [];

  let activeCandidateKey: string | null = null;
  let activeRevision: string | null = null;
  let activeState = createCandidateState();

  for (const event of input.events) {
    history.push(event);

    const payload = canonicalEventPayload(event);
    const prevMsg = seenMessages.get(event.message_id);

    let record: DeliveryRecordStatus;

    if (prevMsg !== undefined) {
      if (prevMsg.payload === payload) {
        record = "duplicate";
      } else {
        record = "conflict";
        addIssueUnique(
          conflictIssues,
          makeIssue(prevMsg.event.revision, "conflict", event.message_id, [
            prevMsg.event.delivery_id,
            event.delivery_id,
          ]),
        );
      }
    } else {
      seenMessages.set(event.message_id, { payload, event });

      let requestConflict = false;
      if (event.kind === "request" || event.kind === "observation") {
        const existingBinding = requestBindings.get(event.request_id);
        if (existingBinding !== undefined) {
          if (
            existingBinding.candidate_id !== event.candidate_id ||
            existingBinding.revision !== event.revision ||
            existingBinding.check !== event.check
          ) {
            requestConflict = true;
            addIssueUnique(
              conflictIssues,
              makeIssue(existingBinding.revision, "conflict", event.request_id, [
                existingBinding.delivery_id,
                event.delivery_id,
              ]),
            );
          }
        } else {
          // Register first non-conflicting binding even for historical events.
          requestBindings.set(event.request_id, {
            candidate_id: event.candidate_id,
            revision: event.revision,
            check: event.check,
            delivery_id: event.delivery_id,
          });
        }
      }

      const candidateKey = JSON.stringify([event.candidate_id, event.revision]);

      if (requestConflict) {
        record = "conflict";
      } else if (
        activeCandidateKey !== null &&
        candidateKey !== activeCandidateKey &&
        seenCandidates.has(candidateKey)
      ) {
        record = "historical";
      } else {
        let attemptConflict = false;
        let sameAttemptDuplicate = false;

        if (event.kind === "observation") {
          const attemptKey = JSON.stringify([
            event.candidate_id,
            event.revision,
            event.check,
            event.request_id,
            event.attempt,
          ]);
          const prevAttempt = attemptRecords.get(attemptKey);
          if (prevAttempt !== undefined) {
            if (prevAttempt.result !== event.result || prevAttempt.cause !== event.cause) {
              attemptConflict = true;
              addIssueUnique(
                conflictIssues,
                makeIssue(prevAttempt.revision, "conflict", event.request_id, [
                  prevAttempt.delivery_id,
                  event.delivery_id,
                ]),
              );
            } else {
              sameAttemptDuplicate = true;
            }
          } else {
            attemptRecords.set(attemptKey, {
              result: event.result,
              cause: event.cause,
              revision: event.revision,
              delivery_id: event.delivery_id,
            });
          }
        }

        if (attemptConflict) {
          record = "conflict";
        } else {
          record = "accepted";

          if (activeCandidateKey === null || candidateKey !== activeCandidateKey) {
            activeCandidateKey = candidateKey;
            activeRevision = event.revision;
            seenCandidates.add(candidateKey);
            activeState = createCandidateState();
          }

          if (!sameAttemptDuplicate) {
            switch (event.kind) {
              case "impact": {
                const plannedSet = new Set(event.planned);
                const plannedReqs = new Set<string>();
                for (const comp of event.planned) {
                  const reqs = event.requirements.get(comp);
                  if (reqs !== undefined) {
                    for (const req of reqs) {
                      plannedReqs.add(req);
                    }
                  }
                }
                const scopeReqs = new Set<string>();
                for (const comp of event.actual) {
                  if (!plannedSet.has(comp)) {
                    const reqs = event.requirements.get(comp);
                    if (reqs !== undefined) {
                      for (const req of reqs) {
                        if (!plannedReqs.has(req)) {
                          scopeReqs.add(req);
                        }
                      }
                    }
                  }
                }
                for (const req of scopeReqs) {
                  addIssueUnique(
                    activeState.issues,
                    makeIssue(event.revision, "scope", req, [event.delivery_id]),
                  );
                }
                break;
              }
              case "candidate": {
                for (const req of event.required) {
                  addPendingIssueMerged(activeState.issues, event.revision, req, event.delivery_id);
                }
                break;
              }
              case "request": {
                addPendingIssueMerged(
                  activeState.issues,
                  event.revision,
                  event.check,
                  event.delivery_id,
                );
                break;
              }
              case "observation": {
                activeState.checkResults.set(event.check, event.result);
                removeCheckIssues(activeState.issues, event.check);
                if (event.result === "Fail") {
                  addIssueUnique(
                    activeState.issues,
                    makeIssue(event.revision, "defect", event.check, [event.delivery_id]),
                  );
                } else if (
                  event.result === "Not Evaluated" &&
                  event.cause === "environment_unavailable"
                ) {
                  addIssueUnique(
                    activeState.issues,
                    makeIssue(event.revision, "environment", event.check, [event.delivery_id]),
                  );
                }
                break;
              }
              case "budget": {
                if (event.remaining === 0n) {
                  addIssueUnique(
                    activeState.issues,
                    makeIssue(event.revision, "budget", event.check, [event.delivery_id]),
                  );
                  activeState.retryHold.add("retry_check");
                }
                break;
              }
              case "reference": {
                if (event.changed_by === "candidate_author" && event.claim === "independent") {
                  addIssueUnique(
                    activeState.issues,
                    makeIssue(event.revision, "baseline", event.baseline_id, [event.delivery_id]),
                  );
                }
                break;
              }
              case "transition": {
                if (event.production !== undefined) activeState.production = event.production;
                if (event.coverage !== undefined) activeState.coverage = event.coverage;
                if (event.gate !== undefined) activeState.gate = event.gate;
                activeState.mandate = event.mandate;
                activeState.transition = event.effect;

                if (
                  event.action === "merge" &&
                  event.effect === "unconfirmed" &&
                  event.mandate === "one_use"
                ) {
                  addIssueUnique(
                    activeState.issues,
                    makeIssue(event.revision, "unknown_effect", event.transition_id, [
                      event.delivery_id,
                    ]),
                  );
                  activeState.retryHold.add("repeat_transition");
                  activeState.retryHold.add("reissue_mandate");
                }
                if (event.mandate === "absent" && event.effect === "not_started") {
                  addIssueUnique(
                    activeState.issues,
                    makeIssue(event.revision, "no_mandate", event.transition_id, [
                      event.delivery_id,
                    ]),
                  );
                }
                break;
              }
              case "ci_snapshot": {
                activeState.checkResults.set("independent_cli", "Not Evaluated");
                if (event.build === null) {
                  addIssueUnique(
                    activeState.issues,
                    makeIssue(event.revision, "unknown_cause", "build", [event.delivery_id]),
                  );
                } else if (event.build.failure_reason === "self_test_failed") {
                  addIssueUnique(
                    activeState.issues,
                    makeIssue(event.revision, "self_test_failed", "build", [event.delivery_id]),
                  );
                }
                addPendingIssueMerged(
                  activeState.issues,
                  event.revision,
                  "independent_cli",
                  event.delivery_id,
                );
                break;
              }
            }
          }
        }
      }
    }

    const stepIssues: RouteIssue[] = [
      ...activeState.issues.map((i) => ({ ...i, basis: [...i.basis] })),
      ...conflictIssues.map((i) => ({ ...i, basis: [...i.basis] })),
    ];

    steps.push({
      after: event.delivery_id,
      active_revision: activeRevision ?? event.revision,
      record,
      assessment: computeAssessment(activeState.checkResults),
      production: activeState.production,
      coverage: activeState.coverage,
      gate: activeState.gate,
      mandate: activeState.mandate,
      transition: activeState.transition,
      issues: stepIssues,
      retry_hold: [...activeState.retryHold],
      decision: null,
      executed_actions: [],
    });
  }

  return {
    version: ROUTE_VERSION,
    task_id: input.task_id,
    history,
    steps,
  };
}
