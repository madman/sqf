import { checkRunIdentity } from "../replay-ci/checks.js";
import type { ReplayRun } from "../replay-ci/types.js";
import { B13_74_TARGET as probe } from "./target.js";
import type { PlanV2 } from "./types.js";

// Only the pinned probe may initially report its static workflow name.
// "pending" never establishes identity and cannot authorize artifact reads.
export function checkPollIdentity(
  run: ReplayRun, plan: PlanV2, runId: bigint, digest: string, titleSeen: boolean,
) {
  const result = checkRunIdentity(run, plan, runId, digest, false);
  if (result.reason === "display_title_mismatch" && !titleSeen &&
      run.status === "queued" && run.conclusion === null &&
      run.display_title === "SQF synthetic CI probe" &&
      plan.origin === "github_rest" && plan.mode === "live" &&
      plan.repository === probe.repository && plan.repository_id === probe.repository_id &&
      plan.workflow_id === probe.workflow_id && plan.path === probe.path &&
      plan.ref === probe.ref && plan.head_sha === probe.head_sha &&
      plan.workflow_sha256 === probe.workflow_sha256 && plan.api_version === probe.api_version) {
    // checkRunIdentity checks attempt after display_title. Never mask attempt drift.
    if (run.run_attempt !== 1n) return { status: "mismatch", reason: "run_attempt_mismatch" } as const;
    return { status: "pending" } as const;
  }
  return result;
}
