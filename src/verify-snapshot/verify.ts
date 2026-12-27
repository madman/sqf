import { compareExactUtc, parseExactUtcDateTime } from "../validate-external/time.js";
import { decodeB13Input, sha256Hex } from "./decode.js";
import {
  B13_ROLE_NAMES,
  type B13ArtifactItem,
  type B13C1,
  type B13Page,
  type B13RawInput,
  type B13Reason,
  type B13Result,
  type B13RunItem,
} from "./types.js";

function reject(reason: B13Reason): B13Result {
  return {
    version: "b13-result/1",
    status: "rejected",
    reason,
    c1: null,
    time_binding: "unverified",
    decision: null,
    executed_actions: [],
    scope: "listed_obligations_only",
    product_completeness: "not_established",
    delivery: null,
  };
}

function cmpTs(a: string, b: string): -1 | 0 | 1 {
  const pa = parseExactUtcDateTime(a);
  const pb = parseExactUtcDateTime(b);
  if (pa === null || pb === null) {
    throw new Error("Invalid pre-validated UTC timestamp");
  }
  return compareExactUtc(pa, pb);
}

function checkPagination<T>(
  pages: readonly B13Page<T>[],
  getId: (item: T) => string,
): { readonly ok: true; readonly items: readonly T[] } | { readonly ok: false } {
  if (pages.length === 0) {
    return { ok: false };
  }
  const first = pages[0];
  if (first === undefined) {
    return { ok: false };
  }
  const totalCount = first.total_count;
  const seenIds = new Set<string>();
  const allItems: T[] = [];

  for (let i = 0; i < pages.length; i += 1) {
    const p = pages[i];
    if (p === undefined) {
      return { ok: false };
    }
    const expectedPage = BigInt(i + 1);
    if (p.page !== expectedPage) {
      return { ok: false };
    }
    if (p.total_count !== totalCount) {
      return { ok: false };
    }
    const isLast = i === pages.length - 1;
    if (isLast) {
      if (p.next !== null) {
        return { ok: false };
      }
    } else if (p.next !== expectedPage + 1n) {
      return { ok: false };
    }
    for (const item of p.items) {
      const id = getId(item);
      if (seenIds.has(id)) {
        return { ok: false };
      }
      seenIds.add(id);
      allItems.push(item);
    }
  }

  if (BigInt(allItems.length) !== totalCount) {
    return { ok: false };
  }

  return { ok: true, items: allItems };
}

function runSourceMatchesPlan(
  run: B13RunItem,
  plan: {
    readonly roles: { readonly workflow: { readonly repository_id: string; readonly oid: string } };
    readonly workflow_id: string;
    readonly path: string;
    readonly event: string;
    readonly actor_id: string;
    readonly ref: string;
  },
): boolean {
  return (
    run.repository_id === plan.roles.workflow.repository_id &&
    run.workflow_id === plan.workflow_id &&
    run.path === plan.path &&
    run.event === plan.event &&
    run.actor_id === plan.actor_id &&
    `refs/heads/${run.head_branch}` === plan.ref &&
    run.head_sha === plan.roles.workflow.oid
  );
}

/**
 * Pure B13.2 snapshot verification and attempt selection function.
 * Takes strictly separated trusted and untrusted raw bytes and returns a
 * `b13-result/1` object. Never accesses the filesystem, network, expected.json,
 * index.json, SHA256SUMS, directory names, or ZIP contents.
 */
export function verifyB13Snapshot(raw: B13RawInput): B13Result {
  // Step 1: Structure, versions, paths
  const decodedRes = decodeB13Input(raw);
  if (!decodedRes.ok) {
    return reject(decodedRes.reason);
  }
  const d = decodedRes.value;
  const { c0, c0Sha256, plan, planSha256, profile, profileSha256, snapshot, snapshotSha256 } = d;

  // Step 1: Hash chain checks (C0 -> plan -> profile, snapshot.files -> bytes, workflow.txt)
  if (c0.plan_sha256 !== planSha256) {
    return reject("digest_mismatch");
  }
  if (plan.profile_sha256 !== profileSha256) {
    return reject("digest_mismatch");
  }

  const indexedPaths = new Set<string>();
  for (const entry of snapshot.files) {
    indexedPaths.add(entry.path);
    const bytes = d.fileBytes.get(entry.path);
    if (bytes === undefined) {
      return reject("digest_mismatch");
    }
    if (BigInt(bytes.byteLength) !== entry.size) {
      return reject("digest_mismatch");
    }
    if (sha256Hex(bytes) !== entry.sha256) {
      return reject("digest_mismatch");
    }
  }
  for (const path of d.fileBytes.keys()) {
    if (!indexedPaths.has(path)) {
      return reject("digest_mismatch");
    }
  }

  if (d.workflowBytes === null) {
    return reject("selection_unverified");
  }
  if (sha256Hex(d.workflowBytes) !== plan.workflow_sha256) {
    return reject("digest_mismatch");
  }

  // Step 1: Plan time ordering (start < end <= deadline)
  if (cmpTs(plan.start, plan.end) >= 0 || cmpTs(plan.end, plan.deadline) > 0) {
    return reject("invalid_time");
  }

  // Step 2: Dispatch and receipt
  if (d.dispatch === null) {
    return reject("selection_unverified");
  }
  if (d.receipt !== null) {
    if (d.receipt.clock !== c0.trusted_clock) {
      return reject("binding_conflict");
    }
    if (d.receipt.digest !== c0.plan_sha256) {
      return reject("binding_conflict");
    }
    if (cmpTs(d.receipt.registered, d.dispatch.sent_at) >= 0) {
      return reject("binding_conflict");
    }
  }

  // Check dispatch fields against plan/C0
  if (
    d.dispatch.request_id !== plan.request_id ||
    d.dispatch.plan_sha256 !== planSha256 ||
    d.dispatch.ref !== plan.ref ||
    d.dispatch.mode !== plan.mode
  ) {
    return reject("source_mismatch");
  }

  // Step 3: Deadline, window, stability, query, runs pagination
  if (cmpTs(snapshot.captured_at, plan.deadline) > 0) {
    return reject("deadline_exceeded");
  }
  if (cmpTs(snapshot.captured_at, plan.end) < 0) {
    return reject("selection_unverified");
  }
  if (!snapshot.stable) {
    return reject("selection_unverified");
  }
  if (
    snapshot.query.repository_id !== plan.roles.workflow.repository_id ||
    snapshot.query.start !== plan.start ||
    snapshot.query.end !== plan.end
  ) {
    return reject("selection_unverified");
  }
  if (d.runs === null) {
    return reject("selection_unverified");
  }
  const runsPageRes = checkPagination(d.runs, (r) => r.id);
  if (!runsPageRes.ok) {
    return reject("selection_unverified");
  }
  const allRuns = runsPageRes.items;

  // Step 4: Select run
  const expectedTitle = `${plan.request_id}/${plan.mode}/${planSha256}`;
  const selectorCandidates = allRuns.filter((r) => runSourceMatchesPlan(r, plan));
  const exactMatches = selectorCandidates.filter((r) => r.display_title === expectedTitle);
  const unknownMatches = selectorCandidates.filter((r) => r.display_title === null);
  let selectedRun: B13RunItem;

  if (d.dispatch.response_id !== null) {
    const found = allRuns.find((r) => r.id === d.dispatch!.response_id);
    if (found === undefined) {
      return reject("source_mismatch");
    }
    if (found.display_title === null) {
      return reject("selection_unverified");
    }
    if (found.display_title !== expectedTitle) {
      return reject("source_mismatch");
    }
    if (!runSourceMatchesPlan(found, plan)) {
      return reject("source_mismatch");
    }
    if (exactMatches.length > 1) {
      return reject("ambiguous_run");
    }
    if (unknownMatches.length > 0) {
      return reject("selection_unverified");
    }
    if (found.run_attempt !== plan.attempt) {
      return reject("attempt_mismatch");
    }
    selectedRun = found;
  } else {
    if (exactMatches.length > 1) {
      return reject("ambiguous_run");
    }
    if (unknownMatches.length > 0) {
      return reject("selection_unverified");
    }
    if (exactMatches.length === 0) {
      return reject("missing_run");
    }
    const candidate = exactMatches[0]!;
    if (candidate.run_attempt !== plan.attempt) {
      return reject("attempt_mismatch");
    }
    selectedRun = candidate;
  }

  // Step 5: Reconcile R with A, window, attempt completion
  if (d.attempt === null) {
    return reject("selection_unverified");
  }
  const a = d.attempt;
  if (a.id !== selectedRun.id || a.run_attempt !== plan.attempt) {
    return reject("attempt_mismatch");
  }
  if (
    a.repository_id !== selectedRun.repository_id ||
    a.workflow_id !== selectedRun.workflow_id ||
    a.path !== selectedRun.path ||
    a.event !== selectedRun.event ||
    a.head_branch !== selectedRun.head_branch ||
    a.head_sha !== selectedRun.head_sha ||
    a.actor_id !== selectedRun.actor_id ||
    a.created_at !== selectedRun.created_at ||
    a.run_attempt !== selectedRun.run_attempt ||
    a.display_title !== selectedRun.display_title
  ) {
    return reject("source_mismatch");
  }
  if (a.status !== "completed") {
    return reject("selection_unverified");
  }

  // Window check: created_at and run_started_at in [start, end)
  if (
    cmpTs(a.created_at, plan.start) < 0 ||
    cmpTs(a.created_at, plan.end) >= 0 ||
    cmpTs(a.run_started_at, plan.start) < 0 ||
    cmpTs(a.run_started_at, plan.end) >= 0
  ) {
    return reject("outside_window");
  }

  // Pre-job timestamp order
  if (
    cmpTs(d.dispatch.sent_at, a.created_at) > 0 ||
    cmpTs(a.created_at, a.run_started_at) > 0
  ) {
    return reject("invalid_time");
  }

  // Step 5 (job chronology) & Step 6: jobs completeness, single job, roles, artifacts completeness
  if (d.jobs === null) {
    return reject("selection_unverified");
  }
  const jobsPageRes = checkPagination(d.jobs, (j) => j.id);
  if (!jobsPageRes.ok) {
    return reject("selection_unverified");
  }
  const runJobs = jobsPageRes.items.filter((j) => j.run_id === selectedRun.id);
  const matchingJobs = runJobs.filter((j) => j.run_attempt === plan.attempt);
  if (matchingJobs.length === 0) {
    if (runJobs.length > 0) {
      return reject("attempt_mismatch");
    }
    return reject("selection_unverified");
  }
  if (matchingJobs.length !== 1) {
    return reject("selection_unverified");
  }
  const job = matchingJobs[0]!;
  if (job.completed_at === null) {
    return reject("selection_unverified");
  }

  // Full timestamp sequence (Step 5): sent_at <= created_at <= run_started_at <= job.started_at <= job.completed_at <= captured_at
  if (
    cmpTs(a.run_started_at, job.started_at) > 0 ||
    cmpTs(job.started_at, job.completed_at) > 0 ||
    cmpTs(job.completed_at, snapshot.captured_at) > 0
  ) {
    return reject("invalid_time");
  }

  // Step 6: Roles (observed format, cross-role format consistency per host+repository_id, exact plan match)
  if (d.roles === null) {
    return reject("selection_unverified");
  }
  for (const r of B13_ROLE_NAMES) {
    if (d.roles[r].format === "unknown") {
      return reject("format_unverified");
    }
  }
  const formatByRepo = new Map<string, string>();
  for (const r of B13_ROLE_NAMES) {
    const exp = plan.roles[r];
    const repoKey = `${exp.host}\0${exp.repository_id}`;
    const prevFormat = formatByRepo.get(repoKey);
    if (prevFormat === undefined) {
      formatByRepo.set(repoKey, exp.format);
    } else if (prevFormat !== exp.format) {
      return reject("revision_mismatch");
    }
  }
  for (const r of B13_ROLE_NAMES) {
    const obs = d.roles[r];
    const exp = plan.roles[r];
    if (
      obs.host !== exp.host ||
      obs.name !== exp.name ||
      obs.repository_id !== exp.repository_id ||
      obs.object_type !== exp.object_type ||
      obs.format !== exp.format ||
      obs.oid !== exp.oid
    ) {
      return reject("revision_mismatch");
    }
  }

  if (d.artifacts === null) {
    return reject("selection_unverified");
  }
  const artifactsPageRes = checkPagination(d.artifacts, (f) => f.id);
  if (!artifactsPageRes.ok) {
    return reject("selection_unverified");
  }
  const allArtifacts = artifactsPageRes.items;

  // Step 7: Artifacts verification
  const requiredRoles: readonly string[] =
    job.phase === "finished" ? profile.finished : profile.startup_failed;
  const requiredRoleSet = new Set<string>(requiredRoles);

  const byRole = new Map<string, B13ArtifactItem[]>();
  for (const role of requiredRoles) {
    byRole.set(role, []);
  }
  const extras: B13ArtifactItem[] = [];
  for (const item of allArtifacts) {
    if (requiredRoleSet.has(item.name)) {
      byRole.get(item.name)!.push(item);
    } else {
      extras.push(item);
    }
  }

  for (const role of requiredRoles) {
    const group = byRole.get(role)!;
    if (group.length === 0) {
      return reject("artifact_absent");
    }
  }
  for (const role of requiredRoles) {
    const group = byRole.get(role)!;
    if (group.length > 1) {
      return reject("artifact_two");
    }
  }
  if (extras.length > 0) {
    return reject("artifact_extra");
  }

  const orderedArtifacts: B13ArtifactItem[] = requiredRoles.map(
    (role) => byRole.get(role)![0]!,
  );

  // Build upload map and verify there are no duplicate artifact_ids in job.uploads
  const uploadByArtifactId = new Map<string, string>();
  for (const u of job.uploads) {
    if (uploadByArtifactId.has(u.artifact_id)) {
      return reject("selection_unverified");
    }
    uploadByArtifactId.set(u.artifact_id, u.digest);
  }

  // Evaluate each check across ALL artifacts in exact §4 step 7 priority order
  const artifactIdSet = new Set<string>(orderedArtifacts.map((art) => art.id));
  for (const art of orderedArtifacts) {
    if (art.workflow_run_id !== selectedRun.id) {
      return reject("artifact_foreign");
    }
  }
  for (const art of orderedArtifacts) {
    if (art.expired) {
      return reject("artifact_expired");
    }
  }
  const zipByArtifactId = new Map<string, Uint8Array>();
  for (const art of orderedArtifacts) {
    const zipBytes = d.fileBytes.get(`${art.id}.zip`);
    if (zipBytes === undefined) {
      return reject("artifact_missing_file");
    }
    zipByArtifactId.set(art.id, zipBytes);
  }
  for (const art of orderedArtifacts) {
    const zipBytes = zipByArtifactId.get(art.id)!;
    if (BigInt(zipBytes.byteLength) !== art.size_in_bytes) {
      return reject("artifact_size");
    }
  }
  for (const art of orderedArtifacts) {
    if (!uploadByArtifactId.has(art.id)) {
      return reject("selection_unverified");
    }
  }
  for (const uploadId of uploadByArtifactId.keys()) {
    if (!artifactIdSet.has(uploadId)) {
      return reject("selection_unverified");
    }
  }
  for (const art of orderedArtifacts) {
    const uploadDigest = uploadByArtifactId.get(art.id)!;
    if (uploadDigest !== art.digest) {
      return reject("artifact_digest");
    }
  }
  for (const art of orderedArtifacts) {
    const zipBytes = zipByArtifactId.get(art.id)!;
    if (`sha256:${sha256Hex(zipBytes)}` !== art.digest) {
      return reject("artifact_bytes");
    }
  }

  // Step 8: Build C1 and result
  const artifactIds = [orderedArtifacts[0]!.id, orderedArtifacts[1]!.id] as const;
  const c1: B13C1 = {
    version: "b13-c1/1",
    origin: "fixture",
    c0_sha256: c0Sha256,
    snapshot_sha256: snapshotSha256,
    key: ["github-actions-mock", a.repository_id, a.id, "1"],
    job_id: job.id,
    artifact_ids: artifactIds,
    started: a.run_started_at,
    ended: job.completed_at,
    phase: job.phase,
    evidence_level: "reported",
  };

  if (job.phase === "startup_failed") {
    return {
      version: "b13-result/1",
      status: "stopped",
      reason: "startup_failed",
      c1,
      time_binding: "unverified",
      decision: null,
      executed_actions: [],
      scope: "listed_obligations_only",
      product_completeness: "not_established",
      delivery: null,
    };
  }

  return {
    version: "b13-result/1",
    status: "selected",
    reason: "ok",
    c1,
    time_binding: "unverified",
    decision: null,
    executed_actions: [],
    scope: "listed_obligations_only",
    product_completeness: "not_established",
    delivery: null,
  };
}
