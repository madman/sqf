import type { ExpectedArtifact } from "../replay-ci/types.js";
import { GITHUB_API_VERSION, type TargetBinding } from "./types.js";

/**
 * Fixed target bindings for B13.74 (madman/sqf-probe).
 * Allowed storage hosts are intentionally empty for planning (no ZIP downloads).
 */
export const B13_74_TARGET: TargetBinding = {
  repository: "madman/sqf-probe",
  repository_id: 1515688789n,
  workflow_id: 474115480n,
  path: ".github/workflows/ci-probe.yml",
  ref: "main",
  head_sha: "3527752cd1e412e37cb58a38895d7bfe23a81ff2a44e60499cf83a1c2a122681",
  workflow_sha256: "23bdc06dcbb7ed35547be2d822eb81d9ad6aa83fecc8623dfae2fefada65e804",
  api_version: GITHUB_API_VERSION,
  allowed_storage_hosts: [],
};

export const B13_74_EXPECTED: readonly [ExpectedArtifact, ExpectedArtifact] = [
  {
    role: "build",
    path: "build.json",
    size: 82n,
    sha256: "fc82fd18cebefb31cdccf9aa1960225f0c7f2ad64adcf16619ef776b40ce5029",
  },
  {
    role: "raw",
    path: "rows.txt",
    size: 16n,
    sha256: "5565d90759ec998089bbffea8f6f78bb6af05e02f6fa2aa42bc4a42c87a48f7c",
  },
];

// B13.95: exact host approved for the sqf-probe pilot only.
// Observed on madman/sqf, not guaranteed for future downloads.
export const PILOT_RUN_TARGET: TargetBinding = Object.freeze({
  ...B13_74_TARGET,
  allowed_storage_hosts: Object.freeze(["productionresultssa6.blob.core.windows.net"]),
});

// B13.109: exact hosts approved for recovery GET-only reads of the pinned probe target.
// Does NOT expand the policy for collect-ci plan or collect-ci run.
export const RECOVERY_ALLOWED_STORAGE_HOSTS: readonly string[] = Object.freeze([
  "productionresultssa6.blob.core.windows.net",
  "productionresultssa12.blob.core.windows.net",
]);

export const RECOVERY_RUN_TARGET: TargetBinding = Object.freeze({
  ...B13_74_TARGET,
  allowed_storage_hosts: RECOVERY_ALLOWED_STORAGE_HOSTS,
});
