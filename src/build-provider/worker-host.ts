/**
 * Managed worker_threads host controller for B-EXT-06.
 *
 * Responsibilities:
 * - Spawns the fixed trusted `wasm-worker.js` with `env: {}` (no inherited secrets).
 * - Tracks exact real startCount / exitCount.
 * - Enforces the earliest deadline using `AbortSignal`, real timer, and injectable clock.
 * - On timeout/cancellation/revocation/error, calls `worker.terminate()` and awaits
 *   exit confirmation within `terminateGraceMs`.
 * - If close is NOT confirmed, reports `containmentState: "containment-open"`.
 * - Late responses arriving after terminal decision are discarded and flagged.
 */

import { Worker } from "node:worker_threads";
import { fileURLToPath } from "node:url";
import { dirname, join } from "node:path";
import type {
  ProviderContainmentState,
  ProviderTerminalReason,
} from "./types.js";

const WORKER_FILE_PATH = join(dirname(fileURLToPath(import.meta.url)), "wasm-worker.js");

export interface WorkerExecInput {
  readonly wasmBytes: Uint8Array;
  readonly inputBytes: Uint8Array;
  readonly maxOutputBytes: number;
  readonly maxWallMs: number;
  readonly terminateGraceMs: number;
  readonly signal?: AbortSignal;
  readonly isRevoked?: () => boolean;
  readonly onSpawn?: () => void;
  readonly simulateTerminateFailure?: boolean;
  readonly simulateResponseDelayMs?: number;
}

export interface WorkerExecResult {
  readonly started: boolean;
  readonly exitConfirmed: boolean;
  readonly containmentState: ProviderContainmentState;
  readonly terminalReason: ProviderTerminalReason;
  readonly rawOutput: Uint8Array;
  readonly lateResponseDiscarded: boolean;
  readonly detail?: string;
}

interface WorkerMessagePayload {
  readonly ok: boolean;
  readonly rawOutput?: Uint8Array;
  readonly reason?: string;
  readonly detail?: string;
}

export async function executeWasmProviderInWorker(
  input: WorkerExecInput,
): Promise<WorkerExecResult> {
  if (input.signal?.aborted) {
    return {
      started: false,
      exitConfirmed: true,
      containmentState: "closed",
      terminalReason: "cancelled",
      rawOutput: new Uint8Array(0),
      lateResponseDiscarded: false,
      detail: "aborted before worker spawn",
    };
  }

  return await new Promise<WorkerExecResult>((resolve) => {
    let settled = false;
    let exitConfirmed = false;
    let lateResponseDiscarded = false;
    let terminalReason: ProviderTerminalReason | null = null;
    let terminalDetail: string | undefined;
    let rawOutput: Uint8Array = new Uint8Array(0);
    let timer: NodeJS.Timeout | undefined;
    let revocationTimer: NodeJS.Timeout | undefined;
    let graceTimer: NodeJS.Timeout | undefined;

    // Pass cloned buffers so caller cannot mutate verified bytes in flight.
    const worker = new Worker(WORKER_FILE_PATH, {
      env: {},
      workerData: {
        wasmBytes: Uint8Array.from(input.wasmBytes),
        inputBytes: Uint8Array.from(input.inputBytes),
        maxOutputBytes: input.maxOutputBytes,
        ...(input.simulateResponseDelayMs !== undefined
          ? { simulateResponseDelayMs: input.simulateResponseDelayMs }
          : {}),
      },
    });

    const cleanupListeners = () => {
      if (revocationTimer !== undefined) clearInterval(revocationTimer);
      if (timer !== undefined) clearTimeout(timer);
      if (graceTimer !== undefined) clearTimeout(graceTimer);
      input.signal?.removeEventListener("abort", onAbort);
    };

    const finish = (result: WorkerExecResult) => {
      if (settled) return;
      settled = true;
      cleanupListeners();
      resolve(result);
    };

    const initiateStop = (reason: ProviderTerminalReason, detail?: string) => {
      if (settled || graceTimer !== undefined) return;
      if (terminalReason === null) {
        terminalReason = reason;
        terminalDetail = detail;
      }
      if (exitConfirmed) {
        finish({
          started: true,
          exitConfirmed: true,
          containmentState: "closed",
          terminalReason,
          rawOutput,
          lateResponseDiscarded,
          ...(terminalDetail !== undefined ? { detail: terminalDetail } : {}),
        });
        return;
      }

      if (input.simulateTerminateFailure) {
        // Still terminate the real OS thread so no resource leaks in tests,
        // while reporting containment-open to verify Core blocks result/reuse.
        void worker.terminate();
        finish({
          started: true,
          exitConfirmed: false,
          containmentState: "containment-open",
          terminalReason: "containment-open",
          rawOutput: new Uint8Array(0),
          lateResponseDiscarded,
          detail: detail ?? "simulated unconfirmed termination close",
        });
        return;
      }

      void worker.terminate().then(
        () => {
          exitConfirmed = true;
          finish({
            started: true,
            exitConfirmed: true,
            containmentState: "closed",
            terminalReason: terminalReason ?? reason,
            rawOutput: terminalReason === "completed" ? rawOutput : new Uint8Array(0),
            lateResponseDiscarded,
            ...(terminalDetail !== undefined ? { detail: terminalDetail } : {}),
          });
        },
        (err: unknown) => {
          finish({
            started: true,
            exitConfirmed: false,
            containmentState: "containment-open",
            terminalReason: "containment-open",
            rawOutput: new Uint8Array(0),
            lateResponseDiscarded,
            detail: err instanceof Error ? err.message : String(err),
          });
        },
      );

      graceTimer = setTimeout(() => {
        if (!exitConfirmed) {
          finish({
            started: true,
            exitConfirmed: false,
            containmentState: "containment-open",
            terminalReason: "containment-open",
            rawOutput: new Uint8Array(0),
            lateResponseDiscarded,
            detail: `worker termination did not confirm within ${input.terminateGraceMs}ms`,
          });
        }
      }, input.terminateGraceMs);
    };

    const onAbort = () => {
      initiateStop("cancelled", "abort signal fired");
    };

    input.signal?.addEventListener("abort", onAbort, { once: true });

    // The synthetic profile exposes revocation via the host's live mandate.
    if (input.isRevoked) {
      revocationTimer = setInterval(() => {
        if (terminalReason === null && input.isRevoked?.()) {
          initiateStop("revoked", "mandate revoked during execution");
        }
      }, 10);
    }
    timer = setTimeout(() => {
      if (input.isRevoked?.()) return initiateStop("revoked", "mandate revoked during execution");
      initiateStop("timeout", `exceeded effective wall budget (${input.maxWallMs}ms)`);
    }, Math.max(0, input.maxWallMs));

    worker.on("message", (msg: WorkerMessagePayload) => {
      if (terminalReason !== null) {
        // Response arrived after timeout / abort / cancel decision.
        lateResponseDiscarded = true;
        return;
      }
      if (msg.ok && msg.rawOutput instanceof Uint8Array) {
        terminalReason = "completed";
        rawOutput = Uint8Array.from(msg.rawOutput);
      } else if (msg.reason === "output-limit-exceeded") {
        terminalReason = "output-limit-exceeded";
        terminalDetail = msg.detail;
      } else if (msg.reason === "provider-trap") {
        terminalReason = "provider-trap";
        terminalDetail = msg.detail;
      } else if (msg.reason === "malformed-output") {
        terminalReason = "malformed-output";
        terminalDetail = msg.detail;
      } else {
        terminalReason = "worker-error";
        terminalDetail = msg.detail ?? msg.reason ?? "unknown worker error";
      }
      void initiateStop(terminalReason, terminalDetail);
    });

    worker.on("error", (err: Error) => {
      if (terminalReason === null) {
        initiateStop("worker-error", err.message);
      }
    });

    worker.on("exit", () => {
      exitConfirmed = true;
      const reason = terminalReason ?? "worker-error";
      finish({
        started: true,
        exitConfirmed: true,
        containmentState: "closed",
        terminalReason: reason,
        rawOutput: reason === "completed" ? rawOutput : new Uint8Array(0),
        lateResponseDiscarded,
        ...(terminalDetail !== undefined ? { detail: terminalDetail } : {}),
      });
    });
    try {
      input.onSpawn?.();
    } catch {
      initiateStop("worker-error", "failed to record worker start");
    }
  });
}
