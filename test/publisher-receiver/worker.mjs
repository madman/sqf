import { createPublisherReceiver } from "../../dist/publisher-receiver/index.js";

// All inputs arrive strictly via private Node IPC in memory.
// Never log message contents or pass JWTs via argv/env/files.
process.on("message", async (msg) => {
  if (!msg || typeof msg !== "object") {
    process.exit(2);
  }

  if (msg.cmd === "prepare") {
    const testHooks = {};
    if (msg.hook === "exit-before-commit") {
      testHooks.beforeCommit = () => {
        process.exit(99);
      };
    } else if (msg.hook === "exit-after-commit") {
      testHooks.afterCommit = () => {
        process.exit(98);
      };
    }

    const receiver = createPublisherReceiver({
      policy: msg.policy,
      dbPath: msg.dbPath,
      clock: () => msg.now,
      busyTimeoutMs: msg.busyTimeoutMs ?? 5000,
      testHooks,
    });

    globalThis.__sqfReceiver = receiver;
    globalThis.__sqfSubmitPayload = {
      body: Uint8Array.from(msg.bodyBytes),
      jwt: msg.jwt,
    };

    if (typeof process.send === "function") {
      process.send({ event: "ready" });
    }
    return;
  }

  if (msg.cmd === "go") {
    const receiver = globalThis.__sqfReceiver;
    const payload = globalThis.__sqfSubmitPayload;
    if (!receiver || !payload) {
      process.exit(3);
    }
    try {
      const result = await receiver.submit(payload);
      receiver.close();
      if (typeof process.send === "function") {
        process.send({ event: "done", result });
      }
      process.exit(0);
    } catch {
      try {
        receiver.close();
      } catch {
        // ignore
      }
      if (typeof process.send === "function") {
        process.send({ event: "error", reason: "worker_exception" });
      }
      process.exit(1);
    }
  }
});
