import assert from "node:assert/strict";
import { createHash } from "node:crypto";
import {
  cpSync,
  existsSync,
  mkdirSync,
  mkdtempSync,
  readFileSync,
  rmSync,
  symlinkSync,
  writeFileSync,
} from "node:fs";
import { tmpdir } from "node:os";
import { join, resolve } from "node:path";
import test from "node:test";
import { evaluateB107Historical } from "../dist/verify-rest/historical.js";
import { loadB138RawInput } from "../dist/verify-rest/load.js";
import { verifyB138 } from "../dist/verify-rest/verify.js";

const B138_REF_DIR = process.env.SQF_B13_8_REF_DIR ?? "";
const B1310_REG_DIR = process.env.SQF_B13_10_REG_DIR ?? "";
const REQUIRE_EXTERNAL = process.env.SQF_B13_REQUIRE_REF === "1";
const HAS_B138 = B138_REF_DIR.length > 0 && existsSync(resolve(B138_REF_DIR, "catalog.json"));
const HAS_B1310 = B1310_REG_DIR.length > 0 && existsSync(resolve(B1310_REG_DIR, "checks.json"));

if (REQUIRE_EXTERNAL && (!HAS_B138 || !HAS_B1310)) {
  throw new Error(
    `SQF_B13_REQUIRE_REF=1 requires valid SQF_B13_8_REF_DIR (${B138_REF_DIR}) and SQF_B13_10_REG_DIR (${B1310_REG_DIR})`,
  );
}

function sha256(buf) {
  return createHash("sha256").update(buf).digest("hex");
}

function encJson(obj) {
  return new Uint8Array(Buffer.from(JSON.stringify(obj, null, 2) + "\n", "utf8"));
}

function resolvePointer(root, pointer) {
  if (pointer === "") return root;
  assert.ok(pointer.startsWith("/"), `Invalid pointer: ${pointer}`);
  const parts = pointer
    .slice(1)
    .split("/")
    .map((p) => p.replace(/~1/g, "/").replace(/~0/g, "~"));
  let cur = root;
  for (const p of parts) {
    if (Array.isArray(cur)) {
      const idx = Number(p);
      assert.ok(Number.isInteger(idx) && idx >= 0 && idx < cur.length, `Array index out of range: ${pointer}`);
      cur = cur[idx];
    } else if (cur !== null && typeof cur === "object") {
      assert.ok(Object.prototype.hasOwnProperty.call(cur, p), `Missing key ${p} for ${pointer}`);
      cur = cur[p];
    } else {
      assert.fail(`Cannot traverse ${pointer}`);
    }
  }
  return cur;
}

function makeTempDir(prefix) {
  return mkdtempSync(join(tmpdir(), prefix));
}

function loadCaseRaw(caseDir) {
  return loadB138RawInput({
    trustedDir: resolve(caseDir, "trusted"),
    captureDir: resolve(caseDir, "capture"),
  });
}

function cloneRaw(raw) {
  return {
    control: { c0: new Uint8Array(raw.control.c0), plan: new Uint8Array(raw.control.plan) },
    dispatch: {
      request: new Uint8Array(raw.dispatch.request),
      dispatch: new Uint8Array(raw.dispatch.dispatch),
      response: new Uint8Array(raw.dispatch.response),
    },
    capture: {
      index: new Uint8Array(raw.capture.index),
      files: new Map([...raw.capture.files.entries()].map(([k, v]) => [k, new Uint8Array(v)])),
      ...(raw.capture.actualFileNames ? { actualFileNames: [...raw.capture.actualFileNames] } : {}),
    },
    channel: new Uint8Array(raw.channel),
  };
}

function rebuildIndex(raw, mutateRecords = null) {
  const idx = JSON.parse(Buffer.from(raw.capture.index).toString("utf8"));
  if (mutateRecords) mutateRecords(idx.records);
  for (const rec of idx.records) {
    const bytes = raw.capture.files.get(rec.file);
    if (bytes) {
      rec.size = bytes.byteLength;
      rec.sha256 = sha256(bytes);
    }
  }
  raw.capture.index = encJson(idx);
}

test("B10.7 historical evaluation never derives response_id from 204", () => {
  const res = evaluateB107Historical({
    headersText: "HTTP/2.0 204 No Content\nDate: Fri, 25 Dec 2026 22:34:19 GMT\nX-Github-Api-Version-Selected: 2022-11-28\n",
    knownRunId: "51858191472",
    sourceSha256: "45d505cd1eec107c9f4bac99f652325e0ba2b15af7e4e50f11608ea3bbf2728e",
  });
  assert.equal(res.origin, "historical");
  assert.equal(res.stage, "historical_only");
  assert.equal(res.http_status, 204);
  assert.equal(res.response_id, null);
  assert.equal(res.known_run_id, "51858191472");
  assert.equal(res.native_c1, null);
  assert.equal(res.time_binding, "unverified");
  assert.equal(res.api, "2022-11-28");
});

function assertFactProvenanceValid(caseDir, facts, forbidModelBound, label) {
  for (const f of facts) {
    if (forbidModelBound) {
      assert.notEqual(f.level, "model_bound", `${label}: forbidden model_bound on fact ${f.field}`);
    }
    for (const src of f.sources) {
      const full = resolve(caseDir, src.file);
      const bytes = readFileSync(full);
      assert.equal(sha256(bytes), src.sha256, `${label}: sha256 mismatch for ${src.file}`);
      if (src.pointer !== "") {
        const doc = JSON.parse(bytes.toString("utf8"));
        const val = resolvePointer(doc, src.pointer);
        assert.notEqual(val, undefined, `${label}: missing pointer ${src.pointer} in ${src.file}`);
        if (f.transform === "identity") {
          assert.equal(val, f.value, `${label}: identity fact ${f.field} value ${f.value} != source ${src.file}${src.pointer} (${val})`);
        }
      }
    }
  }
}

if (HAS_B138) {
  const catalog = JSON.parse(readFileSync(resolve(B138_REF_DIR, "catalog.json"), "utf8"));

  test("B13.8 acceptance: forward pass over all 46 cases matches expected verbatim", () => {
    let ready = 0;
    let stopped = 0;
    let rejected = 0;
    for (const entry of catalog) {
      const caseDir = resolve(B138_REF_DIR, "cases", entry.id);
      const expected = JSON.parse(readFileSync(resolve(B138_REF_DIR, "expected", `${entry.id}.json`), "utf8"));
      const raw = loadCaseRaw(caseDir);
      const out = verifyB138(raw.control, raw.dispatch, raw.capture, raw.channel);
      assert.equal(out.ok, true, `case ${entry.id} failed unexpectedly: ${out.ok ? "" : out.error}`);
      assert.deepEqual(out.result, expected, `mismatch on case ${entry.id}`);
      assert.equal(out.result.native_c1, null);
      assert.equal(out.result.delivery, null);
      assert.equal(out.result.decision, null);
      assertFactProvenanceValid(caseDir, out.facts, out.result.stage === "rejected", `b13.8:${entry.id}`);
      if (out.result.stage === "ready") ready += 1;
      else if (out.result.stage === "stopped") stopped += 1;
      else rejected += 1;
    }
    assert.equal(catalog.length, 46);
    assert.equal(ready, 7);
    assert.equal(stopped, 1);
    assert.equal(rejected, 38);
  });

  test("B13.8 acceptance: reverse pass with renamed directories matches expected verbatim", () => {
    const tmpRoot = makeTempDir("sqf-b138-rev-");
    try {
      const reversed = [...catalog].reverse();
      for (let i = 0; i < reversed.length; i += 1) {
        const entry = reversed[i];
        const renamedDir = resolve(tmpRoot, `opaque-dir-${String(i).padStart(3, "0")}`);
        cpSync(resolve(B138_REF_DIR, "cases", entry.id), renamedDir, { recursive: true });
        const expected = JSON.parse(readFileSync(resolve(B138_REF_DIR, "expected", `${entry.id}.json`), "utf8"));
        const raw = loadCaseRaw(renamedDir);
        const out = verifyB138(raw.control, raw.dispatch, raw.capture, raw.channel);
        assert.equal(out.ok, true, `renamed case ${entry.id} failed: ${out.ok ? "" : out.error}`);
        assert.deepEqual(out.result, expected, `mismatch on renamed case ${entry.id}`);
      }
    } finally {
      rmSync(tmpRoot, { recursive: true, force: true });
    }
  });

  test("B13.8 acceptance: 70 reference facts match across 5 cases with verified hashes & pointers", () => {
    const factCases = ["positive", "large-id", "startup", "integration", "untrusted"];
    let totalFacts = 0;
    for (const id of factCases) {
      const caseDir = resolve(B138_REF_DIR, "cases", id);
      const expectedFacts = JSON.parse(readFileSync(resolve(B138_REF_DIR, "facts", `${id}.json`), "utf8"));
      const raw = loadCaseRaw(caseDir);
      const out = verifyB138(raw.control, raw.dispatch, raw.capture, raw.channel);
      assert.equal(out.ok, true, `${id} should decode`);
      assert.deepEqual(out.facts, expectedFacts, `facts mismatch on ${id}`);
      for (const f of out.facts) {
        for (const src of f.sources) {
          const full = resolve(caseDir, src.file);
          const bytes = readFileSync(full);
          assert.equal(sha256(bytes), src.sha256, `sha256 mismatch for ${id}:${src.file}`);
          if (src.pointer !== "") {
            const doc = JSON.parse(bytes.toString("utf8"));
            const val = resolvePointer(doc, src.pointer);
            assert.notEqual(val, undefined, `missing pointer ${src.pointer} in ${src.file}`);
          }
        }
      }
      totalFacts += out.facts.length;
    }
    assert.equal(totalFacts, 70);
  });

  test("B13.8 acceptance: reordered case preserves actual artifact/upload pointer indices", () => {
    const caseDir = resolve(B138_REF_DIR, "cases", "reordered");
    const raw = loadCaseRaw(caseDir);
    const out = verifyB138(raw.control, raw.dispatch, raw.capture, raw.channel);
    assert.equal(out.ok, true);
    assert.equal(out.result.stage, "ready");
    assert.deepEqual(out.result.selection.artifact_ids, ["801", "802"]);
    const buildIdFact = out.facts.find((f) => f.field === "build.id");
    const rawIdFact = out.facts.find((f) => f.field === "raw.id");
    assert.equal(buildIdFact.sources[0].pointer, "/artifacts/1/id");
    assert.equal(rawIdFact.sources[0].pointer, "/artifacts/0/id");
  });

  test("B13.8 acceptance: positive vs untrusted differ only by external channel.json", () => {
    const posRaw = loadCaseRaw(resolve(B138_REF_DIR, "cases", "positive"));
    const untRaw = loadCaseRaw(resolve(B138_REF_DIR, "cases", "untrusted"));
    assert.deepEqual(posRaw.capture.index, untRaw.capture.index);
    for (const [k, v] of posRaw.capture.files.entries()) {
      assert.deepEqual(v, untRaw.capture.files.get(k));
    }
    const posOut = verifyB138(posRaw.control, posRaw.dispatch, posRaw.capture, posRaw.channel);
    const untOut = verifyB138(untRaw.control, untRaw.dispatch, untRaw.capture, untRaw.channel);
    assert.equal(posOut.result.stage, "ready");
    assert.equal(posOut.result.binding, "model_bound");
    assert.equal(untOut.result.stage, "rejected");
    assert.equal(untOut.result.binding, "reported");
    assert.equal(untOut.result.reason, "channel_unverified");

    // Swapping only channel argument flips outcome
    const flipped = verifyB138(posRaw.control, posRaw.dispatch, posRaw.capture, untRaw.channel);
    assert.equal(flipped.result.stage, "rejected");
    assert.equal(flipped.result.reason, "channel_unverified");
  });

  test("B13.8 acceptance: B10.7 fixture matches historical expected.json", () => {
    const b107Dir = resolve(B138_REF_DIR, "history", "B10.7");
    const headersText = readFileSync(resolve(b107Dir, "headers.txt"), "utf8");
    const expected = JSON.parse(readFileSync(resolve(b107Dir, "expected.json"), "utf8"));
    const actual = evaluateB107Historical({
      headersText,
      knownRunId: expected.known_run_id,
      sourceSha256: expected.source_sha256,
    });
    assert.deepEqual(actual, expected);
  });

  test("B13.8 negative controls: mutations on positive fixture", () => {
    const base = loadCaseRaw(resolve(B138_REF_DIR, "cases", "positive"));

    // 1. Wrong non-null channel pin -> channel_unverified
    {
      const r = cloneRaw(base);
      r.channel = encJson({
        version: "b13.8-channel/1",
        source: "external-test-harness",
        statement_sha256: "0".repeat(64),
      });
      const out = verifyB138(r.control, r.dispatch, r.capture, r.channel);
      assert.equal(out.ok, true);
      assert.equal(out.result.stage, "rejected");
      assert.equal(out.result.reason, "channel_unverified");
    }

    // 2. Forged statement with recomputed index -> channel_unverified
    {
      const r = cloneRaw(base);
      const stmt = JSON.parse(Buffer.from(r.capture.files.get("statement.json")).toString("utf8"));
      stmt.issuer = "forger";
      r.capture.files.set("statement.json", encJson(stmt));
      rebuildIndex(r);
      const out = verifyB138(r.control, r.dispatch, r.capture, r.channel);
      assert.equal(out.ok, true);
      assert.equal(out.result.stage, "rejected");
      assert.equal(out.result.reason, "channel_unverified");
    }

    // 3. Duplicate ID in runs -> pagination_incomplete
    {
      const r = cloneRaw(base);
      for (const f of ["runs-1-1.json", "runs-2-1.json"]) {
        const doc = JSON.parse(Buffer.from(r.capture.files.get(f)).toString("utf8"));
        doc.workflow_runs.push({ ...doc.workflow_runs[0] });
        doc.total_count = 2;
        r.capture.files.set(f, encJson(doc));
      }
      rebuildIndex(r);
      const out = verifyB138(r.control, r.dispatch, r.capture, r.channel);
      assert.equal(out.ok, true);
      assert.equal(out.result.stage, "rejected");
      assert.equal(out.result.reason, "pagination_incomplete");
    }

    // 4. Link cycle -> pagination_incomplete
    {
      const r = cloneRaw(base);
      rebuildIndex(r, (recs) => {
        for (const rec of recs) {
          if (rec.kind === "runs" && rec.round === 1) {
            rec.link = `<https://example.invalid${rec.path}>; rel="next"`;
          }
        }
      });
      const out = verifyB138(r.control, r.dispatch, r.capture, r.channel);
      assert.equal(out.ok, true);
      assert.equal(out.result.stage, "rejected");
      assert.equal(out.result.reason, "pagination_incomplete");
    }

    // 5. Wrong attempt in jobs URL -> attempt_mismatch
    {
      const r = cloneRaw(base);
      rebuildIndex(r, (recs) => {
        for (const rec of recs) {
          if (rec.kind === "jobs") {
            rec.path = rec.path.replace("/attempts/1/", "/attempts/2/");
          }
        }
      });
      const out = verifyB138(r.control, r.dispatch, r.capture, r.channel);
      assert.equal(out.ok, true);
      assert.equal(out.result.stage, "rejected");
      assert.equal(out.result.reason, "attempt_mismatch");
    }

    // 6. 999 vs 1000 total_count on cap-1000
    {
      const r = cloneRaw(base);
      for (const f of ["runs-1-1.json", "runs-2-1.json"]) {
        const doc = JSON.parse(Buffer.from(r.capture.files.get(f)).toString("utf8"));
        doc.total_count = 1000;
        r.capture.files.set(f, encJson(doc));
      }
      rebuildIndex(r);
      const out = verifyB138(r.control, r.dispatch, r.capture, r.channel);
      assert.equal(out.ok, true);
      assert.equal(out.result.stage, "rejected");
      assert.equal(out.result.reason, "partition_required");
    }
    {
      const r = cloneRaw(base);
      for (const f of ["runs-1-1.json", "runs-2-1.json"]) {
        const doc = JSON.parse(Buffer.from(r.capture.files.get(f)).toString("utf8"));
        doc.total_count = 999;
        r.capture.files.set(f, encJson(doc));
      }
      rebuildIndex(r);
      const out = verifyB138(r.control, r.dispatch, r.capture, r.channel);
      assert.equal(out.ok, true);
      assert.equal(out.result.stage, "rejected");
      assert.equal(out.result.reason, "pagination_incomplete");
    }

    // 7. Duplicate JSON keys -> controlled error (ok: false)
    {
      const r = cloneRaw(base);
      r.capture.files.set("statement.json", new Uint8Array(Buffer.from('{"a":1,"a":2}', "utf8")));
      rebuildIndex(r);
      const out = verifyB138(r.control, r.dispatch, r.capture, r.channel);
      assert.equal(out.ok, false);
    }

    // 8. Unindexed extra file -> controlled error (ok: false)
    {
      const r = cloneRaw(base);
      r.capture.files.set("extra.bin", new Uint8Array([1, 2, 3]));
      const out = verifyB138(r.control, r.dispatch, r.capture, r.channel);
      assert.equal(out.ok, false);
    }

    // 9. Extra HTTP record (duplicate runs page) -> pagination_incomplete
    {
      const r = cloneRaw(base);
      const extraBytes = new Uint8Array(r.capture.files.get("runs-1-1.json"));
      r.capture.files.set("runs-1-extra.json", extraBytes);
      const idx = JSON.parse(Buffer.from(r.capture.index).toString("utf8"));
      const orig = idx.records.find((x) => x.file === "runs-1-1.json");
      idx.records.push({ ...orig, file: "runs-1-extra.json" });
      r.capture.index = encJson(idx);
      const out = verifyB138(r.control, r.dispatch, r.capture, r.channel);
      assert.equal(out.ok, true);
      assert.equal(out.result.stage, "rejected");
      assert.equal(out.result.reason, "pagination_incomplete");
    }

    // 10. Changed integration base -> integration_mismatch
    {
      const intBase = loadCaseRaw(resolve(B138_REF_DIR, "cases", "integration"));
      const stmt = JSON.parse(Buffer.from(intBase.capture.files.get("statement.json")).toString("utf8"));
      stmt.subject.base = "9".repeat(40);
      intBase.capture.files.set("statement.json", encJson(stmt));
      rebuildIndex(intBase);
      intBase.channel = encJson({
        version: "b13.8-channel/1",
        source: "external-test-harness",
        statement_sha256: sha256(intBase.capture.files.get("statement.json")),
      });
      const out = verifyB138(intBase.control, intBase.dispatch, intBase.capture, intBase.channel);
      assert.equal(out.ok, true);
      assert.equal(out.result.stage, "rejected");
      assert.equal(out.result.reason, "integration_mismatch");
    }

    // 11. Page swap hiding loss (only page 2 present on a 2-page list) -> pagination_incomplete
    {
      const twoBase = loadCaseRaw(resolve(B138_REF_DIR, "cases", "two-pages"));
      twoBase.capture.files.delete("runs-1-1.json");
      if (twoBase.capture.actualFileNames) {
        twoBase.capture.actualFileNames = twoBase.capture.actualFileNames.filter((n) => n !== "runs-1-1.json");
      }
      const idx = JSON.parse(Buffer.from(twoBase.capture.index).toString("utf8"));
      idx.records = idx.records.filter((x) => x.file !== "runs-1-1.json");
      twoBase.capture.index = encJson(idx);
      const out = verifyB138(twoBase.control, twoBase.dispatch, twoBase.capture, twoBase.channel);
      assert.equal(out.ok, true);
      assert.equal(out.result.stage, "rejected");
      assert.equal(out.result.reason, "pagination_incomplete");
    }

    // 12. Symlink in capture dir rejected by loader
    {
      const tmpRoot = makeTempDir("sqf-b138-sym-");
      try {
        cpSync(resolve(B138_REF_DIR, "cases", "positive"), tmpRoot, { recursive: true });
        const linkPath = resolve(tmpRoot, "capture", "evil.bin");
        symlinkSync(resolve(tmpRoot, "capture", "zip801.bin"), linkPath);
        assert.throws(() => loadCaseRaw(tmpRoot), /non-symlink/);
      } finally {
        rmSync(tmpRoot, { recursive: true, force: true });
      }
    }

    // 13. Duplicate query parameter in runs URL -> rejected
    {
      const r = cloneRaw(base);
      rebuildIndex(r, (recs) => {
        for (const rec of recs) {
          if (rec.kind === "runs") {
            rec.path = `${rec.path}&event=workflow_dispatch`;
          }
        }
      });
      const out = verifyB138(r.control, r.dispatch, r.capture, r.channel);
      assert.equal(out.ok, true);
      assert.equal(out.result.stage, "rejected");
      assert.equal(out.result.selection, null);
    }
  });
}

if (HAS_B1310) {
  const checks = JSON.parse(readFileSync(resolve(B1310_REG_DIR, "checks.json"), "utf8"));

  test("B13.10 regression suite: all 23 cases (required + proposed B2/B3) and fact provenance", () => {
    assert.equal(checks.length, 23);
    for (const c of checks) {
      const caseDir = resolve(B1310_REG_DIR, "cases", c.case);
      const raw = loadCaseRaw(caseDir);
      const out = verifyB138(raw.control, raw.dispatch, raw.capture, raw.channel);

      if (c.check === "reject_or_controlled_error") {
        if (out.ok) {
          assert.equal(out.result.stage, "rejected", `${c.case} must be rejected`);
          assert.equal(out.result.selection, null, `${c.case} must have null selection`);
          assert.equal(out.result.native_c1, null);
          assertFactProvenanceValid(caseDir, out.facts, true, `b13.10:${c.case}`);
        } else {
          assert.ok(out.error.length > 0, `${c.case} controlled error must carry message`);
        }
      } else if (c.check === "reject") {
        assert.equal(out.ok, true, `${c.case} expected structured reject`);
        assert.equal(out.result.stage, "rejected", `${c.case} must be rejected`);
        assert.equal(out.result.reason, c.reason, `${c.case} reason mismatch`);
        assert.equal(out.result.selection, null, `${c.case} must have null selection`);
        assert.equal(out.result.native_c1, null);
        assertFactProvenanceValid(caseDir, out.facts, true, `b13.10:${c.case}`);
      } else if (c.check === "match_result" || c.check === "match_result_and_no_unjustified_binding") {
        assert.equal(out.ok, true, `${c.case} failed: ${out.ok ? "" : out.error}`);
        assert.deepEqual(out.result, c.result, `${c.case} result mismatch`);
        assertFactProvenanceValid(
          caseDir,
          out.facts,
          Boolean(c.forbid_model_bound) || out.result.stage === "rejected",
          `b13.10:${c.case}`,
        );
      } else {
        assert.fail(`Unknown check type: ${c.check}`);
      }
    }
  });

  test("B13.10 counterexample: C4-both priority holds with reversed artifact/upload order", () => {
    const caseDir = resolve(B1310_REG_DIR, "cases", "C4-both");
    const r = loadCaseRaw(caseDir);
    for (const f of ["artifacts-1-1.json", "artifacts-2-1.json"]) {
      const doc = JSON.parse(Buffer.from(r.capture.files.get(f)).toString("utf8"));
      doc.artifacts.reverse();
      r.capture.files.set(f, encJson(doc));
    }
    const stmt = JSON.parse(Buffer.from(r.capture.files.get("statement.json")).toString("utf8"));
    stmt.uploads.reverse();
    r.capture.files.set("statement.json", encJson(stmt));
    rebuildIndex(r);
    r.channel = encJson({
      version: "b13.8-channel/1",
      source: "external-test-harness",
      statement_sha256: sha256(r.capture.files.get("statement.json")),
    });
    const out = verifyB138(r.control, r.dispatch, r.capture, r.channel);
    assert.equal(out.ok, true);
    assert.equal(out.result.stage, "rejected");
    assert.equal(out.result.reason, "artifact_digest");
    assert.equal(out.result.binding, "reported");
    assert.equal(out.facts.some((f) => f.level === "model_bound"), false);
  });
}
