import test from "node:test";
import assert from "node:assert/strict";
import { execFileSync } from "node:child_process";
import { mkdtempSync, rmSync, symlinkSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join, resolve } from "node:path";
import { fileURLToPath } from "node:url";
import ts from "typescript";
import { captureInventory } from "../dist/local-subject/inventory.js";
import { captureLocalSubject } from "../dist/local-subject/snapshot.js";

function fixture(t) {
  const dir = mkdtempSync(join(tmpdir(), "sqf-inventory-"));
  t.after(() => rmSync(dir, { recursive: true, force: true }));
  execFileSync("git", ["init", "-q", dir]);
  return dir;
}

test("inventory has no product binding, and still hashes module files", t => {
  const startDir = fixture(t);
  const path = join(startDir, "go.mod");
  const prior = captureInventory({ startDir });
  assert.ok(prior.ok);
  writeFileSync(path, "module example.invalid/first\n");
  const first = captureInventory({ startDir });
  assert.ok(first.ok && first.subject.complete);
  assert.notEqual(first.subject.manifestDigest, prior.subject.manifestDigest);
  for (const field of ["product", "goMod", "schema"]) assert.ok(!(field in first.subject));
  const v1 = captureLocalSubject({ startDir });
  assert.ok(v1.ok);
  const { schema, product, goMod, ...files } = v1.subject;
  assert.deepEqual(files, first.subject);
  assert.equal(schema, "sqf-local-subject/1");
  assert.equal(goMod.module, "example.invalid/first");
  assert.deepEqual(product, { id: goMod.module, source: "go-mod" });
  assert.deepEqual(Object.keys(v1.subject), [
    "schema", "product", "objectFormat", "headState", "headOid", "configPresent",
    "goMod", "clean", "stable", "complete", "manifestDigest", "entries", "omissions", "exclusions",
  ]);
  writeFileSync(path, "module example.invalid/second\n");
  const second = captureInventory({ startDir });
  assert.ok(second.ok);
  assert.notEqual(first.subject.manifestDigest, second.subject.manifestDigest);
  const explicit = captureLocalSubject({ startDir, productId: "pinned" });
  assert.ok(explicit.ok);
  assert.deepEqual(explicit.subject.product, { id: "pinned", source: "caller" });
  assert.equal(explicit.subject.goMod.module, "example.invalid/second");
});

test("legacy projection preserves read limits and never follows a module symlink", t => {
  const startDir = fixture(t);
  const path = join(startDir, "go.mod");
  writeFileSync(path, "module example.invalid/large\n");
  const limited = captureLocalSubject({ startDir, maxFileBytes: 8 });
  assert.ok(limited.ok);
  assert.equal(limited.subject.goMod.reason, "size_limit_exceeded");
  assert.equal(limited.subject.complete, false);
  rmSync(path);
  writeFileSync(join(startDir, "target"), "module example.invalid/link\n");
  symlinkSync("target", path);
  const linked = captureLocalSubject({ startDir });
  assert.ok(linked.ok);
  assert.equal(linked.subject.goMod.reason, "symlink_not_followed");
  assert.equal(linked.subject.product.source, "directory-name");
});

test("inventory dependency graph excludes legacy projection and standard library", () => {
  const root = fileURLToPath(new URL("../", import.meta.url));
  const entry = resolve(root, "src/local-subject/inventory.ts");
  const program = ts.createProgram([entry], {
    module: ts.ModuleKind.NodeNext, types: [], noEmit: true, skipLibCheck: true,
  });
  const files = program.getSourceFiles().filter(f => f.fileName.startsWith(resolve(root, "src") + "/"));
  assert.ok(files.some(f => f.fileName === entry));
  assert.ok(files.some(f => f.fileName.endsWith("/local-subject/file-read.ts")));
  for (const f of files) {
    assert.doesNotMatch(f.fileName, /\/(standard-library|build-success|build-import|build-provider|suggest)\//);
    assert.doesNotMatch(f.fileName, /\/local-subject\/(snapshot|types)\.ts$/);
    if (f.fileName.includes("/local-subject/")) {
      assert.doesNotMatch(f.text, /go\.mod|goMod|GoModInfo|build\.success|demo\.p95/);
    }
  }
});
