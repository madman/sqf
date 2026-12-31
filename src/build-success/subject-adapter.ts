/**
 * Adapter from B-EXT-01 LocalSubject to build.success subject representations.
 *
 * - `toBuildSubjectV2(local)` is ALWAYS lossless (preserves unborn HEAD with null OID,
 *   Unicode paths, structured omissions/exclusions, clean/complete, configPresent, goMod).
 * - `projectToBuildSubjectV1(local)` converts to `lab.build.subject/1` when representable,
 *   and refuses explicitly with a typed reason when information would be lost or fabricated
 *   (e.g., unborn HEAD cannot fabricate a fake OID).
 */

import type { LocalSubject } from "../local-subject/types.js";
import type { BuildSubjectV1, BuildSubjectV2 } from "./types.js";

export type SubjectProjectionResult =
  | { readonly ok: true; readonly subject: BuildSubjectV1 }
  | { readonly ok: false; readonly reason: "unborn_head_not_representable" | "invalid_head_oid"; readonly detail: string };

export function toBuildSubjectV2(local: LocalSubject): BuildSubjectV2 {
  return {
    schema: "sqf.build.subject/2",
    product: { id: local.product.id, source: local.product.source },
    objectFormat: local.objectFormat,
    headState: local.headState,
    headOid: local.headOid,
    configPresent: local.configPresent,
    goMod: {
      present: local.goMod.present,
      path: "go.mod",
      readable: local.goMod.readable,
      module: local.goMod.module,
      sha256: local.goMod.sha256,
      ...(local.goMod.reason !== undefined ? { reason: local.goMod.reason } : {}),
    },
    clean: local.clean,
    stable: local.stable,
    complete: local.complete,
    manifestDigest: local.manifestDigest,
    entries: local.entries.map((e) => ({
      path: e.path,
      state: e.state,
      kind: e.kind,
      mode: e.mode,
      size: e.size,
      sha256: e.sha256,
    })),
    omissions: local.omissions.map((o) => ({ path: o.path, reason: o.reason })),
    exclusions: local.exclusions.map((ex) => ({ path: ex.path, reason: ex.reason })),
  };
}

export function projectToBuildSubjectV1(local: LocalSubject): SubjectProjectionResult {
  if (local.headState === "unborn" || local.headOid === null) {
    return {
      ok: false,
      reason: "unborn_head_not_representable",
      detail: "lab.build.subject/1 requires a full Git OID; refusing to fabricate one for an unborn repository. Use sqf.build.subject/2.",
    };
  }
  const expectedLen = local.objectFormat === "sha256" ? 64 : 40;
  if (local.headOid.length !== expectedLen || !/^[0-9a-f]+$/.test(local.headOid)) {
    return {
      ok: false,
      reason: "invalid_head_oid",
      detail: `HEAD OID does not match ${local.objectFormat} format`,
    };
  }

  const actualChanges = local.entries
    .filter((e) => e.state !== "tracked")
    .map((e) => `${e.state}:${e.path}`);

  return {
    ok: true,
    subject: {
      schema: "lab.build.subject/1",
      productId: local.product.id,
      objectFormat: local.objectFormat,
      fullOid: local.headOid,
      manifestDigest: local.manifestDigest,
      stable: local.stable,
      omissions: local.omissions.map((o) => `${o.reason}:${o.path}`),
      exclusions: local.exclusions.map((ex) => `${ex.reason}:${ex.path}`),
      actualChanges,
    },
  };
}
