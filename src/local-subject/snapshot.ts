// Preserve the sqf-local-subject/1 entry point, property order and identity fallback.
// New consumers needing only file facts should import inventory.js directly.
import { basename } from "node:path";
import { inspectGoMod } from "../standard-library/go/module.js";
import { captureProjected } from "./inventory.js";
import { LOCAL_SUBJECT_SCHEMA, type LocalSubject, type SnapshotOptions, type SnapshotResult } from "./types.js";

export {
  computeManifestDigest, DEFAULT_MAX_FILE_BYTES, isUserVersionedSqfPath, splitNullUtf8Strict,
} from "./inventory.js";

export function captureLocalSubject(options: SnapshotOptions): SnapshotResult {
  return captureProjected<LocalSubject>(options, (data, root, limit) => {
    const goMod = inspectGoMod(root, limit);
    const stable = data.stable && (!goMod.readable ||
      data.entries.find(e => e.path === goMod.path)?.sha256 === goMod.sha256);
    const product: LocalSubject["product"] = options.productId
      ? { id: options.productId, source: "caller" }
      : goMod.present && goMod.module
        ? { id: goMod.module, source: "go-mod" }
        : { id: basename(root), source: "directory-name" };
    return {
      schema: LOCAL_SUBJECT_SCHEMA,
      product,
      objectFormat: data.objectFormat,
      headState: data.headState,
      headOid: data.headOid,
      configPresent: data.configPresent,
      goMod,
      clean: data.clean,
      stable,
      complete: stable && data.complete,
      manifestDigest: data.manifestDigest,
      entries: data.entries,
      omissions: data.omissions,
      exclusions: data.exclusions,
    };
  });
}
