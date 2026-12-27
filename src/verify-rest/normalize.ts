import type { DecodedRecord } from "./decode.js";
import type { LocatedItem } from "./pagination.js";
import type {
  B138ArtifactItem,
  B138Attempt,
  B138Fact,
  B138JobItem,
  B138RunItem,
  B138Statement,
} from "./types.js";

export interface NormalizeContext {
  readonly run: LocatedItem<B138RunItem>;
  readonly attemptRec: DecodedRecord<B138Attempt>;
  readonly responseSha256: string;
  readonly responseId: string;
  readonly job: LocatedItem<B138JobItem>;
  readonly statementRec: DecodedRecord<B138Statement>;
  readonly phaseRoles: readonly [string, string];
  readonly artifactsByRole: ReadonlyMap<string, LocatedItem<B138ArtifactItem>>;
  readonly uploadIndexByRole: ReadonlyMap<string, number>;
  readonly zipRecByArtifactId: ReadonlyMap<string, DecodedRecord<null>>;
  readonly digestModelBound: boolean;
}

/**
 * Produces the 14 canonical B13.8 provenance facts in contract order,
 * preserving exact raw file names, SHA-256 digests, and actual JSON Pointers
 * (independent of list reordering or pagination).
 */
export function buildB138Facts(ctx: NormalizeContext): readonly B138Fact[] {
  const attempt = ctx.attemptRec.data;
  const statement = ctx.statementRec.data;
  if (attempt === null || statement === null) {
    return [];
  }

  const attemptFile = `capture/${ctx.attemptRec.record.file}`;
  const attemptSha = ctx.attemptRec.sha256;
  const runFile = ctx.run.file;
  const runSha = ctx.run.sha256;
  const runPtr = `/workflow_runs/${ctx.run.index}`;
  const jobFile = ctx.job.file;
  const jobSha = ctx.job.sha256;
  const jobPtr = `/jobs/${ctx.job.index}`;
  const stmtFile = `capture/${ctx.statementRec.record.file}`;
  const stmtSha = ctx.statementRec.sha256;

  const facts: B138Fact[] = [
    {
      field: "repository_id",
      value: attempt.repository_id,
      level: "observed",
      sources: [
        { file: attemptFile, pointer: "/repository/id", sha256: attemptSha },
        { file: runFile, pointer: `${runPtr}/repository/id`, sha256: runSha },
      ],
      transform: "decimal",
    },
    {
      field: "run_id",
      value: attempt.id,
      level: "observed",
      sources: [
        { file: attemptFile, pointer: "/id", sha256: attemptSha },
        { file: runFile, pointer: `${runPtr}/id`, sha256: runSha },
      ],
      transform: "decimal",
    },
    {
      field: "attempt",
      value: attempt.run_attempt,
      level: "observed",
      sources: [
        { file: attemptFile, pointer: "/run_attempt", sha256: attemptSha },
        { file: runFile, pointer: `${runPtr}/run_attempt`, sha256: runSha },
      ],
      transform: "decimal",
    },
    {
      field: "response_id",
      value: ctx.responseId,
      level: "observed",
      sources: [
        { file: "trusted/response.bin", pointer: "/workflow_run_id", sha256: ctx.responseSha256 },
      ],
      transform: "decimal",
    },
    {
      field: "job_id",
      value: ctx.job.item.id,
      level: "observed",
      sources: [{ file: jobFile, pointer: `${jobPtr}/id`, sha256: jobSha }],
      transform: "decimal",
    },
    {
      field: "run_head_oid",
      value: attempt.head_sha,
      level: "observed",
      sources: [{ file: attemptFile, pointer: "/head_sha", sha256: attemptSha }],
      transform: "identity",
    },
    {
      field: "phase",
      value: statement.phase,
      level: "reported",
      sources: [{ file: stmtFile, pointer: "/phase", sha256: stmtSha }],
      transform: "identity",
    },
    {
      field: "product_oid",
      value: statement.subject.product_oid,
      level: "reported",
      sources: [{ file: stmtFile, pointer: "/subject/product_oid", sha256: stmtSha }],
      transform: "identity",
    },
  ];

  const digestLevel = ctx.digestModelBound ? "model_bound" : "reported";

  for (const role of ctx.phaseRoles) {
    const artLoc = ctx.artifactsByRole.get(role);
    const uploadIdx = ctx.uploadIndexByRole.get(role);
    if (artLoc === undefined) {
      continue;
    }
    const zipRec = ctx.zipRecByArtifactId.get(artLoc.item.id);
    const artPtr = `/artifacts/${artLoc.index}`;
    facts.push({
      field: `${role}.id`,
      value: artLoc.item.id,
      level: "observed",
      sources: [{ file: artLoc.file, pointer: `${artPtr}/id`, sha256: artLoc.sha256 }],
      transform: "decimal",
    });
    if (zipRec !== undefined) {
      facts.push({
        field: `${role}.bytes_sha256`,
        value: zipRec.sha256,
        level: "derived",
        sources: [{ file: `capture/${zipRec.record.file}`, pointer: "", sha256: zipRec.sha256 }],
        transform: "sha256",
      });
    }
    if (uploadIdx !== undefined) {
      const upload = statement.uploads[uploadIdx];
      const sources =
        upload !== undefined && upload.digest === artLoc.item.digest
          ? [
              { file: stmtFile, pointer: `/uploads/${uploadIdx}/digest`, sha256: stmtSha },
              { file: artLoc.file, pointer: `${artPtr}/digest`, sha256: artLoc.sha256 },
            ]
          : [{ file: artLoc.file, pointer: `${artPtr}/digest`, sha256: artLoc.sha256 }];
      facts.push({
        field: `${role}.digest`,
        value: artLoc.item.digest,
        level: digestLevel,
        sources,
        transform: "identity",
      });
    }
  }

  return facts;
}
