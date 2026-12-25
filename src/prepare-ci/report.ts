import { serializeBoolean, serializeString, serializeStringArray } from "../json/serialize.js";
import {
  ARTIFACT_ROLES,
  type ArchiveCheckResult,
  type FieldDifference,
  type PrepareCiCaseOutput,
  type PrepareCiControlOutput,
  type PrepareCiReceipt,
} from "./types.js";

function serializeNullableString(value: string | null): string {
  return value === null ? "null" : serializeString(value);
}

function formatDifference(diff: FieldDifference): string {
  return `{${[
    `"run_id":${serializeNullableString(diff.run_id)}`,
    `"attempt":${serializeNullableString(diff.attempt)}`,
    `"field":${serializeString(diff.field)}`,
    `"expected":${serializeString(diff.expected)}`,
    `"actual":${serializeString(diff.actual)}`,
  ].join(",")}}`;
}

function formatArchiveCheck(check: ArchiveCheckResult): string {
  return `{${[
    `"role":${serializeString(check.role)}`,
    `"id":${serializeString(check.id)}`,
    `"name":${serializeString(check.name)}`,
    `"run_id":${serializeString(check.run_id)}`,
    `"attempt":${serializeString(check.attempt)}`,
    `"expected_sha256":${serializeString(check.expected_sha256)}`,
    `"actual_sha256":${serializeNullableString(check.actual_sha256)}`,
    `"verified":${serializeBoolean(check.verified)}`,
  ].join(",")}}`;
}

export function formatReceiptJson(receipt: PrepareCiReceipt): string {
  return `{${[
    `"version":${serializeString(receipt.version)}`,
    `"status":${serializeString(receipt.status)}`,
    `"reason":${serializeNullableString(receipt.reason)}`,
    `"output_pair":${serializeBoolean(receipt.output_pair)}`,
    `"import_required":${serializeBoolean(receipt.import_required)}`,
    `"decision":null`,
    `"executed_actions":[]`,
    `"source":${serializeString(receipt.source)}`,
    `"expectation_id":${serializeString(receipt.expectation_id)}`,
    `"expectation_sha256":${serializeString(receipt.expectation_sha256)}`,
    `"inventory_sha256":${serializeString(receipt.inventory_sha256)}`,
    `"run_id":${serializeNullableString(receipt.run_id)}`,
    `"attempt":${serializeNullableString(receipt.attempt)}`,
    `"differences":[${receipt.differences.map(formatDifference).join(",")}]`,
    `"archives":[${receipt.archives.map(formatArchiveCheck).join(",")}]`,
  ].join(",")}}\n`;
}

export function formatControlJson(control: PrepareCiControlOutput): string {
  const archiveEntries = ARTIFACT_ROLES.map((role) => {
    const ref = control.archives[role];
    return `${serializeString(role)}:{"id":${serializeString(ref.id)},"sha256":${serializeString(ref.sha256)}}`;
  });

  const sortedFileKeys = [...control.files.keys()].sort((a, b) => (a < b ? -1 : a > b ? 1 : 0));
  const fileEntries = sortedFileKeys.map(
    (k) => `${serializeString(k)}:${serializeString(control.files.get(k)!)}`,
  );

  const runObj = `{${[
    `"candidate_sha":${serializeString(control.candidate_sha)}`,
    `"attempt":${serializeString(control.attempt)}`,
    `"control_sha":${serializeString(control.control_sha)}`,
    `"archives":{${archiveEntries.join(",")}}`,
    `"files":{${fileEntries.join(",")}}`,
  ].join(",")}}`;

  return `{${[
    `"version":${serializeString(control.version)}`,
    `"repository":${serializeString(control.repository)}`,
    `"mode":${serializeString(control.mode)}`,
    `"input_set_version":${serializeString(control.input_set_version)}`,
    `"primary_ids":${serializeStringArray(control.primary_ids)}`,
    `"runs":{${serializeString(control.run_id)}:${runObj}}`,
    `"run_order":${serializeStringArray(control.run_order)}`,
  ].join(",")}}\n`;
}

export function formatCaseJson(caseOut: PrepareCiCaseOutput): string {
  const delivery = `{${[
    `"delivery_id":${serializeString(caseOut.delivery_id)}`,
    `"run_id":${serializeString(caseOut.run_id)}`,
    `"attempt":${serializeString(caseOut.attempt)}`,
    `"directory":${serializeString(caseOut.directory)}`,
  ].join(",")}}`;

  return `{${[
    `"version":${serializeString(caseOut.version)}`,
    `"task_id":${serializeString(caseOut.task_id)}`,
    `"deliveries":[${delivery}]`,
  ].join(",")}}\n`;
}
