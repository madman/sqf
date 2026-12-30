import type { CollectionReport } from "./types.js";

export function formatCollectionReportJson(report: CollectionReport): string {
  return `${JSON.stringify(report)}\n`;
}

export function formatCollectionReportMd(report: CollectionReport): string {
  const lines: string[] = [
    `# SQF CI Collection Report`,
    "",
    `- **Schema:** \`${report.schema}\``,
    `- **Result:** \`${report.result}\``,
    `- **Scope:** \`${report.scope}\``,
    `- **Origin:** \`${report.origin}\``,
    `- **Mode:** \`${report.mode}\``,
    `- **Method:** \`${report.method}\``,
    `- **Purpose:** \`${report.purpose}\``,
    `- **Request ID:** \`${report.request_id ?? "none"}\``,
    `- **Run ID:** \`${report.run_id ?? "none"}\``,
    `- **Plan SHA-256:** \`${report.plan_sha256 ?? "none"}\``,
    `- **Record complete:** \`${String(report.record_complete)}\``,
    `- **Data complete:** \`${String(report.data_complete)}\``,
    "",
    "## Boundaries",
    "",
    `- \`history\`: \`${report.history}\``,
    `- \`independent_witness\`: \`${String(report.independent_witness)}\``,
    `- \`trusted_time\`: \`${String(report.trusted_time)}\``,
    `- \`job_upload_binding\`: \`${report.job_upload_binding}\``,
    `- \`decision\`: \`null\``,
    `- \`native_c1\`: \`null\``,
    `- \`delivery\`: \`null\``,
    `- \`executed_actions\`: \`[]\``,
    "",
    "## Checks",
    "",
    "| Check | Status | Reason |",
    "|---|---|---|",
  ];
  for (const c of report.checks) {
    lines.push(`| \`${c.id}\` | \`${c.status}\` | \`${c.reason}\` |`);
  }
  lines.push("");
  return lines.join("\n");
}
