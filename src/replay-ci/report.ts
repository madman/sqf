import type { ReplayCiReport } from "./types.js";

export function formatReplayCiReportJson(report: ReplayCiReport): string {
  return `${JSON.stringify(report)}\n`;
}
