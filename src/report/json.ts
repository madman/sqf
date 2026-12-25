import type { AssessmentResult, DemoInput, DemoObservation } from "../assessment/types.js";
import {
  serializeBoolean,
  serializeInt64,
  serializeNullableInt64,
  serializeString,
  serializeStringArray,
} from "../json/serialize.js";

function formatObservation(obs: DemoObservation | null): string {
  if (obs === null) {
    return "null";
  }
  return (
    `{"id":${serializeString(obs.id)}` +
    `,"p95_ms":${serializeInt64(obs.p95_ms)}` +
    `,"rps":${serializeInt64(obs.rps)}` +
    `,"revision":${serializeString(obs.revision)}` +
    `,"target":${serializeString(obs.target)}` +
    `,"usable":${serializeBoolean(obs.usable)}}`
  );
}

function formatInput(input: DemoInput): string {
  return (
    `{"subject":${serializeString(input.subject)}` +
    `,"revision":${serializeString(input.revision)}` +
    `,"target":${serializeString(input.target)}` +
    `,"rule":${serializeString(input.rule)}` +
    `,"rule_revision":${serializeString(input.rule_revision)}` +
    `,"rps":${serializeInt64(input.rps)}` +
    `,"limit_ms":${serializeNullableInt64(input.limit_ms)}` +
    `,"evaluated":${serializeBoolean(input.evaluated)}` +
    `,"observation":${formatObservation(input.observation)}}`
  );
}

function formatCriterion(result: AssessmentResult): string {
  if (result.criterion === null) {
    return "null";
  }
  return (
    `{"metric":${serializeString(result.criterion.metric)}` +
    `,"operator":${serializeString(result.criterion.operator)}` +
    `,"unit":${serializeString(result.criterion.unit)}` +
    `,"rps":${serializeInt64(result.criterion.rps)}` +
    `,"limit_ms":${serializeInt64(result.criterion.limit_ms)}}`
  );
}

function buildExplanation(input: DemoInput, result: AssessmentResult): string {
  const header = `${input.subject} ${input.revision}, ${input.target}, ${input.rps.toString(10)} RPS.`;
  const obs = input.observation;
  const obsRef = obs !== null ? ` Спостереження ${obs.id}` : "";

  switch (result.reason) {
    case "unresolved_threshold":
      return `${header} Не задано обов’язковий поріг limit_ms для ${input.rule}@${input.rule_revision}. Порівняння не проводили (Resolution Issue).${obs !== null ? ` Матеріал ${obs.id} не оцінювали.` : ""}`;
    case "not_evaluated":
      return `${header} Оцінювання не виконувалося (evaluated=false) для ${input.rule}@${input.rule_revision}. Порівняння пропущено.${obs !== null ? ` Матеріал ${obs.id} не оцінювали.` : ""}`;
    case "missing_observation":
      return `${header} Спостереження відсутнє для вимоги ${input.rule}@${input.rule_revision}. Порівняння не проводили.`;
    case "unusable_source":
      return `${header}${obsRef} має непридатне джерело (usable=false). Порівняння для ${input.rule}@${input.rule_revision} пропущено.`;
    case "context_mismatch": {
      const details: string[] = [];
      for (const key of result.mismatches) {
        if (key === "revision" && obs !== null) {
          details.push(`revision: потрібно ${input.revision}, фактично ${obs.revision}`);
        } else if (key === "target" && obs !== null) {
          details.push(`target: потрібно ${input.target}, фактично ${obs.target}`);
        } else if (key === "rps" && obs !== null) {
          details.push(`rps: потрібно ${input.rps.toString(10)}, фактично ${obs.rps.toString(10)}`);
        }
      }
      return `${header}${obsRef} не відповідає контексту вимоги ${input.rule}@${input.rule_revision} (${details.join("; ")}). Порівняння пропущено.`;
    }
    case "within_limit":
      return `${header}${obsRef} за ${obs!.rps.toString(10)} RPS підтверджує вимогу ${input.rule}@${input.rule_revision}. P95 ${obs!.p95_ms.toString(10)} ms ≤ ${result.criterion.limit_ms.toString(10)} ms.`;
    case "above_limit":
      return `${header}${obsRef} за ${obs!.rps.toString(10)} RPS порушує вимогу ${input.rule}@${input.rule_revision}. P95 ${obs!.p95_ms.toString(10)} ms > ${result.criterion.limit_ms.toString(10)} ms.`;
  }
}

export function formatReportJson(input: DemoInput, result: AssessmentResult): string {
  const outcome = result.outcome === null ? "null" : serializeString(result.outcome);
  const explanation = buildExplanation(input, result);
  return (
    `{"mode":"demo"` +
    `,"source":"synthetic-external"` +
    `,"input":${formatInput(input)}` +
    `,"criterion":${formatCriterion(result)}` +
    `,"resolution":${serializeString(result.resolution)}` +
    `,"evaluation":${serializeString(result.evaluation)}` +
    `,"use":${serializeString(result.use)}` +
    `,"mismatches":${serializeStringArray(result.mismatches)}` +
    `,"outcome":${outcome}` +
    `,"reason":${serializeString(result.reason)}` +
    `,"explanation":${serializeString(explanation)}` +
    `,"decision":null}\n`
  );
}
