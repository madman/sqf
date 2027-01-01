import type { SuggestReport, SuggestSuccess } from "./types.js";

/**
 * Strip ASCII C0/DEL and C1 control characters from strings displayed in a terminal
 * so untrusted filenames/paths cannot inject ANSI escape sequences.
 */
export function sanitizeTerminal(value: string): string {
  let out = "";
  for (let i = 0; i < value.length; i += 1) {
    const code = value.charCodeAt(i);
    if (code < 0x20 || code === 0x7f || (code >= 0x80 && code <= 0x9f)) {
      out += `\\u${code.toString(16).padStart(4, "0")}`;
    } else {
      out += value[i]!;
    }
  }
  return out;
}

/**
 * Render an untrusted string safely as an inline Markdown code span,
 * escaping control characters and choosing a backtick fence longer than any run in the string.
 */
export function escapeMarkdownCode(value: string): string {
  const safe = sanitizeTerminal(value).replace(/\r|\n/g, " ");
  let maxRun = 0;
  let cur = 0;
  for (let i = 0; i < safe.length; i += 1) {
    if (safe[i] === "`") {
      cur += 1;
      if (cur > maxRun) maxRun = cur;
    } else {
      cur = 0;
    }
  }
  const fence = "`".repeat(maxRun + 1);
  const pad = safe.startsWith("`") || safe.endsWith("`") || safe.startsWith(" ") || safe.endsWith(" ") ? " " : "";
  return `${fence}${pad}${safe}${pad}${fence}`;
}

export function formatSuggestJson(value: unknown): string {
  return `${JSON.stringify(value, null, 2)}\n`;
}

export function formatSuggestMarkdown(report: SuggestReport): string {
  const lines: string[] = [];
  lines.push("# Звіт `sqf suggest`");
  lines.push("");
  lines.push(`- **ID запуску:** ${escapeMarkdownCode(report.runId)}`);
  lines.push(`- **Продукт:** ${escapeMarkdownCode(report.subject.productId)} (джерело: ${escapeMarkdownCode(report.subject.productSource)})`);
  lines.push(`- **Git формат:** ${escapeMarkdownCode(report.subject.objectFormat)}`);
  lines.push(`- **HEAD:** ${escapeMarkdownCode(report.subject.headState === "unborn" ? "unborn" : (report.subject.headOid ?? "unborn"))}`);
  lines.push(`- **Робоче дерево чисте:** ${report.subject.clean ? "так" : "ні"}`);
  lines.push(`- **Subject manifestDigest:** ${escapeMarkdownCode(report.subject.manifestDigest)}`);
  lines.push(`- **Каталог маркерів:** ${escapeMarkdownCode(report.catalog.origin)} (${escapeMarkdownCode(report.catalog.digest)})`);
  lines.push(`- **Активація:** ${escapeMarkdownCode(report.activation.status)} (${escapeMarkdownCode(report.activation.reason)})`);
  if (report.activation.verified && report.activation.product !== undefined) {
    lines.push(`- **Підтверджений продукт:** ${escapeMarkdownCode(report.activation.product)}`);
  }
  lines.push(`- **execution:** ${escapeMarkdownCode(report.execution)}`);
  lines.push(`- **coverage:** ${escapeMarkdownCode(report.coverage)}`);
  lines.push(`- **criticality:** ${escapeMarkdownCode(report.criticality)}`);
  lines.push(`- **decision:** ${escapeMarkdownCode("null")}`);
  lines.push(`- **Каталог звіту:** ${escapeMarkdownCode(report.reportDir)}`);
  lines.push("");

  lines.push("## Спостереження");
  lines.push("");
  if (report.observations.length === 0) {
    lines.push("Спостережень не зафіксовано.");
  } else {
    lines.push("| Каталог | Файл (locator) | Тип | Редакція | Джерело | Значення | Походження |");
    lines.push("|---|---|---|---|---|---|---|");
    for (const obs of report.observations) {
      lines.push(
        `| ${escapeMarkdownCode(obs.component)} | ${escapeMarkdownCode(obs.locator)} | ${escapeMarkdownCode(obs.type)} | ${escapeMarkdownCode(obs.revision)} | ${escapeMarkdownCode(obs.source)} | ${escapeMarkdownCode(obs.value)} | ${escapeMarkdownCode(obs.origin)} |`,
      );
    }
  }
  lines.push("");

  lines.push("## Пропозиції перевірок (описово)");
  lines.push("");
  if (report.suggestions.length === 0) {
    lines.push("Немає пропозицій перевірок для поточного набору маркерів.");
  } else {
    for (const s of report.suggestions) {
      lines.push(`### ${escapeMarkdownCode(s.component)} — ${escapeMarkdownCode(s.locator)}`);
      lines.push("");
      lines.push(`- **Маркер:** ${escapeMarkdownCode(s.type)}@${escapeMarkdownCode(s.revision)} (${escapeMarkdownCode(s.origin)})`);
      if (s.externalPackage !== undefined) {
        const replaced =
          s.externalPackage.replacedBuiltin !== undefined
            ? `, замінює ${escapeMarkdownCode(`${s.externalPackage.replacedBuiltin.type}@${s.externalPackage.replacedBuiltin.revision}`)}`
            : "";
        lines.push(
          `- **Зовнішній пакет:** ${escapeMarkdownCode(`${s.externalPackage.packagePath}@${s.externalPackage.packageRevision}`)}, джерело ${escapeMarkdownCode(s.externalPackage.sourceId)}, можливість ${escapeMarkdownCode(s.externalPackage.capabilityRef)}, manifestDigest ${escapeMarkdownCode(s.externalPackage.manifestDigest)}${replaced} (trusted=false, activated=false, executionAvailable=false)`,
        );
      }
      lines.push(`- **Опис:** ${s.summary}`);
      lines.push("- **Що варто розглянути:**");
      for (const c of s.considerChecks) {
        lines.push(`  - ${c}`);
      }
      lines.push("- **Що залишається невідомим:**");
      for (const u of s.unknowns) {
        lines.push(`  - ${u}`);
      }
      lines.push("");
    }
  }

  lines.push("## Прогалини та обмеження");
  lines.push("");
  if (report.gaps.length === 0) {
    lines.push("Видимих прогалин не зафіксовано. Повнота покриття залишається `unverified` без незалежного переліку.");
  } else {
    lines.push("| Причина | Область |");
    lines.push("|---|---|");
    for (const g of report.gaps) {
      lines.push(`| ${escapeMarkdownCode(g.reason)} | ${escapeMarkdownCode(g.location)} |`);
    }
  }
  lines.push("");

  lines.push("## Межі гарантій");
  lines.push("");
  lines.push("- Мережа не використовувалася; код і скрипти продукту не виконувалися.");
  lines.push("- Лок і політики не змінювалися; пропозиції не є політикою або рішенням.");
  lines.push("- Порожній результат пошуку не доводить відсутність технології або вимог.");
  lines.push("- `criticality` залишається `Unknown`, `decision` — `null`.");
  lines.push("");

  return `${lines.join("\n")}`;
}

export function formatSuggestTerminal(result: SuggestSuccess): string {
  const r = result.report;
  const lines: string[] = [];
  lines.push(`SQF suggest · запуск ${sanitizeTerminal(r.runId)}`);
  lines.push(`Продукт: ${sanitizeTerminal(r.subject.productId)} (${r.subject.objectFormat}, HEAD: ${r.subject.headState === "unborn" ? "unborn" : (r.subject.headOid ?? "unborn")}, ${r.subject.clean ? "чисте дерево" : "є зміни"})`);
  lines.push(`Subject manifestDigest: ${r.subject.manifestDigest}`);
  lines.push(`Каталог маркерів: ${r.catalog.origin} (${r.catalog.digest})`);
  lines.push(`Активація: ${r.activation.status} (${sanitizeTerminal(r.activation.reason)})`);
  if (r.activation.verified && r.activation.product !== undefined) {
    lines.push(`Підтверджений продукт: ${sanitizeTerminal(r.activation.product)}`);
  }
  lines.push(`Стан огляду: execution=${r.execution}, coverage=${r.coverage}, criticality=${r.criticality}, decision=null`);
  lines.push("");

  lines.push(`Знайдені маркери (${r.suggestions.length}):`);
  if (r.suggestions.length === 0) {
    lines.push("  (відомих маркерів не знайдено)");
  } else {
    for (const s of r.suggestions) {
      lines.push(`  - [${sanitizeTerminal(s.component)}] ${sanitizeTerminal(s.locator)} (${sanitizeTerminal(s.type)}@${sanitizeTerminal(s.revision)})`);
      if (s.externalPackage !== undefined) {
        const replaced =
          s.externalPackage.replacedBuiltin !== undefined
            ? `, replaces=${sanitizeTerminal(s.externalPackage.replacedBuiltin.type)}@${sanitizeTerminal(s.externalPackage.replacedBuiltin.revision)}`
            : "";
        lines.push(
          `    • Джерело: ${sanitizeTerminal(s.origin)} (${sanitizeTerminal(s.externalPackage.sourceId)}, ${sanitizeTerminal(s.externalPackage.packagePath)}@${sanitizeTerminal(s.externalPackage.packageRevision)}, ${sanitizeTerminal(s.externalPackage.capabilityRef)}, ${sanitizeTerminal(s.externalPackage.manifestDigest)}${replaced}, trusted=false, activated=false, executionAvailable=false)`,
        );
      }
      lines.push(`    ${sanitizeTerminal(s.summary)}`);
      for (const c of s.considerChecks) {
        lines.push(`    • Розглянути: ${sanitizeTerminal(c)}`);
      }
      for (const u of s.unknowns) {
        lines.push(`    • Невідомо: ${sanitizeTerminal(u)}`);
      }
    }
  }
  lines.push("");

  lines.push(`Прогалини та обмеження (${r.gaps.length}):`);
  if (r.gaps.length === 0) {
    lines.push("  (немає)");
  } else {
    for (const g of r.gaps) {
      lines.push(`  - ${sanitizeTerminal(g.reason)}: ${sanitizeTerminal(g.location)}`);
    }
  }
  lines.push("");

  lines.push(`Звіт: ${sanitizeTerminal(r.markdownPath)}`);
  lines.push(`JSON: ${sanitizeTerminal(r.reportPath)}`);
  lines.push(`Контекст: ${sanitizeTerminal(r.contextPath)}`);
  return `${lines.join("\n")}\n`;
}
