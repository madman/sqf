import { canonicalDigest, compareAscii, isDigest, parseStrictExtJsonBytes } from "../ext/canonical.js";
import type { ExtFailure, MarkerRule } from "../ext/types.js";
import { validateMarker } from "../ext/validate.js";
import type {
  CatalogOrigin,
  CatalogRulePin,
  ExternalPackageSourceRef,
  RuleSourceOrigin,
  SuggestRecommendation,
  TrustedMarkerBytesInput,
} from "./types.js";

const MARKER_FILENAME_RE = /^[A-Za-z0-9][A-Za-z0-9._-]*$/;

export const BUILTIN_DESCRIPTIVE_MARKERS: readonly MarkerRule[] = [
  {
    schema: "marker/1",
    type: "sqf.builtin/go-marker",
    revision: "1.0.0",
    filename: "go.mod",
    label: "Go",
    operator: "regular-file-name",
  },
  {
    schema: "marker/1",
    type: "sqf.builtin/node-marker",
    revision: "1.0.0",
    filename: "package.json",
    label: "Node",
    operator: "regular-file-name",
  },
  {
    schema: "marker/1",
    type: "sqf.builtin/python-marker",
    revision: "1.0.0",
    filename: "pyproject.toml",
    label: "Python",
    operator: "regular-file-name",
  },
];

export const MAX_CATALOG_RULES = 32;
export const BUILTIN_GO_MARKER_TYPE = "sqf.builtin/go-marker" as const;

export interface ExternalGoMarkerInput {
  readonly rule: MarkerRule;
  readonly sourceRef: ExternalPackageSourceRef;
}

export interface ValidatedCatalogEntry {
  readonly rule: MarkerRule;
  readonly digest: string;
  readonly origin: RuleSourceOrigin;
  readonly externalPackage?: ExternalPackageSourceRef;
}

export interface BuiltCatalog {
  readonly ok: true;
  readonly origin: CatalogOrigin;
  readonly digest: string;
  readonly entries: readonly ValidatedCatalogEntry[];
  readonly pins: readonly CatalogRulePin[];
}

function fail(reason: string, detail?: string): ExtFailure {
  return detail !== undefined ? { ok: false, reason, detail } : { ok: false, reason };
}

export function validateStrictMarkerRule(rule: MarkerRule): { readonly ok: true; readonly rule: MarkerRule } | ExtFailure {
  const bytes = new TextEncoder().encode(JSON.stringify(rule));
  const parsed = parseStrictExtJsonBytes(bytes, { asciiOnly: true });
  if (!parsed.ok) return parsed;
  const validated = validateMarker(parsed.value);
  if (!validated.ok) return validated;
  const r = validated.value;
  if (
    r.filename === "." ||
    r.filename === ".." ||
    r.filename.includes("/") ||
    r.filename.includes("\\") ||
    r.filename.includes("\0") ||
    !MARKER_FILENAME_RE.test(r.filename)
  ) {
    return fail("invalid-marker-filename", r.filename);
  }
  return { ok: true, rule: r };
}

export function decodeTrustedMarkerBytes(input: TrustedMarkerBytesInput): {
  readonly ok: true;
  readonly rule: MarkerRule;
  readonly digest: string;
} | ExtFailure {
  const parsed = parseStrictExtJsonBytes(input.bytes, { asciiOnly: true });
  if (!parsed.ok) return parsed;
  const validated = validateMarker(parsed.value);
  if (!validated.ok) return validated;
  const r = validated.value;
  if (
    r.filename === "." ||
    r.filename === ".." ||
    r.filename.includes("/") ||
    r.filename.includes("\\") ||
    r.filename.includes("\0") ||
    !MARKER_FILENAME_RE.test(r.filename)
  ) {
    return fail("invalid-marker-filename", r.filename);
  }
  const digest = canonicalDigest(r);
  if (input.expectedDigest !== undefined) {
    if (!isDigest(input.expectedDigest)) {
      return fail("invalid-marker-digest", input.expectedDigest);
    }
    if (digest !== input.expectedDigest) {
      return fail("marker-digest-mismatch", `${digest} !== ${input.expectedDigest}`);
    }
  }
  return { ok: true, rule: r, digest };
}

export function buildMarkerCatalog(options: {
  readonly includeBuiltin: boolean;
  readonly trustedMarkers?: readonly MarkerRule[];
  readonly trustedMarkerBytes?: readonly TrustedMarkerBytesInput[];
  readonly bootstrapMarkers?: readonly MarkerRule[];
  readonly externalGoMarker?: ExternalGoMarkerInput;
}): BuiltCatalog | ExtFailure {
  const entries: ValidatedCatalogEntry[] = [];
  const seenByType = new Map<string, ValidatedCatalogEntry>();

  const addEntry = (
    rule: MarkerRule,
    digest: string,
    origin: ValidatedCatalogEntry["origin"],
    externalPackage?: ExternalPackageSourceRef,
  ): ExtFailure | null => {
    const existing = seenByType.get(rule.type);
    if (existing !== undefined) {
      if (existing.rule.revision !== rule.revision || existing.digest !== digest) {
        return fail("catalog-type-conflict", `${rule.type}@${rule.revision}`);
      }
      return fail("catalog-duplicate-type", rule.type);
    }
    const entry: ValidatedCatalogEntry =
      externalPackage !== undefined
        ? { rule, digest, origin, externalPackage }
        : { rule, digest, origin };
    seenByType.set(rule.type, entry);
    entries.push(entry);
    return null;
  };

  if (options.externalGoMarker !== undefined) {
    if (options.bootstrapMarkers !== undefined) {
      return fail(
        "external_go_pack_conflict",
        "external Go pilot pack cannot be combined with bootstrapMarkers",
      );
    }
    if (!options.includeBuiltin) {
      return fail(
        "external_go_pack_conflict",
        "external Go pilot pack requires the standard builtin catalog (replacing only sqf.builtin/go-marker@1.0.0)",
      );
    }
    if (
      (options.trustedMarkers !== undefined && options.trustedMarkers.length > 0) ||
      (options.trustedMarkerBytes !== undefined && options.trustedMarkerBytes.length > 0)
    ) {
      return fail(
        "external_go_pack_conflict",
        "external Go pilot pack cannot be combined with trustedMarkers or trustedMarkerBytes",
      );
    }
  }

  if (options.bootstrapMarkers !== undefined) {
    for (const raw of options.bootstrapMarkers) {
      const checked = validateStrictMarkerRule(raw);
      if (!checked.ok) return checked;
      const err = addEntry(checked.rule, canonicalDigest(checked.rule), "bootstrap-verified");
      if (err !== null) return err;
    }
  } else if (options.externalGoMarker !== undefined) {
    for (const rule of BUILTIN_DESCRIPTIVE_MARKERS) {
      if (rule.type === BUILTIN_GO_MARKER_TYPE) continue;
      const checked = validateStrictMarkerRule(rule);
      if (!checked.ok) return checked;
      const err = addEntry(checked.rule, canonicalDigest(checked.rule), "builtin-descriptive");
      if (err !== null) return err;
    }
    const checkedExt = validateStrictMarkerRule(options.externalGoMarker.rule);
    if (!checkedExt.ok) return checkedExt;
    const err = addEntry(
      checkedExt.rule,
      canonicalDigest(checkedExt.rule),
      "external-declarative-pilot",
      options.externalGoMarker.sourceRef,
    );
    if (err !== null) return err;
  } else {
    if (options.includeBuiltin) {
      for (const rule of BUILTIN_DESCRIPTIVE_MARKERS) {
        const checked = validateStrictMarkerRule(rule);
        if (!checked.ok) return checked;
        const err = addEntry(checked.rule, canonicalDigest(checked.rule), "builtin-descriptive");
        if (err !== null) return err;
      }
    }
    if (options.trustedMarkers !== undefined) {
      for (const raw of options.trustedMarkers) {
        const checked = validateStrictMarkerRule(raw);
        if (!checked.ok) return checked;
        const err = addEntry(checked.rule, canonicalDigest(checked.rule), "trusted-factory");
        if (err !== null) return err;
      }
    }
    if (options.trustedMarkerBytes !== undefined) {
      for (const item of options.trustedMarkerBytes) {
        const checked = decodeTrustedMarkerBytes(item);
        if (!checked.ok) return checked;
        const err = addEntry(checked.rule, checked.digest, "trusted-factory");
        if (err !== null) return err;
      }
    }
  }

  if (entries.length > MAX_CATALOG_RULES) {
    return fail("catalog-budget-exceeded", String(entries.length));
  }

  entries.sort((a, b) => compareAscii(a.rule.type, b.rule.type));

  const pins: CatalogRulePin[] = entries.map((e) =>
    e.externalPackage !== undefined
      ? {
          type: e.rule.type,
          revision: e.rule.revision,
          digest: e.digest,
          source: e.origin,
          externalPackage: e.externalPackage,
        }
      : {
          type: e.rule.type,
          revision: e.rule.revision,
          digest: e.digest,
          source: e.origin,
        },
  );

  const digest = canonicalDigest(entries.map((e) => e.rule));
  const hasBuiltin = entries.some((e) => e.origin === "builtin-descriptive");
  const hasTrusted = entries.some((e) => e.origin === "trusted-factory");
  const hasExternalPilot = entries.some((e) => e.origin === "external-declarative-pilot");
  const origin: CatalogOrigin =
    options.bootstrapMarkers !== undefined
      ? "bootstrap-verified"
      : hasExternalPilot
        ? "builtin+external-declarative-pilot"
        : hasBuiltin && hasTrusted
          ? "builtin+trusted-factory"
          : hasTrusted
            ? "trusted-factory"
            : "builtin-descriptive";

  return { ok: true, origin, digest, entries, pins };
}

interface GuidanceTemplate {
  readonly summary: (filename: string, label: string) => string;
  readonly considerChecks: readonly string[];
  readonly unknowns: readonly string[];
}

const BUILTIN_GUIDANCE: Readonly<Record<string, GuidanceTemplate>> = {
  "sqf.builtin/go-marker": {
    summary: (filename) => `Знайдено файл модуля Go (${filename}).`,
    considerChecks: [
      "Перевірка збірки Go (без запуску в межах sqf suggest).",
      "Модульні тести Go (без запуску в межах sqf suggest).",
    ],
    unknowns: [
      "Успішність збірки залишається невідомою.",
      "Коректність модуля, залежностей і меж компонента не перевірялася.",
    ],
  },
  "sqf.builtin/node-marker": {
    summary: (filename) => `Знайдено маніфест пакета JavaScript/Node (${filename}).`,
    considerChecks: [
      "Перевірки пакета після підтвердження runtime, менеджера пакетів і сценаріїв.",
    ],
    unknowns: [
      "Фактичний runtime, менеджер пакетів і команда запуску або збірки не визначаються автоматично.",
      "Вміст скриптів не аналізувався й не виконувався.",
    ],
  },
  "sqf.builtin/python-marker": {
    summary: (filename) => `Знайдено файл конфігурації Python (${filename}).`,
    considerChecks: [
      "Перевірка конфігурації Python після підтвердження призначення проєкту.",
    ],
    unknowns: [
      "Наявність окремого застосунку, пакета або точки входу не припускається.",
      "Середовище виконання та залежності не визначалися.",
    ],
  },
};

export function describeSuggestion(params: {
  readonly component: string;
  readonly type: string;
  readonly revision: string;
  readonly filename: string;
  readonly label: string;
  readonly locator: string;
  readonly source: string;
  readonly origin: RuleSourceOrigin;
  readonly externalPackage?: ExternalPackageSourceRef;
}): SuggestRecommendation {
  const extField =
    params.externalPackage !== undefined ? { externalPackage: params.externalPackage } : {};
  if (params.origin === "external-declarative-pilot" && params.externalPackage !== undefined) {
    return {
      component: params.component,
      type: params.type,
      revision: params.revision,
      filename: params.filename,
      label: params.label,
      locator: params.locator,
      source: params.source,
      origin: params.origin,
      ...extField,
      summary: `Знайдено файл ${params.filename} (${params.label}) за зовнішнім декларативним маркером ${params.externalPackage.capabilityRef}.`,
      considerChecks: [
        "Перевірка збірки Go (без запуску в межах sqf suggest).",
        "Модульні тести Go (без запуску в межах sqf suggest).",
      ],
      unknowns: [
        "Пакет перевірено структурно (accepted-structure), але не активовано і не є довіреним (trusted=false, activated=false, executionAvailable=false).",
        "Успішність збірки, вміст файла, залежності та ідентичність продукту не підтверджувалися.",
      ],
      status: "descriptive-only",
    };
  }
  const tmpl = BUILTIN_GUIDANCE[params.type];
  if (tmpl !== undefined) {
    return {
      component: params.component,
      type: params.type,
      revision: params.revision,
      filename: params.filename,
      label: params.label,
      locator: params.locator,
      source: params.source,
      origin: params.origin,
      ...extField,
      summary: tmpl.summary(params.filename, params.label),
      considerChecks: [...tmpl.considerChecks],
      unknowns: [...tmpl.unknowns],
      status: "descriptive-only",
    };
  }
  return {
    component: params.component,
    type: params.type,
    revision: params.revision,
    filename: params.filename,
    label: params.label,
    locator: params.locator,
    source: params.source,
    origin: params.origin,
    ...extField,
    summary: `Знайдено декларативний маркер ${params.label} (${params.filename}).`,
    considerChecks: [
      `Розглянути профільні перевірки для ${params.label} після підтвердження складу та середовища.`,
    ],
    unknowns: [
      "Коректність вмісту файла, інструментарій і успішність збірки залишаються невідомими.",
    ],
    status: "descriptive-only",
  };
}
