# sqf · Локальний CLI (PR-001 / PR-002)

Автономний TypeScript CLI для проєкту **Software Quality Factory (B1.2)**.
Містить чотири локальні команди:
- `sqf demo FILE` — перевіряє підготовлений JSON-файл, виконує чисту оцінку з точними цілими `int64` (`bigint`) і виводить стабільний JSON-звіт українською мовою.
- `sqf reconcile FILE` — звіряє задані очікувані обов’язки та результати (пропуски, дублікати, конфлікти, невідповідні профілі та `Revision`), не переоцінюючи `Assessment`.
- `sqf route FILE` — локально відтворює події одного виробничого завдання (`b8.2-v1`) і після кожної доставки показує відкриті питання, підставу, відповідального, наступну дію, умову закриття та обмеження повторів (`retry_hold`).
- `sqf import-ci --control CONTROL.json --case CASE.json` — локально імпортує розпаковані артефакти GitHub Actions (`b9.2-v1`), звіряє склад, SHA-256, узгодженість маніфестів/звіту, первинні й повторні спостереження та формує стан перевірки й відкриті питання без розпакування або виконання `.tgz`.

Незалежна процедура приймання PR-003 знаходиться окремо в [acceptance/README.md](acceptance/README.md) і **навмисно не входить до npm-пакета**.

> **Межі довіри та обсягу:** команди працюють на підготовлених даних (`demo` позначає `source: "synthetic-external"`, `reconcile` — `scope: "listed_obligations_only"` і `product_completeness: "not_established"`, `route` реалізує контракт-пропозицію `b8.2-v1`, а `import-ci` — локальний пілотний контракт `b9.2-v1` без зміни нормативної моделі Track A). CLI не читає репозиторій продукту, не виконує вимірювань або код із вхідних пакетів, не має мережевих викликів, не виконує переходів (`executed_actions: []` у `route` і `import-ci`) і не ухвалює `Decision` (`decision: null` завжди).

## Команди розробника

```sh
npm ci
npm run typecheck
npm run build
npm test
```

Перевірка готового пакета (tarball):

```sh
tmp=$(mktemp -d)
npm pack --json --pack-destination "$tmp" > "$tmp/pack.json"
tgz=$(node -p 'require(process.argv[1])[0].filename' "$tmp/pack.json")
node test/packed.mjs "$tmp/$tgz"
```

## Запуск користувача

```sh
node dist/cli.js demo testdata/B01.json
node dist/cli.js reconcile testdata/reconcile_base.json
node dist/cli.js route path/to/SF-01.json
node dist/cli.js import-ci --control control.json --case cases/I-01.json
```

Або через готовий локальний tarball:

```sh
npx --offline --yes --ignore-scripts --package /abs/path/to/sqf-0.1.0.tgz sqf demo path/to/B01.json
```

## Коди завершення

| Exit | Умова |
|---|---|
| `0` | Повний звіт сформовано (включно з `Fail`, `Inconclusive`, `Incomplete`, `conflict`, а також `incomplete`/`invalid` у `import-ci`) |
| `1` | Помилка читання, запису або внутрішній збій (зокрема неможливість прочитати `control.json` або `case.json`) |
| `2` | Помилкові аргументи, невалідне UTF-8, порушення форми, числових обмежень або небезпечний шлях / symlink |

## Середовище

- `engines.node`: `>=24.0.0` (цільова гілка за B-T01–10 — Node.js 24; локальна перевірка виконувалася на **Node.js v26.12.0**, **npm 11.20.0**, macOS)
- `devDependencies`: `typescript@5.9.3`, `@types/node@24.19.5`
- Runtime-залежностей: **0**

## `sqf validate-external` (B12.3)

Автономна команда перевірки зовнішніх поставок `external-project/1`:

```sh
sqf validate-external --control CONTROL.json --delivery DELIVERY.json --report REPORT.json --evidence DIR_OR_ZIP
```

- Для `fixture` та `native` параметр `--evidence` вказує на каталог, який містить **лише** файли з `inventory` (контроль, delivery та report зберігаються поза ним).
- Для `legacy` параметр `--evidence` вказує на каталог, що містить оригінальний ZIP із назвою `delivery.archive.name` (додатково підтримується прямий шлях до ZIP-файла); валідатор перевіряє відсутність симлінків, SHA-256 архіву та читає лише записи з `inventory`.
- Для запуску інтеграційних тестів `test/validate-external.test.mjs` задайте `SQF_B12_KIT_DIR` (каталог із розпакованим комплектом, де B12.2 знаходиться в `b12.2_ref/`) і за потреби `SQF_B12_4_REG_DIR` (каталог із розпакованим `SQF_B12.4_Regression_Cases.zip`).
- Коди завершення для `validate-external`:
  - `0` — `valid` або `valid_with_limitations` (зокрема коректно задокументовані `Fail`, `Inconclusive`, `conflict`, зупинка `startup_failed`).
  - `1` — `invalid` (структурні або семантичні помилки `S01`–`S08`, невідома версія, непідтримуваний профіль, підміна походження/хешів/даних).
  - `2` — помилка аргументів, недоступний кореневий вхід, невалідний `control` або внутрішній збій.

### Формат контролю `b12.3-control-v1`

Контрольний файл належить одержувачу та не може створюватися з перевірюваних файлів. Невідомі поля відхиляються.

| Поле | Вимога |
|---|---|
| `version` | `"b12.3-control-v1"` |
| `origin` | `"native"`, `"legacy"` або `"fixture"` (забороняє зниження вимог через `delivery.origin`) |
| `expectation_sha256` | 64 lowercase hex або `null` (лише для історичної зупинки `legacy` без плану) |
| `profile_sha256` | 64 lowercase hex або `null` (лише для історичної зупинки `legacy` без плану) |
| `archive_sha256` | Обов’язковий 64 lowercase hex для `legacy`; для інших `null` |
| `source` | `{ "kind": "local", "collector": "..." }` або `{ "kind": "ci", "provider", "repository_id", "workflow", "event", "ref", "mode" }` |
| `run_id`, `attempt_id` | Рядок або `null` (явне позначення відсутності для `legacy`) |
| `operation` | `"assessment"` або `"reconciliation_only"` |
| `reconciled_ids` | Обов’язковий масив унікальних ID (може бути `[]`) для `reconciliation_only`; відсутній або `null` для `assessment` |
| `evidence` | Необов’язковий об’єкт: `trusted_receipt_sources`, `expected_package_sha256`, `expected_exec_pkg_sha256`, `expected_binary_sha256`, `expected_adapter_sha256`, `expected_measure_sha256`, `notes` |

### Результат і обмеження

- `stdout` — один детермінований JSON `b12.3-validation-v1` (`status`, `origin`, `delivery_sha256`, `report_sha256`, `checks` для `S01`–`S08`, відсортовані `findings`, `limitations`, `decision: null`, `executed_actions: []`, `product_completeness: "not_established"`).
- Незмінна схема `external-project.schema.json` (B12.2 Draft 2020-12) постачається в `dist/validate-external/`. Перевірка схеми виконується вбудованим автономним валідатором без нових runtime-залежностей і без мережевих викликів, зі збереженням точної `bigint`-арифметики та суворої перевірки календарних дат UTC.
- **Обмеження B12.3:** живі інтеграції CI для `origin="native"` повертають `unsupported_source`; зовнішній сервіс незалежного підтвердження часу (TSA) поза обсягом (самозаявлений `binding.status="verified"` без довіреного джерела в `control.evidence.trusted_receipt_sources` відхиляється як `unsupported_binding`). Перевірка історії повторів виконується лише за явно переданим `priorDeliveries` у бібліотечному API без глобального сховища.
