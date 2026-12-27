# sqf · Локальний CLI для Software Quality Factory

`sqf` — автономний локальний TypeScript CLI для проєкту **Software Quality Factory (SQF)**.
Він перетворює підготовлені докази якості (результати вимірювань, списки обов’язків, події маршрутизації та артефакти CI) на відтворювані, суворо перевірені JSON-звіти.

## Навіщо потрібен проєкт

У процесі перевірки якості програмних змін легко сплутати «перевірка не запускалася», «артефакт пошкоджений або відсутній» і «тест провалився». SQF розділяє **збір і перевірку доказів** від **ухвалення рішень**:

- **Проблема:** неповні, суперечливі або неперевірені артефакти якості не повинні мовчки перетворюватися на `Pass` чи `Fail`.
- **Для кого:** інженери якості, розробники CI/CD та команди, які хочуть мати детерміновану офлайн-перевірку контрактів, хешів і повноти даних до ухвалення рішень.
- **Ключові принципи:**
  - **Відсутність або непридатність доказу — це не `Pass` і не `Fail`** (використовуються окремі стани на кшталт `Inconclusive`, `Incomplete`, `conflict`, `unresolved`, `missing`).
  - **CLI не ухвалює рішень про реліз:** у звітах завжди `decision: null` і `executed_actions: []` (там, де це поле передбачене).
  - **Точна арифметика:** цілі числа перевіряються як `int64` (`bigint`) без втрати точності та без неявних округлень.
- **Чого інструмент свідомо не робить:** не читає репозиторій продукту, не виконує код чи вимірювання із вхідних пакетів, не робить мережевих запитів, не запускає переходи чи деплой і не встановлює глобальний стан.

## Наскрізний приклад (`sqf demo`)

**Вхід** — файл [testdata/B01.json](testdata/B01.json):

```json
{
  "subject": "demo-backend",
  "revision": "R157",
  "target": "Search API",
  "rule": "demo.p95",
  "rule_revision": "1",
  "rps": 100,
  "limit_ms": 300,
  "evaluated": true,
  "observation": {
    "id": "obs-1",
    "p95_ms": 280,
    "rps": 100,
    "revision": "R157",
    "target": "Search API",
    "usable": true
  }
}
```

**Команда:**

```sh
node dist/cli.js demo testdata/B01.json
```

**Результат (`stdout`, exit code `0`):**

```json
{
  "mode": "demo",
  "source": "synthetic-external",
  "input": { "...": "вхідний об’єкт" },
  "criterion": { "metric": "p95", "operator": "<=", "unit": "ms", "rps": 100, "limit_ms": 300 },
  "resolution": "resolved",
  "evaluation": "evaluated",
  "use": "used",
  "mismatches": [],
  "outcome": "Pass",
  "reason": "within_limit",
  "explanation": "demo-backend R157, Search API, 100 RPS. Спостереження obs-1 за 100 RPS підтверджує вимогу demo.p95@1. P95 280 ms ≤ 300 ms.",
  "decision": null
}
```

**Як це читати:** спостереження `obs-1` придатне (`usable: true`), його `revision`, `target` і `rps` збігаються з вимогою (`mismatches: []`), тож правило `demo.p95@1` дає `outcome: "Pass"` (`280 ms ≤ 300 ms`). Водночас `decision: null` підкреслює, що команда лише оцінила доказ, але не ухвалила рішення за весь продукт.

## Команди CLI

У [src/cli.ts](src/cli.ts) реалізовано **шість** локальних команд:

- `sqf demo FILE` — перевіряє підготовлений JSON-файл, виконує чисту оцінку з точними цілими `int64` (`bigint`) і виводить стабільний JSON-звіт українською мовою.
- `sqf reconcile FILE` — звіряє задані очікувані обов’язки та результати (пропуски, дублікати, конфлікти, невідповідні профілі та `Revision`), не переоцінюючи `Assessment`. Контракт: [RECONCILE_CONTRACT.md](RECONCILE_CONTRACT.md).
- `sqf route FILE` — локально відтворює події одного виробничого завдання (`b8.2-v1`) і після кожної доставки показує відкриті питання, підставу, відповідального, наступну дію, умову закриття та обмеження повторів (`retry_hold`).
- `sqf prepare-ci --expectation EXPECTATION.json --inventory INVENTORY.json --archives ARCHIVES_DIR --out OUT_DIR` — локально звіряє очікуваний CI-запуск із інвентарем і ZIP-архівами артефактів (`b10.2-v1`), записує квитанцію `receipt.json` і лише за статусу `ready` формує пару `control.json` + `case.json` та розпаковані файли в `sources/<run_id>/` для наступного імпорту.
- `sqf import-ci --control CONTROL.json --case CASE.json` — локально імпортує розпаковані артефакти GitHub Actions (`b9.2-v1`), звіряє склад, SHA-256, узгодженість маніфестів/звіту, первинні й повторні спостереження та формує стан перевірки й відкриті питання без розпакування або виконання `.tgz`.
- `sqf validate-external --control CONTROL.json --delivery DELIVERY.json --report REPORT.json --evidence DIR_OR_ZIP` — автономно валідує зовнішню поставку `external-project/1` за контролем одержувача (`b12.3-control-v1`) і перевірками `S01`–`S08`.

Незалежна процедура приймання PR-003 знаходиться окремо в [acceptance/README.md](acceptance/README.md) і **навмисно не входить до npm-пакета**.

### Як пов’язані команди

Для сценарію імпорту артефактів CI команди `prepare-ci` та `import-ci` утворюють послідовний конвеєр:

```text
expectation.json + inventory.json + archives/
   └─▶ sqf prepare-ci --out OUT_DIR
          ├─ receipt.json (завжди в OUT_DIR і в stdout)
          └─ лише при status: "ready":
               control.json + case.json + sources/<run_id>/...
                  └─▶ sqf import-ci --control OUT_DIR/control.json --case OUT_DIR/case.json
                         └─▶ JSON-звіт перевірки та відкриті питання
```

Інші команди (`demo`, `reconcile`, `route`, `validate-external`) працюють автономно на своїх вхідних контрактах.

> **Межі довіри та обсягу:** команди працюють на підготовлених даних (`demo` позначає `source: "synthetic-external"`, `reconcile` — `scope: "listed_obligations_only"` і `product_completeness: "not_established"`, `route` реалізує контракт-пропозицію `b8.2-v1`, `prepare-ci` — локальний контракт `b10.2-v1`, `import-ci` — пілотний контракт `b9.2-v1` без зміни нормативної моделі Track A). CLI не читає репозиторій продукту, не виконує вимірювань або код із вхідних пакетів, не має мережевих викликів, не виконує переходів (`executed_actions: []`) і не ухвалює `Decision` (`decision: null` завжди).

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
node dist/cli.js prepare-ci --expectation expectation.json --inventory inventory.json --archives archives/ --out out/
node dist/cli.js import-ci --control out/control.json --case out/case.json
node dist/cli.js validate-external --control control.json --delivery delivery.json --report report.json --evidence evidence/
```

Або через готовий локальний tarball:

```sh
npx --offline --yes --ignore-scripts --package /abs/path/to/sqf-0.1.0.tgz sqf demo path/to/B01.json
```

## Коди завершення

### `demo`, `reconcile`, `route`, `prepare-ci`, `import-ci`

| Exit | Умова |
|---|---|
| `0` | Повний звіт або квитанцію сформовано (включно з `Fail`, `Inconclusive`, `Incomplete`, `conflict`, а також `incomplete`/`invalid`/`mismatch`/`missing`/`ambiguous`/`unresolved` у `prepare-ci` та `import-ci`) |
| `1` | Помилка читання, запису або внутрішній збій (зокрема неможливість прочитати вхідний файл, `control.json` або `case.json`) |
| `2` | Помилкові аргументи, наявний `--out` у `prepare-ci`, невалідне UTF-8, порушення форми, числових обмежень або небезпечний шлях / symlink |

### `validate-external`

| Exit | Умова |
|---|---|
| `0` | `valid` або `valid_with_limitations` (зокрема коректно задокументовані `Fail`, `Inconclusive`, `conflict`, зупинка `startup_failed`) |
| `1` | `invalid` (структурні або семантичні помилки `S01`–`S08`, невідома версія, непідтримуваний профіль, підміна походження/хешів/даних) |
| `2` | Помилка аргументів, недоступний кореневий вхід, невалідний `control` або внутрішній збій |

## Середовище

- `engines.node`: `>=24.0.0` (цільова гілка за B-T01–10 — Node.js 24; локальна перевірка виконувалася на **Node.js v26.12.0**, **npm 11.20.0**, macOS)
- `devDependencies`: `typescript@5.9.3`, `@types/node@24.19.5`
- Runtime-залежностей: **0**

## `sqf prepare-ci` (`b10.2-v1`)

Підготовка вхідної пари (`control.json` + `case.json`) і розпакованих файлів доказів для `sqf import-ci`:

```sh
sqf prepare-ci --expectation EXPECTATION.json --inventory INVENTORY.json --archives ARCHIVES_DIR --out OUT_DIR
```

- Каталог `OUT_DIR` **не повинен існувати** до запуску (за наявності команда повертає exit `2`). Запис виконується через тимчасовий staging-каталог і атомарний `rename`.
- Квитанція `receipt.json` записується в `OUT_DIR/receipt.json` і дублюється в `stdout`.
- Можливі статуси `receipt.status`: `ready`, `unresolved`, `missing`, `mismatch`, `ambiguous`, `invalid`, `incomplete`.
- Лише при `status: "ready"` у `OUT_DIR` також створюються `control.json`, `case.json` і каталог `sources/<run_id>/` для ролей артефактів `build`, `observations`, `report`.

## `sqf validate-external` (B12.3)

Автономна команда перевірки зовнішніх поставок `external-project/1`:

```sh
sqf validate-external --control CONTROL.json --delivery DELIVERY.json --report REPORT.json --evidence DIR_OR_ZIP
```

- Для `fixture` та `native` параметр `--evidence` вказує на каталог, який містить **лише** файли з `inventory` (контроль, delivery та report зберігаються поза ним).
- Для `legacy` параметр `--evidence` вказує на каталог, що містить оригінальний ZIP із назвою `delivery.archive.name` (додатково підтримується прямий шлях до ZIP-файла); валідатор перевіряє відсутність симлінків, SHA-256 архіву та читає лише записи з `inventory`.
- Для запуску інтеграційних тестів `test/validate-external.test.mjs` задайте `SQF_B12_KIT_DIR` (каталог із розпакованим комплектом, де B12.2 знаходиться в `b12.2_ref/`) і за потреби `SQF_B12_4_REG_DIR` (каталог із розпакованим `SQF_B12.4_Regression_Cases.zip`).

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

## Ізольовані модулі (ще не підключені до CLI)

У репозиторії також є два бібліотечні модулі з власними тестами, які **поки не мають окремих команд у `src/cli.ts`**:

- **`src/verify-snapshot`** (PR #6, `b13.3` / `b13.4`, контракт `b13-plan/1` і `b13-c0/1`) — перевіряє знімки CI-запусків (ролі `product`, `sqf`, `workflow`, `control`, `verifier`, `baseline`, формати git-OID, часові вікна, артефакти, дедлайни) і повертає статус `selected`, `stopped` або `rejected` із причиною.
- **`src/verify-rest`** (PR #7, `b13.9` / `b13.10`, контракт `b13.8-plan/1`) — автономний нормалізатор і верифікатор REST-знімків доказів (пагінація, стабільність захоплення, прив’язка джерел, рівні фактів `observed`/`reported`/`model_bound`/`derived`, етапи `ready`/`stopped`/`rejected`).

## Глосарій

| Термін / код | Значення |
|---|---|
| `SQF` | Software Quality Factory — модель та інструменти для відтворюваної перевірки доказів якості. |
| `PR-001` / `PR-002` / `PR-003` | Ранні етапи проєкту: базовий CLI `demo` (`PR-001`), команда `reconcile` (`PR-002`) та незалежне приймання в `acceptance/` (`PR-003`). |
| `B1.2`, `b8.2-v1`, `b9.2-v1`, `b10.2-v1`, `B12.3`, `b13.3`/`b13.9` | Внутрішні ідентифікатори етапів і версій локальних контрактів у `sqf`. |
| `Track A` | Основна нормативна модель SQF, яку локальні пілотні контракти (`b9.2-v1` тощо) не змінюють. |
| `S01`–`S08` | Групи структурних і семантичних перевірок, що виконує `sqf validate-external` для зовнішньої поставки. |
| `Assessment` | Чиста оцінка окремого правила за наявним спостереженням (наприклад, `demo.p95@1`). |
| `decision: null` | Явна ознака, що CLI не ухвалює рішення про реліз чи приймання продукту. |
| `executed_actions: []` | Явна ознака, що CLI не виконує жодних зовнішніх дій чи переходів. |
| `product_completeness: "not_established"` | Ознака, що повноту перевірки всього продукту не встановлено (перевіряється лише перелічений набір обов’язків або доказів). |
| `Pass` / `Fail` / `Inconclusive` / `Incomplete` | Стан оцінки або перевірки: `Pass` — доказ підтвердив вимогу; `Fail` — доказ спростував вимогу; `Inconclusive` / `Incomplete` — доказів недостатньо або вони непридатні. |
