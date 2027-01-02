# sqf · Локальний CLI для Software Quality Factory

**Software Quality Factory (SQF)** — проєкт незалежної перевірки якості програмного забезпечення. Його мета — допомогти команді з’ясувати, **що доведено про конкретну версію продукту, за яких умов, що залишається невідомим і як діяти далі**.

У цьому репозиторії розвивається **`sqf`** — локальний інструмент командного рядка на TypeScript. Він перевіряє підготовлені матеріали й формує відтворювані JSON-звіти. Це одна з частин майбутньої системи SQF.

[Приклад роботи](#наскрізний-приклад-sqf-demo) · [Команди CLI](#команди-cli) · [Збирання й тести](#команди-розробника)

## Задум Software Quality Factory

Уявімо, що для зміни обов’язкові 12 перевірок. Виконавець передав список із десяти й десять успішних результатів. Звіт **10/10** правильний у межах списку. Щоб побачити **10/12** і назвати дві пропущені перевірки, потрібне незалежне джерело вимог. Саме тому важливо знати, хто визначив обсяг перевірки, коли його зафіксували та до якої версії він належить.

У ширшому проєкті **Software Factory** ми розділяємо дві відповідальності.

- **Software Production Factory (SPF)** перетворює вимоги на зміни продукту, готує код, документацію та артефакти. Роботу можуть виконувати люди, AI-агенти й автоматизовані процеси.
- **Software Quality Factory (SQF)** визначає критерії приймання з урахуванням ризику, організовує незалежні перевірки й оцінює докази. Виконавець зміни не може одноосібно послабити критерії, за якими її приймають.

Мета такого поділу — скоротити час від вимоги до прийнятої зміни й зберегти можливість перевірити підстави приймання, навіть коли змінюються виконавці та інструменти.

### Від вимоги до рішення

1. **До початку перевірки** зафіксувати версію продукту, застосовні вимоги, редакцію правил, умови та очікуваний набір перевірок.
2. **Під час перевірки** пов’язати первинні матеріали з конкретною спробою, виконавцем і середовищем. Тести, CI, вимірювання та експертні огляди дають різні види доказів.
3. **Під час оцінювання** для кожного твердження окремо встановити, чи придатний доказ і який висновок він підтримує. Зберегти пропуски, суперечності та причини невизначеності.
4. **Під час приймання** уповноважена особа або процес застосовує політику й фіксує підстави рішення. Дозвіл на дію та її фактичне виконання потребують окремого підтвердження.

Наприклад, сервіс коротких посилань швидко повернув HTTP 302, але вказав хибну адресу в `Location`. Це контрприклад для правильності перенаправлення (`Fail`). Якщо методика вимагає коректних відповідей усієї серії, за цією серією неможливо оцінити 95-й перцентиль часу відповіді (P95) (`Inconclusive`). Одна спроба дає два різні висновки.

## Перетин з іншими підходами й технологіями

Нижче наведено орієнтири для проєктування SQF. Таблиця описує спільні ідеї та межі їх застосування. Підтримувані формати й команди перелічено [в довідці CLI](#команди-cli).

| Підхід або технологія | Що беремо до уваги в SQF |
|---|---|
| [Agile-V Assurance Spine](https://arxiv.org/html/2609.28216v1) | Простежуємо шлях від вимоги через роботу виконавця до перевірки й підстав переходу на наступний етап. Це допомагає знайти вимогу, для якої загубився результат. |
| [Proof-or-Stop](https://arxiv.org/abs/2607.14890) | Для переходу потрібні допустимі докази. Якщо результат попередньої дії невідомий, спершу з’ясовуємо її стан і лише тоді розглядаємо повтор. |
| [Decision Evidence Maturity Model (DEMM)](https://arxiv.org/abs/2605.04093) | Перевіряємо, на які питання про рішення можна відповісти зі збережених матеріалів. Наприклад, запис про повноваження виконавця не пояснює, що він фактично зробив. |
| [SLSA Provenance](https://slsa.dev/spec/v1.2/provenance) | Відомості про процес збирання допомагають пов’язати артефакт із джерелами та збирачем. Для висновку про поведінку продукту потрібні результати його перевірки. |

### Де може застосовуватися in-toto

[in-toto](https://in-toto.io/docs/getting-started/) дає змогу перевіряти кроки ланцюга постачання та зв’язки між їхніми входами й результатами. Для SQF особливо цікавий обмін доказами між незалежним виконавцем і одержувачем через [in-toto Statement v1](https://github.com/in-toto/attestation/blob/main/spec/v1/statement.md).

Наприклад, виконавець може вказати збірку за її хешем у `subject`, пов’язати з нею зовнішній звіт через [Reference](https://github.com/in-toto/attestation/blob/main/spec/predicates/reference.md) і підписати повідомлення в конверті DSSE. Одержувач перевіряє підпис за власними правилами довіри, звіряє збірку та файл звіту, а потім оцінює зміст. Навіть правильно підписаний звіт може містити хибний `Location` або охоплювати лише десять перевірок із дванадцяти.

**Статус інтеграції.** Це можливий додатковий формат обміну. Поточні команди `sqf` працюють із власними вхідними контрактами й не потребують in-toto.

## Роль цього репозиторію

Сьогодні `sqf` дає змогу локально відтворити окремі кроки перевірки. У прикладі з 12 вимогами `reconcile` покаже дві прогалини (`matched: 10`, `missing: 2`), якщо отримає повний перелік очікуваних обов’язків і лише десять відповідних результатів. Якщо на вході тільки десять обов’язків, звіт обмежує висновок цим переліком (`scope: "listed_obligations_only"`, `product_completeness: "not_established"`).

CLI працює офлайн. Він не читає репозиторій продукту, не виконує код із вхідних пакетів і не проводить вимірювань. Для точних цілих значень `int64` використовує `bigint`. Результат оцінювання доступний людині або наступному інструменту. CLI не ухвалює рішення про реліз (`decision: null`) і не виконує запропонованих дій (`executed_actions: []` у звітах із цим полем).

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

У [src/cli.ts](src/cli.ts) реалізовано локальні команди (зокрема `suggest` — перший публічний огляд без конфігурації):

- `sqf suggest` — локально оглядає поточне Git-дерево (з кореня або підкаталогу) без конфігурації SQF, шукає декларативні маркери `marker/1` (`go.mod`, `package.json`, `pyproject.toml`) за точною назвою звичайного файла, описує знахідки, пропозиції перевірок, прогалини та статус активації, і записує `subject.json`, `context.json`, `report.json`, `report.md` та `complete.json` у `.sqf/runs/<id>/`. Не використовує мережу, не виконує код продукту, не змінює lock і не ухвалює рішення (`criticality: "Unknown"`, `decision: null`).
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

Пакет CLI містить команду `sqf`. Локальний приймач `publisher-receiver` доступний у дереві розробника після `npm ci` та `npm run build`. Він не входить до архіву CLI й не має публічного входу в цьому пакеті. Залежність `jose` потрібна для локальної роботи з приймачем і його тестів.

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

## Локальна перевірка компонента

[Приклад для розробника фабрики](examples/local-verification/README.md) показує, як використати звіт `sqf suggest` для окремо дозволеної перевірки через `sqf/factory-host` та відтворити результат без доступу до робочого дерева.

## Коди завершення

### `suggest`

```sh
sqf suggest
```

Не потребує аргументів або файлів конфігурації SQF. Працює в корені Git worktree або у вкладеному каталозі.

`sqf suggest` автоматично добирає декларативні маркери з початкового комплекту постачання (`packs/stdlib/index.canonical.json`, джерело `sqf-stdlib`) та необов’язкової конфігурації локальних джерел користувача поза репозиторієм продукту (`$XDG_CONFIG_HOME/sqf/sources.json`, або `~/.config/sqf/sources.json` за відсутності `XDG_CONFIG_HOME`). Пакети, імена файлів яких відсутні у знімку продукту, не відкриваються. Індекс джерела декларує заміни вбудованих правил (а не маніфест пакета), а дозволяє їх лише окреме рішення оператора або дистрибутива. Встановлення або підключення джерела не надає довіри, активації чи прав виконання (`executionAvailable=false`, `trusted=false`, `activated=false`, `grantedRights=[]`, `outcome=null`).

Формат `sources.json` (`ext-sources/1`):

```json
{
  "schema": "ext-sources/1",
  "includeBundledStdlib": true,
  "sources": [
    {
      "sourceId": "org-local",
      "indexPath": "/abs/path/to/source/index.canonical.json",
      "enabled": true
    }
  ]
}
```

Параметр `includeBundledStdlib` (необов’язковий, булевий, за замовчуванням `true`) дає змогу вимкнути лише початковий комплект `sqf-stdlib` **до** будь-якого звернення до його файлів (комплект може бути фізично відсутнім). Звичайні старі конфігурації без цього поля залишаються валідними; невідомі ключі або небулеві значення відхиляються зі статусом `source_schema_invalid`. Приклад запуску **лише** з власним джерелом та пакетом іншого простору імен (без `sqf-stdlib`):

```json
{
  "schema": "ext-sources/1",
  "includeBundledStdlib": false,
  "sources": [
    {
      "sourceId": "custom-org",
      "indexPath": "/abs/path/to/custom-org/index.canonical.json",
      "enabled": true,
      "approvedReplacementIndexDigest": "sha256:<64-hex>"
    }
  ]
}
```

Якщо `includeBundledStdlib: false` і `sources: []`, залишаються лише вбудовані описові маркери (`origin: "builtin-descriptive"`).

**Рівноправність джерел і межі дозволу на заміну маркера.** Усі увімкнені джерела (і початковий комплект `sqf-stdlib`, і користувацькі джерела) проходять **одну й ту саму** перевірку дозволу на заміну вбудованого правила: жодне значення `kind`, `sourceId`, шляху пакета, видавця, `autoSelect` чи наявності `index.sha256` не надає привілеїв. Нові маркери без замін не потребують окремого дозволу. Для заміни вбудованого правила потрібне точне погодження digest байтів індексу конкретного джерела (`approvedReplacementIndexDigest` у форматі `sha256:<64 малі шістнадцяткові цифри>`). Для початкового комплекту таке погодження зафіксовано окремо в шарі комплектації (`src/suggest/bundled-source.ts`, `BUNDLED_STDLIB_APPROVED_REPLACEMENT_INDEX_DIGEST`) і **не обчислюється автоматично** з поточного індексу, `index.sha256`, скрипта імпорту чи збірки. Після будь-якої зміни індексу (включно з імпортом через `scripts/import-stdlib-pack.mjs`) оператор або супроводжувач має явно переглянути повний перелік замін в індексі та оновити відповідний `approvedReplacementIndexDigest` (або константу в `src/suggest/bundled-source.ts`).

Цей дозвіл стосується **лише** заміни декларативного маркера discovery і **не** створює довіри (R07), активації, прав виконання чи висновку оцінки. Питання повної моделі довіри/підписів/походження (R07) та повної взаємозамінності усіх типів розширень і адаптерів поза декларативними маркерами (R08) залишаються відкритими.

Для відключення додаткового джерела встановіть `"enabled": false` або видаліть запис — без змін інсталяції SQF. Вимкнене джерело не читається і його погодження не діє. Конфігурація всередині репозиторію продукту ігнорується і не може підключати або вимикати джерела.

Для імпорту перевіреного декларативного пакета в `packs/stdlib` виконайте збірку SQF і запустіть `scripts/import-stdlib-pack.mjs`:

```sh
npm run build
node scripts/import-stdlib-pack.mjs \
  --pack-dir /abs/path/to/quality-packs/packs/go \
  --expected-digest sha256:<64-hex> \
  [--replaces capabilityRef:builtinType@builtinRevision]
```

Скрипт перевіряє вхідний пакет повністю в пам’яті через універсальний завантажувач та SDK (потрібен `--expected-digest`), готує повний кандидат у тимчасовому каталозі на тій самій файловій системі, захищається від паралельних імпортів lock-файлом `.stdlib-import.lock` і публікує через резервну копію з відкатом у разі помилки перейменування чи повторної перевірки. На POSIX перейменування двох каталогів не є єдиною атомарною операцією ядра, тому попередня резервна копія видаляється лише після успішної верифікації результату. Якщо попередній імпорт був перерваний і `packs/stdlib` відсутній за наявності `.stdlib-backup-*`, відновіть резервну копію перед повторним запуском.

| Exit | Умова |
|---|---|
| `0` | Огляд виконано та звіт успішно збережено й верифіковано в `.sqf/runs/<id>/` (включно з нулем знахідок, відсутньою активацією, а також обмеженим/частковим оглядом `execution: "limited"` або `coverage: "partial"`) |
| `1` | Відсутній Git-репозиторій, непідтримуваний формат Git / нечитабельний HEAD, нестабільне дерево під час зчитування, відмова перевірки довіри/активації, збій каталогу, запису або верифікації `latest` |
| `2` | Помилка аргументів (передано зайві або невідомі аргументи) |

`sqf suggest` зберігає `subject.manifestDigest` без підміни новим відбитком Discovery, а відбитки каталогу та входів фіксує окремо. Для `go.mod`, `package.json` і `pyproject.toml` формуються лише описові поради: без припущень про успішність збірки, runtime, менеджер пакетів, команду запуску чи наявність окремого застосунку. За відсутності підтвердженої прив’язки фабрики статус активації позначається явно (`unconfirmed`, `no_factory_binding`). Власні формати звітів: `sqf-suggest-context/1` (із задокументованими відмінностями від `product-context/1` через підтримку UTF-8 шляхів, `LocalSubject.manifestDigest` і фактичний час UTC) та `sqf-suggest-report/1`.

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

## `sqf replay-ci` (офлайн-перевірка синтетичного CI-пакета, B13.66)

Команда виконує локальну детерміновану перевірку узгодженості синтетичного CI-пакета профілю `ci-synthetic` за контрактом B13.65 без мережі, токенів і запису у вхідний каталог:

```sh
sqf replay-ci DIR
```

Очікувані файли в `DIR`:

- `plan.json` (`sqf-ci-plan/1`, `profile: "ci-synthetic"`, ролі `build` → `build.json` і `raw` → `rows.txt`)
- `dispatch.json` (запис локального dispatch: `status` `200`/`204`/`null`, точний `workflow_run_id` як signed int64, `request_id`, `plan_sha256`)
- `capture.json` (`sqf-ci-capture/1`, `origin: "fixture"`, `run`, `jobs`, `artifacts`, `jobs_total`, `artifacts_total`, `complete`)
- `final-run.json` (проєкція `run` після завантаження артефактів, порівнюється структурно)
- `archives/<id>.zip` (два ZIP, до 64 КіБ на архів і до 1 КіБ на єдиний файл; розпакування лише в пам’яті)

Вивід у `stdout` — один детермінований JSON `sqf-ci-replay/1` з фінальним LF (`scope: "fixture"`, `origin: "fixture"`, `method: "offline_replay"`, `purpose: "synthetic_ci_consistency"`, `history: "visible_only"`, `independent_witness: false`, `trusted_time: false`, `job_upload_binding: "unverified"`, `native_c1: null`, `delivery: null`, `decision: null`, `executed_actions: []`).

Коди завершення:

- `0` — `consistent`
- `1` — `mismatch`
- `2` — `incomplete`
- `3` — `invalid` (зокрема помилка синтаксису виклику з `usage:` у `stderr`)

Пріоритет підсумку: `invalid` → `mismatch` → `incomplete` → `consistent`. Команда не читає `expected/`, не виконує вміст архівів і не доводить автентичність самостійно переписаного пакета.

### Відновлення даних CI (`sqf collect-ci recover` та `sqf replay-ci SUPPLEMENT_DIR`)

Перша команда виконує **лише GET-читання** (без `POST`/dispatch) для зафіксованого початкового пакета в `.sqf/runs/<REQUEST_ID>/`, який зупинився на `queued` із `run_not_completed` та підтвердженим `run_id`. Друга команда працює повністю локально (`get_count: 0`, `post_count: 0`).

```sh
sqf collect-ci recover REQUEST_ID --source-sha256 SOURCE_COMPLETE_SHA256
sqf replay-ci .sqf/runs/recovery-<RUN_ID>
```

- **Змінна середовища для `recover`:** `SQF_GITHUB_TOKEN` (використовується лише для GET-запитів до `api.github.com` і ніколи не передається у сховище артефактів).
- **Дозволені HTTPS-хости сховища для `recover` (один контрольований `302` на ZIP, без повторних редиректів):** `productionresultssa6.blob.core.windows.net`, `productionresultssa12.blob.core.windows.net`. Політика інших команд (`plan`, `run`) не змінюється.
- **Файли доповнення (точний набір із 8 файлів у `.sqf/runs/recovery-<RUN_ID>/`):** `run.json`, `jobs.json`, `artifacts.json`, `build.zip`, `raw.zip`, `final.json`, `observation.json`, `complete.json` (записується останнім).
- **Версіонування схем:** нові доповнення записуються зі схемою `sqf-ci-recovery-supplement/1`. Читач `sqf replay-ci` також приймає маркер пілотної схеми `sqf-b13.105-supplement/1` без міграції файлів оператора на місці. Оскільки вихідний `recover.mjs` із `SQF_B13.106.zip` не входить до цього репозиторію, оператор має звірити реальне доповнення пілота локально.
- **Збережені обмеження доказовості:** `original_result: "incomplete"`, `history_gap: true`, `job_upload_binding: "unverified"`, `independent_witness: false`, `trusted_time: false`, `decision: null`.
- **Коди завершення `sqf collect-ci recover`:** `0` — `consistent` (`verified_zips: 2`, `8 GET`, `0 POST` на одній сторінці), `1` — `stop` або `mismatch`, `2` — помилка аргументів або `incomplete`, `3` — `invalid`.
- **Коди завершення `sqf replay-ci SUPPLEMENT_DIR`:** `0` — `consistent`, `1` — `mismatch`, `2` — `incomplete`, `3` — `invalid`. `supplement_sha256` обчислюється безпосередньо з байтів `complete.json` на диску.

## Ізольовані модулі (ще не підключені до CLI)

У репозиторії також є три модулі з власними тестами, які **поки не мають окремих команд у `src/cli.ts`**:

- **`src/verify-snapshot`** (PR #6, `b13.3` / `b13.4`, контракт `b13-plan/1` і `b13-c0/1`) — перевіряє знімки CI-запусків (ролі `product`, `sqf`, `workflow`, `control`, `verifier`, `baseline`, формати git-OID, часові вікна, артефакти, дедлайни) і повертає статус `selected`, `stopped` або `rejected` із причиною.
- **`src/verify-rest`** (PR #7, `b13.9` / `b13.10`, контракт `b13.8-plan/1`) — автономний нормалізатор і верифікатор REST-знімків доказів (пагінація, стабільність захоплення, прив’язка джерел, рівні фактів `observed`/`reported`/`model_bound`/`derived`, етапи `ready`/`stopped`/`rejected`).
- **`src/publisher-receiver`** (PR #10) — локальний приймач для перевірки синтетичних повідомлень із тестовим видавцем токенів. Модуль не підключений до реального GitHub OIDC.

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

## Ліцензія

Матеріали авторів SQF у цьому репозиторії поширюються за [ліцензією MIT](LICENSE). Для вбудованого пакета `sqf.stdlib/go@0.1.0` збережено [окрему копію умов MIT](LICENSES/sqf.stdlib-go-0.1.0.txt). Залежності й зовнішні інструменти мають власні ліцензії. Вибір ліцензії не надає розширенням довіри чи дозволу на виконання.
