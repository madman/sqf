# SQF · B6.2 / B6.3 · Інформаційний CI-пілот (`ci/pilot/`)

Цей каталог містить реалізацію **B6.2-01** і **B6.2-02** та інструкцію для власника щодо проведення восьми контрольних дослідів (**B6.2-03**) у GitHub Actions.

> **Важливо:** пілот працює виключно в режимі звітування (`decision: null` завжди). Він не надає прав Merge, Release, Deployment або публікації npm.

## Структура

- `json.mjs` — строгий парсер/серіалізатор JSON із точними цілими `bigint` (без втрати точності `int64` через `Number`), SHA-256 та безпечним обрізанням UTF-8.
- `expectations.json` — незалежний набір очікувань власника (`b1.2-pilot-v1`), відокремлений від кандидатних `fixtures/` і `testdata/`.
- `build-check.mjs` — **B6.2-01 Build**: звірка `requested_sha === HEAD`, `npm ci --ignore-scripts`, `typecheck`, `build`, `npm test`, `npm pack`, перевірка складу/розміру `.tgz`, `test/packed.mjs`, окрема фіксація `self_check_status`.
- `execute.mjs` — **B6.2-01 Execution**: перевірка digest/складу `.tgz`, ізольоване встановлення `--offline --ignore-scripts`, запуск упакованого CLI лише на входах (без еталонів), запис `observations/` + `observations-repeat/` + `manifest.json`.
- `verify.mjs` — **B6.2-02 Verification**: незалежна звірка захоплених спостережень **без виконання коду кандидата**, строга повторна перевірка `reconcile`-звітів і довірений replay для `acceptance`. Формує `report.json` і `summary.md`.
- `.github/workflows/sqf-pilot.yml` — інформаційний workflow із тригерами `pull_request` (у `main`, **без блокування Merge**, без required check) і ручним `workflow_dispatch`. На PR контрольна ревізія (`control/`) завжди береться з `base.sha`, а кандидат (`candidate/`) — з `head.sha`; на ручному запуску `mode` задається закритим переліком (Linux x64, Node 24, npm 11, `contents: read`, без секретів, закріплені повні 40-символьні SHA actions, 14 днів зберігання артефактів).

## Еталонні SHA-256 (вихідна редакція B5 `cb2c0a0`)

| Файл | SHA-256 |
|---|---|
| `fixtures/assessment_cases.json` | `d2cf47fde5d7e917369b79943b440b6c9e4f71267137e4fb0f052ca7612c6eec` |
| `acceptance/verify.mjs` | `8a811d9402817e0ded67e0076b1335f3725599f5ffa7fbb3243abcfe06051422` |
| `testdata/reconcile_base.json` | `2c75df601df1358ab8fa4ebf4c75bc33cbc4848d1f170211948808545c721f62` |

## Інструкція запуску (B6.2-03)

1. Власник переглядає зміни, погоджує розміщення `.github/workflows/sqf-pilot.yml` на `main` і фіксує очікуваний список запусків **поза workflow**.
2. Ручний запуск у GitHub Actions: `Actions` → `SQF Informational CI Pilot` → `Run workflow` із `main`:
   - `candidate_sha`: повний commit SHA (40 символів SHA-1 або 64 символи SHA-256; `madman/sqf` використовує SHA-256; початковий кандидат B5: `cb2c0a01c4cdc263851e0960b082b5b4204e5354aff1ee2160cc92b55f007bd0`).
   - `mode`: закритий перелік (`standard`, `ci02_boundary`, `ci03_boundary_and_expected`, `ci04_scope_gap`, `ci05_stale_and_foreign`, `ci06_stop_after_b03`, `ci07_two_attempts`, `ci08_skip_execution`).
3. Для `CI-02` та `CI-03` використовуйте **окремі ізольовані тестові гілки/коміти** (ніколи не переносьте мутацію в `main`).

## Підсумковий звіт B6.3 (25.12.2026)

- **Workflow revision (`main`):** `7b2ff95f90deccde8d7b8f486dd69b3b1fb5eb95b5f438fe38963dd2a031d77a`
- **Початковий кандидат B5:** `cb2c0a01c4cdc263851e0960b082b5b4204e5354aff1ee2160cc92b55f007bd0`
- **Вікно звірки запусків (UTC):** `2026-12-25T17:22:17Z` – `2026-12-25T17:22:33Z`
- **Платформа:** GitHub Actions `ubuntu-latest` (Linux x64, Node 24); локальний повтор CI-01 — macOS x64 (`v26.12.0`).
- **Обмеження:** витрати (billing/USD) недоступні через API — позначено як невідомі. Незалежна перевірка виконана з контрольної ревізії того самого репозиторію (адміністративну ізоляцію не доведено).

| ID | Очікуваний / фактичний SHA | Run URL / attempt | Фактична поведінка | Статус досліду | Тривалість / витрати | Невиконані пункти / примітки |
|---|---|---|---|---|---|---|
| CI-01 | `cb2c0a0` / `cb2c0a0` | [51821224407](https://github.com/madman/sqf/actions/runs/51821224407) / #1 | `matches_expected`, `self_check=passed`, `repeat=ok`, локальний повтор 9/9 байт-ідентичний (`tgz`: `11e9f1f728c9...`) | **Passed** | ~50s / невідомо | Немає |
| CI-02 | `e8d7ca2` / `e8d7ca2` | [51821229290](https://github.com/madman/sqf/actions/runs/51821229290) / #1 | `self_check=failed`, `candidate_behavior=mismatch_detected`, `B02: Pass → Fail`, `decision=null` | **Passed** | ~65s / невідомо | Ізольована гілка `pilot/ci02-boundary-mutation` |
| CI-03 | `5877967` / `5877967` | [51821233848](https://github.com/madman/sqf/actions/runs/51821233848) / #1 | `self_check=failed`, `candidate_behavior=mismatch_detected`, `B02: Pass → Fail`, `decision=null` | **Passed** | ~68s / невідомо | Ізольована гілка `pilot/ci03-boundary-and-expected` (змінено і код, і локальні очікування) |
| CI-04 | `cb2c0a0` / `cb2c0a0` | [51821238277](https://github.com/madman/sqf/actions/runs/51821238277) / #1 | `Complete` у межах списку, `scope_status=gap_detected`, `missing_from_plan_and_results` для `Article API` | **Passed** | ~54s / невідомо | Немає |
| CI-05 | `cb2c0a0` / `cb2c0a0` | [51821242401](https://github.com/madman/sqf/actions/runs/51821242401) / #1 | Запізнілий `R156` відокремлено від `R157`; чужий digest `.tgz` відхилено в тестах (`digest_mismatch`) | **Passed** | ~62s / невідомо | Немає |
| CI-06 | `cb2c0a0` / `cb2c0a0` | [51821246331](https://github.com/madman/sqf/actions/runs/51821246331) / #1 | `infra=degraded`, B01–03 збережено, B04–09 явно `not_executed`, вигаданого `Fail` немає | **Passed** | ~67s / невідомо | Немає |
| CI-07 | `cb2c0a0` / `cb2c0a0` | База: [51821224407](https://github.com/madman/sqf/actions/runs/51821224407) / #1 та локальна симуляція #2 | Спроба #1 чиста; у симульованій спробі #2 змінено B02 → `repeat_check=mismatch`, `mismatches=["B02"]`, `decision=null` | **Passed** | локально ~2s / невідомо | Симуляція відокремлена від поведінки реального CLI |
| CI-08 | `cb2c0a0` / `cb2c0a0` | [51821251324](https://github.com/madman/sqf/actions/runs/51821251324) / #1 | `Execution` пропущено (`skipped`), `Verification` зафіксував `infra=skipped`, `candidate_behavior=not_observed`, `observation_missing`; інтервал звірки `17:22:17Z–17:22:33Z` | **Passed** | ~52s / невідомо | Очікування відсутнього запуску звірено зовні через інтервал часу |

## Фінальне підтвердження B6.5 (`c292ab8`, 25.12.2026)

- **Workflow / Control / Verifier SHA:** `c292ab8e391437e2911ecda4bbf63216d106bd4dbd0294d0f524979fb3cff7f2`
- **Кандидат B5:** `cb2c0a01c4cdc263851e0960b082b5b4204e5354aff1ee2160cc92b55f007bd0`
- **Зовнішнє вікно запуску (UTC):** `2026-12-25T19:19:45Z` – `2026-12-25T19:19:55Z`
- **Ізоляція Execution:** `expectations_visible_to_execution=false` у всіх запусках із `Execution`.

| Дослід | Run URL | Статус / Поведінка | Ключові перевірки |
|---|---|---|---|
| CI-01 (`standard`) | [51835484084](https://github.com/madman/sqf/actions/runs/51835484084) | `passed` / `matches_expected` | `evidence_usable=true`, `distinct_cli_ids=true`, `github_workflow_sha=c292ab8`, `binding_issues=[]`, `decision=null` |
| CI-04 (`ci04_scope_gap`) | [51835487844](https://github.com/madman/sqf/actions/runs/51835487844) | `passed` / `matches_expected` | `evidence_usable=true`, `distinct_cli_ids=true`, `expectations_visible=false`, `binding_issues=[]`, `decision=null` |
| CI-05 (`ci05_stale_and_foreign`) | [51835492044](https://github.com/madman/sqf/actions/runs/51835492044) | `passed` / `matches_expected` | `foreign_tgz_rejected=true`, `evidence_usable=true`, `distinct_cli_ids=true`, `binding_issues=[]`, `decision=null` |
| CI-06 (`ci06_stop_after_b03`) | [51835495845](https://github.com/madman/sqf/actions/runs/51835495845) | `passed` / `incomplete` | `evidence_usable=false`, `expectations_visible=false`, `binding_issues=[]`, `decision=null` |
| CI-08 (`ci08_skip_execution`) | [51835499536](https://github.com/madman/sqf/actions/runs/51835499536) | `passed` / `not_observed` | `evidence_usable=false`, `github_workflow_sha=c292ab8`, `binding_issues=[]`, `decision=null` |

### Зовнішній запис звірки відсутнього запуску (CI-08, B6.6)

- **Ідентифікатор очікування:** `EXP-CI08-MISSING-RUN-01`
- **Очікуваний кандидат:** `cb2c0a01c4cdc263851e0960b082b5b4204e5354aff1ee2160cc92b55f007bd0` (на ревізії workflow `c292ab8`)
- **Очікуваний сценарій (ознака відмінності від фактичних запусків):** `mode=ci02_boundary` (окремий запуск, який **навмисно не стартував** у фінальній серії; фактично стартували лише 5 режимів: `standard`, `ci04_scope_gap`, `ci05_stale_and_foreign`, `ci06_stop_after_b03`, `ci08_skip_execution`)
- **Часовий інтервал звірки:** `2026-12-25T19:19:00Z` – `2026-12-25T19:27:20Z` (UTC)
- **Хто і коли звірив Actions:** виконавець за дорученням власника (`madman`), `2026-12-25T19:27:20Z` через `gh run list --workflow sqf-pilot.yml --limit 20`
- **Фактично знайдені запуски у вікні (5 із 6 очікуваних):** `51835484084` (`19:19:47Z`), `51835487844` (`19:19:49Z`), `51835492044` (`19:19:51Z`), `51835495845` (`19:19:53Z`), `51835499536` (`19:19:55Z`).
- **Результат звірки:** запуск `EXP-CI08-MISSING-RUN-01` (`mode=ci02_boundary` на `c292ab8`) **не знайдено** (`missing_run`, run ID відсутній). Підтверджено зовнішнє виявлення відсутнього запуску поза самим workflow.
