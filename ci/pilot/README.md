# SQF · B6.2 / B6.3 · Інформаційний CI-пілот (`ci/pilot/`)

Цей каталог містить реалізацію **B6.2-01** і **B6.2-02** та інструкцію для власника щодо проведення восьми контрольних дослідів (**B6.2-03**) у GitHub Actions.

> **Важливо:** пілот працює виключно в режимі звітування (`decision: null` завжди). Він не надає прав Merge, Release, Deployment або публікації npm.

## Структура

- `json.mjs` — строгий парсер/серіалізатор JSON із точними цілими `bigint` (без втрати точності `int64` через `Number`), SHA-256 та безпечним обрізанням UTF-8.
- `expectations.json` — незалежний набір очікувань власника (`b1.2-pilot-v1`), відокремлений від кандидатних `fixtures/` і `testdata/`.
- `build-check.mjs` — **B6.2-01 Build**: звірка `requested_sha === HEAD`, `npm ci --ignore-scripts`, `typecheck`, `build`, `npm test`, `npm pack`, перевірка складу/розміру `.tgz`, `test/packed.mjs`, окрема фіксація `self_check_status`.
- `execute.mjs` — **B6.2-01 Execution**: перевірка digest/складу `.tgz`, ізольоване встановлення `--offline --ignore-scripts`, запуск упакованого CLI лише на входах (без еталонів), запис `observations/` + `observations-repeat/` + `manifest.json`.
- `verify.mjs` — **B6.2-02 Verification**: незалежна звірка захоплених спостережень **без виконання коду кандидата**, строга повторна перевірка `reconcile`-звітів і довірений replay для `acceptance`. Формує `report.json` і `summary.md`.
- `.github/workflows/sqf-pilot.yml` — ручний `workflow_dispatch` workflow (Linux x64, Node 24, npm 11, мінімальні дозволи `contents: read`, без секретів, закріплені повні 40-символьні SHA actions, 14 днів зберігання артефактів).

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

## Шаблон підсумкового звіту B6.3

| ID | Очікуваний / фактичний SHA | Run URL / attempt | Фактична поведінка | Статус досліду | Тривалість / витрати | Невиконані пункти / примітки |
|---|---|---|---|---|---|---|
| CI-01 | TBD | TBD | TBD | Не запускалось | TBD / невідомо | Завантажити tgz з Actions і повторити B01–09 локально |
| CI-02 | TBD | TBD | TBD | Не запускалось | TBD / невідомо | Окрема гілка з мутацією `<=` → `<` |
| CI-03 | TBD | TBD | TBD | Не запускалось | TBD / невідомо | Окрема гілка з мутацією коду + локальних очікувань |
| CI-04 | TBD | TBD | TBD | Не запускалось | TBD / невідомо | Видалення Article API із плану й результатів |
| CI-05 | TBD | TBD | TBD | Не запускалось | TBD / невідомо | Подання R156 та чужого tgz |
| CI-06 | TBD | TBD | TBD | Не запускалось | TBD / невідомо | Зупинка після B03 |
| CI-07 | TBD | TBD | TBD | Не запускалось | TBD / невідомо | Дві спроби з одного tgz, зміна однієї відповіді |
| CI-08 | TBD | TBD | TBD | Не запускалось | TBD / невідомо | Пропуск Execution + очікування відсутнього запуску (вказати інтервал) |
