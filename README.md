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
