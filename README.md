# sqf · Локальний demo CLI (PR-001)

Автономний TypeScript CLI для проєкту **Software Quality Factory (B1.2 / PR-001)**.
Реалізує єдину команду `sqf demo FILE`, яка перевіряє підготовлений JSON-файл, виконує чисту оцінку з точними цілими `int64` (`bigint`) і виводить стабільний JSON-звіт українською мовою.

> **Межі довіри та обсягу:** `demo` працює виключно на синтетичних підготовлених даних (`source: "synthetic-external"`). Команда не читає репозиторій продукту, не виконує вимірювань, не має мережевих викликів і не ухвалює `Decision` (`decision: null` завжди). PR-002 (Reconcile) та PR-003 (незалежна перевірка області) не входять до цього пакета.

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
```

Або через готовий локальний tarball:

```sh
npx --offline --yes --ignore-scripts --package /abs/path/to/sqf-0.1.0.tgz sqf demo path/to/B01.json
```

## Коди завершення

| Exit | Умова |
|---|---|
| `0` | Повний звіт сформовано (включно з `Fail` та `Inconclusive`) |
| `1` | Помилка читання, запису або внутрішній збій |
| `2` | Помилкові аргументи, невалідне UTF-8, порушення форми або числових обмежень |

## Середовище

- `engines.node`: `>=24.0.0` (перевірено на **Node.js v26.12.0**, **npm 11.20.0**, macOS)
- `devDependencies`: `typescript@5.9.3`, `@types/node@24.19.5`
- Runtime-залежностей: **0**
