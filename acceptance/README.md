# PR-003 · Незалежна перевірка очікуваної області (`acceptance/`)

Окрема процедура під контролем рецензента. **Не входить до npm-пакета `sqf` (відсутність у tarball є очікуваною).**
Взаємодіє з продуктом виключно через файли та команду `sqf reconcile`. Має власний незалежний декодер JSON із точними цілими `bigint` (`int64`).

## Запуск

```sh
node acceptance/verify.mjs \
  --expected path/to/expected_scope.json \
  --plan path/to/plan.json \
  --results path/to/results.json \
  --out path/to/new-run-dir \
  [--cli dist/cli.js]
```

## Інтерпретація осей звіту
- `scope_status` описує **наявність і відповідність очікуваній області** (`confirmed`, `gap_detected`, `unconfirmed`, `error`).
- `reconcile_list_completeness` описує **повноту й узгодженість усередині переданого списку обов’язків** (`Complete`, `Incomplete` або `null` при технічному збої).
- Ці дві осі **незалежні**: наприклад, за двох конфліктних записів (`Pass` і `Fail`) для одного ключа очікується `scope_status: "confirmed"` разом із `reconcile_list_completeness: "Incomplete"`. Саме `scope_status: "confirmed"` **не означає** загальної успішності контролю.

## Принципи
- Звіряє три джерела: **незалежно очікувану область** (`expected`), **сформований перелік зобов’язань** (`plan`) і **результати** (`results`).
- Зберігає `origin`, `revision` та `limitations` для кожного джерела.
- Пошкоджений або відсутній файл джерела трактується як `unconfirmed` (не як валідний порожній список).
- Суперечність заголовка `results.revision` із цільовою `revision` фіксується як `unconfirmed` (`results_revision_mismatch`), тоді як окремі запізнілі записи старої `revision` зберігаються в `stale_results` (**A04**).
- За технічного збою CLI (`exit != 0`) або невалідного звіту `verify.mjs` повертає `exit 1`, фіксує `scope_status: "error"` і не видає позитивного підсумку.
- Відмовляється перезаписувати вже зайнятий каталог виводу (**A05**).
- Версія CLI читається з `package.json` каталогу фактичного `--cli`; за відсутності позначається `"unknown"`.
- Висновок обмежений контрольованою областю (`decision: null` завжди).
