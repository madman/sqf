# PR-002 · Приватний контракт `reconcile`

Локальна команда: `sqf reconcile FILE`.
Окремо від `sqf demo FILE`, без зміни логіки `Assessment` і без введення універсального стандарту Discovery.

## Форма входу

Один об’єкт JSON у UTF-8 із точними цілими `int64` (`bigint`), без дублікатів декодованих ключів, без `-0`, дробів, експонент та зайвого вмісту.

```json
{
  "obligations": [
    {
      "obligation_id": "ob-article-p95",
      "subject": "demo-backend",
      "revision": "R157",
      "target": "Article API",
      "rule": "demo.p95",
      "rule_revision": "1",
      "rps": 100,
      "limit_ms": 300
    }
  ],
  "results": [
    {
      "obligation_id": "ob-search-p95",
      "subject": "demo-backend",
      "revision": "R157",
      "target": "Search API",
      "rule": "demo.p95",
      "rule_revision": "1",
      "rps": 100,
      "limit_ms": 300,
      "outcome": "Pass",
      "reason": "within_limit"
    }
  ]
}
```

### Обов’язкові поля

**Корінь:** `obligations` (масив), `results` (масив).

**Елемент `obligations[]`:**
- `obligation_id`, `subject`, `revision`, `target`, `rule`, `rule_revision` — непорожні рядки.
- `rps` — ціле від `1` до `9223372036854775807`.
- `limit_ms` — ціле від `0` до `9223372036854775807` або явне `null`.

**Елемент `results[]`:**
- Усі 8 полів вище (ідентичність `obligation_id` + параметри).
- `outcome` — одне з `"Pass"`, `"Fail"`, `"Inconclusive"` або явне `null`.
- `reason` — непорожній рядок.

Дублікати `obligation_id` у `obligations` відхиляються (exit 2), щоб кожен очікуваний обов’язок мав унікальну ідентичність.

## Семантика звірки

Для кожного очікуваного обов’язку:
1. Результати зіставляються за **повним ключем** (`obligation_id`, `subject`, `revision`, `target`, `rule`, `rule_revision`, `rps`, `limit_ms`).
2. Результати з тим самим `obligation_id`, але відмінними параметрами потрапляють у `unmatched_results` із явним переліком `parameter_mismatches` (відображення ідентичності й параметрів окремо).
3. Результати, чий `obligation_id` відсутній у `obligations`, потрапляють у `unmatched_results` із `kind: "unknown_obligation"`.
4. **Статус обов’язку:**
   - `missing` — 0 точних збігів (жодного вигаданого `Fail`).
   - `matched` — 1 або більше точних збігів із **однаковими** `(outcome, reason)`. Якщо збігів > 1, усі копії зберігаються в `duplicates` (і сам статус залишається `matched`, але `has_duplicates: true`).
   - `conflict` — 2 або більше точних збігів із **різними** `(outcome, reason)`. Усі записи зберігаються, найкращий не обирається.
5. **Повнота:**
   - `list_completeness`: `"Incomplete"`, якщо є хоча б один `missing` або `conflict`; інакше `"Complete"` (виключно в межах переданого списку `obligations`).
   - `product_completeness`: **завжди `"not_established"`**.
   - `decision`: **завжди `null`**.
6. **Інваріантність порядку (R05):** перестановка елементів у `obligations` чи `results` не змінює зміст звіту й дає побайтово однаковий JSON.

## Коди CLI

| Exit | Умова |
|---|---|
| `0` | Повний звіт звірки сформовано (включно з `Incomplete`, `conflict`, `Fail`) |
| `1` | Помилка читання, запису або внутрішній збій |
| `2` | Помилкові аргументи, невалідне UTF-8, порушення форми або числових обмежень |
