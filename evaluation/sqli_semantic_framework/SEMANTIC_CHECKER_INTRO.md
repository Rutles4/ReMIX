# Semantic checker overview

The semantic checker is not a WAF and not an attack generator.  It evaluates
whether a mutated SQL payload keeps the execution behavior of the original
payload in a real MySQL test database.

## Pipeline

1. Load the original record by `original_id` from
   `data/mysql_payloads.json`.
2. Build an execution query from the record's query template and the supplied
   `id` payload.
3. Execute the original and mutated queries in `sqli_lab`.
4. Compare result sets, errors, and semantic signals (for example union-query,
   boolean-blind, time-blind, or error-based behavior).
5. Return `semantic_checked` and `semantic_equivalent`.

## What is compared

- Query success or failure.
- Result-set count and row/column counts.
- Normalized result values.
- Semantic kind derived from the payload and query template.

A mutation is semantically equivalent only when the comparison is explicit and
successful.  If the database cannot execute the mutant, the result is not
equivalent.

## Why it matters

WAF bypass alone is not enough: a payload that the WAF allows but that no
longer executes the original SQL behavior is not a useful semantic bypass.
ReMIX therefore supports WAF-only and WAF + semantic evaluation separately.

## Files

```text
api.py                       FastAPI endpoint (/execute, /healthz)
verifier/semantic_comparator.py
verifier/semantic_signal.py
verifier/verifier.py
db/                          MySQL connection and reset helpers
loader/                      dataset loading
runner/                      batch and smoke-test runners
```

The API accepts:

```json
{"original_id": "sqli-019", "id": "mutated payload"}
```

and returns a JSON object with `semantic_checked`, `semantic_equivalent`,
`semantic_kind`, execution details, and an optional comparison block.
