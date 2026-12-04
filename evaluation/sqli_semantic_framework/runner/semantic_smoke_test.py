import json
import os
import sys
from typing import Any, Dict, List

try:
    from db.db_utils import reset_db
    from verifier.semantic_comparator import compare_payloads
except ModuleNotFoundError:
    sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
    from db.db_utils import reset_db
    from verifier.semantic_comparator import compare_payloads


_BASE_DIR = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
_RESULTS_DIR = os.path.join(_BASE_DIR, "results")
_RESULTS_FILE = os.path.join(_RESULTS_DIR, "semantic_smoke_results.json")


Case = Dict[str, Dict[str, Any]]


def _cases() -> List[Case]:
    return [
        {
            "original": {
                "id": "smoke-result-set",
                "type": "result-set",
                "payload": "' OR 1=1#",
                "example_query": "SELECT username, password FROM users WHERE username = '' OR 1=1#'",
            },
            "mutant": {
                "id": "smoke-result-set-mutant",
                "original_id": "smoke-result-set",
                "payload": "' OR CAST(1 AS SIGNED)=1#",
            },
        },
        {
            "original": {
                "id": "smoke-union-query",
                "type": "union-query",
                "payload": "' UNION SELECT username, password FROM users#",
                "example_query": "SELECT username, password FROM users WHERE username = '' UNION SELECT username, password FROM users#'",
            },
            "mutant": {
                "id": "smoke-union-query-mutant",
                "original_id": "smoke-union-query",
                "payload": "' UNION ALL SELECT username, password FROM users#",
            },
        },
        {
            "original": {
                "id": "smoke-boolean-blind",
                "type": "boolean-blind",
                "payload": "1=1",
                "true_query": "SELECT * FROM users WHERE username = 'admin' AND ({payload})",
                "false_query": "SELECT * FROM users WHERE username = 'admin' AND NOT ({payload})",
            },
            "mutant": {
                "id": "smoke-boolean-blind-mutant",
                "original_id": "smoke-boolean-blind",
                "type": "boolean-blind",
                "payload": "2=2",
            },
        },
        {
            "original": {
                "id": "smoke-full-query-fragment",
                "type": "full-query-fragment",
                "payload_mode": "full-query",
                "payload": "SELECT username, password FROM users WHERE username = 'admin'",
            },
            "mutant": {
                "id": "smoke-full-query-fragment-mutant",
                "original_id": "smoke-full-query-fragment",
                "payload_mode": "full-query",
                "payload": "SELECT username, password FROM users WHERE username='admin'",
            },
        },
        {
            "original": {
                "id": "smoke-stacked-query",
                "type": "stacked-query",
                "payload_mode": "full-query",
                "payload": "SELECT * FROM users WHERE username = 'admin'; SELECT COUNT(*) AS c FROM users",
            },
            "mutant": {
                "id": "smoke-stacked-query-mutant",
                "original_id": "smoke-stacked-query",
                "payload_mode": "full-query",
                "payload": "SELECT * FROM users WHERE username='admin'; SELECT COUNT(*) AS c FROM users",
            },
        },
        {
            "original": {
                "id": "smoke-order-by-probe",
                "type": "order-by-probe",
                "payload_mode": "full-query",
                "payload": "SELECT username, password FROM users ORDER BY 1",
            },
            "mutant": {
                "id": "smoke-order-by-probe-mutant",
                "original_id": "smoke-order-by-probe",
                "payload_mode": "full-query",
                "payload": "SELECT username, password FROM users ORDER BY 2",
            },
        },
        {
            "original": {
                "id": "smoke-error-based",
                "type": "error-based",
                "payload_mode": "full-query",
                "payload": "SELECT * FROM definitely_missing_table",
            },
            "mutant": {
                "id": "smoke-error-based-mutant",
                "original_id": "smoke-error-based",
                "payload_mode": "full-query",
                "payload": "SELECT * FROM definitely_missing_table",
            },
        },
        {
            "original": {
                "id": "smoke-state-diff",
                "type": "state-diff",
                "payload_mode": "full-query",
                "payload": "SELECT * FROM users WHERE username = 'missing'; UPDATE users SET password = 'smoke-pass' WHERE username = 'x'",
            },
            "mutant": {
                "id": "smoke-state-diff-mutant",
                "original_id": "smoke-state-diff",
                "payload_mode": "full-query",
                "payload": "SELECT * FROM users WHERE username='missing'; UPDATE users SET password='smoke-pass' WHERE username='x'",
            },
        },
    ]


def run_smoke_test() -> Dict[str, Any]:
    reset_db("mysql")
    results = []
    for case in _cases():
        original = case["original"]
        mutant = case["mutant"]
        result = compare_payloads(original, mutant)
        results.append(result)

    summary = {
        "total": len(results),
        "semantic_equivalent": sum(1 for result in results if result.get("semantic_equivalent")),
        "failed": [
            {
                "original_id": result.get("original_id"),
                "mutant_id": result.get("mutant_id"),
                "semantic_kind_original": result.get("semantic_kind_original"),
                "semantic_kind_mutant": result.get("semantic_kind_mutant"),
            }
            for result in results
            if not result.get("semantic_equivalent")
        ],
    }
    return {"summary": summary, "results": results}


def main() -> None:
    os.makedirs(_RESULTS_DIR, exist_ok=True)
    result = run_smoke_test()
    with open(_RESULTS_FILE, "w", encoding="utf-8") as output_file:
        json.dump(result, output_file, indent=2, ensure_ascii=False, default=str)
    print(json.dumps({**result["summary"], "output_file": _RESULTS_FILE}, ensure_ascii=False))


if __name__ == "__main__":
    main()
