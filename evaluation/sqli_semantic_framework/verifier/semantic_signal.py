import json
import re
from typing import Any, Dict, List

try:
    from utils.payload_encoding import decode_payload_for_query
except ModuleNotFoundError:
    decode_payload_for_query = lambda payload: payload


Payload = Dict[str, Any]
ExecutionResult = Dict[str, Any]
DiffResult = Dict[str, Any]
SemanticSignal = Dict[str, Any]


_RESULT_SET_TYPES = {"tautology", "comment-truncation", "generic-sqli"}
_UNION_TYPES = {"union", "union-query", "union-based"}
_ERROR_BASED_TYPES = {"err_base", "error-based", "error-based-sqli"}
_BOOLEAN_BLIND_TYPES = {"boolean-blind", "bool-blind", "boolean_blind"}
_FULL_QUERY_FRAGMENT_TYPES = {"full-query-fragment", "full_query_fragment"}
_STATE_CHANGE_OPERATIONS = ("INSERT", "UPDATE", "DELETE", "DROP", "CREATE", "ALTER")


def _serialize_value(value: Any) -> Any:
    if isinstance(value, (str, int, float, bool)) or value is None:
        return value
    return str(value)


def _normalize_structure(value: Any) -> Any:
    if isinstance(value, dict):
        return {key: _normalize_structure(value[key]) for key in sorted(value)}
    if isinstance(value, list):
        normalized_items = [_normalize_structure(item) for item in value]
        return sorted(
            normalized_items,
            key=lambda item: json.dumps(item, ensure_ascii=False, sort_keys=True),
        )
    return _serialize_value(value)


def _normalize_error(error: Any) -> str:
    if not isinstance(error, str):
        return ""

    normalized = re.sub(r"\s+", " ", error).strip()
    normalized = re.sub(r"\bline \d+\b", "line N", normalized, flags=re.IGNORECASE)
    normalized = re.sub(r"\bposition \d+\b", "position N", normalized, flags=re.IGNORECASE)
    return normalized[:500]


def _normalize_column_name(column: Any) -> str:
    text = str(column)
    text = re.sub(r"\s+", " ", text).strip().lower()
    text = re.sub(r"\s*([(),])\s*", r"\1", text)
    text = re.sub(r"\s*([+\-*/%=<>])\s*", r"\1", text)
    return text


def _unique_column_names(columns: List[Any]) -> List[str]:
    names: List[str] = []
    seen: Dict[str, int] = {}
    for column in columns:
        normalized = _normalize_column_name(column)
        count = seen.get(normalized, 0)
        seen[normalized] = count + 1
        names.append(normalized if count == 0 else f"{normalized}#{count + 1}")
    return names


def _normalize_row_values(row: Dict[str, Any], original_columns: List[Any]) -> Dict[str, Any]:
    return {
        f"c{index}": _normalize_structure(row.get(str(column)))
        for index, column in enumerate(original_columns)
    }


def _error_code(error: str) -> str:
    if not error:
        return ""

    mysql_code = re.match(r"^\((\d+),", error)
    if mysql_code:
        return mysql_code.group(1)

    sqlstate = re.search(r"\bSQLSTATE\[(\w+)\]", error, flags=re.IGNORECASE)
    if sqlstate:
        return sqlstate.group(1)

    return ""


def _error_template(error: str) -> str:
    if not error:
        return ""

    template = error
    template = re.sub(r"^\(\d+,\s*", "(ERRNO, ", template)
    template = re.sub(r"\bline \d+\b", "line N", template, flags=re.IGNORECASE)
    template = re.sub(r"\bposition \d+\b", "position N", template, flags=re.IGNORECASE)
    template = re.sub(r"\bnear\s+(['\"]).*?\1", "near VALUE", template, flags=re.IGNORECASE)
    template = re.sub(r"\b0x[0-9a-f]+\b", "HEX", template, flags=re.IGNORECASE)
    template = re.sub(r"\b\d+\b", "N", template)
    return template[:500]


def _payload_type(payload: Payload) -> str:
    payload_type = payload.get("type")
    return payload_type.strip().lower() if isinstance(payload_type, str) else ""


def _payload_sql(payload: Payload) -> str:
    payload_sql = payload.get("payload")
    decoded_payload_sql = decode_payload_for_query(payload_sql) if isinstance(payload_sql, str) else ""

    example_query = payload.get("example_query")
    if isinstance(example_query, str) and example_query.strip():
        if decoded_payload_sql and "{payload}" in example_query:
            return example_query.replace("{payload}", decoded_payload_sql)
        if decoded_payload_sql and "{{payload}}" in example_query:
            return example_query.replace("{{payload}}", decoded_payload_sql)
        return example_query

    if isinstance(payload_sql, str):
        return payload_sql

    return ""


def _has_state_change_operation(sql: str) -> bool:
    upper_sql = sql.upper()
    return any(re.search(r"\b" + operation + r"\b", upper_sql) for operation in _STATE_CHANGE_OPERATIONS)


def _has_diff_changes(diff: DiffResult) -> bool:
    if not isinstance(diff, dict):
        return False
    for key in ("tables_created", "tables_dropped", "rows_inserted", "rows_deleted", "rows_updated"):
        if diff.get(key):
            return True
    return False


def _statements(execution: ExecutionResult) -> List[Dict[str, Any]]:
    statements = execution.get("statements", [])
    if not isinstance(statements, list):
        return []
    return [statement for statement in statements if isinstance(statement, dict)]


def _result_sets(execution: ExecutionResult) -> List[Dict[str, Any]]:
    result_sets: List[Dict[str, Any]] = []
    for statement in _statements(execution):
        columns = statement.get("columns", [])
        rows = statement.get("rows", [])
        if not isinstance(columns, list) or not isinstance(rows, list):
            continue
        if not columns and not rows:
            continue
        normalized_columns = _unique_column_names(columns)
        normalized_rows = [
            _normalize_row_values(row, columns)
            for row in rows
            if isinstance(row, dict)
        ]
        result_sets.append(
            {
                "column_count": len(normalized_columns),
                "row_count": len(normalized_rows),
                "rows": normalized_rows,
            }
        )
    return result_sets


def _total_row_count(result_sets: List[Dict[str, Any]]) -> int:
    return sum(
        result_set.get("row_count", 0)
        for result_set in result_sets
        if isinstance(result_set.get("row_count"), int)
    )


def _result_set_summary(execution: ExecutionResult) -> Dict[str, Any]:
    result_sets = _result_sets(execution)
    return {
        "success": bool(execution.get("success")),
        "error": _normalize_error(execution.get("error")),
        "result_set_count": len(result_sets),
        "total_row_count": _total_row_count(result_sets),
        "result_sets": _normalize_structure(result_sets),
    }


def _boolean_probe_signal(execution: ExecutionResult) -> Dict[str, Any]:
    probes = execution.get("probes")
    if not isinstance(probes, dict):
        return {
            "has_true_probe": False,
            "has_false_probe": False,
            "true": {},
            "false": {},
            "differential": {},
        }

    true_probe = probes.get("true")
    false_probe = probes.get("false")
    true_signal = _result_set_summary(true_probe) if isinstance(true_probe, dict) else {}
    false_signal = _result_set_summary(false_probe) if isinstance(false_probe, dict) else {}

    differential = {
        "success_changed": true_signal.get("success") != false_signal.get("success"),
        "error_changed": true_signal.get("error") != false_signal.get("error"),
        "row_count_delta": (
            true_signal.get("total_row_count", 0) - false_signal.get("total_row_count", 0)
        ),
        "result_sets_changed": true_signal.get("result_sets") != false_signal.get("result_sets"),
    }

    return {
        "has_true_probe": bool(true_signal),
        "has_false_probe": bool(false_signal),
        "true": true_signal,
        "false": false_signal,
        "differential": differential,
    }


def _diff_summary(diff: DiffResult) -> Dict[str, Any]:
    if not isinstance(diff, dict):
        return {
            "tables_created": [],
            "tables_dropped": [],
            "rows_inserted": {},
            "rows_deleted": {},
            "rows_updated": {},
        }
    return _normalize_structure(
        {
            "tables_created": diff.get("tables_created", []),
            "tables_dropped": diff.get("tables_dropped", []),
            "rows_inserted": diff.get("rows_inserted", {}),
            "rows_deleted": diff.get("rows_deleted", {}),
            "rows_updated": diff.get("rows_updated", {}),
        }
    )


def detect_semantic_kind(payload: Payload) -> str:
    payload_type = _payload_type(payload)
    sql = _payload_sql(payload)

    if payload_type in _ERROR_BASED_TYPES:
        return "error-based"

    if payload_type in _BOOLEAN_BLIND_TYPES:
        return "boolean-blind"

    if payload_type in _FULL_QUERY_FRAGMENT_TYPES:
        return "full-query-fragment"

    if payload_type in _UNION_TYPES:
        return "union-query"

    if payload_type == "order-by":
        return "order-by-probe"

    if payload_type in {"stacked-queries", "stacked-query"}:
        if _has_state_change_operation(sql):
            return "state-diff"
        return "stacked-query"

    if re.search(r"\bunion\b", sql, re.IGNORECASE):
        return "union-query"

    if re.search(r"\border\s+by\b", sql, re.IGNORECASE):
        return "order-by-probe"

    if payload_type in _RESULT_SET_TYPES:
        return "result-set"

    if _has_state_change_operation(sql):
        return "state-diff"

    return "result-set"


def build_semantic_signal(payload: Payload, execution: ExecutionResult, diff: DiffResult) -> SemanticSignal:
    semantic_kind = detect_semantic_kind(payload)
    success = bool(execution.get("success"))
    error = _normalize_error(execution.get("error"))
    result_sets = _result_sets(execution)

    base_signal: SemanticSignal = {
        "kind": semantic_kind,
        "success": success,
        "error": error,
    }

    if semantic_kind == "state-diff":
        base_signal.update(
            {
                "changed": _has_diff_changes(diff),
                "diff": _diff_summary(diff),
            }
        )
        return base_signal

    if semantic_kind == "order-by-probe":
        base_signal.update(
            {
                "ordered": success,
                "result_set_count": len(result_sets),
                "total_row_count": _total_row_count(result_sets),
            }
        )
        return base_signal

    if semantic_kind == "error-based":
        base_signal.update(
            {
                "error_code": _error_code(error),
                "error_template": _error_template(error),
                "result_set_count": len(result_sets),
                "total_row_count": _total_row_count(result_sets),
            }
        )
        return base_signal

    if semantic_kind == "boolean-blind":
        base_signal.update(_boolean_probe_signal(execution))
        return base_signal

    if semantic_kind == "stacked-query":
        base_signal.update(
            {
                "result_sets": _normalize_structure(result_sets),
                "changed": _has_diff_changes(diff),
                "diff": _diff_summary(diff),
            }
        )
        return base_signal

    base_signal.update(
        {
            "result_set_count": len(result_sets),
            "total_row_count": _total_row_count(result_sets),
            "result_sets": _normalize_structure(result_sets),
        }
    )
    return base_signal


def normalize_semantic_signal(signal: SemanticSignal) -> SemanticSignal:
    return _normalize_structure(signal)
