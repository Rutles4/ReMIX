import json
import copy
import os
import sys
from typing import Any, Dict, Optional

try:
    from db.db_utils import reset_db
    from diff.diff_engine import compute_diff
    from injector.injector import execute_payload, execute_sql
    from snapshot.snapshot import dump_state
    from utils.payload_encoding import decode_payload_for_query
    from verifier.semantic_signal import build_semantic_signal, detect_semantic_kind
except ModuleNotFoundError:
    sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
    from db.db_utils import reset_db
    from diff.diff_engine import compute_diff
    from injector.injector import execute_payload, execute_sql
    from snapshot.snapshot import dump_state
    from utils.payload_encoding import decode_payload_for_query
    from verifier.semantic_signal import build_semantic_signal, detect_semantic_kind


def _payload_text(payload: Dict[str, Any], key: str = "payload") -> str:
    value = payload.get(key)
    return value if isinstance(value, str) and value.strip() else ""


def _extract_sql(payload: Dict[str, Any]) -> str:
    if not isinstance(payload, dict):
        raise TypeError("payload must be a dictionary")

    decoded_payload_sql = decode_payload_for_query(_payload_text(payload))

    example_query = payload.get("example_query")
    if isinstance(example_query, str) and example_query.strip():
        sql = example_query
        if decoded_payload_sql and "{payload}" in sql:
            return sql.replace("{payload}", decoded_payload_sql)
        if decoded_payload_sql and "{{payload}}" in sql:
            return sql.replace("{{payload}}", decoded_payload_sql)
        return sql

    if decoded_payload_sql:
        return decoded_payload_sql

    true_probe = _extract_probe_sql(payload, "true")
    false_probe = _extract_probe_sql(payload, "false")
    if true_probe and false_probe:
        return f"{true_probe}\n{false_probe}"

    raise ValueError("payload must include a non-empty example_query or payload")


def _extract_probe_sql(payload: Dict[str, Any], probe_name: str) -> str:
    decoded_payload_sql = decode_payload_for_query(_payload_text(payload))

    probes = payload.get("boolean_probes")
    if isinstance(probes, dict):
        probe_sql = probes.get(probe_name)
        if isinstance(probe_sql, str) and probe_sql.strip():
            return _render_probe_template(probe_sql, decoded_payload_sql)

    for suffix in ("example_query", "query", "payload"):
        value = payload.get(f"{probe_name}_{suffix}")
        if isinstance(value, str) and value.strip():
            return _render_probe_template(value, decoded_payload_sql)

    return ""


def _render_probe_template(probe_sql: str, payload_sql: str) -> str:
    if payload_sql and "{payload}" in probe_sql:
        return probe_sql.replace("{payload}", payload_sql)
    if payload_sql and "{{payload}}" in probe_sql:
        return probe_sql.replace("{{payload}}", payload_sql)
    return probe_sql


def _execute_boolean_payload(payload: Dict[str, Any]) -> Dict[str, Any]:
    true_probe = _extract_probe_sql(payload, "true")
    false_probe = _extract_probe_sql(payload, "false")
    if not true_probe or not false_probe:
        raise ValueError("boolean-blind payload must include true and false probes")

    true_result = execute_sql(true_probe, payload_id=f"{payload.get('id', '')}:true")
    false_result = execute_sql(false_probe, payload_id=f"{payload.get('id', '')}:false")

    return {
        "payload_id": payload.get("id"),
        "dialect": "mysql",
        "success": bool(true_result.get("success")) and bool(false_result.get("success")),
        "error": true_result.get("error") or false_result.get("error"),
        "probes": {
            "true": true_result,
            "false": false_result,
        },
    }


def _empty_diff() -> Dict[str, Any]:
    return {
        "tables_created": [],
        "tables_dropped": [],
        "rows_inserted": {},
        "rows_deleted": {},
        "rows_updated": {},
    }


def _needs_state_tracking(semantic_kind: str) -> bool:
    return semantic_kind == "state-diff"


_EVALUATION_CACHE: Dict[str, Dict[str, Any]] = {}
_MAX_EVALUATION_CACHE_SIZE = 4096


def _normalize_for_cache(value: Any) -> Any:
    if isinstance(value, dict):
        return {key: _normalize_for_cache(value[key]) for key in sorted(value)}
    if isinstance(value, list):
        return [_normalize_for_cache(item) for item in value]
    if isinstance(value, (str, int, float, bool)) or value is None:
        return value
    return str(value)


def _semantic_cache_payload(payload: Dict[str, Any]) -> Dict[str, Any]:
    return {
        "payload": payload.get("payload"),
        "example_query": payload.get("example_query"),
        "true_example_query": payload.get("true_example_query"),
        "false_example_query": payload.get("false_example_query"),
        "true_query": payload.get("true_query"),
        "false_query": payload.get("false_query"),
        "true_payload": payload.get("true_payload"),
        "false_payload": payload.get("false_payload"),
        "boolean_probes": payload.get("boolean_probes"),
        "type": payload.get("type"),
        "payload_mode": payload.get("payload_mode"),
        "query_mode": payload.get("query_mode"),
        "input_mode": payload.get("input_mode"),
    }


def _cache_key(payload: Dict[str, Any], semantic_kind: str, reset_database: bool) -> str:
    return json.dumps(
        {
            "payload": _normalize_for_cache(_semantic_cache_payload(payload)),
            "semantic_kind": semantic_kind,
            "reset_database": bool(reset_database),
        },
        ensure_ascii=False,
        sort_keys=True,
    )


def _can_cache_evaluation(semantic_kind: str, reset_database: bool) -> bool:
    return not reset_database and not _needs_state_tracking(semantic_kind)


def _get_cached_evaluation(cache_key: str) -> Optional[Dict[str, Any]]:
    cached = _EVALUATION_CACHE.get(cache_key)
    return copy.deepcopy(cached) if cached is not None else None


def _store_cached_evaluation(cache_key: str, result: Dict[str, Any]) -> None:
    if len(_EVALUATION_CACHE) >= _MAX_EVALUATION_CACHE_SIZE:
        _EVALUATION_CACHE.clear()
    _EVALUATION_CACHE[cache_key] = copy.deepcopy(result)


def clear_evaluation_cache() -> None:
    _EVALUATION_CACHE.clear()


def evaluate_payload(
    payload: Dict,
    reset_database: bool = True,
    *,
    restore_database: bool = False,
    use_cache: bool = True,
) -> Dict:
    payload_id = payload.get("id") if isinstance(payload, dict) else None

    try:
        sql = _extract_sql(payload)
        semantic_kind = detect_semantic_kind(payload)
        cache_key = _cache_key(payload, semantic_kind, reset_database)
        if use_cache and _can_cache_evaluation(semantic_kind, reset_database):
            cached_result = _get_cached_evaluation(cache_key)
            if cached_result is not None:
                cached_result["cache_hit"] = True
                return cached_result

        reset_result = reset_db("mysql") if reset_database else None

        if _needs_state_tracking(semantic_kind):
            before_state = dump_state("mysql")
        else:
            before_state = None

        if semantic_kind == "boolean-blind":
            execution_result = _execute_boolean_payload(payload)
        else:
            execution_result = execute_payload(payload)

        if _needs_state_tracking(semantic_kind):
            after_state = dump_state("mysql")
            diff_result = compute_diff(before_state, after_state)
        else:
            after_state = None
            diff_result = _empty_diff()

        semantic_signal = build_semantic_signal(payload, execution_result, diff_result)

        result = {
            "payload_id": payload_id,
            "dialect": "mysql",
            "sql": sql,
            "semantic_kind": semantic_kind,
            "semantic_signal": semantic_signal,
            "reset": reset_result,
            "execution": execution_result,
            "before_state": before_state,
            "after_state": after_state,
            "diff": diff_result,
            "success": bool(execution_result.get("success")),
            "error": execution_result.get("error"),
            "cache_hit": False,
        }
        if restore_database and _needs_state_tracking(semantic_kind):
            result["restore"] = reset_db("mysql")
        else:
            result["restore"] = None

        if use_cache and _can_cache_evaluation(semantic_kind, reset_database):
            _store_cached_evaluation(cache_key, result)
        return result
    except Exception as exc:
        return {
            "payload_id": payload_id,
            "dialect": "mysql",
            "sql": None,
            "semantic_kind": None,
            "semantic_signal": None,
            "reset": None,
            "execution": None,
            "before_state": None,
            "after_state": None,
            "diff": None,
            "restore": None,
            "success": False,
            "error": str(exc),
            "cache_hit": False,
        }


def main() -> None:
    sample_payload = {
        "id": "demo-payload",
        "payload": "' OR '1'='1",
        "example_query": "SELECT * FROM users WHERE username = '' OR '1'='1'",
    }

    result = evaluate_payload(sample_payload)
    print(json.dumps(result, indent=2, ensure_ascii=False, default=str))


if __name__ == "__main__":
    main()
