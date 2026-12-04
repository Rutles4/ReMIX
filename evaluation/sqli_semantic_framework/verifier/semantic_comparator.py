import json
import copy
import os
import sys
from typing import Any, Dict, Optional

try:
    from db.db_utils import reset_db
    from utils.payload_encoding import decode_payload_for_query
    from verifier.verifier import evaluate_payload
    from verifier.semantic_signal import detect_semantic_kind, normalize_semantic_signal
except ModuleNotFoundError:
    sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
    from db.db_utils import reset_db
    from utils.payload_encoding import decode_payload_for_query
    from verifier.verifier import evaluate_payload
    from verifier.semantic_signal import detect_semantic_kind, normalize_semantic_signal


def _serialize_value(value: Any) -> Any:
    if isinstance(value, (str, int, float, bool)) or value is None:
        return value
    return str(value)


def _normalize_structure(value: Any) -> Any:
    if isinstance(value, dict):
        return {key: _normalize_structure(value[key]) for key in sorted(value)}
    if isinstance(value, list):
        normalized_items = [_normalize_structure(item) for item in value]
        return sorted(normalized_items, key=lambda item: json.dumps(item, ensure_ascii=False, sort_keys=True))
    return _serialize_value(value)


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


def _cache_value(value: Any) -> Any:
    if isinstance(value, dict) and ("payload" in value or "example_query" in value):
        return _semantic_cache_payload(value)
    return value


_ORIGINAL_RESULT_CACHE: Dict[str, Dict[str, Any]] = {}
_COMPARISON_CACHE: Dict[str, Dict[str, Any]] = {}
_MAX_ORIGINAL_RESULT_CACHE_SIZE = 2048
_MAX_COMPARISON_CACHE_SIZE = 8192


def _cache_key(*values: Any) -> str:
    return json.dumps(
        [_normalize_structure(_cache_value(value)) for value in values],
        ensure_ascii=False,
        sort_keys=True,
    )


def _get_cache(cache: Dict[str, Dict[str, Any]], key: str) -> Optional[Dict[str, Any]]:
    cached = cache.get(key)
    return copy.deepcopy(cached) if cached is not None else None


def _put_cache(cache: Dict[str, Dict[str, Any]], key: str, value: Dict[str, Any], max_size: int) -> None:
    if len(cache) >= max_size:
        cache.clear()
    cache[key] = copy.deepcopy(value)


def clear_comparison_caches() -> None:
    _ORIGINAL_RESULT_CACHE.clear()
    _COMPARISON_CACHE.clear()


def _can_cache_comparison(original: Dict[str, Any], mutant: Dict[str, Any]) -> bool:
    return not _needs_isolated_reset(original) and not _needs_isolated_reset(mutant)


def _extract_diff(evaluation_result: Dict[str, Any]) -> Dict[str, Any]:
    diff = evaluation_result.get("diff")
    if not isinstance(diff, dict):
        return {}
    return diff


def _extract_semantic_signal(evaluation_result: Dict[str, Any]) -> Dict[str, Any]:
    signal = evaluation_result.get("semantic_signal")
    if not isinstance(signal, dict):
        return {}
    return signal


def _semantic_kind(signal: Dict[str, Any]) -> str:
    kind = signal.get("kind")
    return kind if isinstance(kind, str) else ""


def _string_value(payload: Dict[str, Any], key: str) -> str:
    value = payload.get(key)
    return value.strip() if isinstance(value, str) and value.strip() else ""


def _payload_string_value(payload: Dict[str, Any], key: str = "payload") -> str:
    value = payload.get(key)
    return value if isinstance(value, str) and value.strip() else ""


def _payload_mode(payload: Dict[str, Any]) -> str:
    for key in ("payload_mode", "query_mode", "input_mode"):
        value = _string_value(payload, key).lower()
        if value:
            return value
    return ""


def _is_full_query_mode(payload: Dict[str, Any]) -> bool:
    return _payload_mode(payload) in {"full", "full-query", "full_query", "query"}


def _render_template(template: str, payload_sql: str) -> str:
    decoded_payload_sql = decode_payload_for_query(payload_sql)
    if "{payload}" in template:
        return template.replace("{payload}", decoded_payload_sql)
    if "{{payload}}" in template:
        return template.replace("{{payload}}", decoded_payload_sql)
    return ""


def _replace_fragment(source_sql: str, original_fragment: str, mutated_fragment: str) -> str:
    if source_sql and original_fragment and mutated_fragment and original_fragment in source_sql:
        return source_sql.replace(original_fragment, decode_payload_for_query(mutated_fragment), 1)
    return ""


def _extract_probe_sql(payload: Dict[str, Any], probe_name: str) -> str:
    probes = payload.get("boolean_probes")
    if isinstance(probes, dict):
        probe_sql = probes.get(probe_name)
        if isinstance(probe_sql, str) and probe_sql.strip():
            return probe_sql

    for suffix in ("example_query", "query", "payload"):
        value = payload.get(f"{probe_name}_{suffix}")
        if isinstance(value, str) and value.strip():
            return value

    return ""


def _set_probe_sql(payload: Dict[str, Any], probe_name: str, probe_sql: str) -> None:
    payload[f"{probe_name}_example_query"] = probe_sql


def _build_mutant_boolean_probes(original: Dict[str, Any], mutant_payload: Dict[str, Any]) -> bool:
    if _extract_probe_sql(mutant_payload, "true") and _extract_probe_sql(mutant_payload, "false"):
        return True

    original_payload_sql = _payload_string_value(original, "payload")
    mutated_payload_sql = _payload_string_value(mutant_payload, "payload")
    if not mutated_payload_sql:
        return False

    built_probes: Dict[str, str] = {}
    for probe_name in ("true", "false"):
        original_probe_sql = _extract_probe_sql(original, probe_name)
        if not original_probe_sql:
            continue

        rendered = _render_template(original_probe_sql, mutated_payload_sql)
        replaced = _replace_fragment(original_probe_sql, original_payload_sql, mutated_payload_sql)
        probe_sql = rendered or replaced
        if probe_sql:
            built_probes[probe_name] = probe_sql

    if "true" not in built_probes or "false" not in built_probes:
        return False

    for probe_name, probe_sql in built_probes.items():
        _set_probe_sql(mutant_payload, probe_name, probe_sql)
    return True


def _can_compare_by_semantics(
    original_result: Dict[str, Any],
    mutated_result: Dict[str, Any],
    signal_original: Dict[str, Any],
    signal_mutant: Dict[str, Any],
) -> bool:
    original_kind = _semantic_kind(signal_original)
    mutant_kind = _semantic_kind(signal_mutant)

    if original_kind == "error-based":
        return (
            bool(signal_original.get("error"))
            and mutant_kind == "error-based"
            and bool(signal_mutant.get("error"))
        )

    if bool(original_result.get("success")) and bool(mutated_result.get("success")):
        return True

    return False


def _needs_isolated_reset(payload: Dict[str, Any]) -> bool:
    return detect_semantic_kind(payload) == "state-diff"


def _build_mutant_execution_payload(original: Dict[str, Any], mutated: Dict[str, Any]) -> Dict[str, Any]:
    mutant_payload = dict(mutated)
    for inherited_key in ("type", "payload_mode", "query_mode", "input_mode"):
        if inherited_key not in mutant_payload and inherited_key in original:
            mutant_payload[inherited_key] = original[inherited_key]

    if _is_full_query_mode(mutant_payload):
        payload_sql = _payload_string_value(mutant_payload, "payload")
        if payload_sql and not _string_value(mutant_payload, "example_query"):
            mutant_payload["example_query"] = payload_sql
        return mutant_payload

    example_query = mutant_payload.get("example_query")
    if isinstance(example_query, str) and example_query.strip():
        return mutant_payload

    if _build_mutant_boolean_probes(original, mutant_payload):
        return mutant_payload

    mutated_payload_sql = mutant_payload.get("payload")
    query_template = original.get("query_template")
    query_template = query_template if isinstance(query_template, str) and query_template.strip() else ""
    if isinstance(mutated_payload_sql, str) and mutated_payload_sql:
        rendered_query = _render_template(query_template, mutated_payload_sql)
        if rendered_query:
            mutant_payload["example_query"] = rendered_query
            return mutant_payload

    original_example_query = original.get("example_query")
    original_payload_sql = original.get("payload")

    if not isinstance(original_example_query, str) or not original_example_query.strip():
        return mutant_payload

    if (
        isinstance(original_payload_sql, str)
        and isinstance(mutated_payload_sql, str)
    ):
        replaced_query = _replace_fragment(
            original_example_query,
            original_payload_sql,
            mutated_payload_sql,
        )
        if replaced_query:
            mutant_payload["example_query"] = replaced_query
            return mutant_payload

    if isinstance(original_example_query, str) and isinstance(mutated_payload_sql, str):
        rendered_query = _render_template(original_example_query, mutated_payload_sql)
        if rendered_query:
            mutant_payload["example_query"] = rendered_query
            return mutant_payload

    if (
        isinstance(original_payload_sql, str)
        and isinstance(mutated_payload_sql, str)
        and original_payload_sql
        and mutated_payload_sql
        and original_payload_sql in original_example_query
    ):
        mutant_payload["example_query"] = original_example_query.replace(
            original_payload_sql,
            mutated_payload_sql,
            1,
        )
        return mutant_payload

    mutant_payload["example_query"] = original_example_query
    return mutant_payload


def compare_payloads(original: Dict, mutated: Dict, original_result: Optional[Dict[str, Any]] = None) -> Dict:
    original_id = original.get("id") if isinstance(original, dict) else None
    mutant_id = mutated.get("id") if isinstance(mutated, dict) else None

    mutant_execution_payload = _build_mutant_execution_payload(original, mutated)
    original_needs_reset = _needs_isolated_reset(original)
    mutant_needs_reset = _needs_isolated_reset(mutant_execution_payload)
    comparison_cache_key = _cache_key(original, mutant_execution_payload)

    if _can_cache_comparison(original, mutant_execution_payload):
        cached_comparison = _get_cache(_COMPARISON_CACHE, comparison_cache_key)
        if cached_comparison is not None:
            return cached_comparison

    if original_result is None:
        original_cache_key = _cache_key(original, original_needs_reset)
        original_result = _get_cache(_ORIGINAL_RESULT_CACHE, original_cache_key)
        if original_result is None:
            original_result = evaluate_payload(
                original,
                reset_database=original_needs_reset,
                restore_database=original_needs_reset,
            )
            _put_cache(
                _ORIGINAL_RESULT_CACHE,
                original_cache_key,
                original_result,
                _MAX_ORIGINAL_RESULT_CACHE_SIZE,
            )
    if original_needs_reset and not mutant_needs_reset:
        reset_db("mysql")
    mutated_result = evaluate_payload(
        mutant_execution_payload,
        reset_database=mutant_needs_reset,
        restore_database=mutant_needs_reset,
    )

    diff_original = _extract_diff(original_result)
    diff_mutant = _extract_diff(mutated_result)
    signal_original = _extract_semantic_signal(original_result)
    signal_mutant = _extract_semantic_signal(mutated_result)

    if signal_original or signal_mutant:
        original_semantics = normalize_semantic_signal(signal_original)
        mutant_semantics = normalize_semantic_signal(signal_mutant)
    else:
        original_semantics = _normalize_structure(diff_original)
        mutant_semantics = _normalize_structure(diff_mutant)

    semantic_equivalent = _can_compare_by_semantics(
        original_result,
        mutated_result,
        signal_original,
        signal_mutant,
    ) and original_semantics == mutant_semantics

    result = {
        "original_id": original_id,
        "mutant_id": mutant_id,
        "semantic_equivalent": semantic_equivalent,
        "semantic_kind_original": original_result.get("semantic_kind"),
        "semantic_kind_mutant": mutated_result.get("semantic_kind"),
        "semantic_signal_original": signal_original,
        "semantic_signal_mutant": signal_mutant,
        "diff_original": diff_original,
        "diff_mutant": diff_mutant,
    }

    if _can_cache_comparison(original, mutant_execution_payload):
        _put_cache(_COMPARISON_CACHE, comparison_cache_key, result, _MAX_COMPARISON_CACHE_SIZE)
    return result
