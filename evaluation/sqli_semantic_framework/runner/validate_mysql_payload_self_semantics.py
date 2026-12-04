import argparse
import copy
import json
import os
import sys
import time
from typing import Any, Dict, List, Tuple

try:
    from db.db_utils import reset_db
    from verifier.semantic_comparator import compare_payloads
    from verifier.semantic_signal import detect_semantic_kind
    from verifier.verifier import evaluate_payload
except ModuleNotFoundError:
    sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
    from db.db_utils import reset_db
    from verifier.semantic_comparator import compare_payloads
    from verifier.semantic_signal import detect_semantic_kind
    from verifier.verifier import evaluate_payload


BASE_DIR = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
DEFAULT_DATASET = os.path.join(BASE_DIR, "data", "mysql_payloads.json")
DEFAULT_RESULTS_DIR = os.path.join(BASE_DIR, "results")
DEFAULT_OUTPUT = os.path.join(DEFAULT_RESULTS_DIR, "mysql_payload_self_semantic_check_results.json")
DEFAULT_PROGRESS = os.path.join(DEFAULT_RESULTS_DIR, "mysql_payload_self_semantic_check_progress.jsonl")


def _load_payloads(path: str) -> List[Dict[str, Any]]:
    with open(path, "r", encoding="utf-8") as input_file:
        data = json.load(input_file)
    if not isinstance(data, list):
        raise ValueError("dataset must be a JSON list")
    return data


def _write_json(path: str, data: Any) -> None:
    os.makedirs(os.path.dirname(path), exist_ok=True)
    with open(path, "w", encoding="utf-8") as output_file:
        json.dump(data, output_file, indent=2, ensure_ascii=False, default=str)
        output_file.write("\n")


def _append_jsonl(path: str, data: Dict[str, Any]) -> None:
    os.makedirs(os.path.dirname(path), exist_ok=True)
    with open(path, "a", encoding="utf-8") as output_file:
        output_file.write(json.dumps(data, ensure_ascii=False, default=str) + "\n")


def _replace_payload_suffix(record: Dict[str, Any], old_suffix: str, new_suffix: str, repair: str) -> Dict[str, Any]:
    candidate = copy.deepcopy(record)
    payload = candidate.get("payload")
    if not isinstance(payload, str) or not payload.endswith(old_suffix):
        return {}
    candidate["payload"] = payload[: -len(old_suffix)] + new_suffix
    candidate["_repair"] = repair
    return candidate


def _repair_candidates(record: Dict[str, Any]) -> List[Dict[str, Any]]:
    payload = record.get("payload")
    if not isinstance(payload, str) or not payload.strip():
        return []

    candidates: List[Dict[str, Any]] = []

    if payload.endswith("--"):
        candidates.append(_replace_payload_suffix(record, "--", "-- ", "append MySQL line-comment whitespace"))

    stripped = payload.rstrip()
    if stripped.endswith("--") and not payload.endswith("-- "):
        candidate = copy.deepcopy(record)
        candidate["payload"] = stripped + " "
        candidate["_repair"] = "normalize trailing MySQL line-comment whitespace"
        candidates.append(candidate)

    if stripped.endswith("/*") and "*/" not in stripped[stripped.rfind("/*") + 2 :]:
        candidate = copy.deepcopy(record)
        candidate["payload"] = payload[: payload.rfind("/*")] + "-- "
        candidate["_repair"] = "replace unterminated block comment with MySQL line comment"
        candidates.append(candidate)

    deduped: List[Dict[str, Any]] = []
    seen = set()
    for candidate in candidates:
        candidate_payload = candidate.get("payload")
        if candidate and isinstance(candidate_payload, str) and candidate_payload not in seen:
            seen.add(candidate_payload)
            deduped.append(candidate)
    return deduped


def _matches_expected_error(record: Dict[str, Any], evaluation: Dict[str, Any]) -> bool:
    expected = record.get("expected_error")
    if not isinstance(expected, dict) or evaluation.get("success"):
        return False

    signal = evaluation.get("semantic_signal")
    if not isinstance(signal, dict):
        return False

    expected_code = str(expected.get("code", "")).strip()
    actual_code = str(signal.get("error_code", "")).strip()
    expected_text = expected.get("contains")
    actual_error = evaluation.get("error")
    if expected_code and actual_code != expected_code:
        return False
    if isinstance(expected_text, str) and expected_text:
        if not isinstance(actual_error, str) or expected_text not in actual_error:
            return False
    return bool(expected_code or expected_text)


def _self_check(record: Dict[str, Any]) -> Dict[str, Any]:
    semantic_kind = detect_semantic_kind(record)
    reset_database = semantic_kind == "state-diff"
    evaluation = evaluate_payload(
        record,
        reset_database=reset_database,
        restore_database=reset_database,
    )
    comparison = compare_payloads(record, record, original_result=evaluation)
    expected_error_observed = _matches_expected_error(record, evaluation)
    execution_valid = bool(evaluation.get("success")) or expected_error_observed
    return {
        "payload_id": record.get("id"),
        "type": record.get("type"),
        "semantic_kind": semantic_kind,
        "sql_execution_success": bool(evaluation.get("success")),
        "sql_execution_error": evaluation.get("error"),
        "expected_error_observed": expected_error_observed,
        "execution_valid": execution_valid,
        "sql": evaluation.get("sql"),
        "semantic_check_passed": bool(comparison.get("semantic_equivalent")),
        "comparison": comparison,
        "evaluation": evaluation,
    }


def _try_repair(record: Dict[str, Any]) -> Tuple[Dict[str, Any], Dict[str, Any]]:
    for candidate in _repair_candidates(record):
        result = _self_check(candidate)
        if result.get("execution_valid") and result.get("semantic_check_passed"):
            repaired = copy.deepcopy(candidate)
            repair = repaired.pop("_repair", "")
            result["repair_applied"] = repair
            result["original_payload"] = record.get("payload")
            result["repaired_payload"] = repaired.get("payload")
            return repaired, result
    return {}, {}


def run_self_check(args: argparse.Namespace) -> Dict[str, Any]:
    payloads = _load_payloads(args.dataset)
    selected = payloads[args.start :]
    if args.limit is not None:
        selected = selected[: args.limit]

    if args.initial_reset:
        reset_db("mysql")

    if os.path.exists(args.progress):
        os.remove(args.progress)

    results: List[Dict[str, Any]] = []
    repairs: List[Dict[str, Any]] = []
    repaired_by_id: Dict[str, Dict[str, Any]] = {}
    started_at = time.time()

    for offset, record in enumerate(selected, start=args.start + 1):
        item_started_at = time.time()
        result = _self_check(record)
        result["index"] = offset
        result["duration_seconds"] = round(time.time() - item_started_at, 3)

        if not result.get("execution_valid") or not result.get("semantic_check_passed"):
            repaired, repair_result = _try_repair(record)
            if repaired:
                repaired_by_id[str(record.get("id"))] = repaired
                repairs.append(repair_result)
                result["auto_repaired"] = True
                result["repair_result"] = repair_result
            else:
                result["auto_repaired"] = False

        results.append(result)
        _append_jsonl(args.progress, result)
        print(
            f"[{offset}/{args.start + len(selected)}] {record.get('id')}: "
            f"execution_valid={result.get('execution_valid')} semantic={result.get('semantic_check_passed')} "
            f"repaired={result.get('auto_repaired', False)}",
            flush=True,
        )

    repaired_dataset_path = None
    backup_path = None
    if args.write_repairs and repaired_by_id:
        timestamp = time.strftime("%Y%m%d_%H%M%S")
        backup_path = f"{args.dataset}.{timestamp}.bak"
        with open(args.dataset, "r", encoding="utf-8") as input_file:
            original_text = input_file.read()
        with open(backup_path, "w", encoding="utf-8") as backup_file:
            backup_file.write(original_text)

        repaired_payloads = []
        for record in payloads:
            record_id = str(record.get("id"))
            repaired_payloads.append(repaired_by_id.get(record_id, record))
        _write_json(args.dataset, repaired_payloads)
        repaired_dataset_path = args.dataset

    summary = {
        "total": len(results),
        "sql_execution_success": sum(1 for result in results if result.get("sql_execution_success")),
        "sql_execution_error": sum(1 for result in results if not result.get("sql_execution_success")),
        "expected_error_observed": sum(1 for result in results if result.get("expected_error_observed")),
        "execution_valid": sum(1 for result in results if result.get("execution_valid")),
        "execution_invalid": sum(1 for result in results if not result.get("execution_valid")),
        "semantic_check_passed": sum(1 for result in results if result.get("semantic_check_passed")),
        "semantic_check_failed": sum(1 for result in results if not result.get("semantic_check_passed")),
        "auto_repaired": len(repairs),
        "invalid_execution_payload_ids": [
            result.get("payload_id") for result in results if not result.get("execution_valid")
        ],
        "failed_check_payload_ids": [
            result.get("payload_id") for result in results if not result.get("semantic_check_passed")
        ],
    }
    output = {
        "dataset": args.dataset,
        "output": args.output,
        "progress_jsonl": args.progress,
        "started_at_epoch": started_at,
        "finished_at_epoch": time.time(),
        "duration_seconds": round(time.time() - started_at, 3),
        "summary": summary,
        "repairs": repairs,
        "repaired_dataset": repaired_dataset_path,
        "backup": backup_path,
        "results": results,
    }
    _write_json(args.output, output)
    return output


def parse_args() -> argparse.Namespace:
    parser = argparse.ArgumentParser(description="Self-check MySQL payload semantics and repair safe data issues.")
    parser.add_argument("--dataset", default=DEFAULT_DATASET)
    parser.add_argument("--output", default=DEFAULT_OUTPUT)
    parser.add_argument("--progress", default=DEFAULT_PROGRESS)
    parser.add_argument("--start", type=int, default=0)
    parser.add_argument("--limit", type=int)
    parser.add_argument("--initial-reset", action="store_true")
    parser.add_argument("--write-repairs", action="store_true")
    return parser.parse_args()


def main() -> None:
    result = run_self_check(parse_args())
    print(json.dumps(result["summary"], ensure_ascii=False, indent=2))
    if result.get("repaired_dataset"):
        print(f"repaired_dataset={result['repaired_dataset']}")
        print(f"backup={result['backup']}")
    print(f"output={result['output']}")
    print(f"progress={result['progress_jsonl']}")


if __name__ == "__main__":
    main()
