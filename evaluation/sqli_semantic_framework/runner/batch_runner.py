import json
import os
import sys
from typing import Any, Dict, List

try:
    from db.db_utils import reset_db
    from loader.payload_loader import group_mutants_by_original, load_mutated_payloads, load_payload_batch
    from verifier.semantic_comparator import compare_payloads
    from verifier.semantic_signal import detect_semantic_kind
    from verifier.verifier import evaluate_payload
except ModuleNotFoundError:
    sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
    from db.db_utils import reset_db
    from loader.payload_loader import group_mutants_by_original, load_mutated_payloads, load_payload_batch
    from verifier.semantic_comparator import compare_payloads
    from verifier.semantic_signal import detect_semantic_kind
    from verifier.verifier import evaluate_payload


_BASE_DIR = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
_RESULTS_DIR = os.path.join(_BASE_DIR, "results")
_RESULTS_FILE = os.path.join(_RESULTS_DIR, "mutation_results.json")


def _ensure_results_dir() -> None:
    os.makedirs(_RESULTS_DIR, exist_ok=True)


def _write_results(result: Dict[str, Any]) -> str:
    _ensure_results_dir()
    with open(_RESULTS_FILE, "w", encoding="utf-8") as file:
        json.dump(result, file, indent=2, ensure_ascii=False, default=str)
    return _RESULTS_FILE


def run_mutation_batch(original_file: str, mutant_file: str, start: int, batch_size: int) -> Dict:
    if not isinstance(start, int):
        raise TypeError("start must be an integer")
    if not isinstance(batch_size, int):
        raise TypeError("batch_size must be an integer")
    if start < 0:
        raise ValueError("start must be greater than or equal to 0")
    if batch_size < 0:
        raise ValueError("batch_size must be greater than or equal to 0")

    originals = load_payload_batch(original_file, start, batch_size)
    mutants = load_mutated_payloads(mutant_file)
    mutants_by_original = group_mutants_by_original(mutants)
    reset_db("mysql")

    comparisons: List[Dict[str, Any]] = []
    unmatched_originals: List[str] = []
    matched_mutants = 0

    for original in originals:
        original_id = original.get("id")
        if not isinstance(original_id, str) or not original_id.strip():
            continue

        original_mutants = mutants_by_original.get(original_id, [])
        if not original_mutants:
            unmatched_originals.append(original_id)
            continue

        original_result = evaluate_payload(
            original,
            reset_database=detect_semantic_kind(original) == "state-diff",
        )
        for mutant in original_mutants:
            comparisons.append(compare_payloads(original, mutant, original_result=original_result))
            matched_mutants += 1

    result = {
        "original_file": original_file,
        "mutant_file": mutant_file,
        "start": start,
        "batch_size": batch_size,
        "processed_originals": len(originals),
        "matched_mutants": matched_mutants,
        "unmatched_originals": unmatched_originals,
        "results": comparisons,
    }
    output_path = _write_results(result)
    result["output_file"] = output_path
    return result
