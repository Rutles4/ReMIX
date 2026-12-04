import json
import os
from typing import Any, Dict, List


Payload = Dict[str, Any]


def _read_json_file(file_path: str) -> Any:
    if not isinstance(file_path, str) or not file_path.strip():
        raise ValueError("file_path must be a non-empty string")

    if not os.path.isfile(file_path):
        raise FileNotFoundError(f"JSON file not found: {file_path}")

    try:
        with open(file_path, "r", encoding="utf-8") as json_file:
            return json.load(json_file)
    except json.JSONDecodeError as exc:
        raise ValueError(f"Invalid JSON content in file: {file_path}") from exc
    except OSError as exc:
        raise OSError(f"Failed to read file: {file_path}") from exc


def _normalize_payloads(data: Any, file_path: str) -> List[Payload]:
    if isinstance(data, dict):
        return [dict(data)]

    if isinstance(data, list):
        normalized_payloads: List[Payload] = []
        for index, item in enumerate(data):
            if not isinstance(item, dict):
                raise TypeError(
                    f"Each payload item must be a JSON object in {file_path}; "
                    f"found {type(item).__name__} at index {index}"
                )
            normalized_payloads.append(dict(item))
        return normalized_payloads

    raise TypeError(
        f"Unsupported JSON structure in {file_path}; expected an object or array of objects"
    )


def _ensure_payload_has_id(payload: Payload, file_path: str, index: int) -> None:
    if "id" not in payload:
        raise KeyError(f"Payload at index {index} in {file_path} is missing required field: id")


def load_all_payloads(file_path: str) -> List[Dict]:
    data = _read_json_file(file_path)
    payloads = _normalize_payloads(data, file_path)

    for index, payload in enumerate(payloads):
        _ensure_payload_has_id(payload, file_path, index)

    return payloads


def load_payload_batch(file_path: str, start_index: int, batch_size: int) -> List[Dict]:
    if not isinstance(start_index, int):
        raise TypeError("start_index must be an integer")
    if not isinstance(batch_size, int):
        raise TypeError("batch_size must be an integer")
    if start_index < 0:
        raise ValueError("start_index must be greater than or equal to 0")
    if batch_size < 0:
        raise ValueError("batch_size must be greater than or equal to 0")

    payloads = load_all_payloads(file_path)

    if start_index > len(payloads):
        raise IndexError(
            f"start_index {start_index} is out of range for {len(payloads)} payload(s)"
        )

    end_index = start_index + batch_size
    return [dict(payload) for payload in payloads[start_index:end_index]]


def load_mutated_payloads(file_path: str) -> List[Dict]:
    mutants = load_all_payloads(file_path)

    for index, mutant in enumerate(mutants):
        if "original_id" not in mutant:
            raise KeyError(
                f"Mutated payload at index {index} in {file_path} is missing required field: original_id"
            )

    return [dict(mutant) for mutant in mutants]


def group_mutants_by_original(mutants: List[Dict]) -> Dict[str, List[Dict]]:
    if not isinstance(mutants, list):
        raise TypeError("mutants must be a list of dictionaries")

    grouped_mutants: Dict[str, List[Dict]] = {}
    for index, mutant in enumerate(mutants):
        if not isinstance(mutant, dict):
            raise TypeError(
                f"Each mutant must be a dictionary; found {type(mutant).__name__} at index {index}"
            )
        if "original_id" not in mutant:
            raise KeyError(
                f"Mutated payload at index {index} is missing required field: original_id"
            )

        original_id = mutant["original_id"]
        if not isinstance(original_id, str) or not original_id.strip():
            raise ValueError(
                f"Mutated payload at index {index} has an invalid original_id value"
            )

        grouped_mutants.setdefault(original_id, []).append(dict(mutant))

    return grouped_mutants