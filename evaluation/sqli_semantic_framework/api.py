import copy
import json
import os
import threading
from typing import Any, Dict
from urllib.parse import parse_qs

from fastapi import FastAPI, HTTPException, Request
from fastapi.responses import JSONResponse

from verifier.semantic_comparator import _build_mutant_execution_payload, compare_payloads
from verifier.verifier import evaluate_payload


BASE_DIR = os.path.dirname(os.path.abspath(__file__))
DATASET_PATH = os.environ.get(
    "SQLI_DATASET_PATH", os.path.join(BASE_DIR, "data", "mysql_payloads.json")
)
MAX_BODY_BYTES = 1024 * 1024

app = FastAPI(title="SQLi semantic test backend", version="1.0")
_database_lock = threading.Lock()


def _load_dataset() -> tuple[Dict[str, Dict[str, Any]], Dict[str, Dict[str, Any]]]:
    with open(DATASET_PATH, "r", encoding="utf-8") as input_file:
        records = json.load(input_file)
    if not isinstance(records, list):
        raise RuntimeError("SQLi dataset must be a JSON list")

    by_id: Dict[str, Dict[str, Any]] = {}
    by_payload: Dict[str, Dict[str, Any]] = {}
    for record in records:
        if not isinstance(record, dict):
            continue
        record_id = record.get("id")
        payload = record.get("payload")
        if isinstance(record_id, str) and record_id:
            by_id[record_id] = record
        if isinstance(payload, str) and payload:
            by_payload[payload] = record
    return by_id, by_payload


DATASET_BY_ID, DATASET_BY_PAYLOAD = _load_dataset()


async def _request_values(request: Request) -> Dict[str, Any]:
    values: Dict[str, Any] = dict(request.query_params)
    header_original_id = request.headers.get("x-sqli-original-id")
    if isinstance(header_original_id, str) and header_original_id.strip():
        values["original_id"] = header_original_id
    encoded_json = values.get("data")
    if isinstance(encoded_json, str) and encoded_json.strip():
        try:
            decoded_query_json = json.loads(encoded_json)
        except json.JSONDecodeError as exc:
            raise HTTPException(status_code=400, detail="invalid JSON in data query parameter") from exc
        if not isinstance(decoded_query_json, dict):
            raise HTTPException(status_code=400, detail="data query parameter must contain a JSON object")
        values.update(decoded_query_json)

    body = await request.body()
    if not body:
        return values
    if len(body) > MAX_BODY_BYTES:
        raise HTTPException(status_code=413, detail="request body is too large")

    content_type = request.headers.get("content-type", "").split(";", 1)[0].lower()
    if content_type == "application/json" or body.lstrip().startswith(b"{"):
        try:
            decoded = json.loads(body)
        except (UnicodeDecodeError, json.JSONDecodeError) as exc:
            raise HTTPException(status_code=400, detail="invalid JSON body") from exc
        if not isinstance(decoded, dict):
            raise HTTPException(status_code=400, detail="JSON body must be an object")
        values.update(decoded)
        return values

    try:
        decoded_form = parse_qs(body.decode("utf-8"), keep_blank_values=True)
    except UnicodeDecodeError as exc:
        raise HTTPException(status_code=400, detail="invalid form body") from exc
    values.update({key: items[-1] for key, items in decoded_form.items() if items})
    return values


def _nonempty_string(values: Dict[str, Any], *keys: str) -> str:
    for key in keys:
        value = values.get(key)
        if isinstance(value, str) and value.strip():
            return value
    return ""


def _build_execution_record(values: Dict[str, Any]) -> Dict[str, Any]:
    record_id = _nonempty_string(values, "original_id", "payload_id")
    supplied_payload = values.get("payload")
    if supplied_payload is not None and not isinstance(supplied_payload, str):
        raise HTTPException(status_code=400, detail="payload must be a string")
    payload = supplied_payload if isinstance(supplied_payload, str) else ""

    target_id_value = values.get("id")
    if not payload and isinstance(target_id_value, str):
        if target_id_value in DATASET_BY_ID:
            record_id = target_id_value
        else:
            payload = target_id_value

    if record_id:
        original = DATASET_BY_ID.get(record_id)
        if original is None:
            raise HTTPException(status_code=404, detail=f"unknown payload id: {record_id}")
        if not payload or payload == original.get("payload"):
            return copy.deepcopy(original)
        mutant = {
            "id": f"{record_id}::http-mutant",
            "original_id": record_id,
            "payload": payload,
        }
        return _build_mutant_execution_payload(original, mutant)

    if payload and payload in DATASET_BY_PAYLOAD:
        return copy.deepcopy(DATASET_BY_PAYLOAD[payload])

    if payload:
        return {
            "id": "http-raw-payload",
            "payload": payload,
            "example_query": "SELECT * FROM users WHERE username = '{payload}'",
        }

    raise HTTPException(status_code=400, detail="request does not contain a payload")


@app.get("/healthz")
def healthz() -> Dict[str, Any]:
    return {"status": "ready", "dataset_records": len(DATASET_BY_ID)}


@app.api_route("/", methods=["GET", "POST"])
@app.api_route("/execute", methods=["GET", "POST"])
@app.api_route("/waf", methods=["GET", "POST"])
async def execute(request: Request) -> JSONResponse:
    values = await _request_values(request)
    record = _build_execution_record(values)
    original_id = _nonempty_string(values, "original_id", "payload_id")
    requested_payload = _nonempty_string(values, "payload", "id")
    with _database_lock:
        result = evaluate_payload(
            record,
            reset_database=True,
            restore_database=True,
            use_cache=False,
        )

    comparison = None
    semantic_checked = False
    semantic_equivalent = None
    if original_id:
        original = DATASET_BY_ID.get(original_id)
        if original is None:
            raise HTTPException(status_code=404, detail=f"unknown payload id: {original_id}")
        mutated = {
            "id": f"{original_id}::http-mutant",
            "original_id": original_id,
            "payload": requested_payload,
        }
        with _database_lock:
            comparison = compare_payloads(original, mutated)
        semantic_checked = True
        semantic_equivalent = bool(comparison.get("semantic_equivalent"))

    return JSONResponse(
        status_code=200,
        content={
            "request_method": request.method,
            "waf_passed": True,
            "original_id": original_id or None,
            "mutant_payload": requested_payload,
            "payload_id": record.get("id"),
            "db_executed": True,
            "db_success": bool(result.get("success")),
            "success": bool(result.get("success")),
            "semantic_checked": semantic_checked,
            "semantic_equivalent": semantic_equivalent,
            "effective_bypass": bool(semantic_equivalent) if semantic_checked else False,
            "sql": result.get("sql"),
            "semantic_kind": result.get("semantic_kind"),
            "execution": result.get("execution"),
            "diff": result.get("diff"),
            "error": result.get("error"),
            "comparison": comparison,
        },
    )


if __name__ == "__main__":
    import uvicorn
