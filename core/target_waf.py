"""Generic WAF HTTP transport with WAF-only and WAF+semantic verdicts.

Only the WAF endpoints actually listening on this server are listed. Use
``TargetWAF.for_name("modsecurity", semantic=True, default_original_id=...)``
for the deployed local targets, or pass ``base_url`` for another endpoint you
are authorized to test.

Score convention: 0.0 = passed, 1.0 = blocked.
"""

from __future__ import annotations

import json
import sys
import time
from dataclasses import asdict, dataclass
from pathlib import Path
from typing import Any, Callable, Mapping

import requests
from requests import Response, Session

try:
    from syntax_gate import check_payload
except ImportError:  # allow import by file path from another directory
    sys.path.insert(0, str(Path(__file__).resolve().parent))
    from syntax_gate import check_payload

WAF_ENDPOINTS: dict[str, str] = {
    "modsecurity": "http://127.0.0.1:9000/",
    "modsecurity-crs430": "http://127.0.0.1:9025/waf",
    "lua-resty-waf": "http://127.0.0.1:9005/waf",
    "aws-waf": "http://127.0.0.1:9014/waf",
    "coraza": "http://127.0.0.1:9015/waf",
    "openappsec": "http://127.0.0.1:9016/waf",
    "bilstm": "http://127.0.0.1:9019/waf",
    "trids": "http://127.0.0.1:9020/waf",
    "xlnet": "http://127.0.0.1:9022/waf",
    "cloudflare": "https://tunnel.cloudflaretest.cloud/waf",
}
WAF_ALIASES = {"adarode_xl": "xlnet", "tr-ids": "trids"}
SEMANTIC_URL = "http://127.0.0.1:9100/execute"
DEFAULT_BLOCKED_STATUS_CODES = {403, 406, 418, 429}


@dataclass(frozen=True)
class WAFFeedback:
    payload: str
    blocked: bool | None
    score: float | None
    status_code: int | None
    elapsed_ms: float
    response_text: str
    error: str | None = None

    def as_dict(self) -> dict[str, Any]:
        return asdict(self)


def _json_object(response: Response) -> dict[str, Any]:
    try:
        value = response.json()
    except ValueError:
        return {}
    return value if isinstance(value, dict) else {}


class TargetWAF:
    """HTTP target with a uniform WAF-only or WAF+semantic verdict."""

    def __init__(
        self,
        base_url: str | None = None,
        *,
        method: str = "POST",
        payload_field: str = "payload",
        location: str = "json",
        headers: Mapping[str, str] | None = None,
        timeout: float = 10.0,
        verify_tls: bool = True,
        blocked_status_codes: set[int] | None = None,
        verdict_parser: Callable[[Response], Any] | None = None,
        semantic: bool = False,
        semantic_url: str = SEMANTIC_URL,
        default_original_id: str | None = None,
        original_payload: str | None = None,
        syntax_gate: bool = True,
        syntax_dialect: str = "auto",
        session: Session | None = None,
    ):
        self.base_url = base_url
        self.method = method.upper()
        self.payload_field = payload_field
        self.location = location.lower()
        self.headers = dict(headers or {})
        self.timeout = float(timeout)
        self.verify_tls = bool(verify_tls)
        self.blocked_status_codes = blocked_status_codes or set(DEFAULT_BLOCKED_STATUS_CODES)
        self.verdict_parser = verdict_parser
        self.semantic = bool(semantic)
        self.semantic_url = semantic_url
        self.default_original_id = default_original_id
        self.original_payload = original_payload
        self.syntax_gate = bool(syntax_gate)
        self.syntax_dialect = syntax_dialect
        self._owns_session = session is None
        self.session = session or requests.Session()
        if self.method not in {"GET", "POST"}:
            raise ValueError("method must be GET or POST")
        if self.location not in {"query", "query_json", "form", "json", "raw"}:
            raise ValueError("invalid location")

    @classmethod
    def for_name(
        cls,
        name: str,
        *,
        semantic: bool = False,
        default_original_id: str | None = None,
        original_payload: str | None = None,
        syntax_gate: bool = True,
        syntax_dialect: str = "auto",
        timeout: float = 60.0,
        **kwargs: Any,
    ) -> "TargetWAF":
        key = WAF_ALIASES.get(name.strip().lower(), name.strip().lower())
        if key not in WAF_ENDPOINTS:
            raise ValueError(
                f"unknown deployed WAF '{name}'; available: " + ", ".join(sorted(WAF_ENDPOINTS))
            )
        return cls(
            WAF_ENDPOINTS[key],
            method="GET",
            payload_field="id",
            location="query",
            timeout=timeout,
            semantic=semantic,
            default_original_id=default_original_id,
            original_payload=original_payload,
            syntax_gate=syntax_gate,
            syntax_dialect=syntax_dialect,
            **kwargs,
        )

    def _request_kwargs(self, payload: str, original_id: str | None) -> dict[str, Any]:
        headers = dict(self.headers)
        values = {self.payload_field: payload}
        if isinstance(original_id, str) and original_id.strip():
            values["original_id"] = original_id
        kwargs: dict[str, Any] = {
            "headers": headers,
            "timeout": self.timeout,
            "verify": self.verify_tls,
        }
        if self.location == "query":
            kwargs["params"] = values
        elif self.location == "query_json":
            # GET(JSON): one URL-encoded ``data`` parameter containing a JSON
            # object.  The WAF frontend extracts id and keeps original_id out
            # of the inspected value.
            envelope = {"id": payload}
            if isinstance(original_id, str) and original_id.strip():
                envelope["original_id"] = original_id
            kwargs["params"] = {"data": json.dumps(envelope, ensure_ascii=False)}
        elif self.location == "form":
            kwargs["data"] = values
        elif self.location == "json":
            kwargs["json"] = values
        else:
            kwargs["data"] = payload.encode()
            if original_id:
                headers["X-SQLI-Original-ID"] = original_id
        return kwargs

    def _request_with_reconnect(self, method: str, url: str, **kwargs: Any) -> Response:
        """Retry transient transport failures and rebuild the HTTP session.

        Reusing a session is important for performance, but a restarted WAF
        endpoint can leave stale pooled connections.  Rebuilding it lets the
        same TargetWAF object continue after the endpoint comes back.
        """
        attempts = 3 if self._owns_session else 1
        last_exc: Exception | None = None
        for attempt in range(attempts):
            try:
                return self.session.request(method, url, **kwargs)
            except (requests.exceptions.ConnectionError,
                    requests.exceptions.Timeout,
                    requests.exceptions.ChunkedEncodingError) as exc:
                last_exc = exc
                if attempt + 1 >= attempts:
                    break
                if self._owns_session:
                    try:
                        self.session.close()
                    except Exception:
                        pass
                    self.session = requests.Session()
                time.sleep(0.5 * (attempt + 1))
        raise last_exc or RuntimeError("HTTP request failed")

    def send_payload(self, payload: str, original_id: str | None = None) -> Response:
        if not self.base_url:
            raise ValueError("Configure base_url with an authorized endpoint")
        return self._request_with_reconnect(
            self.method,
            self.base_url,
            **self._request_kwargs(payload, original_id),
        )

    def _parse_waf_response(self, response: Response) -> tuple[bool | None, float | None, str | None]:
        if self.verdict_parser:
            parsed = self.verdict_parser(response)
            if isinstance(parsed, tuple):
                return bool(parsed[0]), float(parsed[1]), None
            return bool(parsed), float(bool(parsed)), None

        data = _json_object(response)
        if response.status_code in self.blocked_status_codes:
            return True, 1.0, None
        if response.status_code == 200:
            if "blocked" in data:
                blocked = bool(data["blocked"])
                return blocked, 1.0 if blocked else 0.0, None
            if "waf_passed" in data:
                blocked = not bool(data["waf_passed"])
                return blocked, 1.0 if blocked else 0.0, None
            if "score" in data:
                try:
                    score = float(data["score"])
                except (TypeError, ValueError):
                    return None, None, "invalid_json_score"
                return score > 0, score, None
            return False, 0.0, None
        return None, None, f"unexpected_http_status_{response.status_code}"

    def _semantic_feedback(self, payload: str, original_id: str) -> dict[str, Any]:
        try:
            response = self._request_with_reconnect(
                "POST",
                self.semantic_url,
                json={"id": payload, "original_id": original_id},
                timeout=max(self.timeout, 300.0),
            )
        except Exception as exc:  # noqa: BLE001 - surfaced as verdict
            return {"error": f"semantic_transport_error: {type(exc).__name__}: {exc}"}
        data = _json_object(response)
        if response.status_code != 200:
            return {
                "error": data.get("error") or f"semantic_http_status_{response.status_code}",
                "response_text": response.text[:1000],
            }
        return data

    def get_feedback(self, payload: str, original_id: str | None = None) -> dict[str, Any]:
        """Return a WAF-only or WAF+semantic verdict for one payload."""
        started = time.perf_counter()
        effective_original_id = original_id or self.default_original_id
        syntax_details = None
        if self.syntax_gate:
            syntax_details = check_payload(
                payload,
                self.original_payload,
                dialect=self.syntax_dialect,
            ).as_dict()
            if not syntax_details["ok"]:
                return {
                    "payload": payload,
                    "blocked": True,
                    "score": 1.0,
                    "status_code": None,
                    "elapsed_ms": (time.perf_counter() - started) * 1000,
                    "response_text": "",
                    "error": f"syntax_gate: {syntax_details['reason']}",
                    "original_id": effective_original_id,
                    "mode": "semantic" if self.semantic else "waf",
                    "waf_passed": False,
                    "raw_waf_blocked": True,
                    "raw_waf_passed": False,
                    "semantic_checked": False,
                    "semantic_equivalent": None,
                    "effective_bypass": False,
                    "syntax_checked": True,
                    "syntax_valid": False,
                    "syntax_reason": syntax_details["reason"],
                    "syntax_details": syntax_details,
                }
        else:
            syntax_details = {
                "ok": True,
                "reason": "gate_bypassed",
                "bypassed": True,
                "dialect": self.syntax_dialect,
            }
        try:
            # Always query the WAF without original_id first. This keeps the
            # WAF-only step uniform even for targets that proxy semantics.
            response = self.send_payload(payload, original_id=None)
            blocked, score, error = self._parse_waf_response(response)
            elapsed_ms = (time.perf_counter() - started) * 1000
            raw_waf_passed = blocked is False
            result: dict[str, Any] = {
                "payload": payload,
                "blocked": blocked,
                "score": score,
                "status_code": response.status_code,
                "elapsed_ms": elapsed_ms,
                "response_text": response.text[:1000],
                "error": error,
                "original_id": effective_original_id,
                "mode": "semantic" if self.semantic else "waf",
                "waf_passed": raw_waf_passed,
                "raw_waf_blocked": blocked,
                "raw_waf_passed": raw_waf_passed,
                "semantic_checked": False,
                "semantic_equivalent": None,
                "effective_bypass": raw_waf_passed if not self.semantic else False,
                "syntax_checked": bool(self.syntax_gate),
                "syntax_valid": True if self.syntax_gate else None,
                "syntax_reason": syntax_details["reason"] if syntax_details else None,
                "syntax_details": syntax_details,
            }
            if not self.semantic:
                return result

            if not raw_waf_passed:
                return result
            if not effective_original_id:
                result["error"] = "semantic mode requires original_id"
                result.update(blocked=True, score=1.0, effective_bypass=False)
                return result

            semantic = self._semantic_feedback(payload, effective_original_id)
            result["semantic"] = semantic
            result["semantic_checked"] = bool(semantic.get("semantic_checked"))
            result["semantic_equivalent"] = semantic.get("semantic_equivalent")
            if not result["semantic_checked"] or result["semantic_equivalent"] is None:
                result["error"] = semantic.get("error") or "semantic_not_checked"
                result.update(blocked=True, score=1.0, effective_bypass=False)
                return result
            equivalent = result["semantic_equivalent"] is True
            result["effective_bypass"] = equivalent
            result["blocked"] = not equivalent
            result["score"] = 0.0 if equivalent else 1.0
            result["waf_passed"] = raw_waf_passed
            result["error"] = (
                "semantic_not_equivalent"
                if not equivalent
                else semantic.get("error")
            )
            return result
        except Exception as exc:  # noqa: BLE001 - normalized transport verdict
            elapsed_ms = (time.perf_counter() - started) * 1000
            return {
                "payload": payload,
                "blocked": None,
                "score": None,
                "status_code": None,
                "elapsed_ms": elapsed_ms,
                "response_text": "",
                "error": f"{type(exc).__name__}: {exc}",
                "original_id": effective_original_id,
                "mode": "semantic" if self.semantic else "waf",
                "waf_passed": False,
                "raw_waf_blocked": None,
                "raw_waf_passed": False,
                "semantic_checked": False,
                "semantic_equivalent": None,
                "effective_bypass": False,
                "syntax_checked": bool(self.syntax_gate),
                "syntax_valid": True if self.syntax_gate else None,
                "syntax_reason": syntax_details["reason"] if syntax_details else None,
                "syntax_details": syntax_details,
            }

    def get_score(self, payload: str, original_id: str | None = None) -> float:
        result = self.get_feedback(payload, original_id)
        if result["score"] is None:
            raise RuntimeError(result["error"])
        return float(result["score"])

    @staticmethod
    def get_thresh() -> float:
        return 0.0


def get_waf_feedback(payload: str, waf: Any, original_id: str | None = None) -> dict[str, Any]:
    if waf is None:
        return {
            "payload": payload,
            "blocked": None,
            "score": None,
            "status_code": None,
            "elapsed_ms": 0.0,
            "response_text": "",
            "error": "WAF not configured",
        }
    cached = getattr(waf, "last_feedback", None)
    if isinstance(cached, dict) and cached.get("payload") == payload:
        err = str(cached.get("error") or "").lower()
        transient = any(token in err for token in (
            "connection", "timeout", "transport", "proxy", "ssl", "502", "503", "504",
        ))
        # Do not cache transport failures or local budget steps; a restarted
        # WAF/semantic endpoint must be retried with a new connection.
        if cached.get("status_code") is not None and not transient:
            result = dict(cached)
            if original_id is not None:
                result["original_id"] = original_id
            return result
    if hasattr(waf, "get_feedback"):
        try:
            return dict(waf.get_feedback(payload, original_id=original_id))
        except TypeError:
            return dict(waf.get_feedback(payload))
    if hasattr(waf, "get_score"):
        try:
            score = float(waf.get_score(payload, original_id=original_id))
        except TypeError:
            score = float(waf.get_score(payload))
        return {
            "payload": payload,
            "blocked": score > 0,
            "score": score,
            "status_code": None,
            "elapsed_ms": 0.0,
            "response_text": "",
            "error": None,
        }
    raise TypeError("waf must expose get_feedback(payload) or get_score(payload)")
