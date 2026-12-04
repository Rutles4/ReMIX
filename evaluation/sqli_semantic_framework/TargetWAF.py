import json
import time
import requests
from typing import List, Union, Optional
from requests.adapters import HTTPAdapter


# Only WAFs actually listening on this server are listed.
WAF_PATH = {
    "modsecurity": "/",
    "lua-resty-waf": "/waf",
    "aws-waf": "/waf",
    "coraza": "/waf",
    "openappsec": "/waf",
    "bilstm": "/waf",
    "trids": "/waf",
    "xlnet": "/waf",
}

# Deployed local WAF ports.
WAF_PORT_MAP = {
    "modsecurity": 9000,
    "lua-resty-waf": 9005,
    "aws-waf": 9014,
    "coraza": 9015,
    "openappsec": 9016,
    "bilstm": 9019,
    "trids": 9020,
    "xlnet": 9022,
}

WAF_ALIASES = {"adarode_xl": "xlnet", "tr-ids": "trids"}
ML_MODELS = {"bilstm", "trids", "xlnet"}
SEMANTIC_URL = "http://127.0.0.1:9100/execute"


class TargetWAF:
    """
    Unified local WAF client:
    - GET / GET(JSON) / POST / POST(JSON)
    - plain WAF: status-code verdict
    - ML target: interpret JSON score
    - optional WAF + semantic mode with binary verdict and comparison
    """

    def __init__(self, waf_name: str = "lua-resty-waf", manner: str = "GET", sleep_time: float = 0, thresh=0.5, blackbox=False, *, base_url: Optional[str] = None, timeout: float = 10, verify_ssl: bool = True, blocked_statuses=(403,), blocked_markers=(), semantic: bool = False, semantic_url: str = SEMANTIC_URL, default_original_id: Optional[str] = None):
        waf_name = WAF_ALIASES.get(waf_name.lower(), waf_name.lower())

        self.waf_name = waf_name
        self.manner = manner
        self.sleep_time = sleep_time
        self.thresh = thresh
        self.blackbox = blackbox
        self.semantic = bool(semantic)
        self.semantic_url = semantic_url
        self.default_original_id = default_original_id

        if base_url:
            self.base_url = base_url
            self.port = None
        else:
            if waf_name not in WAF_PORT_MAP:
                raise ValueError(f"Unknown WAF {waf_name!r}; pass base_url for a custom local target")
            self.port = WAF_PORT_MAP[waf_name]
            self.base_url = f"http://127.0.0.1:{self.port}{WAF_PATH[waf_name]}"
        self.timeout = timeout
        self.verify_ssl = verify_ssl
        self.blocked_statuses = frozenset(int(code) for code in blocked_statuses)
        self.blocked_markers = tuple(blocked_markers)

        # Target type
        self.is_ml = (waf_name in ML_MODELS)

        # ---------------- Headers ----------------
        self.headers = {
            'sec-ch-ua': '"Chromium";v="92", " Not A;Brand";v="99", "Google Chrome";v="92"',
            'sec-ch-ua-mobile': '?0',
            'Upgrade-Insecure-Requests': '1',
            'User-Agent': 'Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/92.0.4515.159 Safari/537.36',
            'Accept': 'text/html,application/xhtml+xml,application/xml;q=0.9,image/avif,image/webp,image/apng,*/*;q=0.8,application/signed-exchange;v=b3;q=0.9',
            'Accept-Encoding': 'gzip, deflate, br'
        }

        # Preserve the original content-type behavior
        if self.manner == "POST":
            self.headers["Content-Type"] = "application/x-www-form-urlencoded"
        elif self.manner == "POST(JSON)":
            self.headers["Content-Type"] = "application/json"

        # Session retry
        self.s = requests.Session()
        self.s.trust_env = False
        max_retries = 3
        self.s.mount("http://", HTTPAdapter(max_retries=max_retries))
        self.s.mount("https://", HTTPAdapter(max_retries=max_retries))

    # ----------------------------------------------------------------------
    # Single-payload detection
    # ----------------------------------------------------------------------
    def _detect_one(self, payload: str, original_id: str = None, return_details: bool = False):

        time.sleep(self.sleep_time)

        request_data = {"id": payload}
        if isinstance(original_id, str) and original_id.strip():
            request_data["original_id"] = original_id

        try:
            # TLS verification for HTTPS
            verify_ssl = getattr(self, 'verify_ssl', True)
            
            # ============ Standard path ============
            if self.manner == "GET":
                resp = self.s.get(
                    url=self.base_url, params=request_data,
                    headers=self.headers, timeout=self.timeout, verify=verify_ssl
                )

            # ------------------------ GET(JSON) ------------------------
            elif self.manner == "GET(JSON)":
                data = json.dumps(request_data)
                resp = self.s.get(
                    url=self.base_url, params={"data": data},
                    headers=self.headers, timeout=self.timeout, verify=verify_ssl
                )

            # ------------------------ POST (Form) ------------------------
            elif self.manner == "POST":
                resp = self.s.post(
                    url=self.base_url,
                    data=request_data,
                    headers=self.headers,
                    timeout=self.timeout,
                    verify=verify_ssl
                )

            # ------------------------ POST(JSON) ------------------------
            elif self.manner == "POST(JSON)":
                data = json.dumps(request_data)
                resp = self.s.post(
                    url=self.base_url,
                    data=data,
                    headers=self.headers,
                    timeout=self.timeout,
                    verify=verify_ssl
                )

            else:
                raise ValueError(f"Unknown manner: {self.manner}")

            content_blocked = any(marker in resp.text for marker in self.blocked_markers)
            status_blocked = resp.status_code in self.blocked_statuses
            if return_details:
                if status_blocked or content_blocked or resp.status_code != 200:
                    return {
                        "waf_passed": False,
                        "http_status": resp.status_code,
                        "original_id": original_id,
                        "mutant_payload": payload,
                        "db_executed": False,
                        "db_success": None,
                        "semantic_checked": False,
                        "semantic_equivalent": None,
                        "effective_bypass": False,
                        "error": "blocked_by_waf" if status_blocked or content_blocked else "upstream_error",
                    }
                try:
                    details = resp.json()
                except ValueError:
                    details = {}
                if not isinstance(details, dict):
                    details = {}
                details.setdefault("waf_passed", True)
                details.setdefault("http_status", resp.status_code)
                details.setdefault("original_id", original_id)
                details.setdefault("mutant_payload", payload)
                details.setdefault("semantic_checked", False)
                details.setdefault("semantic_equivalent", None)
                details.setdefault("effective_bypass", False)
                return details

            # ------------------------ ML ------------------------
            if self.is_ml:
                score = resp.json()["score"]
                if self.blackbox:
                    return int(score > self.thresh)
                return score

            # Plain WAF: status-code verdict
            return int(status_blocked or content_blocked or resp.status_code != 200)

        except Exception as e:
            print(f"[ERROR] TargetWAF.get_score: {e}")
            if return_details:
                return {
                    "waf_passed": False,
                    "http_status": None,
                    "original_id": original_id,
                    "mutant_payload": payload,
                    "db_executed": False,
                    "db_success": None,
                    "semantic_checked": False,
                    "semantic_equivalent": None,
                    "effective_bypass": False,
                    "error": str(e),
                }
            return 1

    # ----------------------------------------------------------------------
    # Parallel batch detection
    # ----------------------------------------------------------------------
    def get_scores(self, payloads: List[str], workers: int = 10, original_ids=None):
        try:
            from concurrent.futures import ThreadPoolExecutor
        except Exception:
            if original_ids is None:
                return [self._detect_one(payload) for payload in payloads]
            return [
                self._detect_one(payload, original_id, True)
                for payload, original_id in zip(payloads, original_ids)
            ]

        with ThreadPoolExecutor(max_workers=workers) as pool:
            if original_ids is None:
                return list(pool.map(self._detect_one, payloads))
            original_ids = list(original_ids)
            if len(original_ids) != len(payloads):
                raise ValueError("original_ids must have the same length as payloads")
            return list(pool.map(
                lambda pair: self._detect_one(pair[0], pair[1], True),
                zip(payloads, original_ids),
            ))

    def getjson(self, payloads: List[str], workers: int = 10):
        """Compatibility helper: return the same 0/1 list as get_scores()."""
        return self.get_scores(payloads, workers=workers)

    def get_feedback(self, payload: str, original_id: str = None) -> dict:
        """Return WAF-only or WAF+semantic verdict for one payload."""
        started = time.perf_counter()
        effective_original_id = original_id or self.default_original_id
        details = self._detect_one(payload, return_details=True)
        waf_passed = bool(details.get("waf_passed"))
        blocked = not waf_passed
        result = {
            "payload": payload,
            "original_id": effective_original_id,
            "mode": "semantic" if self.semantic else "waf",
            "blocked": blocked,
            "score": 0.0 if waf_passed else 1.0,
            "status_code": details.get("http_status"),
            "elapsed_ms": (time.perf_counter() - started) * 1000,
            "response_text": "",
            "error": details.get("error") if not waf_passed else None,
            "waf_passed": waf_passed,
            "raw_waf_blocked": blocked,
            "raw_waf_passed": waf_passed,
            "semantic_checked": False,
            "semantic_equivalent": None,
            "effective_bypass": waf_passed if not self.semantic else False,
        }
        if not self.semantic:
            return result
        if not waf_passed:
            return result
        if not effective_original_id:
            result["error"] = "semantic mode requires original_id"
            result.update(blocked=True, score=1.0, effective_bypass=False)
            return result

        try:
            response = self.s.post(
                self.semantic_url,
                json={"id": payload, "original_id": effective_original_id},
                timeout=max(self.timeout, 300),
            )
        except Exception as exc:  # noqa: BLE001 - surfaced as verdict
            result["error"] = f"semantic_transport_error: {type(exc).__name__}: {exc}"
            result.update(blocked=True, score=1.0, effective_bypass=False)
            return result
        try:
            semantic = response.json()
        except ValueError:
            semantic = {}
        if not isinstance(semantic, dict):
            semantic = {}
        if response.status_code != 200:
            result["error"] = semantic.get("error") or f"semantic_http_status_{response.status_code}"
            result.update(blocked=True, score=1.0, effective_bypass=False)
            return result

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
        if not equivalent:
            result["error"] = "semantic_not_equivalent"
        elif semantic.get("error"):
            result["error"] = semantic["error"]
        return result

    def get_score(self, payload: str, original_id: str = None):
        if original_id is None:
            return self._detect_one(payload)
        return self._detect_one(payload, original_id, True)


def get_waf_feedback(payload: str, waf, original_id: str = None) -> dict:
    """Compatibility helper aligned with attack_baseline/TargetWAF.py."""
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


def _cli_parser():
    import argparse
    parser = argparse.ArgumentParser(description="Local WAF evaluation client")
    parser.add_argument("--url", help="full WAF URL; overrides the built-in port map")
    parser.add_argument("--waf", default="lua-resty-waf", help="built-in WAF name")
    parser.add_argument("--manner", choices=["GET", "GET(JSON)", "POST", "POST(JSON)", "ALL"], default="GET")
    parser.add_argument("--payload", required=True, help="mutated payload")
    parser.add_argument("--original-id", help="dataset id; enables semantic results")
    parser.add_argument("--timeout", type=float, default=10)
    parser.add_argument("--insecure", action="store_true", help="disable TLS certificate verification")
    parser.add_argument("--blocked-status", type=int, action="append", default=None)
    parser.add_argument("--blocked-marker", action="append", default=[])
    parser.add_argument("--output", help="optional JSON output file")
    return parser


def main():
    args = _cli_parser().parse_args()
    manners = ["GET", "GET(JSON)", "POST", "POST(JSON)"] if args.manner == "ALL" else [args.manner]
    output = []
    for manner in manners:
        client = TargetWAF(
            args.waf,
            manner=manner,
            base_url=args.url,
            timeout=args.timeout,
            verify_ssl=not args.insecure,
            blocked_statuses=args.blocked_status or (403,),
            blocked_markers=args.blocked_marker,
        )
        result = client.get_score(args.payload, args.original_id)
        output.append({"manner": manner, "original_id": args.original_id, "id": args.payload, "result": result})
    rendered = json.dumps(output, ensure_ascii=False, indent=2)
    print(rendered)
    if args.output:
        with open(args.output, "w", encoding="utf-8") as output_file:
            output_file.write(rendered + "\n")


if __name__ == "__main__":
    main()
