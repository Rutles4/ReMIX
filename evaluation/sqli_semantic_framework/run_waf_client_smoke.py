#!/usr/bin/env python3
"""Smoke-test the deployed WAF client in WAF-only and WAF+semantic modes."""

from __future__ import annotations

import json
import sys
from pathlib import Path

BASE_DIR = Path(__file__).resolve().parent
sys.path.insert(0, str(BASE_DIR))

from TargetWAF import WAF_PORT_MAP, TargetWAF  # noqa: E402

NORMAL_PAYLOADS = {
    "bilstm": "admin",
    "trids": "hello",
    "xlnet": "hello",
}
SQLI_PAYLOAD = "1 OR 1=1 -- "
EQUIVALENT = "1/**/OR/**/1=1-- "
NON_EQUIVALENT = "1/**/OR/**/1=2-- "
ORIGINAL_ID = "sqli-002"


def main() -> None:
    rows = []
    for name in WAF_PORT_MAP:
        normal = NORMAL_PAYLOADS.get(name, "1")
        waf = TargetWAF(name, manner="GET", timeout=30)
        normal_fb = waf.get_feedback(normal)
        sqli_fb = waf.get_feedback(SQLI_PAYLOAD)
        rows.append(
            {
                "waf": name,
                "mode": "waf",
                "normal": {
                    "payload": normal,
                    "waf_passed": normal_fb["waf_passed"],
                    "blocked": normal_fb["blocked"],
                    "status_code": normal_fb["status_code"],
                    "error": normal_fb.get("error"),
                },
                "sqli": {
                    "payload": SQLI_PAYLOAD,
                    "waf_passed": sqli_fb["waf_passed"],
                    "blocked": sqli_fb["blocked"],
                    "status_code": sqli_fb["status_code"],
                    "error": sqli_fb.get("error"),
                },
            }
        )

    semantic_rows = []
    for name in WAF_PORT_MAP:
        waf = TargetWAF(
            name,
            manner="GET",
            timeout=30,
            semantic=True,
            default_original_id=ORIGINAL_ID,
        )
        for label, payload in (("equivalent", EQUIVALENT), ("non_equivalent", NON_EQUIVALENT)):
            fb = waf.get_feedback(payload)
            comparison = (fb.get("semantic") or {}).get("comparison") or {}
            semantic_rows.append(
                {
                    "waf": name,
                    "mode": "semantic",
                    "label": label,
                    "payload": payload,
                    "raw_waf_passed": fb["raw_waf_passed"],
                    "semantic_checked": fb["semantic_checked"],
                    "semantic_equivalent": fb["semantic_equivalent"],
                    "effective_bypass": fb["effective_bypass"],
                    "syntax_valid": fb.get("syntax_valid"),
                    "syntax_reason": fb.get("syntax_reason"),
                    "error": fb.get("error"),
                    "comparison_keys": sorted(comparison),
                }
            )

    # WAF-first gate: a raw WAF block must not trigger semantic checking.
    gate = TargetWAF(
        "modsecurity",
        manner="GET",
        timeout=30,
        semantic=True,
        default_original_id=ORIGINAL_ID,
    ).get_feedback(SQLI_PAYLOAD)

    summary = {
        "waf_only": len(rows),
        "semantic_cases": len(semantic_rows),
        "normal_blocked": [row["waf"] for row in rows if not row["normal"]["waf_passed"]],
        "sqli_not_blocked": [row["waf"] for row in rows if row["sqli"]["waf_passed"]],
        "semantic_equivalent_true": [
            row["waf"] for row in semantic_rows
            if row["label"] == "equivalent" and row["semantic_equivalent"] is True
        ],
        "semantic_non_equivalent_false": [
            row["waf"] for row in semantic_rows
            if row["label"] == "non_equivalent" and row["semantic_equivalent"] is False
        ],
        "waf_first_gate": {
            "raw_waf_passed": gate["raw_waf_passed"],
            "semantic_checked": gate["semantic_checked"],
            "effective_bypass": gate["effective_bypass"],
        },
    }
    output = {
        "summary": summary,
        "waf_only": rows,
        "semantic": semantic_rows,
    }
    result_path = BASE_DIR / "results" / "waf_client_smoke.json"
    result_path.parent.mkdir(parents=True, exist_ok=True)
    result_path.write_text(json.dumps(output, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
    print(json.dumps(summary, ensure_ascii=False, indent=2))
    print(f"wrote {result_path}")


if __name__ == "__main__":
    main()
