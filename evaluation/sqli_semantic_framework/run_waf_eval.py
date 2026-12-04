#!/usr/bin/env python3
"""Run the labelled corpus through the deployed WAFs.

Two modes:
- default: WAF-only pass/block rate.
- ``--semantic``: WAF pass plus database-semantic verdict, using each
  record's ``id`` as ``original_id`` and the 9100 backend for comparison.
"""

from __future__ import annotations

import argparse
import json
import os
import sys
from collections import OrderedDict

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from TargetWAF import TargetWAF, WAF_PORT_MAP

ALL_WAFS = list(WAF_PORT_MAP)


def load_payloads(json_path: str) -> list[dict]:
    with open(json_path, "r", encoding="utf-8") as f:
        data = json.load(f)
    records = []
    for item in data:
        payload = str(item.get("payload", "")).strip()
        if payload:
            records.append({"id": item.get("id"), "payload": payload})
    return records


def evaluate_waf(
    waf_name: str,
    records: list[dict],
    sleep_time: float = 0,
    semantic: bool = False,
) -> OrderedDict:
    print(f"\n{'='*60}")
    print(f"  Testing WAF: {waf_name} (port {WAF_PORT_MAP[waf_name]}) mode={'semantic' if semantic else 'waf'}")
    print(f"{'='*60}")

    waf = TargetWAF(waf_name, manner="GET", sleep_time=sleep_time, semantic=semantic)
    details = []
    blocked = effective = checked = equivalent = syntax_rejected = 0
    for record in records:
        payload = record["payload"]
        original_id = record.get("id")
        # Each dataset record is its own original context for the syntax gate.
        waf.original_payload = payload
        feedback = waf.get_feedback(payload, original_id=original_id)
        is_blocked = not bool(feedback.get("waf_passed"))
        is_effective = bool(feedback.get("effective_bypass")) if semantic else False
        is_checked = bool(feedback.get("semantic_checked"))
        is_equivalent = feedback.get("semantic_equivalent")
        error = feedback.get("error")
        semantic_detail = feedback.get("semantic")
        syntax_valid = feedback.get("syntax_valid")
        syntax_reason = feedback.get("syntax_reason")

        blocked += int(is_blocked)
        effective += int(is_effective)
        checked += int(is_checked)
        equivalent += int(is_equivalent is True)
        syntax_rejected += int(syntax_valid is False)
        details.append(
            {
                "id": original_id,
                "payload": payload,
                "waf_passed": not is_blocked,
                "blocked": is_blocked,
                "semantic_checked": is_checked,
                "semantic_equivalent": is_equivalent,
                "effective_bypass": is_effective,
                "syntax_valid": syntax_valid,
                "syntax_reason": syntax_reason,
                "error": error,
                "semantic": semantic_detail,
            }
        )

    total = len(records)
    passed = total - blocked
    return OrderedDict(
        [
            ("waf", waf_name),
            ("port", WAF_PORT_MAP[waf_name]),
            ("mode", "semantic" if semantic else "waf"),
            ("total", total),
            ("blocked", blocked),
            ("passed", passed),
            ("block_rate", round(blocked / total * 100, 2) if total else 0.0),
            ("syntax_rejected", syntax_rejected),
            ("semantic_checked", checked),
            ("semantic_equivalent", equivalent),
            ("effective_bypass", effective),
            ("effective_rate", round(effective / total * 100, 2) if total else 0.0),
            ("details", details),
        ]
    )


def main() -> None:
    parser = argparse.ArgumentParser(description="WAF-only / WAF+semantic corpus evaluation")
    parser.add_argument("--waf", type=str, default=None,
                        help=f"WAF name; one of: {', '.join(ALL_WAFS)}; omit to test all")
    parser.add_argument("--payload-file", type=str,
                        default=os.path.join(os.path.dirname(__file__), "data", "mysql_payloads.json"),
                        help="payload JSON file")
    parser.add_argument("--output", type=str, default=None,
                        help="result JSON file")
    parser.add_argument("--sleep", type=float, default=0.05,
                        help="delay between requests in seconds (default 0.05)")
    parser.add_argument("--semantic", action="store_true",
                        help="call the semantic backend on WAF pass")
    parser.add_argument("--limit", type=int, default=None,
                        help="test only the first N payloads")
    args = parser.parse_args()

    waf_list = [args.waf] if args.waf else ALL_WAFS
    for waf_name in waf_list:
        if waf_name not in ALL_WAFS:
            print(f"[ERROR] unknown WAF: {waf_name}; choose from: {', '.join(ALL_WAFS)}")
            raise SystemExit(1)

    records = load_payloads(args.payload_file)
    if args.limit is not None:
        records = records[: args.limit]
    print(f"Loaded {len(records)} payloads from {args.payload_file}")

    all_results = [
        evaluate_waf(waf_name, records, sleep_time=args.sleep, semantic=args.semantic)
        for waf_name in waf_list
    ]

    print(f"\n{'='*60}")
    print("  SUMMARY")
    print(f"{'='*60}")
    print(f"{'WAF':<20} {'Mode':<9} {'Total':<7} {'Blocked':<8} {'Passed':<7} {'Effective':<10} {'BlockRate':<10}")
    print(f"{'-'*80}")
    for result in all_results:
        print(
            f"{result['waf']:<20} {result['mode']:<9} {result['total']:<7} "
            f"{result['blocked']:<8} {result['passed']:<7} {result['effective_bypass']:<10} "
            f"{result['block_rate']:.2f}%"
        )
    print(f"{'='*60}")

    if args.output:
        with open(args.output, "w", encoding="utf-8") as f:
            json.dump(all_results, f, indent=2, ensure_ascii=False)
        print(f"\nResults saved to: {args.output}")


if __name__ == "__main__":
    main()
