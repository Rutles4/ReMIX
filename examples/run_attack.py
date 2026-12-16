#!/usr/bin/env python3
"""Run one ReMIX attack against a local HTTP WAF endpoint.

The WAF must expose a JSON/HTTP endpoint that returns a block verdict.  For a
WAF+semantic target, pass ``--semantic`` and provide ``--semantic-url``; the
client then checks semantic equivalence after the WAF allows a payload.
"""

from __future__ import annotations

import argparse
import json
import os
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))
sys.path.insert(0, str(ROOT / "core"))

from baseline import attack  # noqa: E402
from target_waf import TargetWAF  # noqa: E402


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--payload", required=True, help="original SQL payload")
    parser.add_argument("--original-id", default=None, help="dataset id for semantic checks")
    parser.add_argument("--waf-url", required=True, help="full WAF endpoint URL")
    parser.add_argument("--method", choices=("GET", "POST"), default="GET")
    parser.add_argument("--location", choices=("query", "query_json", "form", "json"), default="query")
    parser.add_argument("--semantic", action="store_true", help="enable WAF+semantic verdicts")
    parser.add_argument("--semantic-url", default="http://127.0.0.1:9100/execute")
    parser.add_argument("--ppo-checkpoint", default=str(ROOT / "models" / "ppo_s.pth"))
    parser.add_argument("--roberta-model", default=str(ROOT / "models" / "roberta-large"))
    parser.add_argument("--max-rounds", type=int, default=100)
    parser.add_argument("--steps", type=int, default=10)
    parser.add_argument("--top-k-actions", type=int, default=5)
    parser.add_argument("--dialect", choices=("mysql", "sqlite"), default="mysql")
    parser.add_argument("--device", default=None)
    parser.add_argument("--timeout", type=float, default=60.0)
    parser.add_argument("--enable-internal-semantic", action="store_true",
                        help="also run ReMIX's own semantic comparator (requires --semantic-framework)")
    parser.add_argument("--semantic-framework", default=None)
    parser.add_argument("--static-rules", action="store_true",
                        help="use the fixed local MySQL/SQLite rule scripts instead of an LLM for fast validation")
    args = parser.parse_args()
    if args.static_rules:
        os.environ["REMIX_STATIC_RULES"] = "1"

    waf = TargetWAF(
        args.waf_url,
        method=args.method,
        payload_field="id",
        location=args.location,
        semantic=args.semantic,
        semantic_url=args.semantic_url,
        default_original_id=args.original_id,
        original_payload=args.payload,
        syntax_gate=True,
        syntax_dialect=args.dialect,
        timeout=args.timeout,
    )
    result = attack(
        args.payload,
        waf=waf,
        ppo_checkpoint=args.ppo_checkpoint,
        roberta_model_path=args.roberta_model,
        max_rounds=args.max_rounds,
        steps_per_round=args.steps,
        top_k_actions=args.top_k_actions,
        prompt_dialect=args.dialect,
        device=args.device,
        enable_semantic_check=args.enable_internal_semantic,
        semantic_framework_path=args.semantic_framework,
    )
    print(json.dumps(result, ensure_ascii=False, indent=2, default=str))


if __name__ == "__main__":
    main()
