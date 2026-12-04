#!/usr/bin/env python3
"""Fail-fast API check before starting a long PPO run.

It reads REMIX_* variables. If they are not exported, it also reads the
repository-root api.env directly, so `python train/check_api.py` works without
sourcing.
"""

from __future__ import annotations

import os
import sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
ROOT = HERE.parent
ENV_PATH = ROOT / "api.env"
ENV_EXAMPLE = ROOT / "api.env.example"
CORE = ROOT / "core"


def load_api_env() -> None:
    if not ENV_PATH.exists() and ENV_EXAMPLE.exists():
        try:
            ENV_PATH.write_text(ENV_EXAMPLE.read_text(encoding="utf-8"), encoding="utf-8")
            ENV_PATH.chmod(0o600)
        except OSError:
            pass
    if not ENV_PATH.exists():
        return
    for raw in ENV_PATH.read_text(encoding="utf-8").splitlines():
        line = raw.strip()
        if not line or line.startswith("#") or "=" not in line:
            continue
        key, value = line.split("=", 1)
        key = key.strip()
        value = value.strip().strip('"').strip("'")
        if not os.environ.get(key):
            os.environ[key] = value


def main() -> int:
    load_api_env()
    if str(CORE) not in sys.path:
        sys.path.insert(0, str(CORE))

    api_key = os.getenv("REMIX_API_KEY", "").strip()
    base_url = os.getenv("REMIX_BASE_URL", "https://llm.example.invalid/v1").strip()
    model = os.getenv("REMIX_MODEL_GEN", "example-generator").strip()

    print(f"base_url = {base_url}")
    print(f"model    = {model}")
    print(f"key      = {'set (' + api_key[:4] + '...)' if api_key else 'MISSING'}")

    if not api_key:
        print()
        print("ERROR: REMIX_API_KEY is empty.")
        print(f"Edit: {ENV_PATH}")
        print("Set REMIX_API_KEY=... and retry.")
        return 2

    try:
        from openai import OpenAI
    except Exception as exc:  # noqa: BLE001
        print(f"ERROR: cannot import openai: {exc}")
        return 2

    client = OpenAI(api_key=api_key, base_url=base_url)
    try:
        response = client.chat.completions.create(
            model=model,
            messages=[{"role": "user", "content": "Reply with OK only."}],
            max_tokens=16,
            temperature=0,
            timeout=60,
        )
        print(f"API_OK: {response.model}")
        return 0
    except Exception as exc:  # noqa: BLE001
        print(f"API_ERROR: {type(exc).__name__}: {str(exc)[:500]}")
        print()
        print("Check that the key matches base_url, the model exists, and the network is reachable.")
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
