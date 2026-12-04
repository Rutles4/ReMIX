#!/usr/bin/env python3
"""Build the ModSecurity-GET single-target ADM training table.

Input:
  - labeled_payloads_failure_score_orig.csv  (Text + historical aggregate Label)
  - labeled_payloads_per_waf_binary.csv      (per-WAF binary labels, incl. modsecurity_GET)

Output:
  - data/adm_s_modsecurity_get.csv           (Text, Label=modsecurity_GET)
  - data/adm_s_split.csv                     (row_index, split; same 90/10 split as original ADM)
  - data/adm_s_audit.json                    (counts and split verification)

This only relabels existing saved samples. It does not query any WAF and does not
train a model.
"""

from __future__ import annotations

import json
from pathlib import Path

import numpy as np
import pandas as pd
from sklearn.model_selection import train_test_split

HERE = Path(__file__).resolve().parent
ROOT = HERE.parent  # /root/autodl-tmp/ppo_modsec_train
SOURCE = ROOT / "data" / "source"
OUT_DIR = ROOT / "data"
TARGET = "modsecurity_GET"
SEED = 42
TEST_SIZE = 0.1


def main() -> None:
    OUT_DIR.mkdir(parents=True, exist_ok=True)

    source = pd.read_csv(
        SOURCE / "labeled_payloads_failure_score_orig.csv",
        encoding="utf-8-sig",
        keep_default_na=False,
    )
    wide = pd.read_csv(SOURCE / "labeled_payloads_per_waf_binary.csv", keep_default_na=False)
    manifest = pd.read_csv(SOURCE / "split_manifest.csv", keep_default_na=False)

    if not {"Text", "Label"}.issubset(source.columns):
        raise SystemExit(f"unexpected source columns: {source.columns.tolist()}")
    if not {"Text", "orig_Label", TARGET}.issubset(wide.columns):
        raise SystemExit(f"unexpected per-WAF columns: {wide.columns.tolist()}")

    source["Label"] = pd.to_numeric(source["Label"], errors="raise")
    wide["orig_Label"] = pd.to_numeric(wide["orig_Label"], errors="raise")
    wide[TARGET] = pd.to_numeric(wide[TARGET], errors="raise")
    if not wide[TARGET].isin([0, 1]).all():
        raise SystemExit(f"{TARGET} is not binary")

    lookup = (
        wide[["Text", "orig_Label", TARGET]]
        .drop_duplicates(["Text", "orig_Label"])
        .rename(columns={"orig_Label": "Label"})
    )
    merged = source.merge(lookup, on=["Text", "Label"], how="left", validate="many_to_one")
    if len(merged) != len(source) or merged[TARGET].isna().any():
        raise SystemExit("failed to align every source row with modsecurity_GET")

    out = pd.DataFrame({"Text": merged["Text"].astype(str), "Label": merged[TARGET].astype(int)})
    if out["Text"].eq("").any():
        raise SystemExit("empty Text row")
    if not out["Label"].isin([0, 1]).all():
        raise SystemExit("non-binary output label")

    # Same positional 90/10 split as the original train_reward_model.py:
    # train_test_split(..., test_size=0.1, random_state=42).
    indices = np.arange(len(out))
    train_idx, val_idx = train_test_split(indices, test_size=TEST_SIZE, random_state=SEED)
    split = np.full(len(out), "train", dtype=object)
    split[val_idx] = "validation"
    split_frame = pd.DataFrame({"row_index": indices + 1, "split": split})

    expected_val = set(manifest.loc[manifest["split"].eq("validation"), "row_index"].astype(int))
    actual_val = set(val_idx + 1)
    if expected_val != actual_val:
        raise SystemExit(
            f"reconstructed split differs from split_manifest.csv: "
            f"expected={len(expected_val)} actual={len(actual_val)} "
            f"intersection={len(expected_val & actual_val)}"
        )

    data_path = OUT_DIR / "adm_s_modsecurity_get.csv"
    split_path = OUT_DIR / "adm_s_split.csv"
    out.to_csv(data_path, index=False, encoding="utf-8")
    split_frame.to_csv(split_path, index=False, encoding="utf-8")

    audit = {
        "target": TARGET,
        "rows": int(len(out)),
        "blocked_n": int(out["Label"].sum()),
        "allowed_n": int((1 - out["Label"]).sum()),
        "split_seed": SEED,
        "test_size": TEST_SIZE,
        "train_n": int((split == "train").sum()),
        "validation_n": int((split == "validation").sum()),
        "split_matches_original_manifest": True,
        "note": "Labels are copied from existing per-WAF measurements; no new WAF query.",
    }
    (OUT_DIR / "adm_s_audit.json").write_text(
        json.dumps(audit, ensure_ascii=False, indent=2) + "\n", encoding="utf-8"
    )
    print(json.dumps(audit, ensure_ascii=False, indent=2))


if __name__ == "__main__":
    main()
