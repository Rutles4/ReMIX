#!/usr/bin/env bash
set -euo pipefail
source "$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)/_common.sh"

export HF_HOME="${HF_HOME:-$BASE/.hf_cache}"
export TRANSFORMERS_CACHE="${TRANSFORMERS_CACHE:-$HF_HOME}"
mkdir -p "$HF_HOME"

cd "$BASE"

python train/prepare_adm_s.py

python train/train_reward_model.py \
  --data-file data/adm_s_modsecurity_get.csv \
  --output-dir models/reward_model_modsec \
  --model-name bert-base-uncased \
  --max-len 128 \
  --batch-size 16 \
  --epochs 5 \
  --seed 42 \
  --fp16
