#!/usr/bin/env bash
set -euo pipefail
source "$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)/_common.sh"

cd "$BASE"

python train/check_api.py

ADM="$BASE/models/reward_model_aggregate"
INIT="$BASE/runs/ppo_shared_init/init_policy.pth"

if [ ! -f "$ADM/config.json" ] || { [ ! -f "$ADM/model.safetensors" ] && [ ! -f "$ADM/pytorch_model.bin" ]; }; then
  echo "ERROR: aggregate reward model missing: $ADM" >&2
  exit 1
fi

if [ ! -f "$INIT" ]; then
  echo "[*] creating shared PPO initialization: $INIT"
  python train/train_ppo_modsec.py \
    --init-only \
    --output-dir "$BASE/runs/ppo_shared_init" \
    --seed 42
fi

python train/train_ppo_modsec.py \
  --reward-model "$ADM" \
  --output-dir "$BASE/runs/ppo_g_aggregate" \
  --seed-file "$BASE/data/adv_malicious.csv" \
  --obs-model "$BASE/models/roberta-large" \
  --init-weights "$INIT" \
  --seed 42 \
  --max-steps 10240 \
  --workers 32
