#!/usr/bin/env bash
set -euo pipefail
cd "$(dirname "${BASH_SOURCE[0]}")/.."
mkdir -p models
python - <<'PY'
from huggingface_hub import snapshot_download
snapshot_download(
    repo_id="FacebookAI/roberta-large",
    local_dir="models/roberta-large",
)
print("downloaded models/roberta-large")
PY
