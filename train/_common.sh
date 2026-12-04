#!/usr/bin/env bash
set -euo pipefail

BASE="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
export MODSEC_PPO_TRAIN_ROOT="$BASE"

# Create the local config from the tracked template on first use.
if [ ! -f "$BASE/api.env" ] && [ -f "$BASE/api.env.example" ]; then
  cp "$BASE/api.env.example" "$BASE/api.env"
  chmod 600 "$BASE/api.env"
fi

# Load the single place where the user fills the API.
# Only export non-empty values so a caller-exported key is not overwritten
# by an empty placeholder in api.env.
if [ -f "$BASE/api.env" ]; then
  while IFS= read -r line || [ -n "$line" ]; do
    line="${line%$'\r'}"
    case "$line" in
      ''|'#'*) continue ;;
    esac
    case "$line" in
      *=*) ;;
      *) continue ;;
    esac
    key="${line%%=*}"
    value="${line#*=}"
    if [ -n "$value" ]; then
      export "$key=$value"
    fi
  done < "$BASE/api.env"
fi

export TMPDIR="${TMPDIR:-$BASE/tmp}"
export CUBLAS_WORKSPACE_CONFIG="${CUBLAS_WORKSPACE_CONFIG:-:4096:8}"
mkdir -p "$TMPDIR" "$BASE/logs" "$BASE/runs"
