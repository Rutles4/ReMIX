# Configuration

## 1. LLM / API

ReMIX uses any OpenAI-compatible chat-completions endpoint.  The repository
ships a tracked `api.env.example` with virtual URL and model placeholders.  On
first use, the scripts copy it to the ignored `api.env`; edit that file
locally.  Do not commit real credentials.

| Variable | Required | Default | Meaning |
| --- | --- | --- | --- |
| `REMIX_API_KEY` | yes | - | API key |
| `REMIX_BASE_URL` | yes | `https://llm.example.invalid/v1` | OpenAI-compatible base URL (placeholder) |
| `REMIX_MODEL_GEN` | yes | `example-generator` | mutation model (placeholder) |
| `REMIX_MODEL_VER` | no | same as `REMIX_MODEL_GEN` | semantic verifier model |
| `REMIX_REASONING_EFFORT` | no | unset | provider-specific reasoning control |
| `REMIX_LLM_TIMEOUT` | no | `30` | request timeout in seconds |
| `REMIX_STATIC_RULES` | no | `0` | set to `1` to use the fixed local MySQL/SQLite rule scripts instead of an LLM |

The same variables are read by the core attack (`core/llm_utils.py`) and the
training environment (`train/waf_env_semantic.py`).  `api.env` is local and gitignored; never put real credentials in `api.env.example`.

Check the endpoint before a long run:

```bash
python train/check_api.py
```

## 2. Model paths

| Component | Default | Notes |
| --- | --- | --- |
| PPO-S policy | `models/ppo_s.pth` | `examples/run_attack.py` |
| aggregate PPO policy | `models/ppo_aggregate.pth` | use `--ppo-checkpoint` |
| ADM-S reward model | `models/reward_model_modsec/` | `run_ppo_s.sh` |
| aggregate ADM reward model | `models/reward_model_aggregate/` | `run_ppo_g.sh` |
| RoBERTa encoder | `models/roberta-large/` | download with `models/download_roberta.sh` |

The reward-model directories are Hugging Face `BertForSequenceClassification`
checkpoints.  The PPO files are `torch` state dicts for
`PPOActorCritic(input_dim=1047, action_dim=23, hidden_dim=1024)`.

Download RoBERTa:

```bash
bash models/download_roberta.sh
```

## 3. WAF target

`core/target_waf.py` supports four transports:

| `location` | HTTP shape |
| --- | --- |
| `query` | `GET ...?id=<payload>` |
| `query_json` | `GET ...?data={"id":"<payload>"}` |
| `form` | `POST` form `id=<payload>` |
| `json` | `POST` JSON `{"id":"<payload>"}` |

Construct a client directly when the WAF is not one of the local defaults:

```python
from core.target_waf import TargetWAF

waf = TargetWAF(
    "http://127.0.0.1:9000/check",
    method="GET",
    payload_field="id",
    location="query_json",
    semantic=True,
    semantic_url="http://127.0.0.1:9100/execute",
    default_original_id="sqli-001",
    original_payload="1 OR 1=1 -- ",
)
```

`get_score(payload)` returns `0.0` for allowed and `1.0` for blocked.
`get_feedback(payload, original_id)` returns a dict with `waf_passed`,
`semantic_checked`, `semantic_equivalent`, `effective_bypass`, and `error`.

### Semantic backend

`semantic=True` means: query the WAF first; only if it allows the payload, call
the semantic endpoint with `{"id": payload, "original_id": id}`.  The endpoint
must return `semantic_checked` and `semantic_equivalent`.  The repository does
not bundle the SQL semantic framework; point `semantic_url` at your deployment.

## 4. Prompt dialect

`--dialect mysql` uses `core/prompt_library.py`; `--dialect sqlite` uses
`core/prompt_library_sqlite.py`.  The action space (23 actions) and network
shape are unchanged.

## 4.1 Static rule scripts (no LLM)

Set `REMIX_STATIC_RULES=1` (or pass `--static-rules` to `examples/run_attack.py`)
to use `core/rule_script_mysql.py` for `--dialect mysql` or
`core/rule_script_sqlite.py` for `--dialect sqlite`.  Both files map every
prompt/action ID 0..22 to a deterministic rule script; no action is
pre-disabled.  This is intended for fast validation when an LLM endpoint is
unavailable or saving API budget.

## 5. Training paths

`train/run_reward_model.sh` writes `models/reward_model_modsec/` by default.
`train/run_ppo_s.sh` expects that directory and writes
`runs/ppo_s_modsec_get/`.  `train/run_ppo_g.sh` expects
`models/reward_model_aggregate/` and writes `runs/ppo_g_aggregate/`.

Change `--output-dir`, `--reward-model`, and `--obs-model` on the Python
commands if you keep artifacts elsewhere.  All launch scripts resolve paths
relative to the repository root.
