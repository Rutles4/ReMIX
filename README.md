# ReMIX

ReMIX is a PPO-guided SQL injection mutation framework.  A policy network
selects one of 23 mutation actions, an LLM executes the mutation, and a
regression reward model (ADM) scores the candidate.  The same core can be used
for black-box WAF evaluation or for offline policy training.

This repository is the cleaned, self-contained release of the core pipeline,
the training code, and the final checkpoints.

## What is included

- `core/`: policy network, LLM mutation/verifier client, prompt library,
  sqlglot gate, HTTP WAF client, and the attack loop.
- `baseline.py`: small adapter exposing `mutate_payload()` and `attack()`.
- `train/`: reward-model training, PPO-S training, aggregate-PPO training,
  environment, data preparation, and launch scripts.
- `models/`: final reward models, PPO-S checkpoint, aggregate-PPO checkpoint.
- `data/`: seed pool, ADM-S labels/splits, and example payloads.
- `evaluation/`: MySQL-backed semantic verifier for WAF + semantic runs.
- `docs/`: configuration, interfaces, and training details.

## Repository layout

```text
ReMIX/
├── core/
│   ├── attack_core.py          # WAFAttacker: policy -> mutation -> gate -> WAF
│   ├── policy_net.py           # PPOActorCritic (1047 -> 23 actions)
│   ├── llm_utils.py            # OpenAI-compatible generator/verifier client
│   ├── prompt_library.py       # 23 actions + prompts (MySQL)
│   ├── prompt_library_sqlite.py
│   ├── rule_script_mysql.py    # fixed no-LLM script mapping for all 23 MySQL actions
│   ├── rule_script_sqlite.py   # fixed no-LLM script mapping for all 23 SQLite actions
│   ├── sqlglot_gate.py         # syntax/AST gate
│   ├── target_waf.py           # HTTP WAF client (GET/POST/GET-JSON)
│   └── syntax_gate.py
├── baseline.py                 # mutate_payload() / attack() adapter
├── examples/run_attack.py      # one-payload CLI
├── train/
│   ├── train_reward_model.py   # ADM-S regression model
│   ├── train_ppo_modsec.py     # PPO-S and aggregate-PPO trainer
│   ├── waf_env_semantic.py     # reward shaping environment
│   ├── prepare_adm_s.py
│   ├── check_api.py
│   ├── run_reward_model.sh
│   ├── run_ppo_s.sh
│   └── run_ppo_g.sh
├── models/
│   ├── reward_model_aggregate.7z
│   ├── reward_model_modsec.7z
│   ├── ppo_s.7z
│   ├── ppo_aggregate.7z
│   └── download_roberta.sh
├── data/
├── evaluation/
│   ├── README.md
│   └── sqli_semantic_framework/
├── docs/
├── api.env.example
├── requirements.txt
└── README.md
```

## Quick start

### 1. Install dependencies

```bash
python -m venv .venv
source .venv/bin/activate
pip install -r requirements.txt
```

### 2. Extract model checkpoints and download the encoder

The reward models and PPO checkpoints are distributed as separate 7z archives,
not as git-tracked binaries.  The 7z archives are provided separately (release or
artifact bundle); place them in `models/`, then:

```bash
cd models
7z x reward_model_aggregate.7z
7z x reward_model_modsec.7z
7z x ppo_s.7z
7z x ppo_aggregate.7z
cd ..

bash models/download_roberta.sh
```

The extracted layout is `models/reward_model_aggregate/`,
`models/reward_model_modsec/`, `models/ppo_s.pth`, and
`models/ppo_aggregate.pth`.  ReMIX uses `roberta-large` as the 1024-dimensional
observation encoder; it is a standard 1.4 GB backbone and is not in the zip.

### 3. Configure the LLM endpoint

The tracked `api.env.example` contains virtual URL/model placeholders.  On
first use, the scripts create the ignored `api.env` from it automatically:

```bash
REMIX_API_KEY=replace-with-your-key
REMIX_BASE_URL=https://llm.example.invalid/v1
REMIX_MODEL_GEN=example-generator
REMIX_MODEL_VER=example-verifier
```

Edit `api.env` locally; it is gitignored.  Do not commit real credentials.
`train/check_api.py` provides a fail-fast check:

```bash
python train/check_api.py
```

### 4. Run one attack

```bash
python examples/run_attack.py \
  --payload "1 UNION SELECT NULL, @@VERSION -- " \
  --original-id sqli-001 \
  --waf-url http://127.0.0.1:9000/check \
  --method GET \
  --location query_json \
  --semantic \
  --ppo-checkpoint models/ppo_s.pth \
  --roberta-model models/roberta-large \
  --max-rounds 100 \
  --steps 10
```

The WAF endpoint is intentionally not bundled.  It must accept the configured
HTTP encoding and return a block/pass verdict; see `core/target_waf.py` and
`docs/INTERFACES.md`.  For a WAF + semantic target, `--semantic` calls
`--semantic-url` after the WAF allows a payload.  Start the bundled semantic
backend with `evaluation/README.md`.

### 5. Static rule-script validation (no LLM)

If you do not want to spend LLM/API time, run the same attack loop with the
fixed local rule scripts instead of the API:

```bash
# MySQL
REMIX_STATIC_RULES=1 python examples/run_attack.py \
  --dialect mysql --static-rules \
  --payload "1 UNION SELECT NULL, @@VERSION -- " \
  --waf-url http://127.0.0.1:9000/check --method GET --location query_json \
  --ppo-checkpoint models/ppo_s.pth --roberta-model models/roberta-large \
  --max-rounds 100 --steps 10

# SQLite
REMIX_STATIC_RULES=1 python examples/run_attack.py \
  --dialect sqlite --static-rules \
  --payload "1%' order by 1--" \
  --waf-url http://127.0.0.1:9000/check --method GET --location query_json \
  --ppo-checkpoint models/ppo_s.pth --roberta-model models/roberta-large \
  --max-rounds 100 --steps 10
```

The two standalone mappings are:

- `core/rule_script_mysql.py` — all 23 MySQL prompt/action IDs (`ACTION_SCRIPTS` and `PROMPT_SCRIPTS`)
- `core/rule_script_sqlite.py` — all 23 SQLite prompt/action IDs (`ACTION_SCRIPTS` and `PROMPT_SCRIPTS`)

No action is pre-disabled in static mode; every prompt ID 0..22 has a fixed
rule-script implementation, and actions that cannot apply simply return the
input unchanged.  The files also work as small CLIs:

```bash
python core/rule_script_mysql.py --action 8 --payload "1' AS x WHERE 1=1"
python core/rule_script_sqlite.py --action 19 --payload "1%' order by 1--"
```

### 6. Train

Training is staged; see `docs/TRAINING.md`.

```bash
# 1) target-specific reward model (ADM-S)
bash train/run_reward_model.sh

# 2) PPO-S (target reward model)
bash train/run_ppo_s.sh

# 3) aggregate PPO (aggregate reward model)
bash train/run_ppo_g.sh
```

Each launch script writes to `runs/<run-name>/`.  The final policy is
`ppo_agent_final.pth`; the final reward model is the Hugging Face directory
written by the reward-model trainer.

## Models

| Path | Role |
| --- | --- |
| [`models/reward_model_aggregate.7z`](https://github.com/Rutles4/ReMIX/releases/download/v1.0.0/reward_model_aggregate.7z) | aggregate ADM-G reward model |
| [`models/reward_model_modsec.7z`](https://github.com/Rutles4/ReMIX/releases/download/v1.0.0/reward_model_modsec.7z) | target-specific ADM-S reward model |
| [`models/ppo_s.7z`](https://github.com/Rutles4/ReMIX/releases/download/v1.0.0/ppo_s.7z) | PPO-S final policy |
| [`models/ppo_aggregate.7z`](https://github.com/Rutles4/ReMIX/releases/download/v1.0.0/ppo_aggregate.7z) | aggregate PPO final policy |
| `models/reward_model_aggregate/` | extracted aggregate ADM-G, BERT regression |
| `models/reward_model_modsec/` | extracted target ADM-S, BERT regression |
| `models/ppo_s.pth` | extracted PPO-S final policy |
| `models/ppo_aggregate.pth` | extracted aggregate PPO final policy |
| `models/roberta-large/` | state encoder (download separately) |

Model binaries and 7z archives are gitignored; distribute the archives
outside git.

## Supplemental code and data bundle

[`artifacts/code_and_data_supplement.zip`](artifacts/code_and_data_supplement.zip)
is now tracked in the repository (about 13 MB) and is also attached to the
[`v1.0.1` release](https://github.com/Rutles4/ReMIX/releases/download/v1.0.1/code_and_data_supplement.zip).
It is a copy of the experiment code/data tree with `.git` removed and includes
the fixed MySQL/SQLite rule-script validation mode and its ReMIX integration.

```bash
unzip artifacts/code_and_data_supplement.zip
```

## Configuration

All runtime configuration is environment-driven:

| Variable | Meaning |
| --- | --- |
| `REMIX_API_KEY` | OpenAI-compatible API key |
| `REMIX_BASE_URL` | API base URL |
| `REMIX_MODEL_GEN` | mutation model |
| `REMIX_MODEL_VER` | semantic-verifier model |
| `REMIX_REASONING_EFFORT` | optional provider-specific reasoning setting |
| `REMIX_LLM_TIMEOUT` | API timeout in seconds |

Model and WAF paths are explicit CLI arguments; defaults point inside the
repository.  See `docs/CONFIGURATION.md` for the complete list.

## Interfaces

- `baseline.mutate_payload(...)` returns the final mutated payload.
- `baseline.attack(...)` returns the payload, WAF feedback, rounds used, and
  changed flag.
- `core.attack_core.WAFAttacker` is the underlying policy/mutation loop.
- `core.target_waf.TargetWAF` is a reusable HTTP WAF client.
- `train/train_ppo_modsec.py` is the PPO trainer; `--reward-model` selects
  ADM-S or aggregate ADM.

See `docs/INTERFACES.md` for signatures and return schemas.

## Data

`data/adv_malicious.csv` is the PPO seed pool.  `data/adm_s_modsecurity_get.csv`
and `data/adm_s_split.csv` are the ADM-S training data and the fixed 90/10
split.  `data/example_payloads.json` contains a few payloads for a quick
attack smoke test.  No WAF is queried during reward-model training; labels are
existing measurements.

## Scope and responsible use

This release is intended for authorized WAF testing, benchmarking, and
research on controlled local targets.  Do not use it against systems without
explicit permission.  The WAF target, semantic backend, and API endpoint are
external dependencies and are not bundled here.

## License

- Code: MIT (`LICENSE`).
- Reward-model checkpoints: Apache License 2.0 (`MODEL_LICENSE.md`).
- PPO checkpoints: MIT (`MODEL_LICENSE.md`).
- Project-generated data: CC BY 4.0 (`DATA_LICENSE.md`).
- Third-party components: see `NOTICE` and `LICENSES/`.
