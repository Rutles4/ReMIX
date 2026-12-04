# Evaluation

This directory contains the MySQL-backed semantic verifier used by ReMIX for
WAF + semantic evaluation.

```text
evaluation/
└── sqli_semantic_framework/
    ├── api.py                 # FastAPI semantic backend (port 9100)
    ├── TargetWAF.py           # standalone four-encoding WAF client
    ├── verifier/              # semantic comparison and SQL signals
    ├── data/mysql_payloads.json
    ├── environments/          # MySQL init SQL and compose helper
    ├── scripts/               # MySQL sandbox launcher
    └── README.md              # framework-level documentation
```

## What it does

For an original payload id and a mutated payload:

1. the WAF inspects the mutated payload first;
2. only if the WAF allows it, the semantic backend executes the original and
   mutated queries against a real MySQL database;
3. the two executions are compared and the backend returns
   `semantic_checked` and `semantic_equivalent`.

ReMIX consumes this endpoint through `core.target_waf.TargetWAF` when
`semantic=True`.

## Requirements

- Python 3.10+
- MySQL 8.x (`mysqld`, `mysql`, `mysqladmin`)
- The dependencies in `evaluation/sqli_semantic_framework/requirements.txt`

```bash
pip install -r evaluation/sqli_semantic_framework/requirements.txt
```

## Start the semantic backend

From the repository root:

```bash
# 1) local MySQL sandbox (binds 127.0.0.1:3306; data in .sandbox/)
cd evaluation/sqli_semantic_framework
./scripts/start_mysql_sandbox.sh

# 2) semantic API (binds 127.0.0.1:9100)
cd ../..
python3 -m uvicorn api:app \
  --app-dir evaluation/sqli_semantic_framework \
  --host 127.0.0.1 --port 9100
```

Health check:

```bash
curl http://127.0.0.1:9100/healthz
```

Expected: `status=ready` and `dataset_records=115`.

## Use with ReMIX

```bash
python examples/run_attack.py \
  --payload "1 UNION SELECT NULL, @@VERSION -- " \
  --original-id sqli-001 \
  --waf-url http://127.0.0.1:9000/check \
  --method GET --location query_json \
  --semantic \
  --semantic-url http://127.0.0.1:9100/execute \
  --ppo-checkpoint models/ppo_s.pth \
  --roberta-model models/roberta-large
```

The `original_id` must exist in `data/mysql_payloads.json`; the WAF receives
only `id`, and `original_id` is isolation metadata used after a pass.

## Data and state

- `data/mysql_payloads.json`: 115 payload records with id, query template and
  semantic type.
- `environments/init_scripts/mysql_init.sql`: baseline `sqli_lab` schema/data.
- `.sandbox/`, `logs/`, and `results/` are runtime output and are gitignored.
- The default local database account is `root/root` on `127.0.0.1:3306`;
  change `config/db_config.yaml` for another local MySQL.

## Standalone framework docs

See `evaluation/sqli_semantic_framework/README.md` for the four HTTP encodings,
`TargetWAF` usage, and the verifier internals.
