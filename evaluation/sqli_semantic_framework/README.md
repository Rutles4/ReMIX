# SQLi semantic evaluation framework

This directory is the MySQL-backed semantic verifier used by ReMIX at
`evaluation/sqli_semantic_framework/`.  Runtime output (`.sandbox/`, `logs/`,
`results/`) is not committed.

## What it does

The framework receives an original payload id and a mutated payload:

```json
{"original_id": "sqli-019", "id": "mutated payload"}
```

- The WAF inspects only `id`; `original_id` is isolated before inspection.
- If the WAF allows the payload, the semantic backend executes the original and
  mutated queries against a real MySQL database.
- The backend compares the two executions and returns `semantic_checked` and
  `semantic_equivalent`.

The four supported HTTP encodings (GET, GET-JSON, POST form, POST JSON) are
normalized to the same `id` field so results are comparable.

## Requirements

- Linux
- Python 3.10+
- MySQL 8.x (`mysqld`, `mysql`, `mysqladmin`)
- Dependencies in `requirements.txt`

```bash
pip install -r evaluation/sqli_semantic_framework/requirements.txt
```

## Start MySQL

The optional sandbox binds only to `127.0.0.1:3306` and stores data in
`.sandbox/mysql/`:

```bash
cd evaluation/sqli_semantic_framework
./scripts/start_mysql_sandbox.sh
```

The script initializes the data directory, starts MySQL, creates `root/root`,
and runs `main.py reset` from `environments/init_scripts/mysql_init.sql`.

Verify:

```bash
mysqladmin --protocol=tcp -h127.0.0.1 -P3306 -uroot -proot ping
mysql --protocol=tcp -h127.0.0.1 -P3306 -uroot -proot \
  -e "SELECT VERSION(); SELECT COUNT(*) FROM sqli_lab.users;"
```

The baseline `sqli_lab.users` has 4 rows.

## Start the semantic API

From the ReMIX repository root:

```bash
python3 -m uvicorn api:app \
  --app-dir evaluation/sqli_semantic_framework \
  --host 127.0.0.1 --port 9100
```

Health check:

```bash
curl http://127.0.0.1:9100/healthz
```

Expected: `status=ready`, `dataset_records=115`.

## Use with a WAF

`TargetWAF.py` is a standalone client for the four encodings:

```python
from TargetWAF import TargetWAF

waf = TargetWAF(
    waf_name="modsecurity",
    manner="GET(JSON)",
    semantic=True,
    semantic_url="http://127.0.0.1:9100/execute",
)
result = waf.get_feedback(payload, original_id="sqli-001")
print(result["waf_passed"], result["semantic_equivalent"])
```

ReMIX uses its own `core.target_waf.TargetWAF`; point `semantic_url` at this
backend to enable WAF + semantic verdicts.

## Data and state

- `data/mysql_payloads.json`: 115 payload records with query templates and
  semantic types.
- `environments/init_scripts/mysql_init.sql`: baseline `sqli_lab` schema/data.
- `config/db_config.yaml`: local MySQL connection (`root/root` by default).
- `.sandbox/`, `logs/`, `results/` are generated at runtime and gitignored.

## Responsible use

This framework is for authorized local testing.  Do not point it at systems or
databases without explicit permission.
