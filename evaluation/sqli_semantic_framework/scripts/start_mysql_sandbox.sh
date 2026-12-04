#!/usr/bin/env bash
set -euo pipefail

PROJECT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
SANDBOX_DIR="${PROJECT_DIR}/.sandbox/mysql"
DATA_DIR="${SANDBOX_DIR}/data"
RUN_DIR="${SANDBOX_DIR}/run"
LOG_DIR="${SANDBOX_DIR}/log"
PORT=3306

mkdir -p "${DATA_DIR}" "${RUN_DIR}" "${LOG_DIR}"

if mysqladmin --protocol=tcp -h127.0.0.1 -P"${PORT}" -uroot -proot ping >/dev/null 2>&1; then
    echo "MySQL sandbox already running."
    exit 0
fi

if [[ ! -d "${DATA_DIR}/mysql" ]]; then
    mysqld --no-defaults --initialize-insecure --user=root --datadir="${DATA_DIR}"
fi

mysqld --no-defaults --daemonize --user=root --datadir="${DATA_DIR}" --socket="${RUN_DIR}/mysql.sock" --pid-file="${RUN_DIR}/mysql.pid" --log-error="${LOG_DIR}/error.log" --bind-address=127.0.0.1 --port="${PORT}" --mysqlx=OFF

for _ in {1..30}; do
    if mysqladmin --protocol=tcp -h127.0.0.1 -P"${PORT}" -uroot -proot ping >/dev/null 2>&1 || mysqladmin --protocol=tcp -h127.0.0.1 -P"${PORT}" -uroot ping >/dev/null 2>&1; then
        break
    fi
    sleep 0.2
done

if mysql --protocol=tcp -h127.0.0.1 -P"${PORT}" -uroot -e "SELECT 1" >/dev/null 2>&1; then
    mysql --protocol=tcp -h127.0.0.1 -P"${PORT}" -uroot <<'SQL'
ALTER USER 'root'@'localhost' IDENTIFIED WITH mysql_native_password BY 'root';
CREATE USER IF NOT EXISTS 'root'@'127.0.0.1' IDENTIFIED WITH mysql_native_password BY 'root';
GRANT ALL PRIVILEGES ON *.* TO 'root'@'127.0.0.1';
FLUSH PRIVILEGES;
SQL
fi

mysqladmin --protocol=tcp -h127.0.0.1 -P"${PORT}" -uroot -proot ping
python3 "${PROJECT_DIR}/main.py" reset >/dev/null
echo "MySQL sandbox ready on 127.0.0.1:${PORT}."
