import json
import os
import sys
from functools import lru_cache
from typing import Any, Dict, Tuple

try:
    from db.db_factory import get_mysql_server_connection
    from utils.sql_splitter import split_mysql_statements
except ModuleNotFoundError:
    sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
    from db.db_factory import get_mysql_server_connection
    from utils.sql_splitter import split_mysql_statements


_BASE_DIR = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
_INIT_SCRIPT_DIR = os.path.join(_BASE_DIR, "environments", "init_scripts")
_MYSQL_INIT_SCRIPT = os.path.join(_INIT_SCRIPT_DIR, "mysql_init.sql")


@lru_cache(maxsize=8)
def _read_text(path: str) -> str:
    with open(path, "r", encoding="utf-8") as file:
        return file.read()


@lru_cache(maxsize=8)
def _split_generic_sql(script: str) -> Tuple[str, ...]:
    return tuple(split_mysql_statements(script))


def _execute_mysql_script(script_path: str) -> int:
    if not os.path.isfile(script_path):
        raise FileNotFoundError(f"SQL script not found: {script_path}")

    script = _read_text(script_path)
    connection = get_mysql_server_connection()
    try:
        cursor = connection.cursor()
        try:
            executed = 0
            for statement in _split_generic_sql(script):
                if statement.strip():
                    cursor.execute(statement)
                    executed += 1

            if hasattr(connection, "commit"):
                connection.commit()
            return executed
        finally:
            cursor.close()
    finally:
        connection.close()


def get_mysql_init_script_path(script_path: str = "") -> str:
    if isinstance(script_path, str) and script_path.strip():
        return script_path
    return _MYSQL_INIT_SCRIPT


def init_mysql_database(script_path: str = "") -> Dict[str, Any]:
    resolved_script = get_mysql_init_script_path(script_path)
    executed_statements = _execute_mysql_script(resolved_script)
    return {
        "success": True,
        "dialect": "mysql",
        "action": "init",
        "script": resolved_script,
        "executed_statements": executed_statements,
    }


def reset_mysql_database(script_path: str = "") -> Dict[str, Any]:
    result = init_mysql_database(script_path)
    result["action"] = "reset"
    return result


def reset_db(dialect: str = "mysql") -> Dict[str, Any]:
    if not isinstance(dialect, str) or dialect.strip().lower() not in {"mysql", "mariadb"}:
        raise ValueError("This framework only supports resetting the MySQL test database")
    return reset_mysql_database()


def example_usage() -> None:
    """Demonstrate how to initialize the MySQL test database."""
    init_result = init_mysql_database()
    print(json.dumps(init_result, indent=2, ensure_ascii=False))


if __name__ == "__main__":
    example_usage()
