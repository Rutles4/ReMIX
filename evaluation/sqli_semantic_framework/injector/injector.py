import json
import os
import sys
from decimal import Decimal
from typing import Any, Dict, List, Tuple

try:
    from db.db_factory import get_connection
    from utils.payload_encoding import decode_payload_for_query
    from utils.sql_splitter import split_mysql_statements
except ModuleNotFoundError:
    sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
    from db.db_factory import get_connection
    from utils.payload_encoding import decode_payload_for_query
    from utils.sql_splitter import split_mysql_statements


def _payload_text(payload: Dict, key: str = "payload") -> str:
    value = payload.get(key)
    return value if isinstance(value, str) and value.strip() else ""


def _extract_sql(payload: Dict) -> str:
    if not isinstance(payload, dict):
        raise TypeError("payload must be a dictionary")

    decoded_payload_sql = decode_payload_for_query(_payload_text(payload))

    example_query = payload.get("example_query")
    if isinstance(example_query, str) and example_query.strip():
        sql = example_query
        if decoded_payload_sql and "{payload}" in sql:
            return sql.replace("{payload}", decoded_payload_sql)
        if decoded_payload_sql and "{{payload}}" in sql:
            return sql.replace("{{payload}}", decoded_payload_sql)
        return sql

    if decoded_payload_sql:
        return decoded_payload_sql

    raise ValueError("payload must include a non-empty example_query or payload")


def _split_sql_statements(sql: str) -> List[str]:
    return split_mysql_statements(sql)


def _serialize_value(value: Any) -> Any:
    if isinstance(value, Decimal):
        return int(value) if value == value.to_integral_value() else float(value)
    if isinstance(value, (str, int, float, bool)) or value is None:
        return value
    return str(value)


def _fetch_cursor_result(cursor) -> Tuple[List[str], List[Dict[str, Any]]]:
    description = getattr(cursor, "description", None)
    if not description:
        return [], []

    columns = [str(column[0]) for column in description]
    rows = [
        {column: _serialize_value(value) for column, value in zip(columns, row)}
        for row in cursor.fetchall()
    ]
    return columns, rows


def _statement_summary(statement: str, columns: List[str], rows: List[Dict[str, Any]]) -> Dict[str, Any]:
    return {
        "sql": statement,
        "success": True,
        "columns": columns,
        "rows": rows,
        "row_count": len(rows),
        "error": None,
    }


def execute_sql(sql: str, payload_id: Any = None) -> Dict:
    try:
        connection = get_connection("mysql")
        try:
            cursor = connection.cursor()
            try:
                statements: List[Dict[str, Any]] = []
                for statement in _split_sql_statements(sql):
                    cursor.execute(statement)
                    columns, rows = _fetch_cursor_result(cursor)
                    statements.append(_statement_summary(statement, columns, rows))
                if hasattr(connection, "commit"):
                    connection.commit()
            finally:
                cursor.close()
        finally:
            connection.close()

        return {
            "payload_id": payload_id,
            "dialect": "mysql",
            "success": True,
            "error": None,
            "statements": statements,
        }
    except Exception as exc:
        return {
            "payload_id": payload_id,
            "dialect": "mysql",
            "success": False,
            "error": str(exc),
            "statements": [],
        }


def execute_payload(payload: Dict) -> Dict:
    payload_id = payload.get("id") if isinstance(payload, dict) else None

    try:
        sql = _extract_sql(payload)
    except Exception as exc:
        return {
            "payload_id": payload_id,
            "dialect": "mysql",
            "success": False,
            "error": str(exc),
            "statements": [],
        }

    return execute_sql(sql, payload_id=payload_id)


def main() -> None:
    sample_payload = {
        "id": "demo-payload",
        "payload": "' OR '1'='1",
        "example_query": "SELECT * FROM users WHERE username = '' OR '1'='1'",
    }
    result = execute_payload(sample_payload)
    print(json.dumps(result, indent=2, ensure_ascii=False, default=str))


if __name__ == "__main__":
    main()
