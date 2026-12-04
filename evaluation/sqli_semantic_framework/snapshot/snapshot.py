import json
import os
import sys
from typing import Any, Dict, List, Tuple

try:
    from db.db_factory import get_connection
except ModuleNotFoundError:
    sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
    from db.db_factory import get_connection


def _normalize_rows(columns: List[str], rows: List[Tuple[Any, ...]]) -> List[Dict[str, Any]]:
    normalized: List[Dict[str, Any]] = []
    for row in rows:
        normalized.append({column: value for column, value in zip(columns, row)})
    return normalized


def _list_tables_mysql(cursor) -> List[str]:
    cursor.execute(
        """
        SELECT table_name
        FROM information_schema.tables
        WHERE table_schema = DATABASE()
        ORDER BY table_name
        """
    )
    return [row[0] for row in cursor.fetchall()]


def _describe_table_mysql(cursor, table: str) -> Dict[str, Any]:
    cursor.execute(
        """
        SELECT column_name, column_type, is_nullable, column_default, column_key
        FROM information_schema.columns
        WHERE table_schema = DATABASE()
          AND table_name = %s
        ORDER BY ordinal_position
        """,
        (table,),
    )
    schema_rows = cursor.fetchall()
    columns = [row[0] for row in schema_rows]
    schema = [
        {
            "name": row[0],
            "type": row[1],
            "nullable": row[2] == "YES",
            "default": row[3],
            "primary_key": row[4] == "PRI",
        }
        for row in schema_rows
    ]
    cursor.execute(f"SELECT * FROM `{table}`")
    data_rows = cursor.fetchall()
    return {"schema": schema, "rows": _normalize_rows(columns, data_rows)}


def dump_state(dialect: str = "mysql") -> Dict:
    normalized_dialect = dialect.strip().lower()
    if normalized_dialect not in {"mysql", "mariadb"}:
        raise ValueError("This framework only supports MySQL state snapshots")

    connection = get_connection("mysql")
    try:
        cursor = connection.cursor()
        try:
            tables = _list_tables_mysql(cursor)
            table_data = {table: _describe_table_mysql(cursor, table) for table in tables}
            return {"tables": tables, "data": table_data}
        finally:
            cursor.close()
    finally:
        connection.close()


def main() -> None:
    try:
        result = dump_state("mysql")
        print(json.dumps(result, indent=2, ensure_ascii=False, default=str))
    except Exception as exc:
        print(json.dumps({"success": False, "error": str(exc)}, indent=2, ensure_ascii=False))


if __name__ == "__main__":
    main()