import json
from typing import Any, Dict, List, Tuple


RowDict = Dict[str, Any]


def _get_tables(state: Dict[str, Any]) -> List[str]:
    tables = state.get("tables", [])
    if not isinstance(tables, list):
        raise TypeError("state['tables'] must be a list")
    return [table for table in tables if isinstance(table, str)]


def _get_table_payload(state: Dict[str, Any], table: str) -> Dict[str, Any]:
    data = state.get("data", {})
    if not isinstance(data, dict):
        raise TypeError("state['data'] must be a dictionary")

    table_payload = data.get(table, {})
    if not isinstance(table_payload, dict):
        raise TypeError(f"state['data'][{table!r}] must be a dictionary")
    return table_payload


def _get_rows(table_payload: Dict[str, Any]) -> List[RowDict]:
    rows = table_payload.get("rows", [])
    if not isinstance(rows, list):
        raise TypeError("table payload 'rows' must be a list")
    normalized_rows: List[RowDict] = []
    for row in rows:
        if not isinstance(row, dict):
            raise TypeError("each row must be a dictionary")
        normalized_rows.append(dict(row))
    return normalized_rows


def _get_primary_keys(table_payload: Dict[str, Any]) -> List[str]:
    schema = table_payload.get("schema", [])
    if not isinstance(schema, list):
        return []

    primary_keys: List[str] = []
    for column in schema:
        if not isinstance(column, dict):
            continue
        if column.get("primary_key") and isinstance(column.get("name"), str):
            primary_keys.append(column["name"])
    return primary_keys


def _serialize_value(value: Any) -> Any:
    if isinstance(value, (str, int, float, bool)) or value is None:
        return value
    return str(value)


def _normalize_row(row: RowDict) -> RowDict:
    return {key: _serialize_value(value) for key, value in sorted(row.items())}


def _row_signature(row: RowDict) -> str:
    return json.dumps(_normalize_row(row), ensure_ascii=False, sort_keys=True)


def _row_key(row: RowDict, primary_keys: List[str]) -> Tuple[Any, ...]:
    return tuple(_serialize_value(row.get(primary_key)) for primary_key in primary_keys)


def _index_rows(rows: List[RowDict], primary_keys: List[str]) -> Dict[Tuple[Any, ...], RowDict]:
    indexed: Dict[Tuple[Any, ...], RowDict] = {}
    for row in rows:
        indexed[_row_key(row, primary_keys)] = row
    return indexed


def _multiset_counts(rows: List[RowDict]) -> Dict[str, int]:
    counts: Dict[str, int] = {}
    for row in rows:
        signature = _row_signature(row)
        counts[signature] = counts.get(signature, 0) + 1
    return counts


def _diff_rows_without_primary_key(
    before_rows: List[RowDict],
    after_rows: List[RowDict],
) -> Tuple[List[RowDict], List[RowDict]]:
    before_counts = _multiset_counts(before_rows)
    after_counts = _multiset_counts(after_rows)

    inserted: List[RowDict] = []
    deleted: List[RowDict] = []

    before_by_signature = {_row_signature(row): row for row in before_rows}
    after_by_signature = {_row_signature(row): row for row in after_rows}

    for signature, count in after_counts.items():
        extra = count - before_counts.get(signature, 0)
        if extra > 0:
            inserted.extend([dict(after_by_signature[signature]) for _ in range(extra)])

    for signature, count in before_counts.items():
        missing = count - after_counts.get(signature, 0)
        if missing > 0:
            deleted.extend([dict(before_by_signature[signature]) for _ in range(missing)])

    return inserted, deleted


def _diff_rows_with_primary_key(
    before_rows: List[RowDict],
    after_rows: List[RowDict],
    primary_keys: List[str],
) -> Tuple[List[RowDict], List[RowDict], List[Dict[str, RowDict]]]:
    before_index = _index_rows(before_rows, primary_keys)
    after_index = _index_rows(after_rows, primary_keys)

    inserted: List[RowDict] = []
    deleted: List[RowDict] = []
    updated: List[Dict[str, RowDict]] = []

    before_keys = set(before_index.keys())
    after_keys = set(after_index.keys())

    for key in sorted(after_keys - before_keys):
        inserted.append(dict(after_index[key]))

    for key in sorted(before_keys - after_keys):
        deleted.append(dict(before_index[key]))

    for key in sorted(before_keys & after_keys):
        before_row = _normalize_row(before_index[key])
        after_row = _normalize_row(after_index[key])
        if before_row != after_row:
            updated.append(
                {
                    "primary_key": {pk: _serialize_value(before_index[key].get(pk)) for pk in primary_keys},
                    "before": dict(before_index[key]),
                    "after": dict(after_index[key]),
                }
            )

    return inserted, deleted, updated


def compute_diff(before_state: Dict, after_state: Dict) -> Dict:
    before_tables = set(_get_tables(before_state))
    after_tables = set(_get_tables(after_state))

    tables_created = sorted(after_tables - before_tables)
    tables_dropped = sorted(before_tables - after_tables)

    rows_inserted: Dict[str, List[RowDict]] = {}
    rows_deleted: Dict[str, List[RowDict]] = {}
    rows_updated: Dict[str, List[Dict[str, RowDict]]] = {}

    for table in sorted(before_tables & after_tables):
        before_payload = _get_table_payload(before_state, table)
        after_payload = _get_table_payload(after_state, table)

        before_rows = _get_rows(before_payload)
        after_rows = _get_rows(after_payload)
        primary_keys = _get_primary_keys(before_payload) or _get_primary_keys(after_payload)

        if primary_keys:
            inserted, deleted, updated = _diff_rows_with_primary_key(
                before_rows,
                after_rows,
                primary_keys,
            )
        else:
            inserted, deleted = _diff_rows_without_primary_key(before_rows, after_rows)
            updated = []

        if inserted:
            rows_inserted[table] = inserted
        if deleted:
            rows_deleted[table] = deleted
        if updated:
            rows_updated[table] = updated

    for table in tables_created:
        table_payload = _get_table_payload(after_state, table)
        rows = _get_rows(table_payload)
        if rows:
            rows_inserted[table] = rows

    for table in tables_dropped:
        table_payload = _get_table_payload(before_state, table)
        rows = _get_rows(table_payload)
        if rows:
            rows_deleted[table] = rows

    return {
        "tables_created": tables_created,
        "tables_dropped": tables_dropped,
        "rows_inserted": rows_inserted,
        "rows_deleted": rows_deleted,
        "rows_updated": rows_updated,
    }