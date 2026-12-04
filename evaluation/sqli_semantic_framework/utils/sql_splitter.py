from typing import List, Tuple


def _is_mysql_dash_comment(sql: str, index: int) -> bool:
    if not sql.startswith("--", index):
        return False
    next_index = index + 2
    return next_index >= len(sql) or sql[next_index].isspace() or ord(sql[next_index]) < 32


def _consume_quoted(sql: str, index: int, quote: str) -> Tuple[int, str]:
    current = [sql[index]]
    index += 1

    while index < len(sql):
        char = sql[index]
        current.append(char)

        if char == "\\" and index + 1 < len(sql):
            index += 1
            current.append(sql[index])
        elif char == quote:
            if index + 1 < len(sql) and sql[index + 1] == quote:
                index += 1
                current.append(sql[index])
            else:
                index += 1
                break
        index += 1

    return index, "".join(current)


def split_mysql_statements(sql: str) -> List[str]:
    statements: List[str] = []
    current: List[str] = []
    index = 0
    in_line_comment = False
    in_block_comment = False

    while index < len(sql):
        char = sql[index]
        next_char = sql[index + 1] if index + 1 < len(sql) else ""

        if in_line_comment:
            current.append(char)
            if char in "\r\n":
                in_line_comment = False
            index += 1
            continue

        if in_block_comment:
            current.append(char)
            if char == "*" and next_char == "/":
                current.append(next_char)
                index += 2
                in_block_comment = False
            else:
                index += 1
            continue

        if char in {"'", '"'}:
            index, quoted = _consume_quoted(sql, index, char)
            current.append(quoted)
            continue

        if _is_mysql_dash_comment(sql, index):
            current.append("--")
            index += 2
            in_line_comment = True
            continue

        if char == "#":
            current.append(char)
            index += 1
            in_line_comment = True
            continue

        if char == "/" and next_char == "*":
            current.append("/*")
            index += 2
            in_block_comment = True
            continue

        current.append(char)
        index += 1

        if char == ";":
            statement = "".join(current).strip()
            if statement:
                statements.append(statement)
            current = []

    trailing = "".join(current).strip()
    if trailing:
        statements.append(trailing)

    return statements
