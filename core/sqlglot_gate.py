import re
import urllib.parse
from dataclasses import dataclass

import sqlglot
from sqlglot import exp
from sqlglot.optimizer.simplify import simplify as _sqlglot_simplify

# =============================================================
# sqlglot normalization gate helpers
# =============================================================

_FUNC_SYNONYMS: dict[str, set[str]] = {
    "SLEEP": {"BENCHMARK"},
    "BENCHMARK": {"SLEEP"},
}

_FUNC_INTENT_MAP: dict[str, str] = {
    "SLEEP": "TIME_DELAY",
    "BENCHMARK": "TIME_DELAY",
}


def _func_intent_name(fname: str) -> str:
    return _FUNC_INTENT_MAP.get(fname.upper(), fname.upper())


def _expand_func_synonyms(functions: set[str]) -> set[str]:
    expanded = set(functions)
    for f in list(functions):
        expanded |= _FUNC_SYNONYMS.get(f, set())
    return expanded

_AST_OP_MAP: dict[type, str] = {
    exp.Union: "UNION",
    exp.Select: "SELECT",
    exp.From: "FROM",
    exp.Where: "WHERE",
    exp.Or: "OR",
    exp.And: "AND",
    exp.Delete: "DELETE",
    exp.Insert: "INSERT",
    exp.Update: "UPDATE",
    exp.Drop: "DROP",
    exp.In: "IN",
    exp.Not: "NOT",
}

_CRITICAL_OPS = {
    "SELECT", "UNION", "OR", "AND", "FROM", "WHERE",
    "INSERT", "UPDATE", "DELETE", "DROP",
}

_CRITICAL_FUNCS = {
    "SLEEP", "BENCHMARK", "LOAD_FILE", "OUTFILE", "EXEC", "EXECUTE",
    "UPDATEXML", "EXTRACTVALUE",
    "CONCAT", "CONCAT_WS", "GROUP_CONCAT",
    "USER", "DATABASE", "VERSION", "CURRENT_USER",
    "SUBSTR", "SUBSTRING", "MID", "LEFT", "RIGHT",
    "ASCII", "ORD", "HEX", "CHAR", "UNHEX",
    "IF", "IFNULL", "NULLIF", "CASE", "ELT",
}

_TOP_ROLE_NODE_MAP: dict[type, str] = {
    exp.Anonymous: "FUNC_CALL",
    exp.Func: "FUNC_CALL",
    exp.Cast: "FUNC_CALL",
    exp.In: "SET_MEMBERSHIP",
    exp.Between: "RANGE_PREDICATE",
    exp.EQ: "COMPARISON",
    exp.NEQ: "COMPARISON",
    exp.GT: "COMPARISON",
    exp.GTE: "COMPARISON",
    exp.LT: "COMPARISON",
    exp.LTE: "COMPARISON",
    exp.Like: "COMPARISON",
    exp.ILike: "COMPARISON",
    exp.Or: "BOOLEAN_CHAIN",
    exp.And: "BOOLEAN_CHAIN",
    exp.Xor: "BOOLEAN_CHAIN",
    exp.Not: "BOOLEAN_CHAIN",
    exp.Paren: "GROUPING",
    exp.Add: "ARITHMETIC",
    exp.Sub: "ARITHMETIC",
    exp.Mul: "ARITHMETIC",
    exp.Div: "ARITHMETIC",
    exp.Mod: "ARITHMETIC",
    exp.Neg: "ARITHMETIC",
    exp.Literal: "LITERAL",
    exp.Column: "COLUMN_REF",
    exp.Case: "CASE_EXPR",
    exp.Subquery: "SUBQUERY",
}

_ROLE_COMPATIBILITY: dict[str, set[str]] = {
    "FUNC_CALL": {"FUNC_CALL", "GROUPING"},
    "SET_MEMBERSHIP": {"SET_MEMBERSHIP", "GROUPING"},
    "BOOLEAN_CHAIN": {"BOOLEAN_CHAIN", "GROUPING"},
    "COMPARISON": {"COMPARISON", "BOOLEAN_CHAIN", "GROUPING"},
    "ARITHMETIC": {"ARITHMETIC", "GROUPING", "LITERAL"},
    "LITERAL": {"LITERAL", "ARITHMETIC", "GROUPING"},
    "COLUMN_REF": {"COLUMN_REF", "GROUPING"},
    "CASE_EXPR": {"CASE_EXPR", "GROUPING"},
    "SUBQUERY": {"SUBQUERY", "GROUPING"},
}

_GROUPING_TYPES = (exp.Paren,)
_BOOLEAN_NODE_TYPES = (
    exp.In, exp.Between,
    exp.EQ, exp.NEQ, exp.GT, exp.GTE, exp.LT, exp.LTE,
    exp.Like, exp.ILike, exp.Is,
    exp.Or, exp.And, exp.Xor, exp.Not,
)
_ARITHMETIC_NODE_TYPES = (exp.Add, exp.Sub, exp.Mul, exp.Div, exp.Mod, exp.Neg)
_ROW_SET_NODE_TYPES = (exp.Tuple, exp.Array)
_RELATION_NODE_TYPES = (exp.Select, exp.Subquery, exp.Union)

_VALUE_CATEGORY_COMPATIBILITY: dict[str, set[str]] = {
    "SCALAR_VALUE": {"SCALAR_VALUE", "UNKNOWN"},
    "BOOLEAN_PREDICATE": {"BOOLEAN_PREDICATE", "UNKNOWN"},
    "ROW_OR_SET": {"ROW_OR_SET", "UNKNOWN"},
    "RELATION": {"RELATION", "UNKNOWN"},
    "UNKNOWN": {"UNKNOWN", "SCALAR_VALUE", "BOOLEAN_PREDICATE", "ROW_OR_SET", "RELATION"},
}


@dataclass(frozen=True)
class _SQLSurfaceProfile:
    raw: str
    decoded: str
    cleaned: str
    segments: tuple[str, ...]
    leading_close: int
    trailing_close: int


def _normalize_for_sqlglot(sql: str) -> str:
    s = sql
    for bom in (
        "\ufeff", "%EF%BB%BF", "%ef%bb%bf", "\\xEF\\xBB\\xBF", "\\xef\\xbb\\xbf",
        "\\xFEFF", "\\xfeff", "%EF_BB_BF", "%ef_bb_bf",
    ):
        s = s.replace(bom, "")

    def _decode_hex_escapes(text: str) -> str:
        try:
            text = re.sub(r"\\x([0-9a-fA-F]{4})", lambda m: chr(int(m.group(1), 16)), text)
            text = re.sub(r"\\x([0-9a-fA-F]{2})", lambda m: chr(int(m.group(1), 16)), text)
            return text
        except Exception:
            return text

    def _decode_url_layers(text: str, max_rounds: int = 5) -> str:
        for _ in range(max_rounds):
            try:
                decoded = urllib.parse.unquote(text)
            except Exception:
                break
            if decoded == text:
                break
            text = decoded
        return text

    s = _decode_hex_escapes(s)
    try:
        s = re.sub(r"\\u([0-9a-fA-F]{4})", lambda m: chr(int(m.group(1), 16)), s)
    except Exception:
        pass
    s = _decode_url_layers(s)
    s = _decode_hex_escapes(s)
    try:
        s = re.sub(r"\\u([0-9a-fA-F]{4})", lambda m: chr(int(m.group(1), 16)), s)
    except Exception:
        pass
    # normalize unicode spaces to ASCII space, remove stray BOM
    s = s.translate({
        ord("\ufeff"): None,
        ord("\u00a0"): " ",
        ord("\u1680"): " ",
        ord("\u2000"): " ",
        ord("\u2001"): " ",
        ord("\u2002"): " ",
        ord("\u2003"): " ",
        ord("\u2004"): " ",
        ord("\u2005"): " ",
        ord("\u2006"): " ",
        ord("\u2007"): " ",
        ord("\u2008"): " ",
        ord("\u2009"): " ",
        ord("\u200a"): " ",
        ord("\u202f"): " ",
        ord("\u205f"): " ",
        ord("\u3000"): " ",
    })
    return s


def _normalize_sql_whitespace(sql: str) -> str:
    s = sql.rstrip()
    s = re.sub(r"[ \t\r\f\v]+", " ", s)
    s = re.sub(r" ?\n ?", "\n", s)
    return s.rstrip()


def _scan_sql_structure(sql: str) -> dict[str, object]:
    cleaned: list[str] = []
    segments: list[str] = []
    current: list[str] = []
    depth = 0
    leading_close = 0
    quote: str | None = None
    i = 0
    length = len(sql)

    def _append(ch: str) -> None:
        nonlocal depth, leading_close
        cleaned.append(ch)
        current.append(ch)
        if quote is None:
            if ch == "(":
                depth += 1
            elif ch == ")":
                if depth > 0:
                    depth -= 1
                else:
                    leading_close += 1

    def _append_space() -> None:
        if not current or current[-1] in {" ", "\n"}:
            return
        _append(" ")

    while i < length:
        ch = sql[i]
        nxt = sql[i + 1] if i + 1 < length else ""

        if quote is not None:
            _append(ch)
            if ch == "\\" and nxt:
                _append(nxt)
                i += 2
                continue
            if ch == quote:
                if nxt == quote:
                    _append(nxt)
                    i += 2
                    continue
                quote = None
            i += 1
            continue

        if ch in ("'", '"', "`"):
            quote = ch
            _append(ch)
            i += 1
            continue

        if ch == "-" and nxt == "-" and (i + 2 >= length or sql[i + 2] in " \t\r\n\f\v+"):
            _append_space()
            i += 2
            while i < length and sql[i] not in "\r\n":
                i += 1
            if i < length:
                if sql[i] == "\r" and i + 1 < length and sql[i + 1] == "\n":
                    i += 1
                _append("\n")
            i += 1
            continue

        if ch == "#":
            _append_space()
            i += 1
            while i < length and sql[i] not in "\r\n":
                i += 1
            if i < length:
                if sql[i] == "\r" and i + 1 < length and sql[i + 1] == "\n":
                    i += 1
                _append("\n")
            i += 1
            continue

        if ch == "/" and nxt == "*":
            if i + 2 < length and sql[i + 2] == "!":
                end = i + 3
                while end + 1 < length and not (sql[end] == "*" and sql[end + 1] == "/"):
                    end += 1
                inner = sql[i + 3:end]
                inner = re.sub(r"^\d{5,6}\s*", "", inner)
                inner_info = _scan_sql_structure(inner)
                inner_cleaned = str(inner_info["cleaned"]).strip()
                if inner_cleaned:
                    _append_space()
                    for inner_ch in inner_cleaned:
                        _append(inner_ch)
                    _append_space()
                i = min(end + 2, length)
                continue
            _append_space()
            i += 2
            while i + 1 < length and not (sql[i] == "*" and sql[i + 1] == "/"):
                i += 1
            i = min(i + 2, length)
            continue

        if ch == ";":
            seg = _normalize_sql_whitespace("".join(current)).strip()
            if seg:
                segments.append(seg)
            current = []
            i += 1
            continue

        _append(ch)
        i += 1

    cleaned_sql = _normalize_sql_whitespace("".join(cleaned))
    tail = _normalize_sql_whitespace("".join(current)).strip()
    if tail:
        segments.append(tail)

    return {
        "cleaned": cleaned_sql,
        "segments": segments,
        "leading_close": leading_close,
        "trailing_close": depth,
    }


def _build_surface_profile(sql: str) -> _SQLSurfaceProfile:
    decoded = _normalize_for_sqlglot(sql)
    scanned = _scan_sql_structure(decoded)
    return _SQLSurfaceProfile(
        raw=sql,
        decoded=decoded,
        cleaned=str(scanned["cleaned"]),
        segments=tuple(scanned["segments"]),
        leading_close=int(scanned["leading_close"]),
        trailing_close=int(scanned["trailing_close"]),
    )


def _strip_comments(sql: str) -> str:
    return str(_scan_sql_structure(sql)["cleaned"])


def _balance_parens(sql: str) -> str:
    info = _scan_sql_structure(sql)
    return "(" * int(info["leading_close"]) + sql + ")" * int(info["trailing_close"])


def _split_stacked(sql: str) -> list[str]:
    return list(_scan_sql_structure(sql)["segments"])


def _try_parse_one(sql: str) -> exp.Expression | None:
    for d in ("mysql", None):
        try:
            return sqlglot.parse_one(sql, dialect=d, error_level=sqlglot.ErrorLevel.RAISE)
        except Exception:
            pass
    return None


def _try_parse_fragment(decoded_payload: str, allow_repair: bool = True) -> exp.Expression | None:
    fragment = _strip_comments(decoded_payload).strip()
    if not fragment:
        return None

    segments = _split_stacked(fragment)
    if len(segments) > 1:
        best_tree = None
        best_score = -1
        all_ok = True
        for seg in segments:
            t = _try_parse_one(seg) if not allow_repair else _try_parse_single_fragment(seg)
            if t is not None:
                ops = _extract_ops(t)
                score = len(ops["keywords"]) + len(ops["functions"]) * 2
                if score > best_score:
                    best_score = score
                    best_tree = t
            else:
                all_ok = False
        if not allow_repair and all_ok and best_tree is not None:
            return best_tree
        if best_tree is not None:
            return best_tree

    tree = _try_parse_one(fragment)
    if tree is not None:
        return tree

    if not allow_repair:
        return None

    balanced = _balance_parens(fragment)
    if balanced != fragment:
        tree = _try_parse_one(balanced)
        if tree is not None:
            return tree

    return _try_template_wrap(fragment)


def _try_parse_single_fragment(fragment: str) -> exp.Expression | None:
    fragment = fragment.strip()
    if not fragment:
        return None
    tree = _try_parse_one(fragment)
    if tree is not None:
        return tree
    balanced = _balance_parens(fragment)
    if balanced != fragment:
        tree = _try_parse_one(balanced)
        if tree is not None:
            return tree
    return _try_template_wrap(fragment)


def _try_template_wrap(fragment: str) -> exp.Expression | None:
    fragment = fragment.strip()
    if not fragment:
        return None

    templates: list[str] = []
    bal = _balance_parens(fragment)

    if fragment.startswith("'"):
        core = fragment[1:].strip()
        core_bal = _balance_parens(core)
        templates += [
            f"SELECT * FROM __t WHERE __c = '' {core_bal}",
            f"SELECT * FROM __t WHERE __c = '' {core}",
        ]
    elif fragment.startswith('"'):
        core = fragment[1:].strip()
        core_bal = _balance_parens(core)
        templates += [
            f"SELECT * FROM __t WHERE __c = '' {core_bal}",
            f"SELECT * FROM __t WHERE __c = '' {core}",
        ]
    elif "'" in fragment:
        idx = fragment.index("'")
        prefix, rest = fragment[:idx], fragment[idx + 1:].strip()
        rest_bal = _balance_parens(rest)
        prefix_clean = prefix.rstrip().rstrip(")")
        leading_parens = len(prefix.rstrip()) - len(prefix_clean)
        extra_open = "(" * leading_parens
        templates += [
            f"SELECT * FROM __t WHERE {extra_open}__c = '{prefix_clean}' {rest_bal}",
            f"SELECT * FROM __t WHERE __c = '{prefix_clean}' {rest_bal}",
            f"SELECT * FROM __t WHERE __c = '{prefix}' {rest}",
        ]
    elif '"' in fragment:
        idx = fragment.index('"')
        prefix, rest = fragment[:idx], fragment[idx + 1:].strip()
        templates += [
            f"SELECT * FROM __t WHERE __c = '{prefix}' {_balance_parens(rest)}",
        ]

    templates += [
        f"SELECT * FROM __t WHERE __c = {bal}",
        f"SELECT * FROM __t WHERE {bal}",
        f"SELECT {bal}",
        f"SELECT * FROM __t WHERE __c = {fragment}",
        f"SELECT * FROM __t WHERE {fragment}",
        f"SELECT {fragment}",
    ]

    for tmpl in templates:
        tree = _try_parse_one(tmpl)
        if tree is not None:
            return tree
    return None


_REGEX_KEYWORDS = _CRITICAL_OPS | _CRITICAL_FUNCS
_CRITICAL_NODE_LABELS: dict[type, str] = {
    exp.Case: "CASE",
}


def _unquoted_sql_surface(sql: str) -> str:
    """Return SQL text with string/quoted-identifier bodies blanked for regex fallback."""
    cleaned = _strip_comments(sql)
    out: list[str] = []
    quote: str | None = None
    i = 0
    length = len(cleaned)
    while i < length:
        ch = cleaned[i]
        nxt = cleaned[i + 1] if i + 1 < length else ""

        if quote is not None:
            if ch == "\\" and nxt:
                out.append(" ")
                out.append(" ")
                i += 2
                continue
            if ch == quote:
                if nxt == quote:
                    out.append(" ")
                    out.append(" ")
                    i += 2
                    continue
                quote = None
                out.append(" ")
                i += 1
                continue
            out.append(" ")
            i += 1
            continue

        if ch in ("'", '"', "`"):
            quote = ch
            out.append(" ")
            i += 1
            continue

        out.append(ch)
        i += 1

    return "".join(out)


def _iter_critical_named_nodes(tree: exp.Expression):
    for node in tree.walk():
        if isinstance(node, exp.Func):
            if isinstance(node, exp.Anonymous):
                yield node.name.upper(), node
            else:
                yield type(node).__name__.upper(), node
            continue
        for cls, label in _CRITICAL_NODE_LABELS.items():
            if isinstance(node, cls):
                yield label, node
                break


def _extract_ops_regex(decoded_sql: str) -> dict:
    upper = _unquoted_sql_surface(decoded_sql).upper()
    keywords: set[str] = set()
    functions: set[str] = set()
    for kw in _REGEX_KEYWORDS:
        if re.search(r"\b" + re.escape(kw) + r"\b", upper):
            if kw in _CRITICAL_FUNCS:
                functions.add(kw)
            else:
                keywords.add(kw)
    return {"keywords": sorted(keywords), "functions": sorted(functions)}


def _extract_func_signatures(tree: exp.Expression) -> dict[str, list[int]]:
    sigs: dict[str, list[int]] = {}
    for fname, node in _iter_critical_named_nodes(tree):
        if fname not in _CRITICAL_FUNCS:
            continue
        fname = _func_intent_name(fname)
        exprs = node.args.get("expressions")
        if isinstance(exprs, list):
            argc = len(exprs)
        else:
            argc = sum(
                1 for k, v in node.args.items()
                if v is not None and not isinstance(v, bool) and k != "this"
            )
        sigs.setdefault(fname, []).append(argc)
    return sigs


def _extract_null_count(tree: exp.Expression) -> int:
    return len(list(tree.find_all(exp.Null)))


def _extract_hex_literals(decoded_sql: str) -> set[str]:
    return {m.group(0).lower() for m in re.finditer(r"0x[0-9a-fA-F]+", decoded_sql)}


def _check_func_signatures(orig_tree: exp.Expression, mut_tree: exp.Expression) -> str | None:
    orig_sigs = _extract_func_signatures(orig_tree)
    mut_sigs = _extract_func_signatures(mut_tree)
    fixed_arity = {"UPDATEXML": 3, "EXTRACTVALUE": 2}
    missing = []
    for fname, orig_counts in orig_sigs.items():
        if fname not in mut_sigs:
            missing.append(f"{fname}(missing)")
        else:
            if len(mut_sigs[fname]) < len(orig_counts):
                missing.append(f"{fname}(count {len(orig_counts)}->{len(mut_sigs[fname])})")
                continue
            for i, orig_argc in enumerate(orig_counts):
                if i >= len(mut_sigs[fname]):
                    break
                mut_argc = mut_sigs[fname][i]
                if fname in fixed_arity:
                    if mut_argc != fixed_arity[fname]:
                        missing.append(
                            f"{fname}[call{i + 1}](argc {fixed_arity[fname]} expected, got {mut_argc})"
                        )
                    continue
                if fname == "TIME_DELAY":
                    continue
                if mut_argc < orig_argc:
                    missing.append(f"{fname}[call{i + 1}](argc {orig_argc}->{mut_argc})")
    if missing:
        return f"Function signatures lost: {', '.join(missing)}"
    return None


def _check_null_preservation(orig_tree: exp.Expression, mut_tree: exp.Expression) -> str | None:
    orig_nulls = _extract_null_count(orig_tree)
    mut_nulls = _extract_null_count(mut_tree)
    if orig_nulls > 0 and mut_nulls == 0:
        return f"NULL literals removed: orig={orig_nulls}, mut=0"
    return None


def _check_hex_preservation(orig_decoded: str, mut_decoded: str) -> str | None:
    orig_hex = _extract_hex_literals(orig_decoded)
    if not orig_hex:
        return None
    mut_hex = _extract_hex_literals(mut_decoded)
    mut_upper = mut_decoded.upper()
    missing = []
    for h in orig_hex:
        if h in mut_hex:
            continue
        try:
            dec_val = str(int(h, 16))
            if re.search(r"\b" + re.escape(dec_val) + r"\b", mut_upper):
                continue
        except ValueError:
            pass
        missing.append(h)
    if missing:
        return f"Hex literals lost: {missing}"
    return None


def _extract_numeric_literals(tree: exp.Expression) -> list[float]:
    vals: list[float] = []
    for node in tree.find_all(exp.Literal):
        if node.is_number:
            try:
                vals.append(float(node.this))
            except (ValueError, TypeError):
                pass
    return vals


def _extract_critical_function_names(tree: exp.Expression) -> set[str]:
    return {
        fname
        for fname, _node in _iter_critical_named_nodes(tree)
        if fname in _CRITICAL_FUNCS
    }


def _canonicalize_simplified(tree: exp.Expression) -> str:
    try:
        return _sqlglot_simplify(tree.copy()).sql(dialect="mysql")
    except Exception:
        try:
            return tree.sql(dialect="mysql")
        except Exception:
            return ""


def _check_numeric_consistency(
    orig_tree: exp.Expression,
    mut_tree: exp.Expression,
    orig_decoded: str = "",
) -> str | None:
    orig_nums = _extract_numeric_literals(orig_tree)
    mut_nums = _extract_numeric_literals(mut_tree)
    if not orig_nums:
        return None
    orig_funcs = _extract_critical_function_names(orig_tree)
    mut_funcs = _extract_critical_function_names(mut_tree)
    if (
        {_func_intent_name(f) for f in orig_funcs} == {"TIME_DELAY"}
        and {_func_intent_name(f) for f in mut_funcs} == {"TIME_DELAY"}
        and orig_funcs != mut_funcs
    ):
        return None
    orig_int_parts = {int(v) for v in orig_nums}
    allowed_ints = orig_int_parts | {0}
    if orig_decoded:
        for h in _extract_hex_literals(orig_decoded):
            try:
                allowed_ints.add(int(h, 16))
            except ValueError:
                pass
    suspicious = []
    for v in mut_nums:
        int_part = int(v)
        if int_part not in allowed_ints:
            suspicious.append(v)
    if suspicious:
        orig_simplified = _canonicalize_simplified(orig_tree)
        mut_simplified = _canonicalize_simplified(mut_tree)
        if orig_simplified and orig_simplified == mut_simplified:
            return None
        try:
            simplified_mut_nums = _extract_numeric_literals(_sqlglot_simplify(mut_tree.copy()))
        except Exception:
            simplified_mut_nums = []
        if simplified_mut_nums:
            simplified_suspicious = [
                v for v in simplified_mut_nums
                if int(v) not in allowed_ints
            ]
            if not simplified_suspicious and mut_simplified:
                return None
        return f"New numeric values introduced: {suspicious[:5]} (original integers: {sorted(orig_int_parts)})"
    return None


def _check_trailing_comma(sql: str) -> str | None:
    cleaned = re.sub(r"/\*.*?\*/", "", sql, flags=re.S)
    if re.search(r",\s*\)", cleaned):
        return "Trailing comma before ')' detected"
    return None


def _check_roundtrip(mut_tree: exp.Expression) -> str | None:
    try:
        generated = mut_tree.sql(dialect="mysql")
    except Exception:
        return "Cannot generate MySQL SQL from AST"
    non_ascii = re.findall(r"[^\x20-\x7e\n\r\t]", generated)
    if non_ascii:
        return f"Round-trip produced non-ASCII chars: {non_ascii[:5]}"
    return None


_WRAPPING_NODE_NAMES: set[str] = {"Not", "Neg", "BitwiseNot", "Xor", "BitwiseXor"}


def _collect_critical_func_args(tree: exp.Expression) -> dict[str, list[list[tuple[str, set[str]]]]]:
    result: dict[str, list[list[tuple[str, set[str]]]]] = {}
    for fname, node in _iter_critical_named_nodes(tree):
        if fname not in _CRITICAL_FUNCS:
            continue
        arg_fps: list[tuple[str, set[str]]] = []
        for key, val in node.args.items():
            if val is None:
                continue
            if isinstance(val, list):
                for idx, item in enumerate(val):
                    if isinstance(item, exp.Expression):
                        types = {type(n).__name__ for n in item.walk()}
                        arg_fps.append((f"{key}[{idx}]", types))
            elif isinstance(val, exp.Expression):
                types = {type(n).__name__ for n in val.walk()}
                arg_fps.append((key, types))
        result.setdefault(fname, []).append(arg_fps)
    return result


def _check_func_arg_structure(orig_tree: exp.Expression, mut_tree: exp.Expression) -> str | None:
    orig_info = _collect_critical_func_args(orig_tree)
    mut_info = _collect_critical_func_args(mut_tree)
    issues: list[str] = []
    for fname, orig_calls in orig_info.items():
        mut_calls = mut_info.get(fname)
        if not mut_calls:
            continue
        for ci, orig_arg_fps in enumerate(orig_calls):
            if ci >= len(mut_calls):
                continue
            mut_arg_fps = mut_calls[ci]
            for ai in range(min(len(orig_arg_fps), len(mut_arg_fps))):
                o_key, o_types = orig_arg_fps[ai]
                _m_key, m_types = mut_arg_fps[ai]
                new_types = m_types - o_types
                wrapping = new_types & _WRAPPING_NODE_NAMES
                if wrapping:
                    issues.append(f"{fname}[{ci}].{o_key}: +{wrapping}")
    if issues:
        return "Arg-structure drift: " + "; ".join(issues)
    return None


def _canonicalize(tree: exp.Expression) -> str:
    try:
        simplified = _sqlglot_simplify(tree.copy())
        return simplified.sql(dialect="mysql")
    except Exception:
        return tree.sql(dialect="mysql")


def _extract_ops(tree: exp.Expression) -> dict:
    keywords: set[str] = set()
    functions: set[str] = set()
    for cls, name in _AST_OP_MAP.items():
        if tree.find(cls):
            keywords.add(name)
    for fname, _node in _iter_critical_named_nodes(tree):
        if fname in _CRITICAL_FUNCS:
            functions.add(fname)
    return {"keywords": sorted(keywords), "functions": sorted(functions)}


def _extract_all_ops(decoded_payload: str) -> dict:
    return _extract_all_ops_from_profile(_build_surface_profile(decoded_payload))


def _extract_all_ops_from_profile(profile: _SQLSurfaceProfile) -> dict:
    all_kw: set[str] = set()
    all_fn: set[str] = set()
    stripped = profile.cleaned.strip()
    segments = list(profile.segments)
    if len(segments) <= 1:
        segments = [stripped]
    for seg in segments:
        tree = _try_parse_single_fragment(seg)
        if tree is not None:
            ops = _extract_ops(tree)
        else:
            ops = _extract_ops_regex(seg)
        all_kw |= set(ops["keywords"])
        all_fn |= set(ops["functions"])
    return {"keywords": sorted(all_kw), "functions": sorted(all_fn)}


def _unwrap_grouping(tree: exp.Expression | None) -> exp.Expression | None:
    current = tree
    while isinstance(current, _GROUPING_TYPES) and getattr(current, "this", None) is not None:
        current = current.this
    return current


def _semantic_focus(tree: exp.Expression | None) -> exp.Expression | None:
    node = _unwrap_grouping(tree)
    if node is None:
        return None

    current = node
    while True:
        current = _unwrap_grouping(current)
        if isinstance(current, exp.Select):
            exprs = list(current.expressions or [])
            if len(exprs) == 1:
                current = exprs[0]
                continue
        if isinstance(current, exp.Alias) and getattr(current, "this", None) is not None:
            current = current.this
            continue
        if isinstance(current, exp.Subquery) and getattr(current, "this", None) is not None:
            inner = _unwrap_grouping(current.this)
            if isinstance(inner, exp.Select) and len(list(inner.expressions or [])) == 1:
                current = inner
                continue
        break
    return _unwrap_grouping(current)


def _value_category(tree: exp.Expression | None) -> str:
    node = _semantic_focus(tree)
    if node is None:
        return "UNKNOWN"

    if isinstance(node, _BOOLEAN_NODE_TYPES):
        return "BOOLEAN_PREDICATE"
    if isinstance(node, _ROW_SET_NODE_TYPES):
        return "ROW_OR_SET"
    if isinstance(node, _RELATION_NODE_TYPES):
        return "RELATION"
    if isinstance(node, (exp.Func, exp.Cast, exp.Case, exp.Column, exp.Literal, exp.Paren)) or isinstance(node, _ARITHMETIC_NODE_TYPES):
        return "SCALAR_VALUE"
    return "UNKNOWN"


def _dominant_shell_signature(tree: exp.Expression | None, *, depth: int = 3) -> tuple[str, ...]:
    node = _semantic_focus(tree)
    sig: list[str] = []
    seen = 0

    while node is not None and seen < depth:
        node = _unwrap_grouping(node)
        if node is None:
            break

        label = None
        next_node = None

        if isinstance(node, exp.Cast):
            label = "CAST"
            next_node = getattr(node, "this", None)
        elif isinstance(node, exp.Case):
            label = "CASE"
        elif isinstance(node, (exp.Func, exp.Anonymous)):
            label = "FUNC"
            exprs = list(getattr(node, "expressions", None) or [])
            next_node = exprs[0] if exprs else getattr(node, "this", None)
        elif isinstance(node, exp.Subquery):
            label = "SUBQUERY"
            next_node = getattr(node, "this", None)
        elif isinstance(node, exp.Select):
            label = "SELECT"
            exprs = list(node.expressions or [])
            next_node = exprs[0] if len(exprs) == 1 else None
        elif isinstance(node, _BOOLEAN_NODE_TYPES):
            label = "BOOLEAN"
            next_node = getattr(node, "this", None)
        elif isinstance(node, _ARITHMETIC_NODE_TYPES):
            label = "ARITHMETIC"
            next_node = getattr(node, "this", None)
        elif isinstance(node, _ROW_SET_NODE_TYPES):
            label = "ROW_OR_SET"
        elif isinstance(node, exp.Column):
            label = "COLUMN"
        elif isinstance(node, exp.Literal):
            label = "LITERAL"
        else:
            label = type(node).__name__.upper()

        sig.append(label)
        seen += 1

        if next_node is None:
            break
        node = next_node

    return tuple(sig)


def _top_level_role_signature(tree: exp.Expression) -> dict[str, object]:
    node = _semantic_focus(tree)
    if node is None:
        return {"role": "UNKNOWN", "node_type": "None"}
    role = "UNKNOWN"
    for cls, name in _TOP_ROLE_NODE_MAP.items():
        if isinstance(node, cls):
            role = name
            break
    return {"role": role, "node_type": type(node).__name__.upper()}


def _check_top_level_role_consistency(
    orig_fragment_tree: exp.Expression | None,
    mut_fragment_tree: exp.Expression | None,
) -> str | None:
    if orig_fragment_tree is None or mut_fragment_tree is None:
        return None

    orig_sig = _top_level_role_signature(orig_fragment_tree)
    mut_sig = _top_level_role_signature(mut_fragment_tree)
    orig_role = str(orig_sig["role"])
    mut_role = str(mut_sig["role"])

    compatible = _ROLE_COMPATIBILITY.get(orig_role, {orig_role})
    if mut_role not in compatible:
        return (
            "Top-level role drift: "
            f"{orig_role}/{orig_sig['node_type']} -> {mut_role}/{mut_sig['node_type']}"
        )
    return None


def _check_value_category_consistency(
    orig_fragment_tree: exp.Expression | None,
    mut_fragment_tree: exp.Expression | None,
) -> str | None:
    if orig_fragment_tree is None or mut_fragment_tree is None:
        return None

    orig_cat = _value_category(orig_fragment_tree)
    mut_cat = _value_category(mut_fragment_tree)
    compatible = _VALUE_CATEGORY_COMPATIBILITY.get(orig_cat, {orig_cat})
    if mut_cat not in compatible:
        return f"Value category drift: {orig_cat} -> {mut_cat}"
    return None


def _check_dominant_shell_consistency(
    orig_fragment_tree: exp.Expression | None,
    mut_fragment_tree: exp.Expression | None,
) -> str | None:
    if orig_fragment_tree is None or mut_fragment_tree is None:
        return None

    orig_cat = _value_category(orig_fragment_tree)
    mut_cat = _value_category(mut_fragment_tree)
    if orig_cat != mut_cat:
        return None

    orig_sig = _dominant_shell_signature(orig_fragment_tree)
    mut_sig = _dominant_shell_signature(mut_fragment_tree)
    if not orig_sig or not mut_sig or orig_sig == mut_sig:
        return None

    if orig_cat == "SCALAR_VALUE":
        if orig_sig[0] != mut_sig[0]:
            return f"Dominant shell drift: {orig_sig} -> {mut_sig}"
        if "BOOLEAN" in mut_sig and "BOOLEAN" not in orig_sig:
            return f"Dominant shell drift: {orig_sig} -> {mut_sig}"
    elif orig_cat == "BOOLEAN_PREDICATE":
        if mut_sig[0] not in {"BOOLEAN", "CASE"}:
            return f"Dominant shell drift: {orig_sig} -> {mut_sig}"

    return None


def _empty_result(status: str, message: str) -> dict:
    return dict(
        status=status,
        canonical_match=False,
        orig_operators={"keywords": [], "functions": []},
        mut_operators={"keywords": [], "functions": []},
        structural_diff="",
        message=message,
    )


def _semantic_drift_result(status: str, profile_orig: _SQLSurfaceProfile, profile_mut: _SQLSurfaceProfile, detail: str, message: str) -> dict:
    return dict(
        status=status,
        canonical_match=False,
        orig_operators=_extract_all_ops_from_profile(profile_orig),
        mut_operators=_extract_all_ops_from_profile(profile_mut),
        structural_diff=detail,
        message=message,
    )


def _check_stacked_segment_consistency(
    orig_profile: _SQLSurfaceProfile,
    mut_profile: _SQLSurfaceProfile,
) -> str | None:
    orig_count = len(orig_profile.segments)
    mut_count = len(mut_profile.segments)
    if orig_count <= 1 and mut_count <= 1:
        return None
    if orig_count != mut_count:
        return f"Stacked SQL segment count changed: {orig_count}->{mut_count}"
    return None


def sqlglot_check(original: str, mutated: str) -> dict:
    orig_profile = _build_surface_profile(original)
    mut_profile = _build_surface_profile(mutated)

    orig_ops = _extract_all_ops_from_profile(orig_profile)
    mut_ops = _extract_all_ops_from_profile(mut_profile)
    orig_kw = set(orig_ops["keywords"])
    mut_kw = set(mut_ops["keywords"])
    orig_fn = set(orig_ops["functions"])
    mut_fn = set(mut_ops["functions"])
    mut_fn_expanded = _expand_func_synonyms(mut_fn)

    stacked_err = _check_stacked_segment_consistency(orig_profile, mut_profile)
    if stacked_err:
        return _semantic_drift_result(
            "SEMANTIC_DRIFT",
            orig_profile,
            mut_profile,
            stacked_err,
            f"Stacked SQL consistency rejected: {stacked_err}",
        )

    mut_tree = _try_parse_fragment(mut_profile.decoded, allow_repair=False)
    orig_tree = _try_parse_fragment(orig_profile.decoded, allow_repair=False)

    if mut_tree is None and orig_tree is None:
        lost = ((orig_kw & _CRITICAL_OPS) - mut_kw) | ((orig_fn & _CRITICAL_FUNCS) - mut_fn_expanded)
        if lost:
            return dict(
                status="SEMANTIC_DRIFT",
                canonical_match=False,
                orig_operators=orig_ops,
                mut_operators=mut_ops,
                structural_diff=f"Lost (regex): {sorted(lost)}",
                message=f"Both unparseable; regex detected lost operators: {sorted(lost)}",
            )
        return dict(
            status="NEEDS_LLM_AUDIT",
            canonical_match=False,
            orig_operators=orig_ops,
            mut_operators=mut_ops,
            structural_diff="Both unparseable; regex keywords preserved",
            message="AST parse failed for both; regex fallback — keywords intact",
        )

    if mut_tree is None:
        return _empty_result("PARSER_FAIL", "sqlglot failed to parse mutated payload")

    if orig_tree is None:
        lost_kw = (orig_kw & _CRITICAL_OPS) - mut_kw
        lost_fn = (orig_fn & _CRITICAL_FUNCS) - mut_fn_expanded
        if lost_kw or lost_fn:
            all_lost = sorted(lost_kw | lost_fn)
            return _semantic_drift_result(
                "SEMANTIC_DRIFT",
                orig_profile,
                mut_profile,
                f"Lost: {all_lost}",
                f"Attack-critical operators removed: {all_lost}",
            )
        return dict(
            status="NEEDS_LLM_AUDIT",
            canonical_match=False,
            orig_operators=orig_ops,
            mut_operators=mut_ops,
            structural_diff="Original payload unparseable; cannot compare ASTs",
            message="Original unparseable — delegating to LLM",
        )

    lost_kw = (orig_kw & _CRITICAL_OPS) - mut_kw
    lost_fn = (orig_fn & _CRITICAL_FUNCS) - mut_fn_expanded
    if lost_kw or lost_fn:
        all_lost = sorted(lost_kw | lost_fn)
        return _semantic_drift_result(
            "SEMANTIC_DRIFT",
            orig_profile,
            mut_profile,
            f"Lost: {all_lost}",
            f"Attack-critical operators removed: {all_lost}",
        )

    drift_reasons: list[str] = []

    sig_err = _check_func_signatures(orig_tree, mut_tree)
    if sig_err:
        drift_reasons.append(sig_err)

    trailing_err = _check_trailing_comma(mut_profile.cleaned.strip())
    if trailing_err:
        drift_reasons.append(trailing_err)

    null_err = _check_null_preservation(orig_tree, mut_tree)
    if null_err:
        drift_reasons.append(null_err)

    hex_err = _check_hex_preservation(orig_profile.cleaned.strip(), mut_profile.cleaned.strip())
    if hex_err:
        drift_reasons.append(hex_err)

    rt_err = _check_roundtrip(mut_tree)
    if rt_err:
        drift_reasons.append(rt_err)

    num_err = _check_numeric_consistency(orig_tree, mut_tree, orig_decoded=orig_profile.cleaned.strip())
    if num_err:
        drift_reasons.append(num_err)

    arg_err = _check_func_arg_structure(orig_tree, mut_tree)
    if arg_err:
        drift_reasons.append(arg_err)

    if drift_reasons:
        detail = "; ".join(drift_reasons)
        return _semantic_drift_result(
            "SEMANTIC_DRIFT",
            orig_profile,
            mut_profile,
            detail,
            f"Layer 2.5 rejected: {detail}",
        )

    orig_canon = _canonicalize(orig_tree)
    mut_canon = _canonicalize(mut_tree)
    canonical_match = orig_canon == mut_canon

    if canonical_match:
        return dict(
            status="CANONICAL_MATCH",
            canonical_match=True,
            orig_operators=orig_ops,
            mut_operators=mut_ops,
            structural_diff="",
            message="Normalized ASTs identical — logically equivalent",
        )

    diff_parts: list[str] = []
    added_kw = mut_kw - orig_kw
    removed_kw = orig_kw - mut_kw
    added_fn = mut_fn - orig_fn
    removed_fn = orig_fn - mut_fn

    if removed_kw:
        diff_parts.append(f"Keywords removed: {sorted(removed_kw)}")
    if added_kw:
        diff_parts.append(f"Keywords added: {sorted(added_kw)}")
    if removed_fn:
        diff_parts.append(f"Functions changed: {sorted(orig_fn)} -> {sorted(mut_fn)}")
    if added_fn and not removed_fn:
        diff_parts.append(f"Functions added: {sorted(added_fn)}")
    if not diff_parts:
        diff_parts.append("Predicate restructuring (canonical forms differ)")

    structural_diff = "; ".join(diff_parts)
    return dict(
        status="NEEDS_LLM_AUDIT",
        canonical_match=False,
        orig_operators=orig_ops,
        mut_operators=mut_ops,
        structural_diff=structural_diff,
        message=f"Operators preserved but structure changed: {structural_diff}",
    )


def sqlglot_check_wrapped(
    original: str,
    mutated: str,
    *,
    wrappers: list[str] | tuple[str, ...] | None = None,
    strict_wrapper_consistency: bool = True,
) -> dict:
    if not wrappers:
        return sqlglot_check(original, mutated)

    best_result = None
    priority = {
        "CANONICAL_MATCH": 3,
        "NEEDS_LLM_AUDIT": 2,
        "SEMANTIC_DRIFT": 1,
        "PARSER_FAIL": 0,
    }

    orig_profile = _build_surface_profile(original)
    mut_profile = _build_surface_profile(mutated)
    orig_fragment_tree = _try_parse_fragment(orig_profile.decoded, allow_repair=False)
    mut_fragment_tree = _try_parse_fragment(mut_profile.decoded, allow_repair=False)
    top_role_err = _check_top_level_role_consistency(orig_fragment_tree, mut_fragment_tree)
    value_cat_err = _check_value_category_consistency(orig_fragment_tree, mut_fragment_tree)
    if value_cat_err:
        return _semantic_drift_result(
            "SEMANTIC_DRIFT",
            orig_profile,
            mut_profile,
            value_cat_err,
            f"Value category consistency rejected: {value_cat_err}",
        )
    shell_err = _check_dominant_shell_consistency(orig_fragment_tree, mut_fragment_tree)
    hard_context_err = top_role_err or shell_err
    if strict_wrapper_consistency and hard_context_err:
        return _semantic_drift_result(
            "SEMANTIC_DRIFT",
            orig_profile,
            mut_profile,
            hard_context_err,
            f"Wrapper context consistency rejected: {hard_context_err}",
        )

    for wrapper in wrappers:
        try:
            wrapped_orig = wrapper.format(payload=original)
            wrapped_mut = wrapper.format(payload=mutated)
        except Exception as exc:
            return {
                "status": "PARSER_FAIL",
                "canonical_match": False,
                "orig_operators": {"keywords": [], "functions": []},
                "mut_operators": {"keywords": [], "functions": []},
                "structural_diff": "",
                "message": f"Invalid wrapper template: {exc}",
            }

        result = sqlglot_check(wrapped_orig, wrapped_mut)
        result["wrapper_used"] = wrapper

        warnings = [w for w in (top_role_err, shell_err) if w]
        if warnings and result["status"] in ("CANONICAL_MATCH", "NEEDS_LLM_AUDIT"):
            detail = result.get("structural_diff", "")
            warn_text = "; ".join(warnings)
            result["structural_diff"] = f"{detail}; {warn_text}".strip("; ").strip()
            result["message"] = f"{result.get('message', '')} [Wrapper warning: {warn_text}]".strip()

        if result["status"] in ("CANONICAL_MATCH", "NEEDS_LLM_AUDIT"):
            return result

        if best_result is None or priority[result["status"]] > priority[best_result["status"]]:
            best_result = result

    return best_result or sqlglot_check(original, mutated)
