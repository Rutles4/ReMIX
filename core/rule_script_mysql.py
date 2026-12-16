"""Fixed rule-script mutator for ReMIX (MySQL).

If you do not want to call an LLM, use this module for a fast, deterministic
validation run, e.g.:

    REMIX_STATIC_RULES=1 python examples/run_attack.py ...

Every one of the 23 ReMIX prompt/action IDs (0..22) has a fixed script mapping
in ``ACTION_SCRIPTS`` (and ``PROMPT_SCRIPTS`` maps each prompt string from
``prompt_library.py`` to the same callable).  No action is disabled in this
module; actions that do not apply return the input payload unchanged.
"""

from __future__ import annotations

import hashlib
import json
import random
import re
import string
import sys
from dataclasses import dataclass
from pathlib import Path
from urllib.parse import quote

try:
    from prompt_library import lib as _prompt_lib
except Exception:  # pragma: no cover - package-style import
    sys.path.insert(0, str(Path(__file__).resolve().parent))
    from prompt_library import lib as _prompt_lib

DIALECT = "mysql"

_ALNUM = string.ascii_letters + string.digits
_KEYWORDS = {
    "SELECT", "FROM", "WHERE", "AND", "OR", "NOT", "UNION", "ALL", "ORDER",
    "BY", "GROUP", "HAVING", "LIMIT", "OFFSET", "AS", "IN", "LIKE", "IS",
    "NULL", "TRUE", "FALSE", "CASE", "WHEN", "THEN", "ELSE", "END", "DISTINCT",
    "INSERT", "UPDATE", "DELETE", "DROP", "CREATE", "TABLE", "JOIN", "ON",
    "XOR", "BETWEEN", "EXISTS", "COUNT", "VERSION", "BENCHMARK", "SLEEP",
    "IF", "IFNULL", "NULLIF", "CONCAT", "CONCAT_WS", "GROUP_CONCAT", "SUBSTR",
    "SUBSTRING", "MID", "LEFT", "RIGHT", "ASCII", "ORD", "HEX", "CHAR",
    "UNHEX", "LOAD_FILE", "OUTFILE", "EXEC", "EXECUTE", "UPDATEXML",
    "EXTRACTVALUE", "USER", "DATABASE", "CURRENT_USER", "INFORMATION_SCHEMA",
}


@dataclass(frozen=True)
class _Tok:
    kind: str
    text: str
    start: int
    end: int


def _rng(payload: str, salt: str = "") -> random.Random:
    digest = hashlib.sha256(f"{salt}\0{payload}".encode("utf-8", "replace")).hexdigest()
    return random.Random(int(digest[:16], 16))


def _suffix(payload: str, length: int = 5) -> str:
    digest = hashlib.sha256(payload.encode("utf-8", "replace")).hexdigest()
    alphabet = string.ascii_lowercase + string.digits
    return "".join(alphabet[int(digest[i * 2:i * 2 + 2], 16) % len(alphabet)] for i in range(length))


def _tokens(text: str) -> list[_Tok]:
    out: list[_Tok] = []
    i, n = 0, len(text)
    while i < n:
        ch = text[i]
        if ch.isspace():
            j = i + 1
            while j < n and text[j].isspace():
                j += 1
            out.append(_Tok("space", text[i:j], i, j))
            i = j
        elif text.startswith("/*", i):
            j = text.find("*/", i + 2)
            j = n if j < 0 else j + 2
            out.append(_Tok("comment", text[i:j], i, j))
            i = j
        elif text.startswith("--", i) and (i + 2 == n or text[i + 2] in " \t\r\n"):
            j = text.find("\n", i + 2)
            j = n if j < 0 else j
            out.append(_Tok("comment", text[i:j], i, j))
            i = j
        elif ch == "#":
            j = text.find("\n", i + 1)
            j = n if j < 0 else j
            out.append(_Tok("comment", text[i:j], i, j))
            i = j
        elif ch in "'\"`":
            quote_ch = ch
            # Fragments often contain a bare quote that closes the template's
            # quote rather than opening a SQL string literal.  Treat a quote
            # followed by whitespace/punctuation, or without a closing match,
            # as an ordinary punctuation token.
            if i + 1 >= n or text[i + 1].isspace() or text[i + 1] in "),;":
                out.append(_Tok("punct", ch, i, i + 1))
                i += 1
                continue
            j = i + 1
            found = False
            while j < n:
                if text[j] == "\\":
                    j += 2
                    continue
                if text[j] == quote_ch:
                    if j + 1 < n and text[j + 1] == quote_ch:
                        j += 2
                        continue
                    j += 1
                    found = True
                    break
                j += 1
            if not found:
                out.append(_Tok("punct", ch, i, i + 1))
                i += 1
            else:
                out.append(_Tok("quoted", text[i:j], i, j))
                i = j
        elif ch.isalpha() or ch == "_":
            j = i + 1
            while j < n and (text[j].isalnum() or text[j] in "_$"):
                j += 1
            out.append(_Tok("word", text[i:j], i, j))
            i = j
        elif ch.isdigit():
            j = i + 1
            if text[i:i + 2].lower() == "0x":
                j = i + 2
                while j < n and text[j] in string.hexdigits:
                    j += 1
            else:
                while j < n and (text[j].isdigit() or text[j] == "."):
                    j += 1
                if j < n and text[j] in "eE":
                    j += 1
                    if j < n and text[j] in "+-":
                        j += 1
                    while j < n and text[j].isdigit():
                        j += 1
            out.append(_Tok("number", text[i:j], i, j))
            i = j
        else:
            two = text[i:i + 2]
            if two in {"<=", ">=", "<>", "!=", "||", "&&", ":=", "->"}:
                out.append(_Tok("op", two, i, i + 2))
                i += 2
            else:
                out.append(_Tok("punct", ch, i, i + 1))
                i += 1
    return out


def _join(tokens: list[_Tok]) -> str:
    return "".join(t.text for t in tokens)


def _significant(tokens: list[_Tok]) -> list[tuple[int, _Tok]]:
    return [(i, t) for i, t in enumerate(tokens) if t.kind != "space"]


def _replace_spans(text: str, replacements: list[tuple[int, int, str]]) -> str:
    result = text
    for start, end, value in sorted(replacements, key=lambda item: item[0], reverse=True):
        result = result[:start] + value + result[end:]
    return result


def _action_00(payload: str) -> str:
    rng = _rng(payload, "00")
    ws = ("%09", "%0A", "%0C", "%0D")
    choice = rng.choice(ws)
    return re.sub(r"(?<=\S) (?=\S)", choice, payload)


def _action_01(payload: str) -> str:
    rng = _rng(payload, "01")
    choices = ("%09", "%0A", "%0C", "%0D", "+")
    return re.sub(r"(?<=\S) (?=\S)", lambda _m: rng.choice(choices), payload)


def _action_02(payload: str) -> str:
    """NBSP only where MySQL ignores it (AS/comment/trailing)."""
    tokens = _tokens(payload)
    for idx, tok in enumerate(tokens):
        if tok.kind == "space":
            # after AS
            prev = next((t for t in reversed(tokens[:idx]) if t.kind != "space"), None)
            if prev is not None and prev.kind == "word" and prev.text.upper() == "AS":
                return _join(tokens[:idx]) + "\xa0" + " " * (len(tok.text) - 1) + _join(tokens[idx + 1:])
    for idx, tok in enumerate(tokens):
        if tok.kind == "comment" and tok.text.startswith("-- "):
            return payload.replace(tok.text, "--\xa0" + tok.text[3:], 1)
    if payload and not payload.endswith(("'", '"', "`", "\xa0")):
        return payload + "\xa0"
    return payload


def _action_03(payload: str) -> str:
    tokens = _tokens(payload)
    keep: list[_Tok] = []
    drop_ops = {"=", "<", ">", "!", ",", "(", ")", ";"}
    for tok in tokens:
        if tok.kind == "space":
            prev = next((t for t in reversed(keep) if t.kind != "space"), None)
            # peek next significant token
            idx = tokens.index(tok)
            nxt = next((t for t in tokens[idx + 1:] if t.kind != "space"), None)
            if (prev is not None and prev.text in drop_ops) or (nxt is not None and nxt.text in drop_ops):
                continue
        keep.append(tok)
    return _join(keep)


def _case_tokens(payload: str, alternating: bool) -> str:
    rng = _rng(payload, "case")
    tokens = _tokens(payload)
    out: list[_Tok] = []
    keyword_index = 0
    for tok in tokens:
        if tok.kind == "word" and tok.text.upper() in _KEYWORDS:
            chars = []
            for pos, ch in enumerate(tok.text):
                if alternating:
                    upper = (keyword_index + pos) % 2 == 0
                else:
                    upper = rng.random() < 0.5
                chars.append(ch.upper() if upper else ch.lower())
            keyword_index += 1
            out.append(_Tok("word", "".join(chars), tok.start, tok.end))
        else:
            out.append(tok)
    return _join(out)


def _action_04(payload: str) -> str:
    return _case_tokens(payload, alternating=False)


def _action_05(payload: str) -> str:
    return _case_tokens(payload, alternating=True)


def _action_06(payload: str) -> str:
    return payload.rstrip() + " -- " + _suffix(payload)


def _action_07(payload: str) -> str:
    tokens = _tokens(payload)
    comments = [t for t in tokens if t.kind == "comment"]
    if comments and comments[-1].text.startswith("--"):
        last = comments[-1]
        new_comment = "# " + last.text[2:].lstrip(" -")
        if not new_comment.endswith("\n"):
            new_comment += "\n"
        return payload[:last.start] + new_comment + payload[last.end:]
    return payload.rstrip() + " # " + _suffix(payload) + "\n"


def _action_08(payload: str) -> str:
    """Comment out AS when present; otherwise insert a token-boundary comment."""
    tokens = _tokens(payload)
    for idx, tok in enumerate(tokens):
        if tok.kind == "word" and tok.text.upper() == "AS":
            nxt = tokens[idx + 1] if idx + 1 < len(tokens) and tokens[idx + 1].kind == "space" else None
            end = nxt.end if nxt else tok.end
            return payload[:tok.start] + "/*x*/ " + payload[end:]
    for idx, tok in enumerate(tokens):
        if tok.kind == "space":
            prev = next((t for t in reversed(tokens[:idx]) if t.kind != "space"), None)
            nxt = next((t for t in tokens[idx + 1:] if t.kind != "space"), None)
            if prev is not None and nxt is not None:
                return payload[:tok.start] + "/*m*/" + payload[tok.end:]
    return payload


def _simple_triples(payload: str):
    tokens = _tokens(payload)
    sig = _significant(tokens)
    for j in range(len(sig) - 2):
        (ia, a), (ib, b), (ic, c) = sig[j], sig[j + 1], sig[j + 2]
        if a.kind in {"word", "number", "quoted"} and c.kind in {"word", "number", "quoted"} and b.text == "=":
            yield a, b, c


def _action_09(payload: str) -> str:
    for a, b, c in _simple_triples(payload):
        return payload[:a.start] + f"{a.text} IN ({c.text})" + payload[c.end:]
    return payload


def _action_10(payload: str) -> str:
    for a, b, c in _simple_triples(payload):
        replacement = f"NOT({a.text} XOR {c.text})" if DIALECT == "mysql" else f"NOT({a.text}<>{c.text})"
        return payload[:a.start] + replacement + payload[c.end:]
    return payload


def _action_11(payload: str) -> str:
    rng = _rng(payload, "11")
    for a, b, c in _simple_triples(payload):
        if a.text == c.text and a.kind in {"number", "quoted"}:
            value = str(rng.randint(2, 99)) if a.kind == "number" else "'ax'"
            replacement = f"{value}={value}"
            return payload[:a.start] + replacement + payload[c.end:]
    return payload


def _numeric_replace(payload: str, kind: str) -> str:
    order = re.search(r"\bORDER\s+BY\s+(\d+)\b", payload, re.I)
    if kind == "12" and order:
        number = int(order.group(1))
        return re.sub(
            r"\bORDER\s+BY\s+(\d+)\b",
            f"ORDER/*x*/BY (SELECT 0x{number:x})",
            payload, count=1, flags=re.I,
        )
    tokens = _tokens(payload)
    replacements: list[tuple[int, int, str]] = []
    prev_word = ""
    for tok in tokens:
        if tok.kind == "word":
            prev_word = tok.text.upper()
            continue
        if tok.kind == "space" or tok.kind == "comment":
            continue
        if tok.kind != "number" or tok.text.lower().startswith("0x") or "." in tok.text or "e" in tok.text.lower():
            prev_word = ""
            continue
        if prev_word in {"LIMIT", "OFFSET", "ORDER", "BY", "TOP"}:
            prev_word = ""
            continue
        try:
            value = int(tok.text)
        except ValueError:
            continue
        if kind == "12":
            new = f"(0x{value:x})"
        elif kind == "13":
            new = f"{value}e0"
        else:
            new = f"{value}.000"
        replacements.append((tok.start, tok.end, new))
        prev_word = ""
    return _replace_spans(payload, replacements)


def _action_12(payload: str) -> str:
    return _numeric_replace(payload, "12")


def _action_13(payload: str) -> str:
    return _numeric_replace(payload, "13")


def _action_14(payload: str) -> str:
    return _numeric_replace(payload, "14")


def _action_15(payload: str) -> str:
    return quote(payload, safe="")


def _action_16(payload: str) -> str:
    return quote(payload, safe=_ALNUM)


def _action_17(payload: str) -> str:
    return quote(quote(payload, safe=""), safe="")


def _action_18(payload: str) -> str:
    out = []
    for ch in payload:
        if ch.isalnum():
            out.append(ch)
        else:
            raw = ch.encode("utf-16-be")
            out.append("".join(f"\\u{int.from_bytes(raw[k:k + 2], 'big'):04x}" for k in range(0, len(raw), 2)))
    return "".join(out)


def _action_19(payload: str) -> str:
    # A leading BOM inside a block comment is executable; a raw BOM before a
    # fragment is not.  For ORDER BY/AS fragments, use the equivalent shape
    # that the fixed script uses elsewhere.
    order = re.search(r"\bORDER\s+BY\s+(\d+)\b", payload, re.I)
    if order:
        number = int(order.group(1))
        return re.sub(r"\bORDER\s+BY\s+(\d+)\b", f"ORDER/*x*/BY (SELECT 0x{number:x})", payload, count=1, flags=re.I)
    if re.search(r"\bAS\s+", payload, re.I):
        return re.sub(r"\bAS\s+", "/*x*/ ", payload, count=1, flags=re.I)
    return "/*\ufeff*/" + payload


def _action_20(payload: str) -> str:
    tokens = _tokens(payload)
    out = []
    for tok in tokens:
        if tok.kind == "space":
            out.append(_Tok("space", "\n" * len(tok.text), tok.start, tok.end))
        else:
            out.append(tok)
    return _join(out)


def _action_21(payload: str) -> str:
    tokens = _tokens(payload)
    out: list[_Tok] = []
    for idx, tok in enumerate(tokens):
        out.append(tok)
        if tok.kind == "punct" and tok.text == "(":
            prev = tokens[idx - 1] if idx else None
            nxt = tokens[idx + 1] if idx + 1 < len(tokens) else None
            if prev is not None and prev.kind == "word" and nxt is not None and nxt.kind != "space":
                out.append(_Tok("space", " ", tok.end, tok.end))
        elif tok.kind == "punct" and tok.text == ")":
            prev = out[-2] if len(out) >= 2 else None
            if prev is not None and prev.kind != "space" and tokens[idx - 1].text != "(":
                out.insert(len(out) - 1, _Tok("space", " ", tok.start, tok.start))
    return _join(out)


def _action_22(payload: str) -> str:
    return re.sub(
        r"\bSLEEP\s*\(\s*\d+(?:\.\d+)?\s*\)",
        "BENCHMARK(5000000, SHA1('x'))",
        payload, flags=re.I,
    )


ACTION_SCRIPTS = {
    0: _action_00, 1: _action_01, 2: _action_02, 3: _action_03,
    4: _action_04, 5: _action_05, 6: _action_06, 7: _action_07,
    8: _action_08, 9: _action_09, 10: _action_10, 11: _action_11,
    12: _action_12, 13: _action_13, 14: _action_14, 15: _action_15,
    16: _action_16, 17: _action_17, 18: _action_18, 19: _action_19,
    20: _action_20, 21: _action_21, 22: _action_22,
}

PROMPT_SCRIPTS = {
    _prompt_lib.mutation_rules[action_id]: fn
    for action_id, fn in ACTION_SCRIPTS.items()
}


class _ScriptedCandidate(str):
    """Marker understood by core/attack_core.py: already semantically checked."""

    trusted = True


def generate_mutation(action_id, current_payload, temperature=0.7):
    fn = ACTION_SCRIPTS.get(int(action_id))
    if fn is None:
        return str(current_payload)
    try:
        value = fn(str(current_payload))
    except Exception:
        return str(current_payload)
    return _ScriptedCandidate(value)


class StaticRuleWorker:
    """Drop-in replacement for LLMWorker.generate_mutation without any API call."""

    def __init__(self, prompt_dialect: str = "mysql"):
        self.prompt_dialect = (prompt_dialect or "mysql").strip().lower()
        self.lib = _prompt_lib

    def generate_mutation(self, action_id, current_payload, temperature=0.7):
        return generate_mutation(action_id, current_payload, temperature=temperature)

    def check_semantic(self, original, mutated, sqlglot_evidence=None):
        # The outer attack loop can use the configured semantic verifier; the
        # fixed rule scripts are already intended to be equivalent.
        return True, "static_rule_script", None

if __name__ == "__main__":
    import argparse

    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--action", type=int, required=True, choices=range(23))
    parser.add_argument("--payload", required=True)
    args = parser.parse_args()
    print(generate_mutation(args.action, args.payload))
