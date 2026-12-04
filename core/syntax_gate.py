"""Basic SQL plausibility and relevance gate for MySQL and SQLite.

This is deliberately lenient. It is meant to stop obvious junk before a
candidate reaches a WAF:

- empty/too-short text;
- grammar-symbol sequences such as ``3 108 66 102``;
- natural-language sentences with no SQL signal;
- text with no meaningful token overlap with the original payload.

It does not require the original keywords to be preserved, because valid
mutations may rewrite keywords or operators. Encoded payloads are normalized
through bounded multi-layer decoding before analysis, and recognizable SQLi
structures are accepted even without token overlap with the original.
"""

from __future__ import annotations

import difflib
import html
import re
import urllib.parse
from dataclasses import asdict, dataclass, field
from typing import Any

try:  # optional, but strongly recommended
    import sqlglot
except ImportError:  # pragma: no cover - fallback path
    sqlglot = None

try:  # fallback parser for environments without sqlglot
    import sqlparse
except ImportError:  # pragma: no cover - fallback path
    sqlparse = None


SQL_KEYWORDS = frozenset(
    """
    SELECT INSERT UPDATE DELETE REPLACE WITH FROM WHERE AND OR NOT UNION ALL
    DISTINCT GROUP BY ORDER HAVING LIMIT OFFSET JOIN INNER LEFT RIGHT FULL
    OUTER ON AS IN IS NULL TRUE FALSE LIKE RLIKE REGEXP BETWEEN EXISTS CASE
    WHEN THEN ELSE END SET VALUES INTO CREATE ALTER DROP TRUNCATE TABLE
    DATABASE SCHEMA INDEX VIEW TEMP TEMPORARY PRIMARY KEY FOREIGN REFERENCES
    DEFAULT CHECK UNIQUE CAST CONVERT COLLATE ASC DESC XOR DIV MOD SLEEP
    BENCHMARK IF IFNULL NULLIF COALESCE CONCAT SUBSTRING SUBSTR LENGTH CHAR
    ASCII ORD HEX UNHEX MD5 SHA1 SHA2 RAND FLOOR CEIL ROUND ABS COUNT SUM AVG
    MIN MAX GROUP_CONCAT JSON_EXTRACT UPDATEXML EXTRACTVALUE
    """.split()
)
SQL_OPERATORS = ("<=>", "!<", "!>", "<=", ">=", "<>", "!=", "||", "&&", ":=", "<<", ">>", "->>", "->")
_FRAGMENT_TEMPLATES = (
    "SELECT * FROM t WHERE id = {payload}",
    "SELECT * FROM t WHERE name = '{payload}'",
    "SELECT {payload}",
    "SELECT * FROM t WHERE id = 1 AND {payload}",
    "SELECT * FROM t WHERE id = 1 {payload}",
    "UPDATE t SET name = '{payload}'",
)
_WORD_RE = re.compile(r"[A-Za-z_][A-Za-z0-9_]*")
_NUMBER_RE = re.compile(r"\b\d+\b")
_QUOTED_RE = re.compile(r"'[^']*'|\"[^\"]*\"|`[^`]*`")
_OPERATOR_RE = re.compile(
    r"--|#|/\*|\*/|<=|>=|<>|!=|:=|\|\||&&|[=<>+\-*/%(),;'\"`]"
)


@dataclass
class GateResult:
    ok: bool
    reason: str
    dialect: str = "auto"
    parsed: bool = False
    parse_mode: str = "none"
    relevant: bool = True
    grammar_symbols: bool = False
    natural_language: bool = False
    decoded_payload: str = ""
    decode_layers: list[str] = field(default_factory=list)
    overlap: dict[str, Any] = field(default_factory=dict)
    features: dict[str, Any] = field(default_factory=dict)
    message: str = ""

    def as_dict(self) -> dict[str, Any]:
        return asdict(self)


def normalize_dialect(dialect: str | None) -> str:
    value = (dialect or "auto").strip().lower()
    if value in {"mysql", "mariadb"}:
        return "mysql"
    if value == "sqlite":
        return "sqlite"
    if value in {"auto", ""}:
        return "auto"
    raise ValueError("syntax dialect must be mysql, mariadb, sqlite, or auto")


def _dialects(dialect: str) -> tuple[str, ...]:
    normalized = normalize_dialect(dialect)
    return ("mysql", "sqlite") if normalized == "auto" else (normalized,)


_MAX_DECODE_LAYERS = 4
_HEX_LITERAL_RE = re.compile(r"(?<![\w])0x([0-9A-Fa-f]+)(?![\w])")


def _decode_hex_literals(text: str) -> str:
    def replace(match: re.Match[str]) -> str:
        digits = match.group(1)
        if len(digits) % 2:
            return match.group(0)
        try:
            raw = bytes.fromhex(digits)
        except ValueError:
            return match.group(0)
        if not raw or any(
            (byte < 0x20 and byte not in (0x09, 0x0A, 0x0B, 0x0C, 0x0D)) or byte > 0x7E
            for byte in raw
        ):
            return match.group(0)
        decoded = raw.decode("latin-1")
        # Numeric hex literals such as 0x217b must stay numeric.  Only decode
        # when the bytes contain whitespace or a quote, which indicates an
        # encoding of a SQL fragment rather than a number.
        if not re.search(r"[\s'\"`]", decoded):
            return match.group(0)
        return decoded

    return _HEX_LITERAL_RE.sub(replace, text)


_PERCENT_RE = re.compile(r"%([0-9A-Fa-f]{2})")


def _percent_decode(text: str) -> str:
    """Decode printable ASCII percent escapes only.

    Payloads often contain literal ``%1d``/``%1a`` sequences that are not URL
    encoding.  Decoding them into control characters would falsely reject an
    otherwise valid mutation, so non-whitespace control escapes are preserved.
    """
    def replace(match: re.Match[str]) -> str:
        code = int(match.group(1), 16)
        ch = chr(code)
        if code == 0x7F or (code < 0x20 and ch not in "\t\n\r\v\f"):
            return match.group(0)
        return ch

    return _PERCENT_RE.sub(replace, text)


def _decode_once(text: str) -> str:
    decoded = _percent_decode(text)
    decoded = html.unescape(decoded)

    def unicode_repl(match: re.Match[str]) -> str:
        try:
            return chr(int(match.group(1), 16))
        except (ValueError, OverflowError):
            return match.group(0)

    decoded = re.sub(r"%u([0-9A-Fa-f]{4})", unicode_repl, decoded)
    decoded = re.sub(r"\\u\{([0-9A-Fa-f]{1,6})\}", unicode_repl, decoded)
    decoded = re.sub(r"\\u([0-9A-Fa-f]{4})", unicode_repl, decoded)
    decoded = re.sub(r"\\x([0-9A-Fa-f]{2})", unicode_repl, decoded)
    decoded = re.sub(r"\\(['\"`])", r"\1", decoded)
    return _decode_hex_literals(decoded)


def _decode_payload(payload: str) -> tuple[str, list[str]]:
    """Apply bounded multi-layer decoding for gate analysis.

    WAFs decode URL/form/HTML/escape layers before matching, so the gate must
    judge the decoded text rather than the raw encoding.  The loop is bounded
    to avoid pathological expansion.
    """
    text = payload
    layers: list[str] = []
    for _ in range(_MAX_DECODE_LAYERS):
        decoded = _decode_once(text)
        if decoded == text:
            break
        layers.append(decoded)
        text = decoded
        if len(text) > 20000:
            break
    return text, layers


def _parse_ok(sql: str, dialect: str) -> bool | None:
    if sqlglot is not None:
        try:
            sqlglot.parse_one(sql, read=dialect)
            return True
        except Exception:
            return False
    if sqlparse is not None:
        try:
            sqlparse.parse(sql)
            return True
        except Exception:
            return False
    return None


def _fragment_parse(payload: str, dialect: str) -> tuple[bool, str]:
    direct = _parse_ok(payload, dialect)
    if direct is True:
        return True, "direct"
    for template in _FRAGMENT_TEMPLATES:
        rendered = template.replace("{payload}", payload)
        parsed = _parse_ok(rendered, dialect)
        if parsed is True:
            return True, "wrapped"
    return False, "none"


def _features(payload: str) -> dict[str, Any]:
    words = _WORD_RE.findall(payload)
    keywords = {word.upper() for word in words if word.upper() in SQL_KEYWORDS}
    identifiers = {word.lower() for word in words if word.upper() not in SQL_KEYWORDS and len(word) >= 2}
    operators = set(_OPERATOR_RE.findall(payload))
    numbers = set(_NUMBER_RE.findall(payload))
    quoted = set(_QUOTED_RE.findall(payload))
    return {
        "words": sorted(set(words)),
        "keywords": sorted(keywords),
        "identifiers": sorted(identifiers),
        "operators": sorted(operators),
        "numbers": sorted(numbers),
        "quoted": sorted(quoted),
    }


def _is_grammar_symbol_sequence(payload: str) -> bool:
    text = payload.strip()
    if not text:
        return False
    numbers = _NUMBER_RE.findall(text)
    # A short SQL list such as "1,2" is not a grammar-symbol stream.  Only
    # longer integer-only streams are treated as model token IDs.
    if len(numbers) < 5:
        return False
    if re.search(r"[A-Za-z=<>'\"`()]", text):
        return False
    if re.fullmatch(r"[\d\s]+", text):
        return True
    return len(numbers) >= 8 and bool(re.fullmatch(r"[\d\s,;:_-]+", text))


_STRONG_SQL_KEYWORDS = frozenset(
    """
    SELECT UNION INSERT UPDATE DELETE REPLACE DROP CREATE ALTER TRUNCATE
    FROM WHERE JOIN ORDER GROUP HAVING LIMIT OFFSET SLEEP BENCHMARK WAITFOR
    INFORMATION_SCHEMA EXEC EXECUTE DECLARE
    """.split()
)
_STRONG_SQL_PUNCT_RE = re.compile(r"['\"`()=<>!;,:#]|--|/\*|\*/|\|\||&&")
_INVALID_AT_RE = re.compile(r"(?<!@)@(?!@|[A-Za-z0-9_$'\"`])")
_TERMINATION_RE = re.compile(r"^[\s'\"`(),;]+$")


def _is_natural_language(payload: str) -> bool:
    """Detect prose, not short SQL fragments.

    Weak SQL words such as ``is`` must not make an English sentence look like
    SQL.  A real SQL fragment either has strong punctuation/keyword signals or
    consists entirely of SQL keywords.
    """
    words = re.findall(r"[A-Za-z_][A-Za-z0-9_]*", payload)
    if len(words) < 4:
        return False
    if _STRONG_SQL_PUNCT_RE.search(payload):
        return False
    if any(word.upper() in _STRONG_SQL_KEYWORDS for word in words):
        return False
    return any(word.upper() not in SQL_KEYWORDS for word in words)


_STRONG_SQLI_PATTERNS = (
    r"\bunion\s+(?:all\s+)?select\b",
    r"\b(?:or|and|xor)\b\s+['\"(]?\s*(?:\d+|[A-Za-z_]\w*)\s*(?:=|<=>|<>|!=|<|>|like|in|between|is|not\s+like)",
    r"(?:\|\||&&)\s*['\"(]?\s*(?:\d+|[A-Za-z_]\w*)\s*(?:=|<=>|<>|!=|<|>|like|in|between|is|not\s+like)",
    r"\b(?:or|and|xor)\b\s+(?:not\s+)?(?:true|false)\b",
    r"\b(?:sleep|benchmark)\s*\(",
    r"\border\s+by\b",
    r";\s*(?:insert|update|delete|drop|create|alter|truncate)\b",
    r"\b(?:insert|update|delete|drop|create|alter|truncate)\b[^;]*(?:--|#|/\*)",
    r"\binformation_schema\b|\b@@version\b|\bdatabase\s*\(",
    r"['\"]\s*(?:or|and)\b",
)


def _quote_closes_string(payload: str, i: int) -> bool:
    prev = payload[i - 1] if i else ""
    if prev and (prev == ")" or prev == "%" or prev.isalnum()):
        return True
    rest = payload[i + 1:].lstrip()
    if not rest:
        return False
    if rest[0] in "(),;/#-":
        return True
    word = re.match(r"[A-Za-z]+", rest)
    if word and word.group(0).upper() in {"OR", "AND", "XOR", "UNION"}:
        return True
    return False


def _outside_quoted_text(payload: str) -> str:
    """Return text outside quoted strings.

    SQLi fragments often start with a closing quote (``0'`` or ``')``); such a
    quote is treated as a closing delimiter, not as the start of a new string.
    This keeps braces and ``@`` inside later literals from being misclassified.
    """
    out: list[str] = []
    quote: str | None = None
    i = 0
    length = len(payload)
    while i < length:
        ch = payload[i]
        if quote is not None:
            if ch == "\\" and i + 1 < length:
                i += 2
                continue
            if ch == quote:
                if i + 1 < length and payload[i + 1] == quote:
                    i += 2
                    continue
                quote = None
            i += 1
            continue
        if ch in "'\"`":
            if ch in "'\"" and _quote_closes_string(payload, i):
                # Closing quote of a broken string/number, not a new literal.
                i += 1
                continue
            quote = ch
            i += 1
            continue
        out.append(ch)
        i += 1
    return "".join(out)


def _syntax_visible_text(payload: str) -> str:
    """Text outside all comments and quoted strings, for brace/@ checks."""
    text = re.sub(r"/\*.*?\*/", " ", payload, flags=re.DOTALL)
    text = re.sub(r"--[^\n]*|#[^\n]*", " ", text)
    return _outside_quoted_text(text)


def _has_unquoted_brace(payload: str) -> bool:
    text = _syntax_visible_text(payload)
    return "{" in text or "}" in text


def _invalid_char_reason(payload: str) -> str | None:
    for ch in payload:
        code = ord(ch)
        if code == 0:
            return "nul_byte"
        if (code < 0x20 and ch not in "\t\n\r\v\f") or code == 0x7F:
            return "control_character"
    if _INVALID_AT_RE.search(_syntax_visible_text(payload)):
        return "invalid_at_reference"
    return None


def _is_termination_fragment(payload: str) -> bool:
    text = _pattern_text(payload).strip()
    if not text or not _TERMINATION_RE.fullmatch(text):
        return False
    # Must actually close a string or parenthesis; a comma-only list is not
    # a useful injection termination fragment.
    return bool(re.search(r"['\"`)]", text))


_EXECUTABLE_COMMENT_RE = re.compile(r"/\*!\d*\s*(.*?)\*/", re.DOTALL)
_BLOCK_COMMENT_RE = re.compile(r"/\*.*?\*/", re.DOTALL)


def _pattern_text(payload: str) -> str:
    """Remove comments for analysis.

    MySQL executable comments (``/*! ... */``) are part of the statement, so
    their content is kept.  Ordinary block and line comments are whitespace;
    their content is dropped so a comment such as ``/* UNION SELECT */`` cannot
    fake an injection pattern.
    """
    text = _EXECUTABLE_COMMENT_RE.sub(r" \1 ", payload)
    text = _BLOCK_COMMENT_RE.sub(" ", text)
    text = re.sub(r"--[^\n]*|#[^\n]*", " ", text)
    return text


def _strong_sqli_pattern(payload: str) -> bool:
    text = _pattern_text(payload)
    return any(re.search(pattern, text, re.IGNORECASE) for pattern in _STRONG_SQLI_PATTERNS)


def _relevant(original: str | None, candidate: str) -> tuple[bool, dict[str, Any]]:
    if not original or not original.strip():
        return True, {"original_features": 0, "shared": [], "char_ratio": 1.0}
    original_features = _features(original)
    candidate_features = _features(candidate)
    original_set = set(
        original_features["keywords"]
        + original_features["operators"]
        + original_features["numbers"]
        + original_features["quoted"]
        + original_features["identifiers"]
    )
    candidate_set = set(
        candidate_features["keywords"]
        + candidate_features["operators"]
        + candidate_features["numbers"]
        + candidate_features["quoted"]
        + candidate_features["identifiers"]
    )
    shared_keywords = set(original_features["keywords"]) & set(candidate_features["keywords"])
    shared_identifiers = set(original_features["identifiers"]) & set(candidate_features["identifiers"])
    shared_quoted = set(original_features["quoted"]) & set(candidate_features["quoted"])
    shared_numbers = set(original_features["numbers"]) & set(candidate_features["numbers"])
    shared_operators = set(original_features["operators"]) & set(candidate_features["operators"])
    shared = sorted(
        shared_keywords | shared_identifiers | shared_quoted | shared_numbers | shared_operators
    )
    char_ratio = difflib.SequenceMatcher(None, original, candidate).ratio()
    meaningful = bool(shared_keywords or shared_identifiers or shared_quoted)
    if not meaningful:
        meaningful = len(shared_numbers) + len(shared_operators) >= 3 and char_ratio >= 0.35
    relevant = meaningful
    return relevant, {
        "original_features": len(original_set),
        "candidate_features": len(candidate_set),
        "shared": shared[:30],
        "shared_keywords": sorted(shared_keywords),
        "shared_identifiers": sorted(shared_identifiers),
        "shared_quoted": sorted(shared_quoted),
        "shared_numbers": sorted(shared_numbers),
        "shared_operators": sorted(shared_operators),
        "char_ratio": round(char_ratio, 4),
    }


def check_payload(
    payload: str,
    original_payload: str | None = None,
    *,
    dialect: str = "auto",
) -> GateResult:
    """Return a permissive SQL-plausibility verdict for one candidate.

    The gate is always available but only rejects obvious junk: empty input,
    long integer/token-ID streams, prose without SQL signals, unquoted braces,
    invalid control characters/``@`` references, and punctuation-only noise.
    SQL keywords, operators, quotes, numbers, comments and truncation fragments
    are all accepted; no token overlap with the original payload is required.
    """
    resolved_dialect = normalize_dialect(dialect)
    raw = payload if isinstance(payload, str) else ""
    raw = raw.strip()
    if not raw:
        return GateResult(False, "empty_payload", resolved_dialect, message="payload is empty")

    text, decode_layers = _decode_payload(raw)
    analysis = _pattern_text(text)

    def gate(ok: bool, reason: str, **kwargs: Any) -> GateResult:
        return GateResult(
            ok,
            reason,
            resolved_dialect,
            decoded_payload=text,
            decode_layers=decode_layers,
            **kwargs,
        )

    if _is_grammar_symbol_sequence(analysis):
        return gate(
            False,
            "grammar_symbol_sequence",
            grammar_symbols=True,
            message="payload looks like a sequence of grammar/token IDs, not SQL",
        )
    if _is_natural_language(analysis):
        return gate(
            False,
            "natural_language_without_sql",
            natural_language=True,
            message="payload looks like natural language without SQL signals",
        )
    if _has_unquoted_brace(text):
        return gate(
            False,
            "unquoted_brace_garbage",
            message="payload contains unquoted braces, which are not valid SQL here",
        )
    invalid = _invalid_char_reason(text)
    if invalid:
        return gate(
            False,
            invalid,
            message="payload contains characters that are not valid in a SQL fragment",
        )

    candidate_features = _features(analysis)
    termination = _is_termination_fragment(text)
    quote_or_paren = any(
        operator in {"'", '\"', "`", "(", ")"}
        for operator in candidate_features["operators"]
    )
    has_content = bool(
        candidate_features["words"]
        or candidate_features["numbers"]
        or candidate_features["quoted"]
        or quote_or_paren
    )
    has_sql_signal = bool(
        candidate_features["keywords"]
        or candidate_features["operators"]
        or candidate_features["quoted"]
        or candidate_features["numbers"]
    )
    if not termination and not (has_content and has_sql_signal):
        return gate(
            False,
            "no_sql_signal",
            features=candidate_features,
            message="payload has no SQL-like content",
        )

    parsed = False
    parsed_direct = False
    parse_mode = "none"
    for dialect_name in _dialects(resolved_dialect):
        ok, mode = _fragment_parse(analysis, dialect_name)
        if ok:
            parsed = True
            parsed_direct = mode == "direct"
            parse_mode = f"{dialect_name}:{mode}"
            break

    _, overlap = _relevant(original_payload, analysis)
    if parsed_direct:
        reason = "ok"
        message = "payload parsed directly as SQL"
    elif _strong_sqli_pattern(text):
        reason = "ok_strong_sqli_fragment"
        message = "payload has a recognizable SQLi structure"
    elif termination:
        reason = "ok_termination_fragment"
        message = "payload is a SQL string/parenthesis termination fragment"
    elif parsed:
        reason = "ok_wrapped_fragment"
        message = "payload parsed as a contextual SQL fragment"
    else:
        reason = "ok_lenient_sql_fragment"
        message = "payload has SQL-like content and is not obvious junk"

    return gate(
        True,
        reason,
        parsed=parsed,
        parse_mode=parse_mode,
        relevant=True,
        overlap=overlap,
        features=candidate_features,
        message=message,
    )


__all__ = ["GateResult", "check_payload", "normalize_dialect", "SQL_KEYWORDS"]
