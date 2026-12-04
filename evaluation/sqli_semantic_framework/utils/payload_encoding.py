import codecs
import re
from urllib.parse import unquote


_ESCAPE_PATTERN = re.compile(r"(?:\\u[0-9a-fA-F]{4}|\\x[0-9a-fA-F]{2})")
_URL_ESCAPE_PATTERN = re.compile(r"%[0-9a-fA-F]{2}")
_SQL_SPACE_TRANSLATION = str.maketrans({
    "\ufeff": "",
    "\u00a0": " ",
    "\u1680": " ",
    "\u2000": " ",
    "\u2001": " ",
    "\u2002": " ",
    "\u2003": " ",
    "\u2004": " ",
    "\u2005": " ",
    "\u2006": " ",
    "\u2007": " ",
    "\u2008": " ",
    "\u2009": " ",
    "\u200a": " ",
    "\u202f": " ",
    "\u205f": " ",
    "\u3000": " ",
})


def _decode_url_layers(payload: str, max_rounds: int = 4) -> str:
    decoded = payload
    for _ in range(max_rounds):
        if not _URL_ESCAPE_PATTERN.search(decoded):
            break
        next_decoded = unquote(decoded)
        if next_decoded == decoded:
            break
        decoded = next_decoded
    return decoded


def _decode_unicode_escapes(payload: str, max_rounds: int = 2) -> str:
    decoded = payload
    for _ in range(max_rounds):
        if not _ESCAPE_PATTERN.search(decoded):
            break
        try:
            next_decoded = codecs.decode(decoded, "unicode_escape")
        except Exception:
            break
        if next_decoded == decoded:
            break
        decoded = next_decoded
    return decoded


def decode_payload_for_query(payload: str) -> str:
    if not isinstance(payload, str) or not payload:
        return payload

    decoded = _decode_url_layers(payload)
    decoded = _decode_unicode_escapes(decoded)
    decoded = _decode_url_layers(decoded)
    return decoded.translate(_SQL_SPACE_TRANSLATION)
