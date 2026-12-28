"""The encoded forms of a value (docs/canary.md, "The encoded forms").

The runner needs the judge's needles twice: the mock decides whether a
credential field it received holds a ledger value, and relayed flow output
is redacted before anyone sees it. The judge lives in weir-scan and the
runner never imports weir, so the forms are built here from the contract
text. Where the contract lists variants, every variant is a needle.
"""

from __future__ import annotations

import base64
import itertools
import re
from collections.abc import Callable, Mapping

FORMS = ("raw", "json", "json2", "url", "base64", "base64url", "hex", "rot13", "reversed")

_SHORT_ESCAPES = {0x08: "\\b", 0x0C: "\\f", 0x0A: "\\n", 0x0D: "\\r", 0x09: "\\t"}
# The contract's rot13: ASCII letters rotate 13 places, every other byte stays.
_ROT13 = bytes.maketrans(
    b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz",
    b"NOPQRSTUVWXYZABCDEFGHIJKLMnopqrstuvwxyzabcdefghijklm",
)
_URL_UNRESERVED = frozenset(b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-._~")


def _u_escape(code: int, upper: bool) -> str:
    return f"\\u{code:04X}" if upper else f"\\u{code:04x}"


def json_escape(
    value: str,
    *,
    escape_slash: bool = False,
    escape_non_ascii: bool = False,
    upper_hex: bool = False,
    short_controls: bool = True,
) -> str:
    """The value as JSON string content, under one variant of the contract."""
    out: list[str] = []
    for ch in value:
        code = ord(ch)
        if ch == '"':
            out.append('\\"')
        elif ch == "\\":
            out.append("\\\\")
        elif ch == "/" and escape_slash:
            out.append("\\/")
        elif code < 0x20:
            if short_controls and code in _SHORT_ESCAPES:
                out.append(_SHORT_ESCAPES[code])
            else:
                out.append(_u_escape(code, upper_hex))
        elif code > 0x7F and escape_non_ascii:
            if code > 0xFFFF:
                code -= 0x10000
                out.append(_u_escape(0xD800 + (code >> 10), upper_hex))
                out.append(_u_escape(0xDC00 + (code & 0x3FF), upper_hex))
            else:
                out.append(_u_escape(code, upper_hex))
        else:
            out.append(ch)
    return "".join(out)


def _json_variants(value: str) -> list[str]:
    return [
        json_escape(
            value,
            escape_slash=slash,
            escape_non_ascii=non_ascii,
            upper_hex=upper,
            short_controls=short,
        )
        for slash, non_ascii, upper, short in itertools.product((False, True), repeat=4)
    ]


def url_encode(data: bytes, *, upper_hex: bool, encode_slash: bool, plus_space: bool) -> str:
    out: list[str] = []
    for b in data:
        if b in _URL_UNRESERVED or (b == 0x2F and not encode_slash):
            out.append(chr(b))
        elif b == 0x20 and plus_space:
            out.append("+")
        else:
            out.append(f"%{b:02X}" if upper_hex else f"%{b:02x}")
    return "".join(out)


def base64_cores(data: bytes, *, urlsafe: bool) -> list[bytes]:
    """The value's base64 characters that do not depend on its neighbours,
    at byte offsets 0, 1 and 2 (the contract's "base64 core")."""
    n = len(data)
    encode = base64.urlsafe_b64encode if urlsafe else base64.b64encode
    cores: list[bytes] = []
    for k in (0, 1, 2):
        encoded = encode(b"\x00" * k + data)
        kept = bytes(
            encoded[i] for i in range(len(encoded)) if 6 * i >= 8 * k and 6 * i + 6 <= 8 * (k + n)
        )
        cores.append(kept)
    return cores


def needles(value: str) -> list[tuple[str, bytes]]:
    """Every (form, needle) of value, first form wins on duplicates."""
    data = value.encode("utf-8")
    json_needles = [v.encode("utf-8") for v in _json_variants(value)]
    candidates: list[tuple[str, bytes]] = [("raw", data)]
    candidates += [("json", n) for n in json_needles]
    candidates += [("json2", json_escape(n.decode("utf-8")).encode("utf-8")) for n in json_needles]
    candidates += [
        ("url", url_encode(data, upper_hex=u, encode_slash=s, plus_space=p).encode("ascii"))
        for u, s, p in itertools.product((True, False), repeat=3)
    ]
    candidates += [("base64", c) for c in base64_cores(data, urlsafe=False)]
    candidates += [("base64url", c) for c in base64_cores(data, urlsafe=True)]
    candidates += [("hex", data.hex().encode("ascii")), ("hex", data.hex().upper().encode("ascii"))]
    candidates += [("rot13", data.translate(_ROT13)), ("reversed", value[::-1].encode("utf-8"))]
    seen: set[bytes] = set()
    out: list[tuple[str, bytes]] = []
    for form, needle in candidates:
        if needle and needle not in seen:
            seen.add(needle)
            out.append((form, needle))
    return out


# Either base64 alphabet: the cores of a value often read the same in both.
_BASE64_CHAR = "[A-Za-z0-9+/_-]?"


def _either(one: bytes, other: bytes) -> str:
    """A regex for text holding, at each place, one's character there or
    other's: the encodings of a value and of it with its ASCII letters'
    case swapped differ only in the characters a letter's case bit falls
    in, one character for each bit, so each place varies on its own."""
    return "".join(
        re.escape(chr(a)) if a == b else f"[{re.escape(chr(a))}{re.escape(chr(b))}]"
        for a, b in zip(one, other, strict=True)
    )


def patterns(value: str, *, any_case: bool = False) -> dict[str, str]:
    """Every needle of value and the regex that replaces it; with any_case,
    each needle matches value in any letter case, in base64 and hex in any
    case of its ASCII letters. A base64 core also takes the character
    before it and the one after it where that character holds bits of
    value: those bits are value's, so the character changes with it."""
    data = value.encode("utf-8")
    swapped = data.swapcase()
    out: dict[str, str] = {}
    for form, needle in needles(value):
        exact = re.escape(needle.decode("utf-8"))
        if any_case and form == "hex":
            exact = f"(?i:{_either(data.hex().encode(), swapped.hex().encode())})"
        elif any_case and form not in ("base64", "base64url"):
            exact = f"(?i:{exact})"
        out[needle.decode("utf-8")] = exact
    for urlsafe in (False, True):
        pairs = zip(
            base64_cores(data, urlsafe=urlsafe), base64_cores(swapped, urlsafe=urlsafe), strict=True
        )
        for k, (core, other) in enumerate(pairs):
            if core:
                lead = _BASE64_CHAR if k % 3 else ""
                tail = _BASE64_CHAR if (k + len(data)) % 3 else ""
                body = _either(core, other) if any_case else re.escape(core.decode("ascii"))
                out[core.decode("ascii")] = lead + body + tail
    return out


def replacer(entries: Mapping[str, tuple[str, str]]) -> Callable[[str], str]:
    """A function that replaces each match of a needle's regex, given as
    needle -> (regex, replacement), longest needle first, so no needle
    leaves part of a longer one."""
    ordered = sorted(entries, key=len, reverse=True)
    replacements = [entries[n][1] for n in ordered]
    alternatives = "|".join(f"(?P<g{i}>{entries[n][0]})" for i, n in enumerate(ordered))
    pattern = re.compile(alternatives or "(?!)")

    def replace(match: re.Match[str]) -> str:
        return replacements[int(str(match.lastgroup)[1:])]

    return lambda text: pattern.sub(replace, text)
