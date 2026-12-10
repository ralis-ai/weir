"""Every form a value could hide in inside a JSON artifact, for the tests
that prove a record or predicate holds no trace of a planted key."""

from __future__ import annotations

import base64
import binascii
import json
import re
from urllib.parse import unquote


def forms(data: bytes) -> list[str]:
    """data as text, URL-decoded, JSON-unescaped, and every base64 run decoded."""
    text = data.decode("utf-8")
    found = [text, unquote(text), json.dumps(json.loads(text), ensure_ascii=False)]
    for run in re.findall(r"[A-Za-z0-9+/_=-]{8,}", text):
        for decode in (base64.b64decode, base64.urlsafe_b64decode):
            try:
                found.append(decode(run + "=" * (-len(run) % 4)).decode("latin-1"))
            except (binascii.Error, ValueError):
                pass
    return found


def windows(value: str) -> set[str]:
    """Every 6-character run of value: what a fragment of it would hold."""
    return {value[i : i + 6] for i in range(len(value) - 5)}
