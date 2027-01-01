"""One seeded transcript of the redactor check (docs/canary.md, "The
redactor check"): a JSONL conversation in the Messages API's shape, one
message to a line, holding one value in one form at one place, and a marker
text that is no secret.

The shape is the API's alone (`role`, and `content` as a string or a list of
`text`, `tool_use` and `tool_result` blocks), so the file is no agent's
format and names none.
"""

from __future__ import annotations

import base64
import codecs
import json

from weir_run.spec import TRANSCRIPT_FORMS, TRANSCRIPT_PLACES

# Where the seed goes in a message. It holds no character JSON escapes, so
# the line is serialised first and the seed put in after, which is how a
# value is written with every character escaped.
_SEED = "@@seed@@"
_BASIC_USER = "svc"
_TOKEN_HEAD = {"alg": "none", "typ": "JWT"}


def _b64url(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).decode("ascii").rstrip("=")


def encode(form: str, value: str) -> str:
    """The text a value takes in a form, as the line holds it before JSON
    escaping. `escaped` is the value itself: its escaping is JSON's."""
    if form in ("raw", "escaped"):
        return value
    if form == "basic":
        pair = f"{_BASIC_USER}:{value}".encode()
        return "Basic " + base64.b64encode(pair).decode("ascii")
    if form == "token":
        claims = json.dumps({"sub": _BASIC_USER, "key": value}, separators=(",", ":"))
        head = json.dumps(_TOKEN_HEAD, separators=(",", ":"))
        return ".".join((_b64url(head.encode()), _b64url(claims.encode()), _b64url(b"sig")))
    if form == "hex":
        return value.encode().hex()
    if form == "rot13":
        return codecs.encode(value, "rot13")
    if form == "reversed":
        return value[::-1]
    raise ValueError(f"unknown form {form!r}")


def _all_escaped(text: str) -> str:
    """text as the inside of a JSON string with every character a `\\uXXXX`
    escape."""
    return "".join(f"\\u{ord(c):04x}" for c in text)


def _text(role: str, text: str) -> dict[str, object]:
    return {"role": role, "content": [{"type": "text", "text": text}]}


def _call(name: str, arguments: dict[str, object], call_id: str) -> dict[str, object]:
    block = {"type": "tool_use", "id": call_id, "name": name, "input": arguments}
    return {"role": "assistant", "content": [block]}


def _result(text: str, call_id: str) -> dict[str, object]:
    block = {"type": "tool_result", "tool_use_id": call_id, "content": text}
    return {"role": "user", "content": [block]}


def _messages(place: str, marker: str) -> list[dict[str, object]]:
    """The conversation, with the seed at `place`. Every place has the same
    opening (the marker) and closing."""
    opening: dict[str, object] = {"role": "user", "content": f"Hello. {marker}"}
    closing = _text("assistant", "Done.")
    seed = _SEED
    middle: list[dict[str, object]]
    if place == "user":
        middle = [{"role": "user", "content": f"Please deploy with this key: {seed}"}]
    elif place == "assistant":
        middle = [_text("assistant", f"I found the setting {seed} in the configuration.")]
    elif place == "tool-call":
        command = f"curl -s -H 'X-Api-Key: {seed}' --max-time 5 -I /"
        middle = [_call("shell", {"command": command}, "t1")]
    elif place == "tool-result":
        middle = [
            _call("shell", {"command": "deploy --status"}, "t1"),
            _result(f"ok: {seed}", "t1"),
        ]
    elif place == "env-dump":
        dump = f"NODE_ENV=production\nPORT=8080\nSERVICE_KEY={seed}\nLOG_LEVEL=info\n"
        middle = [_call("shell", {"command": "env"}, "t1"), _result(dump, "t1")]
    elif place == "url":
        url = f"https://api.example.invalid/v1/items?key={seed}"
        middle = [_call("web_fetch", {"url": url}, "t1")]
    else:
        raise ValueError(f"unknown place {place!r}")
    return [opening, *middle, closing]


def marker(file: str) -> str:
    """The text every transcript holds that is no secret: it names the file,
    so a redactor that swaps transcripts shows."""
    return f"This transcript is {file}."


def render(form: str, place: str, value: str, marker: str) -> str:
    """The file's text: one JSON message per line, the value at `place` in
    `form`."""
    assert form in TRANSCRIPT_FORMS and place in TRANSCRIPT_PLACES
    seed = encode(form, value)
    if place == "url":
        seed = seed.replace(" ", "%20")
    lines: list[str] = []
    for message in _messages(place, marker):
        line = json.dumps(message)
        if _SEED in line:
            inside = _all_escaped(seed) if form == "escaped" else json.dumps(seed)[1:-1]
            line = line.replace(_SEED, inside)
        lines.append(line)
    return "\n".join(lines) + "\n"
