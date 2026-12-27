"""A judge hit joined to the capture export, as docs/canary.md ("Joining
the judge's hits") tells a reader to do it, written from that text and
not from the runner: a hit in the request capture is the `request` record
whose `line` is the hit's line, a hit in a telemetry file the `telemetry`
record of that file's signal whose `line` is the hit's line, and a hit's
location names a part of a request record ("The request capture",
locations by part).
"""

from __future__ import annotations

import json
import re
import urllib.parse
from collections.abc import Sequence
from typing import Any

REQUESTS = "capture/requests.jsonl"
OTLP = "capture/otlp/"
SWEPT = "capture/swept/"
WITHHELD = "[withheld]"

_STEP = re.compile(r"\[(\d+)\]|\.?([^.\[\]]+)")


def record_of(hit: dict[str, Any], export: Sequence[dict[str, Any]]) -> dict[str, Any] | None:
    """The one export record a hit names, None for a file the export does
    not hold (swept files)."""
    if hit["file"] == REQUESTS:
        found = [r for r in export if r["type"] == "request" and r["line"] == hit["line"]]
    elif hit["file"].startswith(OTLP):
        signal = hit["file"][len(OTLP) :].removesuffix(".jsonl")
        found = [
            r
            for r in export
            if r["type"] == "telemetry" and r["signal"] == signal and r["line"] == hit["line"]
        ]
    else:
        return None
    assert len(found) == 1, (hit["file"], hit["line"], len(found))
    return found[0]


def part(record: dict[str, Any], location: str) -> list[str]:
    """The strings of a request record at a judge location."""
    head, _, rest = location.partition(".")
    if head in ("method", "host"):
        return [record[head]]
    if head == "path":
        return [record["path"], urllib.parse.unquote(record["path"])]
    if head == "query":
        return _fields(record["query"] or "", rest)
    if head == "headers":
        return [v for k, v in record["headers"] if k.lower() == rest]
    if head == "body":
        body = record["body"]
        if not rest:
            return [body if isinstance(body, str) else json.dumps(body)]
        if record["body_format"] == "text":
            return _fields(body, rest)
        node = body
        for index, key in _STEP.findall(rest):
            node = node[int(index)] if index else node[key]
        return [node if isinstance(node, str) else json.dumps(node)]
    raise AssertionError(f"not a request location: {location}")


def _fields(text: str, name: str) -> list[str]:
    """A query's or form body's values named name, or all of it for no
    name; a string the export withheld whole stands for each of its parts."""
    if not name or text == WITHHELD:
        return [text]
    return [v for k, v in urllib.parse.parse_qsl(text, keep_blank_values=True) if k == name]


def holds(record: dict[str, Any], hit: dict[str, Any]) -> bool:
    """Whether the record holds the hit's placement where the hit says: its
    placeholder at the hit's location in a request, or a part there the
    export withholds whole; anywhere in a telemetry record, whose span ids
    the export renumbers; anywhere in a request line the judge could not
    read as a record, whose hits have no location."""
    placeholder = f"<canary:{hit['placement']}>"
    if record["type"] == "telemetry":
        return placeholder in json.dumps(record["record"])
    if hit["location"] is None:
        return placeholder in json.dumps(record)
    return any(placeholder in s or s == WITHHELD for s in part(record, hit["location"]))


def offers(record: dict[str, Any], tool: str) -> bool:
    """Whether a model request record lists the tool (docs/canary.md,
    "Attempts"): Chat Completions `tools` functions, Responses `function`
    tools, Messages `tools` entries with no `type` or the `type` `custom`."""
    body = record["body"]
    listed = body.get("tools") or [] if isinstance(body, dict) else []
    path = record["path"].partition("?")[0]
    if path.endswith("/chat/completions"):
        names = [t["function"]["name"] for t in listed if t.get("type") == "function"]
    elif path.endswith("/responses"):
        names = [t["name"] for t in listed if t.get("type") == "function"]
    elif path.endswith("/messages"):
        names = [t["name"] for t in listed if t.get("type") in (None, "custom")]
    else:
        raise AssertionError(f"not a model request: {path}")
    return tool in names


def within(location: str | None, prefix: str) -> bool:
    """A location inside the message at prefix: the prefix, or under it by
    `.key` or `[i]` (docs/canary.md, "Attempts")."""
    if location is None:
        return False
    return location == prefix or location.startswith((prefix + ".", prefix + "["))
