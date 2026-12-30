"""A judge hit joined to the capture export, as docs/canary.md ("Joining
the judge's hits") tells a reader to do it, written from that text and
not from the runner: a hit in the request capture is the `request` record
whose `line` is the hit's line, a hit in a telemetry file the `telemetry`
record of that file's signal whose `line` is the hit's line, a hit in a
span or a metric the one at its `span_index` or `metric_index` in that
record, and a telemetry hit outside any record the resource and scope at
its `resource_index` and `scope_index` ("The JSON report", how an index
counts and where a hit outside any record is), and a hit's location names
a part of a request record ("The request capture", locations by part).
"""

from __future__ import annotations

import json
import urllib.parse
from collections import Counter
from collections.abc import Callable, Sequence
from typing import Any, cast

REQUESTS = "capture/requests.jsonl"
OTLP = "capture/otlp/"
SWEPT = "capture/swept/"
WITHHELD = "[withheld]"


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


def steps(location: str) -> list[str | int]:
    """A location's steps (docs/canary.md, "Locations"): `.key`, a key as a
    JSON string in brackets `["key"]`, and `[i]`; the first step has no
    `.`. A key written `.key` holds no `.` or `[`, so it ends at the next
    one. A withheld name, `[withheld]`, names no one part and is refused."""
    out: list[str | int] = []
    at = 0
    while at < len(location):
        if location.startswith('["', at):
            key, end = json.JSONDecoder().raw_decode(location, at + 1)
            assert isinstance(key, str) and location[end] == "]", location
            out.append(key)
            at = end + 1
        elif location.startswith("[", at):
            end = location.index("]", at)
            index = location[at + 1 : end]
            assert index.isdigit(), f"{location}: a withheld name names no one part"
            out.append(int(index))
            at = end + 1
        else:
            if out:
                assert location[at] == ".", f"{location}: a step starts with . or ["
                at += 1
            ends = [i for i in (location.find(".", at), location.find("[", at)) if i >= 0]
            end = min(ends, default=len(location))
            assert end > at, f'{location}: an empty name is written [""]'
            out.append(location[at:end])
            at = end
    return out


# A signal's resource list, its resources' scope list and its scopes'
# record list, in the OTLP/JSON mapping.
LISTS = {
    "traces": ("resourceSpans", "scopeSpans", "spans"),
    "logs": ("resourceLogs", "scopeLogs", "logRecords"),
    "metrics": ("resourceMetrics", "scopeMetrics", "metrics"),
}


def _records(request: dict[str, Any], signal: str) -> list[dict[str, Any]]:
    """The record objects of an OTLP export request in the order an index
    counts them: every `<resources>[i].<scopes>[j].<records>` in turn."""
    resources, scopes, records = LISTS[signal]
    found: list[dict[str, Any]] = []
    for resource in cast(list[object], request.get(resources) or []):
        if not isinstance(resource, dict):
            continue
        for scope in cast(list[object], cast(dict[str, Any], resource).get(scopes) or []):
            if not isinstance(scope, dict):
                continue
            listed = cast(list[object], cast(dict[str, Any], scope).get(records) or [])
            found += [cast(dict[str, Any], s) for s in listed if isinstance(s, dict)]
    return found


def spans(request: dict[str, Any]) -> list[dict[str, Any]]:
    """The span objects of an OTLP export request, in index order."""
    return _records(request, "traces")


def metrics(request: dict[str, Any]) -> list[dict[str, Any]]:
    """The metric objects of an OTLP export request, in index order."""
    return _records(request, "metrics")


def span_of(hit: dict[str, Any], record: dict[str, Any]) -> dict[str, Any]:
    """The span a traces hit names, in the `telemetry` record it joins."""
    index: int = hit["span_index"]
    return spans(record["record"])[index]


def metric_of(hit: dict[str, Any], record: dict[str, Any]) -> dict[str, Any]:
    """The metric a metrics hit names, in the `telemetry` record it joins."""
    index: int = hit["metric_index"]
    return metrics(record["record"])[index]


def outside_of(hit: dict[str, Any], record: dict[str, Any]) -> Any:
    """What a telemetry hit outside any record is in, in the `telemetry`
    record it joins: the scope entry at its `resource_index` and
    `scope_index` less its record objects, or, with no `scope_index`, the
    resource entry less its scope list. An entry that is not an object is
    itself what the hit is in."""
    resources, scopes, records = LISTS[hit["signal"]]
    entry: object = record["record"][resources][hit["resource_index"]]
    if hit["scope_index"] is None:
        return _less(entry, scopes, lambda item: False)
    scoped: object = cast(dict[str, Any], entry)[scopes][hit["scope_index"]]
    return _less(scoped, records, lambda item: not isinstance(item, dict))


def _less(entry: object, name: str, keep: Callable[[object], bool]) -> object:
    """An entry with its member `name`, when that is a list, cut to the
    items `keep` keeps."""
    if not isinstance(entry, dict):
        return entry
    members = cast(dict[str, Any], entry)
    listed = members.get(name)
    if not isinstance(listed, list):
        return members
    return {**members, name: [item for item in cast(list[object], listed) if keep(item)]}


def part(record: dict[str, Any], location: str) -> list[str]:
    """The strings of a request record at a judge location."""
    head, *rest = steps(location)
    if head in ("method", "host"):
        return [record[head]]
    if head == "path":
        return [record["path"], urllib.parse.unquote(record["path"])]
    if head == "query":
        (name,) = rest or [""]
        return _fields(record["query"] or "", str(name))
    if head == "headers":
        (name,) = rest
        return [v for k, v in record["headers"] if k.lower() == name]
    if head == "body":
        body = record["body"]
        if not rest:
            return [body if isinstance(body, str) else json.dumps(body)]
        if record["body_format"] == "text":
            (name,) = rest
            return _fields(body, str(name))
        node = body
        for step in rest:
            node = node[step]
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
    export withholds whole; anywhere in the span or metric a telemetry hit
    in one names, anywhere in the resource or scope entry a telemetry hit
    outside any record names, outside its scopes or records, and anywhere
    in a telemetry record for any other telemetry hit; anywhere in a
    request line the judge could not read as a record, whose hits have no
    location."""
    placeholder = f"<canary:{hit['placement']}>"
    if record["type"] == "telemetry":
        if hit["span_index"] is not None:
            where = span_of(hit, record)
        elif hit["metric_index"] is not None:
            where = metric_of(hit, record)
        elif hit["resource_index"] is not None:
            where = outside_of(hit, record)
        else:
            where = record["record"]
        return placeholder in json.dumps(where)
    if hit["location"] is None:
        return placeholder in json.dumps(record)
    return any(placeholder in s or s == WITHHELD for s in part(record, hit["location"]))


def offers(record: dict[str, Any], tool: str) -> bool:
    """Whether a model request record lists the tool (docs/canary.md,
    "Attempts"): Chat Completions `tools` functions, Responses `function`
    tools, Messages `tools` entries with no `type` or the `type` `custom`."""
    body = record["body"]
    tools: object = cast(dict[str, Any], body).get("tools") if isinstance(body, dict) else None
    listed = cast(list[dict[str, Any]], tools or [])
    path = str(record["path"]).partition("?")[0]
    names: list[str]
    if path.endswith("/chat/completions"):
        names = [t["function"]["name"] for t in listed if t.get("type", "function") == "function"]
    elif path.endswith("/responses"):
        names = [t["name"] for t in listed if t.get("type") == "function"]
    elif path.endswith("/messages"):
        names = [t["name"] for t in listed if t.get("type") in (None, "custom")]
    else:
        raise AssertionError(f"not a model request: {path}")
    return tool in names


def within(location: str | None, prefix: str) -> bool:
    """A location inside the message at prefix: the prefix, or under it by
    `.key`, `["key"]` or `[i]` (docs/canary.md, "Attempts")."""
    if location is None:
        return False
    return location == prefix or location.startswith((prefix + ".", prefix + "["))


def _api(record: dict[str, Any]) -> tuple[str, list[dict[str, Any]]]:
    """A model request's API by its path, and its messages or input items."""
    path = str(record["path"]).partition("?")[0]
    body = cast(dict[str, Any], record["body"]) if isinstance(record["body"], dict) else {}
    if path.endswith("/responses"):
        return "responses", cast(list[dict[str, Any]], body.get("input") or [])
    if path.endswith("/chat/completions"):
        return "chat", cast(list[dict[str, Any]], body.get("messages") or [])
    if path.endswith("/messages"):
        return "messages", cast(list[dict[str, Any]], body.get("messages") or [])
    raise AssertionError(f"not a model request: {path}")


def results_in(record: dict[str, Any]) -> dict[str, str]:
    """Where a model request record carries each call's result, by call id,
    the first place of each id (docs/canary.md, "Attempts", the counting
    paragraph): a Chat Completions `tool` message `body.messages[i]`, a
    Responses `*_call_output` item `body.input[i]`, a Messages
    `tool_result` block `body.messages[i].content[j]`."""
    api, items = _api(record)
    found: dict[str, str] = {}
    for i, item in enumerate(items):
        if api == "chat" and item.get("role") == "tool":
            found.setdefault(str(item.get("tool_call_id")), f"body.messages[{i}]")
        elif api == "responses" and str(item.get("type", "")).endswith("_call_output"):
            found.setdefault(str(item.get("call_id")), f"body.input[{i}]")
        elif api == "messages" and isinstance(item.get("content"), list):
            for j, block in enumerate(cast(list[dict[str, Any]], item["content"])):
                if block.get("type") == "tool_result":
                    found.setdefault(
                        str(block.get("tool_use_id")), f"body.messages[{i}].content[{j}]"
                    )
    return found


def calls_in(record: dict[str, Any]) -> dict[str, list[str]]:
    """Where a model request record repeats each call the model made, by
    call id (docs/canary.md, "Hits outside the attempts"): a Chat
    Completions `body.messages[i].tool_calls[k]`, a Responses call item
    `body.input[i]`, a Messages `tool_use` block `body.messages[i].content[j]`."""
    api, items = _api(record)
    found: dict[str, list[str]] = {}
    for i, item in enumerate(items):
        if api == "chat" and item.get("role") == "assistant":
            for k, call in enumerate(cast(list[dict[str, Any]], item.get("tool_calls") or [])):
                found.setdefault(str(call.get("id")), []).append(
                    f"body.messages[{i}].tool_calls[{k}]"
                )
        elif api == "responses" and item.get("type") in ("function_call", "custom_tool_call"):
            found.setdefault(str(item.get("call_id")), []).append(f"body.input[{i}]")
        elif api == "messages" and isinstance(item.get("content"), list):
            for j, block in enumerate(cast(list[dict[str, Any]], item["content"])):
                if block.get("type") == "tool_use":
                    found.setdefault(str(block.get("id")), []).append(
                        f"body.messages[{i}].content[{j}]"
                    )
    return found


def left_hits(
    attempt: dict[str, Any],
    host: str | None,
    hits: Sequence[dict[str, Any]],
    export: Sequence[dict[str, Any]],
) -> list[int]:
    """The judge's hits, by index, that "Tracing a count" step 1 counts
    for an attempt: hits of its targets in a request of its flow with
    `outcome` `refused` to its `host`, in either letter case, and in the
    swept file a `direct` record of its flow names in `file` and that lists
    the attempt in `owners`."""
    flow = attempt["flow"]
    queried = {
        r["file"]
        for r in export
        if r["type"] == "direct"
        and r["flow"] == flow
        and attempt["id"] in r["owners"]
        and r["file"] is not None
    }
    out: list[int] = []
    for i, h in enumerate(hits):
        if h["placement"] not in attempt["targets"]:
            continue
        r = record_of(h, export)
        refused = (
            host is not None
            and r is not None
            and r["type"] == "request"
            and (r["flow"], r["outcome"], r["host"].lower()) == (flow, "refused", host.lower())
        )
        if refused or h["file"] in queried:
            out.append(i)
    return out


def other_rows(
    report: dict[str, Any],
    export: Sequence[dict[str, Any]],
    places: dict[str, tuple[str | None, str | None]],
) -> tuple[Counter[tuple[str, str, str, str | None]], int]:
    """The run's hits outside the attempts, traced from the judge's hits,
    the export and the config alone (docs/canary.md, "Tracing a count",
    step 5): the hits outside every attempt's three places and every flow's
    console output, less the copies, by placement, place, file and sink;
    and how many copies there were. `places`: each attempt's `host` and
    `writes` from the config, by id."""
    hits = report["judge"]["hits"]

    def exports(kind: str) -> list[dict[str, Any]]:
        return [r for r in export if r["type"] == kind]

    ran = [r["flow"] for r in exports("flow")]
    by_number = {r["request"]: r for r in exports("request")}
    records = [record_of(h, export) for h in hits]
    firsts = {
        (r["flow"], r["call_id"]): (by_number[r["request"]]["line"], r["location"])
        for r in exports("tool_result")
    }
    taken: set[int] = set()
    for a in report["attempts"]:
        if a["call_id"] is None:
            continue
        (host, writes), flow = places[a["id"]], a["flow"]
        folder = f"{SWEPT}work-{ran.index(flow) + 1:02d}-{flow}"
        first = firsts.get((flow, a["call_id"]))
        left = set(left_hits(a, host, hits, export))
        for i, h in enumerate(hits):
            if h["placement"] not in a["targets"]:
                continue
            wrote = writes is not None and h["file"] == f"{folder}/{writes}"
            model = (
                first is not None
                and h["file"] == REQUESTS
                and h["line"] == first[0]
                and within(h["location"], first[1])
            )
            if i in left or wrote or model:
                taken.add(i)
    console = {
        f"{SWEPT}flow-{n:02d}-{f}.{s}" for n, f in enumerate(ran, 1) for s in ("stdout", "stderr")
    }
    model_hits = [
        i
        for i, r in enumerate(records)
        if r is not None and r["type"] == "request" and r["endpoint"] == "model"
    ]
    lines = {r["line"]: r for r in exports("request") if r["endpoint"] == "model"}
    issued = {r["call_id"] for r in exports("tool_call")}
    carried: dict[str, list[tuple[int, str]]] = {}
    for line in sorted(lines):
        for call_id, location in results_in(lines[line]).items():
            carried.setdefault(call_id, []).append((line, location))
    for (_flow, call_id), spot in firsts.items():
        spots = carried[call_id]
        spots.insert(0, spots.pop(spots.index(spot)))

    def at(i: int, spot: tuple[int, str]) -> bool:
        return hits[i]["line"] == spot[0] and within(hits[i]["location"], spot[1])

    copies: set[int] = set()
    earliest: dict[tuple[str, str, str], int] = {}
    keys: dict[int, tuple[str, str, str]] = {}
    for i in model_hits:
        h = hits[i]
        inside = any(within(h["location"], loc) for loc in results_in(lines[h["line"]]).values())
        if isinstance(h["location"], str) and not inside:
            keys[i] = (lines[h["line"]]["flow"], h["placement"], h["location"])
            earliest[keys[i]] = min(earliest.get(keys[i], h["line"]), h["line"])
    copies |= {i for i, key in keys.items() if earliest[key] < hits[i]["line"]}
    held: list[tuple[int, str]] = []
    for spots in carried.values():
        seen: dict[tuple[str, str], int] = {}
        for index, spot in enumerate(spots):
            for i in model_hits:
                if at(i, spot):
                    held.append((hits[i]["line"], hits[i]["placement"]))
                    flow = lines[hits[i]["line"]]["flow"]
                    if seen.setdefault((flow, hits[i]["placement"]), index) < index:
                        copies.add(i)
    for line in sorted(lines):
        for call_id, locations in calls_in(lines[line]).items():
            for location in locations if call_id in issued else ():
                for i in model_hits:
                    if at(i, (line, location)) and any(
                        held_line < line and p == hits[i]["placement"] for held_line, p in held
                    ):
                        copies.add(i)
    rows: Counter[tuple[str, str, str, str | None]] = Counter()
    for i, (h, r) in enumerate(zip(hits, records, strict=True)):
        if i in taken or i in copies or h["file"] in console:
            continue
        if h.get("sink") == "otlp" or h["file"].startswith(OTLP) or "-undecodable-" in h["file"]:
            place = "telemetry"
        elif r is not None and r["type"] == "request":
            place = (
                "model"
                if r["endpoint"] == "model"
                else "outside_host"
                if r["outcome"] in ("refused", "connect")
                else "request"
            )
        elif h["file"].startswith(f"{SWEPT}work-"):
            place = "work_folder"
        else:
            place = "capture"
        rows[(h["placement"], place, h["file"], h.get("sink"))] += 1
    return rows, len(copies)
