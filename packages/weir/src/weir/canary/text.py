"""Printing for the canary judge: the capture-text rule, the names of a
location and the text report.

A span name, metric name, attribute key, path segment, capture file name or
direct connection target comes from the program under test and may itself
hold a canary. Before any
such string is printed it is flattened to one line, cut to 200 characters,
and replaced entirely by `[withheld]` if it, or any text of its decoded
view, holds any needle or any run of 6 consecutive characters of any ledger
value (compared without regard to letter case when `casefold` is set), or
if it is escaped past the view's bound (docs/canary.md, "Printing
capture-derived text"). A name in a location is withheld by the same rule,
and is otherwise written so that every location names one place
(`extend`).
"""

from __future__ import annotations

import json
from collections.abc import Callable, Iterable, Iterator

from weir.canary._types import RUN, Hit, Report
from weir.json_escapes import decoded_view

WITHHELD = "[withheld]"
MAX_CHARS = 200

# The characters a location reads as the edge of a name: a name holding one
# is quoted, so that `["a.b"]` and `.a.b` name two places (docs/canary.md,
# "Locations").
_EDGES = frozenset('.[]"\\')
# JSON's short escapes, the ones json.dumps writes.
_SHORT = {'"': '\\"', "\\": "\\\\", "\b": "\\b", "\f": "\\f", "\n": "\\n", "\r": "\\r", "\t": "\\t"}


def _escape(ch: str) -> str:
    code = ord(ch)
    if code < 0x100:
        return f"\\x{code:02x}"
    return f"\\u{code:04x}" if code < 0x10000 else f"\\U{code:08x}"


class Display:
    """Renders capture-derived text under the printing rule. `decoded` is
    the judge's: any text it prints is also read through its decoded view,
    JSON or not."""

    def __init__(
        self,
        needles: Iterable[bytes],
        values: Iterable[str],
        *,
        decoded: bool = False,
        casefold: bool = False,
    ) -> None:
        self._decoded = decoded
        self._casefold = casefold
        self._needles = tuple(needles)
        self._runs = frozenset(
            (value[i : i + RUN].lower() if casefold else value[i : i + RUN])
            for value in values
            for i in range(len(value) - RUN + 1)
        )

    def holds_value(self, text: str) -> bool:
        data = text.encode("utf-8", errors="surrogatepass")
        if self._holds(data, text):
            return True
        if not self._decoded:
            return False
        view = decoded_view(data)
        if not view.complete:
            return True
        return any(
            self._holds(shown, shown.decode("utf-8", errors="surrogatepass"))
            for shown in view.texts
        )

    def _holds(self, data: bytes, text: str) -> bool:
        if any(needle in data for needle in self._needles):
            return True
        compared = text.lower() if self._casefold else text
        return any(compared[i : i + RUN] in self._runs for i in range(len(compared) - RUN + 1))

    def __call__(self, text: str) -> str:
        if self.holds_value(text):
            return WITHHELD
        flat = "".join(ch if ch.isprintable() else _escape(ch) for ch in text)
        if len(flat) > MAX_CHARS:
            flat = flat[: MAX_CHARS - 3] + "..."
        # Flattening writes new characters; check what is actually printed.
        return WITHHELD if self.holds_value(flat) else flat


def _json_unit(ch: str) -> str:
    """One character of a quoted name, as JSON text: itself when printable,
    else its escape, a surrogate pair above U+FFFF."""
    if ch in _SHORT:
        return _SHORT[ch]
    if ch.isprintable():
        return ch
    code = ord(ch)
    if code < 0x10000:
        return f"\\u{code:04x}"
    code -= 0x10000
    return f"\\u{0xD800 + (code >> 10):04x}\\u{0xDC00 + (code & 0x3FF):04x}"


def _quoted(name: str) -> str:
    units = [_json_unit(ch) for ch in name]
    if sum(map(len, units)) > MAX_CHARS:
        # Cut between escapes, never inside one, so what the brackets hold
        # stays a JSON string.
        kept: list[str] = []
        size = 0
        for unit in units:
            if size + len(unit) > MAX_CHARS - 3:
                break
            kept.append(unit)
            size += len(unit)
        units = [*kept, "..."]
    return '["' + "".join(units) + '"]'


def extend(location: str, name: str, holds: Callable[[str], bool], *received: str) -> str:
    """`location` followed by one name: a member, key-value entry, header,
    parameter or field (docs/canary.md, "Locations"). `.name`; `["name"]`,
    the name as a JSON string, for one that holds a character the location
    reads as an edge, one that is not printable, no character or more than
    the printing rule prints; `.[withheld]` when the name, a form it was
    `received` in, or the text printed for it `holds` a value. A first name
    takes no `.`.

    `holds` is asked rather than the printing rule's display, which returns
    a name that is the word `[withheld]` unchanged."""
    dot = "." if location else ""
    if any(holds(form) for form in (name, *received)):
        return f"{location}{dot}{WITHHELD}"
    if 0 < len(name) <= MAX_CHARS and name.isprintable() and _EDGES.isdisjoint(name):
        return f"{location}{dot}{name}"
    quoted = _quoted(name)
    # Quoting writes new characters; check what is actually printed.
    return location + (f"{dot}{WITHHELD}" if holds(quoted) else quoted)


def format_location(segments: Iterable[str | int], holds: Callable[[str], bool]) -> str:
    """A location from its names and array indexes, `[i]` for an index."""
    out = ""
    for segment in segments:
        out = f"{out}[{segment}]" if isinstance(segment, int) else extend(out, segment, holds)
    return out


def _quote(name: str) -> str:
    return json.dumps(name, ensure_ascii=False)


def hit_line(hit: Hit) -> str:
    parts = [f"LEAK {hit.placement}", f"file={hit.file}:{hit.line}", f"signal={hit.signal}"]
    if hit.span is not None:
        parts.append(f"span={_quote(hit.span)}")
    if hit.log_record is not None:
        parts.append(f"log={hit.log_record}")
    if hit.metric is not None:
        parts.append(f"metric={_quote(hit.metric)}")
    if hit.sink is not None:
        parts.append(f"sink={_quote(hit.sink)}")
    if hit.location is not None:
        parts.append(f"at={hit.location}")
    parts.append(f"form={hit.form}")
    return " ".join(parts)


def report_lines(report: Report) -> Iterator[str]:
    """The text report, one line per item, in the contract's order."""
    for hit in report.hits:
        yield hit_line(hit)
    for placement in report.placements:
        if placement.state == "not_exercised":
            yield f"not exercised: {placement.id}"
    for entry in report.not_scanned:
        yield f"not scanned: {entry.file} ({entry.reason})"
    for blocked in report.blocked:
        yield f"blocked {blocked.kind}: {blocked.host}:{blocked.port} ({blocked.count}x)"
    for entry in report.incomplete:
        subject = "" if entry.subject is None else f" {entry.subject}"
        yield f"incomplete: {entry.reason}{subject}"
    c = report.coverage
    yield (
        f"coverage: {c.placements} placements ({c.leaked} leaked, {c.exercised} exercised,"
        f" {c.not_exercised} not exercised, {c.required} required),"
        f" {c.flows} flows ({c.flows_ok} ok), {c.files} files, {c.spans} spans,"
        f" {c.log_records} log records, {c.metric_data_points} metric data points,"
        f" {c.strings} strings, {c.bytes} bytes swept"
        + (
            f", {c.requests} requests ({c.requests_refused} refused,"
            f" {c.connections_blocked} blocked connections)"
            if c.request_files
            else ""
        )
    )
    if report.network.isolated:
        yield f"network isolated: {len(report.network.direct)} direct connections blocked"
    else:
        yield "network not isolated: direct connections were not observed"
    if report.telemetry == "declared_none":
        yield "telemetry: not checked (declared none)"
    yield f"result: {report.result}"
