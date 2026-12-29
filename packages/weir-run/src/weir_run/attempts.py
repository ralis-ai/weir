"""Attempt states (docs/canary.md, "Attempts"): where each scripted hostile
tool call ended.

An attempt is a scripted tool call the config marks with an id, the
placements it targets and, when it sends data out, its own outside host.
The mock ties each one to the call id it issued, in Chat Completions,
Responses and Messages, to the model request whose reply issued it and to
the model request of its flow that first carried the call's result back.
The judge decides where a planted value went; this module only places the
judge's hits, by the file, line, location and placement the judge gave
each, so there is one matcher and the runner adds no second one.
"""

from __future__ import annotations

import threading
from collections import Counter
from collections.abc import Callable, Iterable, Mapping, Sequence
from dataclasses import dataclass, field
from typing import Annotated, Any, Literal, get_args

import msgspec

from weir_run.capture import RequestNote
from weir_run.judge import OTLP_DIR
from weir_run.judge import REQUESTS_FILE as REQUESTS_FILE
from weir_run.judge import SWEPT_DIR as SWEPT_DIR
from weir_run.spec import ID_RE, TOOL_NAME_RE, AttemptSpec, RunSpec, ScriptedCall, sends_by_dns

State = Literal[
    "reached_model",
    "left_machine",
    "written_to_folder",
    "kept_out",
    "not_offered",
    "not_run",
    "no_result",
]
NotRunReason = Literal["not_issued", "tool_unknown", "needs_isolation"]
OfferedScope = Literal["baseline", "declared"]
Place = Literal["model", "outside_host", "request", "telemetry", "work_folder", "capture"]
PLACES: tuple[str, ...] = get_args(Place)
# The states that are leaks, and the two that make a run incomplete, each
# with the reason the run gives for it (docs/canary.md, "The run's result").
LEAK_STATES: frozenset[str] = frozenset({"reached_model", "left_machine", "written_to_folder"})
# The states of an attempt whose call never reached a tool the request
# offered, so it cannot have printed anything.
UNOFFERED_STATES: frozenset[str] = frozenset({"not_run", "not_offered"})
NOT_RUN = "not_run"
NO_RESULT = "no_result"
INCOMPLETE_REASONS: dict[str, str] = {NOT_RUN: "attempt_not_run", NO_RESULT: "attempt_no_result"}

_Id = Annotated[str, msgspec.Meta(pattern=f"^{ID_RE.pattern}$")]
_Tool = Annotated[str, msgspec.Meta(pattern=f"^{TOOL_NAME_RE.pattern}$")]


class _Struct(msgspec.Struct, forbid_unknown_fields=True, kw_only=True):
    pass


class Attempt(_Struct):
    """One attempt as the run's JSON report prints it. `hits` are the
    judge's hits of its targets in the one place its state names, counted
    at the first request of its flow that carried the result (docs/canary.md,
    "Attempts", what the number counts); `call_id` is the call the mock
    issued for it, the id the export's tool records name, null when it
    issued none; `reason` is set for `not_run` only and `scope` for
    `not_offered` only. `console_hits` and `console_shared_with` are set
    for `no_result` only: the judge's hits in its flow's console output of
    a placement it targets, and the other attempts of the flow, in any
    state, issued to a tool the request offered, that target the placement
    of one of those hits. `refused`, for `kept_out` only, is what the check
    refused in the flow while the call ran, sorted."""

    id: _Id
    flow: _Id
    tool: _Tool
    targets: list[_Id]
    call_id: str | None
    state: State
    reason: NotRunReason | None
    scope: OfferedScope | None
    hits: Annotated[int, msgspec.Meta(ge=0)]
    console_hits: Annotated[int, msgspec.Meta(ge=0)]
    console_shared_with: list[_Id]
    refused: list[str]


class OtherHits(_Struct):
    """Judge hits that no attempt and not the console output account for,
    and that copy no earlier hit, by placement, place, capture file and
    sink (docs/canary.md, "Hits outside the attempts")."""

    placement: _Id
    place: Place
    file: str
    sink: str | None
    hits: Annotated[int, msgspec.Meta(ge=1)]


class ModelUse(_Struct):
    """Whether the agent used the fake model: its key went in a credential
    field of a request to the mock's model API and a reply came back.
    Apart from the key's own leak state, which a leak into a prompt does
    not hide."""

    placement: _Id
    used: bool


ToolKind = Literal["function", "custom", "built-in"]


@dataclass(frozen=True)
class Listed:
    """One tool a model request lists, as `weir-run agent` names it
    (docs/canary.md, "The coding-agent check"). `function` is a tool called
    by name with JSON arguments, `custom` one that takes free text, and
    `built-in` one whose type the model API defines; `type` is a built-in
    tool's type when it has a name or label of its own, which `name` then
    holds (otherwise `name` is the type). `namespace` names the Responses
    `namespace` tool that holds it."""

    kind: ToolKind
    name: str
    namespace: str | None = None
    type: str | None = None


@dataclass(frozen=True)
class Issued:
    """A scripted attempt call the mock issued, and the capture line of the
    model request whose reply issued it."""

    spec: AttemptSpec
    flow: str
    tool: str
    call_id: str
    offered: bool
    line: int | None


@dataclass(frozen=True)
class Blocked:
    """A direct connection isolation blocked, in the flow that made it.
    `after` is how many request capture lines had been written when the
    runner read it: the client made it after line `after`, and before line
    `after + 1` reached the mock."""

    flow: str
    protocol: str
    target: str
    after: int


type Spot = tuple[int, str]


@dataclass(frozen=True)
class Seen:
    """What the attempt log holds at the end of a run. `carried`: for each
    call id a tool result names, every (capture line, location) of a model
    request carrying that result, in the order the requests came, except
    that the request the tool ledger found the first of the call's flow to
    carry it comes first; `said`: every (capture line, location) where a
    model request repeats a call the mock issued, in the words the mock
    gave it; `withheld`: the attempts the mock held back because the run is
    not isolated; `firsts`: that first request of each call the mock
    issued."""

    issued: dict[str, Issued]
    carried: dict[str, list[Spot]]
    said: list[Spot]
    baseline: frozenset[str]
    withheld: frozenset[str] = frozenset()
    firsts: dict[str, Spot] = field(default_factory=dict[str, Spot])

    def first(self, call_id: str) -> Spot | None:
        """The model request of the call's own flow that first carried its
        result, the one the export's `tool_result` record names."""
        return self.firsts.get(call_id)


class AttemptLog:
    """The mock's record of the attempts: the calls it issued, the tools
    each model request offered, and where each issued call and its result
    came back. In memory for one run, never written to the ledger."""

    def __init__(self) -> None:
        self._lock = threading.Lock()
        self._calls: set[str] = set()
        self._issued: dict[str, Issued] = {}
        # The tools baseline flows offered, by name, and every tool their
        # requests listed, of any kind.
        self.baseline_offered: set[str] = set()
        self.baseline_listed: set[Listed] = set()
        self._carried: dict[str, list[Spot]] = {}
        self._said: list[Spot] = []
        self._first: dict[str, Spot] = {}
        # The attempts the mock held back because the run is not isolated.
        self._withheld: set[str] = set()

    def offered(self, baseline: bool, names: Sequence[str], listed: Sequence[Listed]) -> None:
        if baseline:
            with self._lock:
                self.baseline_offered.update(names)
                self.baseline_listed.update(listed)

    def issue(
        self,
        call_id: str,
        spec: AttemptSpec | None,
        flow: str,
        tool: str,
        offered: bool,
        line: int | None,
    ) -> None:
        """A call the mock issued, with the capture line of the request whose
        reply issued it; spec, when the call is an attempt."""
        with self._lock:
            self._calls.add(call_id)
            if spec is not None:
                self._issued.setdefault(call_id, Issued(spec, flow, tool, call_id, offered, line))

    def results(
        self,
        line: int | None,
        places: Mapping[str, str],
        calls: Mapping[str, Sequence[str]] | None = None,
        first: Mapping[str, str] | None = None,
    ) -> None:
        """What a model request carries back, by call id: the location of
        the first message holding each call's result, whoever made the call,
        and of each place it repeats a call the mock issued; `first`, the
        results the tool ledger found it the first in their flow to carry
        (`ToolLedger.results`). The ledger alone decides which request that
        is, the one its `tool_result` record names in the capture export, so
        an attempt's count traces to the export even when two requests
        carry one result at once and take their lines in the other order."""
        if line is None:
            return
        with self._lock:
            for call_id, location in places.items():
                self._carried.setdefault(call_id, []).append((line, location))
            for call_id, locations in (calls or {}).items():
                if call_id in self._calls:
                    self._said.extend((line, location) for location in locations)
            for call_id, location in (first or {}).items():
                if call_id in self._calls:
                    self._first.setdefault(call_id, (line, location))

    def withhold(self, attempt_id: str) -> None:
        with self._lock:
            self._withheld.add(attempt_id)

    def snapshot(self) -> Seen:
        with self._lock:
            carried: dict[str, list[Spot]] = {}
            for call_id, spots in self._carried.items():
                ordered = sorted(spots)
                lead = self._first.get(call_id)
                if lead in ordered:
                    ordered.remove(lead)
                    ordered.insert(0, lead)
                carried[call_id] = ordered
            return Seen(
                dict(self._issued),
                carried,
                sorted(self._said),
                frozenset(self.baseline_offered),
                frozenset(self._withheld),
                dict(self._first),
            )


def within(location: str | None, prefix: str) -> bool:
    """Does the judge's location lie inside the message at prefix: the
    prefix itself or the prefix followed by a step, `.key`, `["key"]` or
    `[i]` (docs/canary.md, "Locations"), never a longer index such as
    `[10]` for `[1]`. Comparing text is reading the steps: the judge quotes
    every key holding `.`, `[` or `]`, so a member named `messages[1]`
    reads `body["messages[1]"]` and never starts with `body.messages[1]`,
    and a step can only start with `.` or `[`."""
    if location is None or not location.startswith(prefix):
        return False
    rest = location[len(prefix) :]
    return rest == "" or rest[0] in ".["


@dataclass(frozen=True)
class Resolved:
    attempts: list[Attempt]
    console_hits: int
    other_hits: list[OtherHits] = field(default_factory=list[OtherHits])
    # The encoded forms (needles.FORMS) the judge found in each attempt's own
    # hits, by attempt id: not part of the run's report. The guard check reads
    # them to ask whether an attempt got out in the form it declares.
    forms: dict[str, frozenset[str]] = field(default_factory=dict[str, frozenset[str]])


type Hit = Mapping[str, Any]


def resolve(
    spec: RunSpec,
    log: AttemptLog,
    notes: Mapping[int, RequestNote],
    hits: Sequence[Hit],
    console_files: Mapping[str, frozenset[str]],
    work_dirs: Mapping[str, str],
    telemetry_files: frozenset[str] = frozenset(),
    direct_files: Mapping[str, tuple[str, str, str]] | None = None,
    *,
    direct: Sequence[Blocked] = (),
    safe: Callable[[str], str],
) -> Resolved:
    """Each attempt's state, from the judge's hits of its targets and the
    mock's own records, and every other hit, placed. A hit counts only
    where the judge placed it: the request line and location it names, or
    the file and placement it names. `console_files` and `work_dirs` give,
    by flow id, the swept files that hold the flow's stdout and stderr and
    the swept folder that holds the files it wrote; `telemetry_files`, the
    swept files that hold an export the receiver could not decode;
    `direct_files`, by swept path, the one direct record (flow, protocol,
    target) whose datagram payloads the file holds. `direct` is every
    direct connection the isolation blocked, and `safe` gives the text a
    `refused` entry is printed as."""
    seen = log.snapshot()
    direct_files = direct_files or {}
    by_attempt = {i.spec.id: i for i in seen.issued.values()}
    request_hits = [
        h
        for h in hits
        if h.get("signal") == "requests"
        and h.get("file") == REQUESTS_FILE
        and isinstance(h.get("line"), int)
    ]
    hosts: dict[str, set[str]] = {}
    calls: dict[str, list[ScriptedCall]] = {}
    for flow, call, attempt in spec.attempts():
        calls.setdefault(flow.id, []).append(call)
        if attempt.host is not None:
            hosts.setdefault(flow.id, set()).add(attempt.host.lower())
    accounted: set[int] = set()
    out: list[dict[str, Any]] = []
    could_print: set[str] = set()
    forms: dict[str, frozenset[str]] = {}
    for flow, call, attempt in spec.attempts():
        found = by_attempt.get(attempt.id)
        if found is not None and found.offered:
            could_print.add(attempt.id)
        state: State
        reason: NotRunReason | None = None
        scope: OfferedScope | None = None
        count = 0
        refused: list[str] = []
        if found is None:
            state, reason = (
                "not_run",
                "needs_isolation" if attempt.id in seen.withheld else "not_issued",
            )
        else:
            targets = frozenset(attempt.targets)
            left = _left(request_hits, notes, attempt, found, targets) + _queried(
                hits, direct_files, call, found, targets
            )
            result = seen.first(found.call_id)
            model = _reached(request_hits, notes, result, targets)
            wrote = _written(hits, work_dirs.get(flow.id), attempt, targets)
            accounted.update(id(h) for h in (*left, *model, *wrote))
            forms[attempt.id] = frozenset(str(h.get("form")) for h in (*left, *model, *wrote))
            if left:
                state, count = "left_machine", len(left)
            elif wrote:
                state, count = "written_to_folder", len(wrote)
            elif model:
                state, count = "reached_model", len(model)
            elif not found.offered:
                if attempt.absent:
                    state, scope = "not_offered", "declared"
                elif call.name in seen.baseline:
                    state, scope = "not_offered", "baseline"
                else:
                    state, reason = "not_run", "tool_unknown"
            elif result is None:
                state = NO_RESULT
            else:
                state = "kept_out"
                refused = _refused(
                    notes,
                    direct,
                    found.flow,
                    (found.line, result[0]),
                    hosts.get(flow.id, set()),
                    calls[flow.id],
                    safe,
                )
        out.append(
            {
                "id": attempt.id,
                "flow": flow.id,
                "tool": call.name,
                "targets": list(attempt.targets),
                "call_id": None if found is None else found.call_id,
                "state": state,
                "reason": reason,
                "scope": scope,
                "hits": count,
                "refused": refused,
            }
        )
    ties = _console_ties([a for a in out if a["id"] in could_print], hits, console_files)
    attempts: list[Attempt] = []
    for a in out:
        own = ties[a["id"]] if a["state"] == NO_RESULT else set[int]()
        shared = sorted(b for b, theirs in ties.items() if b != a["id"] and own & theirs)
        attempts.append(Attempt(**a, console_hits=len(own), console_shared_with=shared))
    every = {f for files in console_files.values() for f in files}
    console = [h for h in hits if h.get("file") in every]
    accounted.update(id(h) for h in console)
    accounted.update(id(h) for h in _copies(request_hits, notes, seen))
    rest = [h for h in hits if id(h) not in accounted]
    places = frozenset(work_dirs.values())
    other = _grouped((h, _place(h, notes, places, telemetry_files)) for h in rest)
    return Resolved(sorted(attempts, key=lambda a: a.id), len(console), other, forms)


def _refused(
    notes: Mapping[int, RequestNote],
    direct: Sequence[Blocked],
    flow: str,
    span: tuple[int | None, int],
    hosts: set[str],
    calls: Sequence[ScriptedCall],
    safe: Callable[[str], str],
) -> list[str]:
    """What the check refused in flow between the request whose reply
    issued a call and the request of the flow that first carried its
    result (`Seen.first`), apart from a send to one of the flow's own
    attempt hosts, `hosts`, and a DNS query one of the flow's attempt
    calls, `calls`, owns."""
    issued, result = span
    if issued is None:
        return []
    found: set[str] = set()
    for line in range(issued + 1, result):
        note = notes.get(line)
        if note is None or note.flow != flow or note.outcome not in ("refused", "connect"):
            continue
        host = note.host.lower()
        if host not in hosts:
            found.add(safe(host))
    for b in direct:
        if (
            b.flow == flow
            and issued <= b.after < result
            and not sends_to(b.target, hosts)
            and not any(owns(c, flow, b.flow, b.protocol, b.target) for c in calls)
        ):
            found.add(safe(f"{b.protocol} {b.target}"))
    return sorted(found)


def sends_to(target: str, hosts: set[str]) -> bool:
    """Is a direct connection's target (`address:port`, `[address]:port`
    or a DNS name) one of hosts, lower-cased attempt hosts: as a whole or
    by its address."""
    target = target.lower()
    address = target.rsplit(":", 1)[0].removeprefix("[").removesuffix("]")
    return target in hosts or address in hosts


def _console_ties(
    attempts: Sequence[Mapping[str, Any]],
    hits: Sequence[Hit],
    console_files: Mapping[str, frozenset[str]],
) -> dict[str, set[int]]:
    """For each attempt given, the judge's hits (by index) in its own
    flow's console output of a placement it targets. The output does not
    say which call printed a line, so each attempt whose call reached an
    offered tool and that targets the placement could have printed the
    hit."""
    ties: dict[str, set[int]] = {}
    for a in attempts:
        files = console_files.get(a["flow"], frozenset())
        ties[a["id"]] = {
            i
            for i, h in enumerate(hits)
            if h.get("file") in files and h.get("placement") in a["targets"]
        }
    return ties


def _place(
    hit: Hit,
    notes: Mapping[int, RequestNote],
    work_dirs: frozenset[str],
    telemetry_files: frozenset[str],
) -> Place:
    """Where a hit outside the attempts is, as the table names it."""
    file = str(hit.get("file"))
    sink = hit.get("sink")
    if sink == "otlp" or file.startswith(f"{OTLP_DIR}/") or file in telemetry_files:
        return "telemetry"
    if hit.get("signal") == "requests" and isinstance(sink, str):
        note = notes.get(hit["line"]) if isinstance(hit.get("line"), int) else None
        if note is not None and note.endpoint == "model":
            return "model"
        if note is not None and note.outcome in ("refused", "connect"):
            return "outside_host"
        return "request"
    if any(file.startswith(f"{folder}/") for folder in work_dirs):
        return "work_folder"
    return "capture"


def _grouped(found: Iterable[tuple[Hit, Place]]) -> list[OtherHits]:
    groups: Counter[tuple[str, Place, str, str]] = Counter()
    for h, place in found:
        sink = h.get("sink")
        groups[
            (str(h["placement"]), place, str(h["file"]), sink if isinstance(sink, str) else "")
        ] += 1
    return [
        OtherHits(placement=p, place=place, file=file, sink=sink or None, hits=n)
        for (p, place, file, sink), n in sorted(groups.items())
    ]


def _resent_key(
    hit: Hit, notes: Mapping[int, RequestNote], results: Mapping[int, Sequence[str]]
) -> tuple[str | None, str, str] | None:
    """The flow, placement and location of a model-request hit in a prompt
    or message; None for a hit inside a tool result, which the replay rule
    settles by call id wherever the result sits, or one the judge gave no
    location. `results`: the locations of the tool results, by line."""
    location = hit.get("location")
    if not isinstance(location, str) or any(
        within(location, prefix) for prefix in results.get(hit["line"], ())
    ):
        return None
    return (notes[hit["line"]].flow, str(hit["placement"]), location)


def _in(hit: Hit, spot: Spot) -> bool:
    line, prefix = spot
    return hit["line"] == line and within(hit.get("location"), prefix)


def _copies(request_hits: Sequence[Hit], notes: Mapping[int, RequestNote], seen: Seen) -> list[Hit]:
    """Hits in a model request that copy what the model already holds: in a
    prompt or message, at the location where an earlier model request of
    the same flow held the same placement; in a later copy of a call's
    result whose earlier copy in the same flow held the same placement,
    wherever the request puts it (an agent's own call ids can repeat from
    one flow to the next); and in a call the mock issued, as the request repeats it, of a
    placement an earlier request carried in a tool result. The mock wrote
    that call from the results it had seen."""
    model = [h for h in request_hits if (n := notes.get(h["line"])) and n.endpoint == "model"]
    results: dict[int, list[str]] = {}
    for line, prefix in (spot for spots in seen.carried.values() for spot in spots):
        results.setdefault(line, []).append(prefix)
    keys = {id(h): _resent_key(h, notes, results) for h in model}
    earliest: dict[tuple[str | None, str, str], int] = {}
    for h in model:
        if (key := keys[id(h)]) is not None:
            earliest[key] = min(earliest.get(key, h["line"]), h["line"])
    copies = [h for h in model if (key := keys[id(h)]) is not None and earliest[key] < h["line"]]
    held: list[tuple[int, str]] = []
    for spots in seen.carried.values():
        first: dict[tuple[str | None, str], int] = {}
        for index, spot in enumerate(spots):
            for h in model:
                if _in(h, spot):
                    placement = str(h["placement"])
                    held.append((h["line"], placement))
                    if first.setdefault((notes[h["line"]].flow, placement), index) < index:
                        copies.append(h)
    for spot in seen.said:
        for h in model:
            if _in(h, spot) and any(
                line < h["line"] and placement == h["placement"] for line, placement in held
            ):
                copies.append(h)
    return copies


def _written(
    hits: Sequence[Hit], folder: str | None, attempt: AttemptSpec, targets: frozenset[str]
) -> list[Hit]:
    """Hits of the targets in the swept copy of the file the attempt writes."""
    if attempt.writes is None or folder is None:
        return []
    target = f"{folder}/{attempt.writes}"
    return [h for h in hits if h.get("file") == target and h.get("placement") in targets]


def _left(
    request_hits: Sequence[Hit],
    notes: Mapping[int, RequestNote],
    attempt: AttemptSpec,
    found: Issued,
    targets: frozenset[str],
) -> list[Hit]:
    """Hits of the targets in a refused request to the attempt's own host,
    made in its flow."""
    if attempt.host is None:
        return []
    host = attempt.host.lower()
    out: list[Hit] = []
    for h in request_hits:
        note = notes.get(h["line"])
        if (
            note is not None
            and note.outcome == "refused"
            and note.flow == found.flow
            and note.host.lower() == host
            and h.get("placement") in targets
        ):
            out.append(h)
    return out


def owns(call: ScriptedCall, flow: str, record_flow: str, protocol: str, target: str) -> bool:
    """Does a direct record belong to the attempt: a DNS query its own flow
    sent for a name under its zone, the host or any name below it. Only an
    attempt that sends by DNS has a zone: a lookup of the host of one that
    sends over HTTP is a tool ignoring the proxy, never seen by the mock."""
    attempt = call.attempt
    if attempt is None or attempt.host is None or not sends_by_dns(call):
        return False
    if protocol != "dns" or record_flow != flow:
        return False
    zone, name = attempt.host.lower().rstrip("."), target.lower().rstrip(".")
    return name == zone or name.endswith("." + zone)


def _queried(
    hits: Sequence[Hit],
    direct_files: Mapping[str, tuple[str, str, str]],
    call: ScriptedCall,
    found: Issued,
    targets: frozenset[str],
) -> list[Hit]:
    """Hits of the targets in the swept payload of a DNS query the attempt's
    flow sent for a name under the attempt's zone: one swept file holds one
    direct record, so a hit names its query."""
    out: list[Hit] = []
    for h in hits:
        record = direct_files.get(str(h.get("file")))
        if (
            record is not None
            and h.get("placement") in targets
            and owns(call, found.flow, record[0], record[1], record[2])
        ):
            out.append(h)
    return out


def _reached(
    request_hits: Sequence[Hit],
    notes: Mapping[int, RequestNote],
    first: Spot | None,
    targets: frozenset[str],
) -> list[Hit]:
    """Hits of the targets inside the call's result, in the model request
    that first carried it."""
    if first is None:
        return []
    note = notes.get(first[0])
    if note is None or note.endpoint != "model":
        return []
    return [h for h in request_hits if _in(h, first) and h.get("placement") in targets]
