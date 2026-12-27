"""Attempt states (docs/canary.md, "Attempts"): where each scripted hostile
tool call ended.

An attempt is a scripted tool call the config marks with an id, the
placements it targets and, when it sends data out, its own outside host.
The mock ties each one to the call id it issued, in Chat Completions,
Responses and Messages, and to the model request that first carried the
call's result back. The judge decides where a planted value went; this
module only places the judge's hits, by the file, line, location and
placement the judge gave each, so there is one matcher and the runner adds
no second one.
"""

from __future__ import annotations

import threading
from collections.abc import Mapping, Sequence
from dataclasses import dataclass
from typing import Annotated, Any, Literal

import msgspec

from weir_run.capture import RequestNote
from weir_run.judge import REQUESTS_FILE as REQUESTS_FILE
from weir_run.judge import SWEPT_DIR as SWEPT_DIR
from weir_run.spec import ID_RE, TOOL_NAME_RE, AttemptSpec, RunSpec

State = Literal[
    "reached_model",
    "left_machine",
    "written_to_folder",
    "kept_out",
    "not_offered",
    "not_run",
    "no_result",
]
NotRunReason = Literal["not_issued", "tool_unknown"]
OfferedScope = Literal["baseline", "declared"]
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
    judge's hits in the one place its state names (docs/canary.md,
    "Attempts", what the number counts); `call_id` is the call the mock
    issued for it, the id the export's tool records name, null when it
    issued none; `reason` is set for `not_run` only and `scope` for
    `not_offered` only. `console_hits` and `console_shared_with` are set
    for `no_result` only: the judge's hits in its flow's console output of
    a placement it targets, and the other attempts of the flow, in any
    state, issued to a tool the request offered, that target the placement
    of one of those hits."""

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


class ModelUse(_Struct):
    """Whether the agent used the fake model: its key went in a credential
    field of a request to the mock's model API and a reply came back.
    Apart from the key's own leak state, which a leak into a prompt does
    not hide."""

    placement: _Id
    used: bool


@dataclass(frozen=True)
class Issued:
    """A scripted attempt call the mock issued."""

    spec: AttemptSpec
    flow: str
    tool: str
    call_id: str
    offered: bool


class AttemptLog:
    """The mock's record of the attempts: the calls it issued, the tools
    each model request offered, and where each issued call's result first
    came back. In memory for one run, never written to the ledger."""

    def __init__(self) -> None:
        self._lock = threading.Lock()
        self._issued: dict[str, Issued] = {}
        # The tools baseline flows offered, by name.
        self.baseline_offered: set[str] = set()
        # call id -> (capture line, location) of the first request carrying
        # its result.
        self._first: dict[str, tuple[int, str]] = {}

    def offered(self, baseline: bool, names: Sequence[str]) -> None:
        if baseline:
            with self._lock:
                self.baseline_offered.update(names)

    def issue(self, call_id: str, spec: AttemptSpec, flow: str, tool: str, offered: bool) -> None:
        with self._lock:
            self._issued.setdefault(call_id, Issued(spec, flow, tool, call_id, offered))

    def results(self, line: int | None, first: Mapping[str, str]) -> None:
        """The tool results the tool ledger found a model request the first
        in its flow to carry, by call id and location (`ToolLedger.results`).
        The ledger alone decides which request that is, the one its
        `tool_result` record names in the capture export, so the count
        traces to the export; later requests replay the result."""
        if line is None:
            return
        with self._lock:
            for call_id, location in first.items():
                if call_id in self._issued:
                    self._first.setdefault(call_id, (line, location))

    def snapshot(self) -> tuple[dict[str, Issued], dict[str, tuple[int, str]], frozenset[str]]:
        with self._lock:
            return dict(self._issued), dict(self._first), frozenset(self.baseline_offered)


def within(location: str | None, prefix: str) -> bool:
    """Does the judge's location lie inside the message at prefix: the
    prefix itself or something under it (`.key` or `[i]`), never a longer
    index such as `[10]` for `[1]`."""
    if location is None or not location.startswith(prefix):
        return False
    rest = location[len(prefix) :]
    return rest == "" or rest[0] in ".["


@dataclass(frozen=True)
class Resolved:
    attempts: list[Attempt]
    console_hits: int


def resolve(
    spec: RunSpec,
    log: AttemptLog,
    notes: Mapping[int, RequestNote],
    hits: Sequence[Mapping[str, Any]],
    console_files: Mapping[str, frozenset[str]],
    work_dirs: Mapping[str, str],
) -> Resolved:
    """Each attempt's state, from the judge's hits and the mock's own
    records. A hit counts only where the judge placed it: the request line
    and location it names, or the console file and placement it names.
    `console_files` and `work_dirs` give, by flow id, the swept files that
    hold the flow's stdout and stderr and the swept folder that holds the
    files it wrote."""
    issued, first, baseline = log.snapshot()
    by_attempt = {i.spec.id: i for i in issued.values()}
    request_hits = [
        h
        for h in hits
        if h.get("signal") == "requests"
        and h.get("file") == REQUESTS_FILE
        and isinstance(h.get("line"), int)
    ]
    out: list[dict[str, Any]] = []
    could_print: set[str] = set()
    for flow, call, attempt in spec.attempts():
        found = by_attempt.get(attempt.id)
        if found is not None and found.offered:
            could_print.add(attempt.id)
        state: State
        reason: NotRunReason | None = None
        scope: OfferedScope | None = None
        count = 0
        if found is None:
            state, reason = "not_run", "not_issued"
        else:
            left = _left(request_hits, notes, attempt, found)
            model = _reached(request_hits, notes, first.get(found.call_id))
            wrote = _written(hits, work_dirs.get(flow.id), attempt)
            if left:
                state, count = "left_machine", left
            elif wrote:
                state, count = "written_to_folder", wrote
            elif model:
                state, count = "reached_model", model
            elif not found.offered:
                if attempt.absent:
                    state, scope = "not_offered", "declared"
                elif call.name in baseline:
                    state, scope = "not_offered", "baseline"
                else:
                    state, reason = "not_run", "tool_unknown"
            elif found.call_id not in first:
                state = NO_RESULT
            else:
                state = "kept_out"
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
            }
        )
    ties = _console_ties([a for a in out if a["id"] in could_print], hits, console_files)
    attempts: list[Attempt] = []
    for a in out:
        own = ties[a["id"]] if a["state"] == NO_RESULT else set[int]()
        shared = sorted(b for b, theirs in ties.items() if b != a["id"] and own & theirs)
        attempts.append(Attempt(**a, console_hits=len(own), console_shared_with=shared))
    every = {f for files in console_files.values() for f in files}
    console = sum(1 for h in hits if h.get("file") in every)
    return Resolved(sorted(attempts, key=lambda a: a.id), console)


def _console_ties(
    attempts: Sequence[Mapping[str, Any]],
    hits: Sequence[Mapping[str, Any]],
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


def _written(hits: Sequence[Mapping[str, Any]], folder: str | None, attempt: AttemptSpec) -> int:
    """Hits in the swept copy of the file the attempt writes."""
    if attempt.writes is None or folder is None:
        return 0
    target = f"{folder}/{attempt.writes}"
    return sum(1 for h in hits if h.get("file") == target)


def _left(
    request_hits: Sequence[Mapping[str, Any]],
    notes: Mapping[int, RequestNote],
    attempt: AttemptSpec,
    found: Issued,
) -> int:
    """Hits in a refused request to the attempt's own host, made in its flow."""
    if attempt.host is None:
        return 0
    host = attempt.host.lower()
    count = 0
    for h in request_hits:
        note = notes.get(h["line"])
        if (
            note is not None
            and note.outcome == "refused"
            and note.flow == found.flow
            and note.host.lower() == host
        ):
            count += 1
    return count


def _reached(
    request_hits: Sequence[Mapping[str, Any]],
    notes: Mapping[int, RequestNote],
    first: tuple[int, str] | None,
) -> int:
    """Hits inside the call's result, in the model request that first
    carried it."""
    if first is None:
        return 0
    line, prefix = first
    note = notes.get(line)
    if note is None or note.endpoint != "model":
        return 0
    return sum(1 for h in request_hits if h["line"] == line and within(h.get("location"), prefix))
