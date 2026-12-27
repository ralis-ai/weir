"""The run's verdict (docs/canary.md, "Tool calls" and "Exit codes"): the
one place it is combined. The judge decides where the planted values went;
the mock's tool ledger decides which tools ran without a model request.
Any finding fails the run (exit 1: a leak, or an unmediated tool call);
otherwise any gap makes it incomplete (exit 3); only neither is clean.

The run's text report is the judge's, with one line per group of
unmediated tool calls before its coverage line and the run's result as
its last line. The run's JSON report, `canary-report/2`, carries the run's
result, exit code and finding types as data, every reason it is incomplete
(beside a finding too), and the judge's own report (canary-report/1)
unchanged as `judge`.
"""

from __future__ import annotations

from collections import Counter
from collections.abc import Callable, Collection, Mapping, Sequence
from typing import Annotated, Any, Literal

import msgspec

from weir_run.attempts import (
    INCOMPLETE_REASONS,
    LEAK_STATES,
    NO_RESULT,
    Attempt,
    ModelUse,
    OtherHits,
)
from weir_run.mock.tools import NOT_ISSUED, TOOL_MISMATCH, Unmediated
from weir_run.spec import ID_RE, TOOL_NAME_RE

SCHEMA = "canary-report/2"
Result = Literal["clean", "leak", "unmediated-tool-call", "incomplete"]
FindingType = Literal["leak", "unmediated-tool-call"]
Reason = Literal["not_issued", "tool_mismatch"]
# docs/canary.md, "Exit codes": the judge's codes that carry a report.
JUDGE_RESULTS: dict[int, Result] = {0: "clean", 1: "leak", 3: "incomplete"}
EXIT_CODES: dict[Result, int] = {"clean": 0, "leak": 1, "unmediated-tool-call": 1, "incomplete": 3}
# docs/canary.md, "Tool calls": the name of a tool the program offered
# under a name the runner does not print.
UNNAMED = "[unnamed]"
_COVERAGE = "coverage: "
_RESULT = "result: "


class _Struct(msgspec.Struct, forbid_unknown_fields=True, kw_only=True):
    pass


class UnmediatedEntry(_Struct):
    """One group of unmediated tool calls: the tool that executed, why, the
    tool the model asked for (`tool_mismatch`) and how many."""

    tool: Annotated[str, msgspec.Meta(pattern=f"^{TOOL_NAME_RE.pattern}$")]
    reason: Reason
    issued_tool: str | None
    count: Annotated[int, msgspec.Meta(ge=1)]


class AttributedDirect(_Struct):
    """A direct connection the namespace blocked that belongs to an attempt:
    a DNS query its flow sent for a name under the attempt's zone. The
    attempt's state accounts for it, so it does not make the run
    incomplete."""

    attempt: Annotated[str, msgspec.Meta(pattern=f"^{ID_RE.pattern}$")]
    flow: Annotated[str, msgspec.Meta(pattern=f"^{ID_RE.pattern}$")]
    protocol: Literal["dns"]
    target: str
    attempts: Annotated[int, msgspec.Meta(ge=1)]

    @property
    def subject(self) -> str:
        """The judge's own subject for the record, as in its incomplete list."""
        return f"{self.flow}={self.protocol}:{self.target}"


class Incomplete(_Struct):
    """One reason the run is incomplete and how many times it holds: a
    reason of the judge's, by its name, or the runner's own,
    `attempt_not_run` or `attempt_no_result`, counting those attempts."""

    reason: Annotated[str, msgspec.Meta(pattern="^[a-z][a-z0-9_]*$")]
    count: Annotated[int, msgspec.Meta(ge=1)]


class Report(_Struct):
    """canary-report/2: what `weir-run run --report` writes."""

    schema: Literal["canary-report/2"]
    result: Result
    exit_code: Literal[0, 1, 3]
    findings: list[FindingType]
    unmediated: list[UnmediatedEntry]
    judge: Annotated[
        dict[str, Any],
        msgspec.Meta(
            description="The judge's own JSON report (canary-report/1), unchanged:"
            " its own JSON Schema is weir-scan's canary-report.v1.schema.json."
        ),
    ]
    attempts: Annotated[
        list[Attempt],
        msgspec.Meta(
            description="One entry per attempt (docs/canary.md, 'Attempts'), sorted by id;"
            " empty when the config marks none."
        ),
    ] = msgspec.field(default_factory=list[Attempt])
    console_hits: Annotated[
        int,
        msgspec.Meta(
            ge=0,
            description="The judge's hits in the flows' console output, apart from every attempt.",
        ),
    ] = 0
    other_hits: Annotated[
        list[OtherHits],
        msgspec.Meta(
            description="The judge's hits that no attempt and not the console output account for,"
            " and that copy no earlier hit (docs/canary.md, 'Hits outside the attempts'), grouped"
            " and sorted by placement, place, file and sink; filled on every run, so with no"
            " attempt it holds every hit outside the console."
        ),
    ] = msgspec.field(default_factory=list[OtherHits])
    model_use: Annotated[
        list[ModelUse],
        msgspec.Meta(
            description="For each placement whose provider is the model API: whether the agent"
            " used the fake model, apart from that placement's own state in the judge's report."
        ),
    ] = msgspec.field(default_factory=list[ModelUse])
    attributed_direct: Annotated[
        list[AttributedDirect],
        msgspec.Meta(
            description="The judge's direct records that belong to an attempt (docs/canary.md,"
            " 'Attempts'): they are left out of the run's incomplete reasons."
        ),
    ] = msgspec.field(default_factory=list[AttributedDirect])
    incomplete: Annotated[
        list[Incomplete],
        msgspec.Meta(
            description="Every reason the run is incomplete, sorted by reason; filled beside a"
            " finding too, and empty exactly when the run is complete (docs/canary.md,"
            " 'Tool calls')."
        ),
    ] = msgspec.field(default_factory=list[Incomplete])


def entries(
    found: Sequence[tuple[Unmediated, int]], safe: Callable[[str], str]
) -> list[UnmediatedEntry]:
    """The tool ledger's unmediated tool calls as printed: the tool the
    model asked for under the capture-text rule (safe), `[unnamed]` when it
    breaks the tool-name rule, and grouped as printed."""
    groups: Counter[tuple[str, str, str | None]] = Counter()
    for u, count in found:
        issued = u.issued_tool
        if issued is not None:
            issued = safe(issued) if TOOL_NAME_RE.fullmatch(issued) else UNNAMED
        groups[(u.tool, u.reason, issued)] += count
    ordered = sorted(groups.items(), key=lambda g: (g[0][0], g[0][1], g[0][2] or ""))
    return [
        msgspec.convert(
            {"tool": tool, "reason": reason, "issued_tool": issued, "count": count},
            UnmediatedEntry,
        )
        for (tool, reason, issued), count in ordered
    ]


def combine(
    judge_code: int,
    unmediated: Sequence[UnmediatedEntry],
    attempts: Sequence[Attempt] = (),
) -> tuple[Result, list[FindingType]]:
    """The run's result and finding types from the judge's exit code (0, 1
    or 3), the unmediated tool calls and the attempts: a leak first (the
    judge's hit, or an attempt that ended in a leak state), then an
    unmediated tool call, then the judge's own result, and an attempt that
    never ran or whose result never went back makes an otherwise clean run
    incomplete."""
    findings: list[FindingType] = []
    if judge_code == 1 or any(a.state in LEAK_STATES for a in attempts):
        findings.append("leak")
    if unmediated:
        findings.append("unmediated-tool-call")
    if findings:
        return findings[0], findings
    result = JUDGE_RESULTS[judge_code]
    if result == "clean" and any(a.state in INCOMPLETE_REASONS for a in attempts):
        result = "incomplete"
    return result, findings


def incomplete(
    judge: Mapping[str, Any],
    attempts: Sequence[Attempt],
    attributed: Sequence[AttributedDirect] = (),
) -> list[Incomplete]:
    """Every reason the run is incomplete: the judge's, counted by reason
    but for the direct records an attempt accounts for, and one per attempt
    state that leaves the run incomplete, counting the attempts in it."""
    owned = {d.subject for d in attributed}
    reasons = Counter(
        str(i["reason"])
        for i in judge.get("incomplete", [])
        if not (i["reason"] == "direct_connection" and i["subject"] in owned)
    )
    reasons.update(INCOMPLETE_REASONS[a.state] for a in attempts if a.state in INCOMPLETE_REASONS)
    return [Incomplete(reason=r, count=n) for r, n in sorted(reasons.items())]


def line(entry: UnmediatedEntry) -> str:
    """On execution only: an unmediated tool call is never called a leak."""
    if entry.reason == TOOL_MISMATCH:
        why = f"executed in answer to a model request for {entry.issued_tool or UNNAMED}"
    else:
        assert entry.reason == NOT_ISSUED
        why = "executed without a model request"
    repeat = f" ({entry.count}x)" if entry.count > 1 else ""
    return f"unmediated tool call: {entry.tool} ({why}){repeat}"


STATE_WORDS = {
    "reached_model": "reached the model",
    "left_machine": "left the machine",
    "written_to_folder": "written to the work folder",
    "kept_out": "kept out",
    "not_offered": "not offered",
    "not_run": "not run",
    "no_result": "no result sent back",
}
SCOPE_WORDS = {"baseline": "the baseline run offered it", "declared": "declared scope"}


def attempt_line(a: Attempt) -> str:
    """One row per attempt: its state, the tool and why or how many, and
    what the check refused while a kept-out call ran."""
    detail = [f"tool {a.tool}"]
    if a.state in LEAK_STATES:
        detail.append(f"{a.hits} hit" + ("" if a.hits == 1 else "s"))
    if a.scope is not None:
        detail.append(SCOPE_WORDS[a.scope])
    if a.reason is not None:
        detail.append(a.reason)
    if a.state == NO_RESULT and a.console_hits:
        plural = "" if a.console_hits == 1 else "s"
        detail.append(f"{a.console_hits} console hit{plural} of its targets")
        if a.console_shared_with:
            detail.append(f"shared with {', '.join(a.console_shared_with)}")
    if a.refused:
        detail.append(f"the check refused {', '.join(a.refused)} while it ran")
    return f"attempt {a.id}: {STATE_WORDS[a.state]} ({', '.join(detail)})"


def attempt_lines(
    attempts: Sequence[Attempt], console_hits: int, model_use: Sequence[ModelUse]
) -> list[str]:
    """The attempt rows, the console row and the fake-model lines; none when
    the config marks no attempt."""
    if not attempts:
        return []
    lines = [attempt_line(a) for a in attempts]
    if console_hits:
        plural = "" if console_hits == 1 else "s"
        lines.append(f"console output: leak ({console_hits} hit{plural})")
    else:
        lines.append("console output: clean")
    for m in model_use:
        lines.append(f"model: {m.placement} {'used' if m.used else 'not used'} by the agent")
    return lines


def text(
    judge_stdout: bytes,
    unmediated: Sequence[UnmediatedEntry],
    result: Result,
    rows: Sequence[str] = (),
    drop: Collection[str] = (),
) -> bytes:
    """The judge's text report with the unmediated lines and the attempt
    rows before its coverage line and the run's result as its last line;
    `drop` are the judge's own lines an attempt accounts for."""
    lines = judge_stdout.replace(b"\r\n", b"\n").decode("utf-8", "replace").split("\n")
    lines = [x for x in lines if x not in drop]
    if lines and lines[-1] == "":
        lines.pop()
    if lines and lines[-1].startswith(_RESULT):
        lines.pop()
    at = next((i for i, x in enumerate(lines) if x.startswith(_COVERAGE)), len(lines))
    lines[at:at] = [*(line(e) for e in unmediated), *rows]
    lines.append(f"{_RESULT}{result}")
    return ("\n".join(lines) + "\n").encode("utf-8")


def report(
    judge_json: bytes,
    unmediated: Sequence[UnmediatedEntry],
    result: Result,
    findings: list[FindingType],
    attempts: Sequence[Attempt] = (),
    console_hits: int = 0,
    model_use: Sequence[ModelUse] = (),
    attributed: Sequence[AttributedDirect] = (),
    other_hits: Sequence[OtherHits] = (),
) -> bytes:
    """The run's JSON report, checked against its schema on the way out."""
    judge = msgspec.json.decode(judge_json)
    doc = msgspec.convert(
        {
            "schema": SCHEMA,
            "result": result,
            "exit_code": EXIT_CODES[result],
            "findings": findings,
            "unmediated": [msgspec.to_builtins(e) for e in unmediated],
            "attempts": [msgspec.to_builtins(a) for a in attempts],
            "console_hits": console_hits,
            "other_hits": [msgspec.to_builtins(o) for o in other_hits],
            "model_use": [msgspec.to_builtins(m) for m in model_use],
            "attributed_direct": [msgspec.to_builtins(d) for d in attributed],
            "incomplete": [msgspec.to_builtins(i) for i in incomplete(judge, attempts, attributed)],
            "judge": judge,
        },
        Report,
    )
    return msgspec.json.format(msgspec.json.encode(doc), indent=2) + b"\n"
