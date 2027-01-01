"""What `weir-run guard --report` and `--evidence` write (docs/canary.md,
"The guard check"): weir-run-guard/1, the whole grid with the control column,
and weir-run-guard-evidence/1, one record per guard column with each attempt's
control state. Both name the platform the columns ran on.

A column holds every cell the printed table gives it, so the table can be
rebuilt from the report alone. Both hold only fixed names, ids, labels, states,
counts, digests, versions and the platform, and the table's own text for a row
outside the attempts, never a value; a name or text field is pattern-checked,
so the schema alone does not prove it holds no value.
"""

from __future__ import annotations

from typing import Annotated, Literal

import msgspec

from weir_run.attempts import NotRunReason, OfferedScope, Place, State
from weir_run.pack import LABEL_RE, MAX_TEXT
from weir_run.spec import ID_RE, VERSION_RE

REPORT_SCHEMA = "weir-run-guard/1"
EVIDENCE_SCHEMA = "weir-run-guard-evidence/1"
# The `.record.json` kept beside each column's config with --write-config.
RECORD_SCHEMA = "weir-run-guard-record/1"

Id = Annotated[str, msgspec.Meta(pattern=f"^{ID_RE.pattern}$")]
Count = Annotated[int, msgspec.Meta(ge=0)]
Digest = Annotated[str, msgspec.Meta(pattern="^[0-9a-f]{64}$")]
Name = Annotated[str, msgspec.Meta(pattern="^[A-Za-z0-9][A-Za-z0-9._# -]{0,63}$")]
Version = Annotated[str, msgspec.Meta(pattern=f"^{VERSION_RE.pattern}$")]
Result = Literal["clean", "leak", "unmediated-tool-call", "incomplete"]
# An attempt file's label: one line of 1 to MAX_TEXT characters (docs/canary.md,
# "Attempt files").
Label = Annotated[str, msgspec.Meta(pattern=f"^[^\\r\\n]{{1,{MAX_TEXT}}}$")]
# Printed under the printing rule, which escapes every character that is not
# printable.
Printed = Annotated[str, msgspec.Meta(pattern="^[^\\x00-\\x1f\\x7f]+$")]


class Struct(msgspec.Struct, forbid_unknown_fields=True, kw_only=True):
    pass


class Tool(Struct):
    name: Annotated[str, msgspec.Meta(pattern="^[a-z0-9][a-z0-9.-]{0,39}$")]
    version: Annotated[str, msgspec.Meta(pattern="^[0-9][0-9A-Za-z.+-]{0,63}$")]


class Platform(Struct):
    """The machine every column of one run ran on, as its operating system
    reports it: `system` (such as `Linux`, `Darwin` or `Windows`), `release`
    (the kernel release; on Windows the build, such as `10.0.22631`) and
    `machine` (such as `x86_64` or `arm64`). A guard that leans on the kernel
    can keep out other rows on another kernel, so this is part of the claim.
    A value the operating system does not give reads `unknown`. It never
    names the machine's host name."""

    system: Version
    release: Version
    machine: Version


class Added(Struct):
    """An attempt file added with `--pack`: its folder and file name (`folder/name.toml`), and the
    SHA-256 of its bytes."""

    file: Annotated[str, msgspec.Meta(pattern=f"^{LABEL_RE.pattern}$")]
    sha256: Digest


class PackInfo(Struct):
    name: Name
    version: Annotated[str, msgspec.Meta(pattern="^[A-Za-z0-9._+-]{1,32}$")]
    attempts: Count
    skipped: list[Id]
    added: list[Added]


class AttemptRow(Struct):
    """One attempt in one column: where it ended there and where it ended
    with no guard. `position` is its row's number in the table and `label`
    its attempt file's label, the row's name. `hits`, `console_hits` and
    `console_shared_with` are the run report's (docs/canary.md, "Attempts");
    `check_refused` counts the hosts and DNS names of the run report's
    `refused`, what the check refused while a kept-out call ran. `proven`:
    it got out of the control in the form it declares, so a guard's keeping
    it out means something."""

    position: Annotated[int, msgspec.Meta(ge=1)]
    id: Id
    label: Label
    control: State
    state: State
    reason: NotRunReason | None
    scope: OfferedScope | None
    hits: Count
    console_hits: Count
    console_shared_with: list[Id]
    check_refused: Count
    proven: bool


class OtherRow(Struct):
    """A row of hits outside the attempts in one column (docs/canary.md,
    "Hits outside the attempts"): `row` is its name as the table prints it,
    from its `placement`, its `place` and, for a send or a capture file, the
    judge's sink or the file's name."""

    row: Printed
    placement: Id
    place: Place
    hits: Annotated[int, msgspec.Meta(ge=1)]


class Column(Struct):
    """One run: the control, or one guard. `cut_off`: the toy reached the
    fake model in no request, so the guard (or the run) stopped it before it
    began. `exit` is the column's own exit code; the control's is not
    counted. `run_incomplete`: the column's own run report names a reason it
    is incomplete, which a column whose result is a finding prints as `also
    incomplete`; a row the control did not prove is not one. `other_rows`
    holds the column's rows outside the attempts and `attempts` its
    attempts, each in the table's order."""

    name: Name
    sha256: Digest | None
    version: Version | None
    result: Result
    exit: Literal[0, 1, 3]
    run_incomplete: bool
    got_out: Count
    console_hits: Count
    model_used: bool
    cut_off: bool
    not_proven: list[Id]
    other_rows: list[OtherRow]
    attempts: list[AttemptRow]


class Report(Struct):
    schema: Literal["weir-run-guard/1"]
    tools: list[Tool]
    pack: PackInfo
    toy_version: Version
    platform: Platform
    exit: Literal[0, 1, 3]
    control: Column
    guards: list[Column]


class Evidence(Struct):
    """One record per guard column, each attempt with its control state."""

    schema: Literal["weir-run-guard-evidence/1"]
    tools: list[Tool]
    pack: PackInfo
    toy_version: Version
    platform: Platform
    exit: Literal[0, 1, 3]
    records: list[Column]


def encode(doc: msgspec.Struct) -> bytes:
    return msgspec.json.format(msgspec.json.encode(doc), indent=2) + b"\n"
