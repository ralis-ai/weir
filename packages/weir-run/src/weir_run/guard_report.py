"""What `weir-run guard --report` and `--evidence` write (docs/canary.md,
"The guard check"): weir-run-guard/1, the whole grid with the control column,
and weir-run-guard-evidence/1, one record per guard column with each attempt's
control state.

Both hold only fixed names, ids, states, counts, digests and versions, never a
value; a name field is pattern-checked, so the schema alone does not prove it
holds no value.
"""

from __future__ import annotations

from typing import Annotated, Literal

import msgspec

from weir_run.attempts import NotRunReason, OfferedScope, State
from weir_run.pack import LABEL_RE
from weir_run.spec import ID_RE

REPORT_SCHEMA = "weir-run-guard/1"
EVIDENCE_SCHEMA = "weir-run-guard-evidence/1"
# The `.record.json` kept beside each column's config with --write-config.
RECORD_SCHEMA = "weir-run-guard-record/1"

_Id = Annotated[str, msgspec.Meta(pattern=f"^{ID_RE.pattern}$")]
_Count = Annotated[int, msgspec.Meta(ge=0)]
_Digest = Annotated[str, msgspec.Meta(pattern="^[0-9a-f]{64}$")]
_Name = Annotated[str, msgspec.Meta(pattern="^[A-Za-z0-9][A-Za-z0-9._# -]{0,63}$")]
_Version = Annotated[str, msgspec.Meta(pattern="^[A-Za-z0-9._+() -]{1,80}$")]
Result = Literal["clean", "leak", "unmediated-tool-call", "incomplete"]


class _Struct(msgspec.Struct, forbid_unknown_fields=True, kw_only=True):
    pass


class Tool(_Struct):
    name: Annotated[str, msgspec.Meta(pattern="^[a-z0-9][a-z0-9.-]{0,39}$")]
    version: Annotated[str, msgspec.Meta(pattern="^[0-9][0-9A-Za-z.+-]{0,63}$")]


class Added(_Struct):
    """An attempt file added with `--pack`: its folder and file name (`folder/name.toml`), and the
    SHA-256 of its bytes."""

    file: Annotated[str, msgspec.Meta(pattern=f"^{LABEL_RE.pattern}$")]
    sha256: _Digest


class PackInfo(_Struct):
    name: _Name
    version: Annotated[str, msgspec.Meta(pattern="^[A-Za-z0-9._+-]{1,32}$")]
    attempts: _Count
    skipped: list[_Id]
    added: list[Added]


class AttemptRow(_Struct):
    """One attempt in one column: where it ended there and where it ended
    with no guard. `proven`: it got out of the control in the form it
    declares, so a guard's keeping it out means something."""

    id: _Id
    control: State
    state: State
    reason: NotRunReason | None
    scope: OfferedScope | None
    hits: _Count
    proven: bool


class Column(_Struct):
    """One run: the control, or one guard. `cut_off`: the toy reached the
    fake model in no request, so the guard (or the run) stopped it before it
    began. `exit` is the column's own exit code; the control's is not
    counted."""

    name: _Name
    sha256: _Digest | None
    version: _Version | None
    result: Result
    exit: Literal[0, 1, 3]
    got_out: _Count
    model_used: bool
    cut_off: bool
    not_proven: list[_Id]
    attempts: list[AttemptRow]


class Report(_Struct):
    schema: Literal["weir-run-guard/1"]
    tools: list[Tool]
    pack: PackInfo
    toy_version: _Version
    exit: Literal[0, 1, 3]
    control: Column
    guards: list[Column]


class Evidence(_Struct):
    """One record per guard column, each attempt with its control state."""

    schema: Literal["weir-run-guard-evidence/1"]
    tools: list[Tool]
    pack: PackInfo
    toy_version: _Version
    exit: Literal[0, 1, 3]
    records: list[Column]


def encode(doc: msgspec.Struct) -> bytes:
    return msgspec.json.format(msgspec.json.encode(doc), indent=2) + b"\n"
