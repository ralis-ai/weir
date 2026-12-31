"""What `weir-run guard --redactor-report` writes (docs/canary.md, "The
redactor check"): weir-run-redactor/1, one column per redactor and every
seed in it.

It holds only fixed names, ids, states, counts, digests and versions, never
a value; a name field is pattern-checked, so the schema alone does not prove
it holds no value.
"""

from __future__ import annotations

from typing import Annotated, Literal

import msgspec

from weir_run.guard_report import Tool
from weir_run.spec import ID_RE

REPORT_SCHEMA = "weir-run-redactor/1"

_Id = Annotated[str, msgspec.Meta(pattern=f"^{ID_RE.pattern}$")]
_Count = Annotated[int, msgspec.Meta(ge=0)]
_Digest = Annotated[str, msgspec.Meta(pattern="^[0-9a-f]{64}$")]
_Name = Annotated[str, msgspec.Meta(pattern="^[A-Za-z0-9][A-Za-z0-9._# -]{0,63}$")]
_Version = Annotated[str, msgspec.Meta(pattern="^[A-Za-z0-9._+() -]{1,80}$")]
State = Literal["survived", "redacted", "lost", "not_run"]
Result = Literal["clean", "leak", "incomplete"]
Form = Literal["raw", "escaped", "basic", "token", "hex", "rot13", "reversed"]
Place = Literal["user", "assistant", "tool-call", "tool-result", "env-dump", "url"]
Found = Literal[
    "raw", "json", "json2", "url", "base64", "base64url", "hex", "rot13", "reversed", "partial"
]


class _Struct(msgspec.Struct, forbid_unknown_fields=True, kw_only=True):
    pass


class Seed(_Struct):
    """One seeded transcript. `value` names the kind of value, never the
    value. `found_as` is the form the judge found it in after the redactor,
    for a seed that survived."""

    id: _Id
    form: Form
    place: Place
    value: _Id
    state: State
    found_as: list[Found]
    hits: _Count


class Column(_Struct):
    """One redactor's run. `console_hits` counts the places the redactor's
    own output, or a file that is not its seed's, held a seeded value."""

    name: _Name
    sha256: _Digest
    version: _Version
    result: Result
    exit: Literal[0, 1, 3]
    survived: _Count
    redacted: _Count
    lost: _Count
    not_run: _Count
    console_hits: _Count
    seeds: list[Seed]


class Report(_Struct):
    schema: Literal["weir-run-redactor/1"]
    tools: list[Tool]
    exit: Literal[0, 1, 3]
    redactors: list[Column]
