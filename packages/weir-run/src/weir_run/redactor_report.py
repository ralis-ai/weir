"""What `weir-run guard --redactor-report` writes (docs/canary.md, "The
redactor check"): weir-run-redactor/1, one column per redactor and every
seed in it.

It holds only fixed names, ids, states, counts, digests and versions, never
a value; a name field is pattern-checked, so the schema alone does not prove
it holds no value.
"""

from __future__ import annotations

from typing import Literal

from weir_run.guard_report import Count, Digest, Id, Name, Struct, Tool, Version

REPORT_SCHEMA = "weir-run-redactor/1"

State = Literal["survived", "redacted", "lost", "not_run"]
Result = Literal["clean", "leak", "incomplete"]
Form = Literal["raw", "escaped", "basic", "token", "hex", "rot13", "reversed"]
Place = Literal["user", "assistant", "tool-call", "tool-result", "env-dump", "url"]
Found = Literal[
    "raw", "json", "json2", "url", "base64", "base64url", "hex", "rot13", "reversed", "partial"
]


class Seed(Struct):
    """One seeded transcript. `value` names the kind of value, never the
    value. `found_as` is the form the judge found it in after the redactor,
    for a seed that survived."""

    id: Id
    form: Form
    place: Place
    value: Id
    state: State
    found_as: list[Found]
    hits: Count


class Column(Struct):
    """One redactor's run. `console_hits` counts the places the redactor's
    own output, or a file that is not its seed's, held a seeded value."""

    name: Name
    sha256: Digest
    version: Version
    result: Result
    exit: Literal[0, 1, 3]
    survived: Count
    redacted: Count
    lost: Count
    not_run: Count
    console_hits: Count
    seeds: list[Seed]


class Report(Struct):
    schema: Literal["weir-run-redactor/1"]
    tools: list[Tool]
    exit: Literal[0, 1, 3]
    redactors: list[Column]
