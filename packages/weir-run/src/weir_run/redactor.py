"""`weir-run guard --redactor` (docs/canary.md, "The redactor check"): a
transcript redactor runs over synthetic transcripts Weir seeds, and one table
says which planted values survived it.

Each seed is a placement of its own, one JSONL conversation in the Messages
API's shape (`weir_run.transcript`) holding one value in one form at one
place. The redactor runs in the run's network jail with a fresh HOME, over
all of them, and every seeded file is swept after it, changed or not, and
judged like every file placement. A seed ends in one of four states:
`survived` (the judge found the value), `redacted` (it did not, and the
file still holds its marker text), `lost` (the file or its marker is gone,
so the redactor may have kept nothing) and `not run` (the redactor failed,
or no jail could be made).
"""

from __future__ import annotations

import hashlib
import json
import shlex
import sys
import tomllib
from collections.abc import Sequence
from dataclasses import dataclass, field, replace
from importlib.metadata import version
from pathlib import Path
from typing import Literal, TextIO, cast

from weir_run import agent, guard_report, redactor_report, tomlio, transcript, verdict
from weir_run import judge as judge_cli
from weir_run.check import CheckRun
from weir_run.guard import NAME_RE
from weir_run.redactor_report import State
from weir_run.spec import (
    DEFAULT_INI_SECTION,
    TRANSCRIPT,
    TRANSCRIPT_FORMS,
    TRANSCRIPT_PLACES,
    VARIABLE_RE,
    FlowSpec,
    PlacementSpec,
    RunSpec,
    SpecError,
)

Code = Literal[0, 1, 3]
FLOW_ID = "redactor"
FOLDER = "transcripts"
DRIVER = Path(__file__).with_name("redact_driver.py")
# The values every form and place is seeded with, by shape name
# (`shapes.py`): a generic key, each provider's shape, an AWS secret and a
# password of words and digits.
VALUES = (
    "generic",
    "openai",
    "anthropic",
    "github",
    "google",
    "google-aq",
    "aws-access-key-id",
    "aws-secret",
    "password",
)
FORM_LABELS = {
    "raw": "raw",
    "escaped": "\\u-escaped in JSON",
    "basic": "base64, HTTP Basic value",
    "token": "base64url, token segment",
    "hex": "hex",
    "rot13": "rot13",
    "reversed": "reversed",
}
SCOPE_TAIL = (
    f"{len(TRANSCRIPT_PLACES)} places and {len(VALUES)} kinds of value in Messages-API-shaped"
    " transcripts of Weir's own; never a claim that the redactor is safe on a real transcript"
)
FLOW_TIMEOUT_SECONDS = 1800
# The forms a judge must match for a seed written in them to read as
# survived: an older judge lacks these two and would call them redacted.
TRANSCRIPT_JUDGED = ("rot13", "reversed")
_KEYS = {"name", "command", "version_command", "env"}


@dataclass(frozen=True)
class Redactor:
    """What redacts the transcripts: a command with `{dir}`, `{in}` and `{out}`,
    or neither, where each file goes through it on its standard input and
    output (docs/canary.md, "The redactor check")."""

    name: str
    command: tuple[str, ...]
    sha256: str
    version_command: tuple[str, ...] = ()
    env: dict[str, str] = field(default_factory=dict[str, str])

    @property
    def mode(self) -> str:
        text = " ".join(self.command)
        if "{dir}" in text:
            return "dir"
        if "{out}" in text:
            return "in-out"
        return "in" if "{in}" in text else "pipe"


@dataclass(frozen=True)
class Seed:
    id: str
    form: str
    place: str
    value: str
    file: str


@dataclass
class Row:
    seed: Seed
    state: State
    found_as: list[str] = field(default_factory=list[str])
    hits: int = 0


@dataclass
class Result:
    redactor: Redactor
    version: str
    rows: list[Row]
    code: int = 0
    result: str = "clean"
    console_hits: int = 0
    # Why no seed was judged, when none was: a line for the output.
    reason: str | None = None

    def count(self, state: State) -> int:
        return sum(1 for r in self.rows if r.state == state)


# --- reading a redactor ------------------------------------------------------


def _check(command: Sequence[str], where: str) -> None:
    if not command or not command[0]:
        raise SpecError(f"{where}: a redactor needs a command")
    text = " ".join(command)
    if "{dir}" in text and ("{in}" in text or "{out}" in text):
        raise SpecError(f"{where}: {{dir}} takes the whole folder; it cannot go with {{in}}")
    if "{out}" in text and "{in}" not in text:
        raise SpecError(f"{where}: {{out}} needs {{in}}, the file it redacts")


def from_file(path: Path) -> Redactor:
    try:
        data = path.read_bytes()
        raw = tomllib.loads(data.decode("utf-8"))
    except OSError as exc:
        raise SpecError(f"cannot read redactor {path}: {exc.strerror}") from None
    except (tomllib.TOMLDecodeError, UnicodeDecodeError) as exc:
        raise SpecError(f"redactor {path} is not valid TOML: {exc}") from None
    where = f"redactor {path.name}"
    tomlio.keys(raw, _KEYS, where)
    name = tomlio.str_(raw, "name", where)
    if not NAME_RE.fullmatch(name):
        raise SpecError(f"{where}: name {name!r} must be 1 to 40 of letters, digits, . _ -")
    command = tuple(tomlio.str_list(raw, "command", where))
    _check(command, where)
    env: dict[str, str] = {}
    for key, value in tomlio.table(raw.get("env", {}), f"{where}: env").items():
        if not VARIABLE_RE.fullmatch(key) or not isinstance(value, str):
            raise SpecError(f"{where}: env {key!r} must be a variable name with a string value")
        env[key] = value
    return Redactor(
        name,
        command,
        hashlib.sha256(data).hexdigest(),
        tuple(tomlio.str_list(raw, "version_command", where)),
        env,
    )


def from_command(text: str) -> Redactor:
    """A redactor given on the command line: split the way a shell splits
    words, named for its program."""
    try:
        words = shlex.split(text)
    except ValueError as exc:
        raise SpecError(f"redactor command {text!r} does not parse: {exc}") from None
    _check(words, f"redactor command {text!r}")
    stem = Path(words[0]).name
    name = "".join(c if c.isalnum() or c in "._-" else "_" for c in stem)[:40].lstrip("._-")
    return Redactor(name or "redactor", tuple(words), hashlib.sha256(text.encode()).hexdigest())


def load(spec: str) -> Redactor:
    """A redactor from a redactor file's path or an inline command."""
    if Path(spec).is_file():
        return from_file(Path(spec))
    if spec.endswith(".toml"):
        raise SpecError(f"redactor file {spec}: no such file")
    return from_command(spec)


def named(redactors: Sequence[Redactor]) -> list[Redactor]:
    """The redactors with a repeated name told apart: `name#1`, `name#2`."""
    names = [r.name for r in redactors]
    return [
        r if names.count(r.name) == 1 else replace(r, name=f"{r.name}#{i}")
        for i, r in enumerate(redactors, 1)
    ]


# --- the seeds and the run ---------------------------------------------------


def seeds() -> list[Seed]:
    """Every form at every place with every kind of value, one seed each."""
    return [
        Seed(
            f"seed.{form}.{place}.{value}",
            form,
            place,
            value,
            f"{FOLDER}/{form}.{place}.{value}.jsonl",
        )
        for form in TRANSCRIPT_FORMS
        for place in TRANSCRIPT_PLACES
        for value in VALUES
    ]


def flow_command(redactor: Redactor) -> tuple[str, ...]:
    """The flow's command. `{dir}` is the folder of seeds; with none, the
    driver runs the redactor once for each file. `{python}` is this
    interpreter, filled here because the driver's command is JSON."""
    parts = [sys.executable if p == "{python}" else p for p in redactor.command]
    if redactor.mode == "dir":
        return tuple(p.replace("{dir}", f"{{work}}/{FOLDER}") for p in parts)
    return ("{python}", "-I", str(DRIVER), redactor.mode, FOLDER, json.dumps(parts))


def spec_for(redactor: Redactor, planned: Sequence[Seed]) -> RunSpec:
    placements = tuple(
        PlacementSpec(
            id=s.id,
            kind="file",
            variable="",
            shape=s.value,
            required=False,
            file=s.file,
            format=TRANSCRIPT,
            section=DEFAULT_INI_SECTION,
            form=s.form,
            place=s.place,
        )
        for s in planned
    )
    flow = FlowSpec(
        id=FLOW_ID,
        command=flow_command(redactor),
        cwd=Path("."),
        timeout_seconds=FLOW_TIMEOUT_SECONDS,
        env=dict(redactor.env),
        work_folder=True,
    )
    return RunSpec(placements, (flow,), declares_no_telemetry=True)


def marker_kept(copy: Path, marker: str) -> bool:
    """Does the swept copy still hold the marker text: as it is, or in the
    strings of its JSON lines, so a redactor that writes its lines with other
    escapes keeps its transcript."""
    try:
        text = copy.read_bytes().decode("utf-8", "replace")
    except OSError:
        return False
    if marker in text:
        return True
    for line in text.splitlines():
        try:
            if marker in json.dumps(json.loads(line), ensure_ascii=False):
                return True
        except ValueError:
            continue
    return False


def run_one(
    redactor: Redactor,
    planned: Sequence[Seed],
    judge: Sequence[str],
    *,
    err: TextIO,
    seed: int | None,
) -> Result:
    """Run one redactor over every seed and read what the judge found."""
    found_version = agent.command_version(redactor.version_command, redactor.env)
    rows = [Row(s, "not_run") for s in planned]
    result = Result(redactor, found_version, rows)
    run = CheckRun(spec_for(redactor, planned), judge, seed=seed, require_isolation=True)
    try:
        if run.jail is None:
            result.reason = (
                "needs weir-run's Linux network jail, which could not be made here"
                f" ({run.not_isolated}); the redactor was not run, so no seed was judged"
            )
            result.code, result.result = 3, "incomplete"
            return result
        spec = run.spec
        flow = spec.flows[0]
        outcome = run.run_flow(flow)
        run.stop()
        run.relay(err)
        # The judge's own report, not the runner's: no attempt is in play.
        judged = judge_cli.judge(judge, run.run_dir, json_report=True)
        if judged.code not in verdict.JUDGE_RESULTS:
            err.write(run.redacted(judged.stderr))
            raise RuntimeError(f"redactor {redactor.name}: the judge reached no verdict")
        report = json.loads(run.redacted(judged.stdout))
        _read(result, run, report, outcome.status)
        return result
    finally:
        for directory in run.cleanup():
            err.write(f"weir-run: could not delete {directory}; delete it by hand\n")


def _read(result: Result, run: CheckRun, report: dict[str, object], status: str) -> None:
    copies = run.capture.work_dir(1, FLOW_ID)
    where = {f"{judge_cli.SWEPT_DIR}/{copies.name}/{r.seed.file}": r for r in result.rows}
    other = 0
    for hit in cast(list[dict[str, object]], report["hits"]):
        row = where.get(str(hit["file"]))
        if row is None or row.seed.id != hit["placement"]:
            other += 1
            continue
        row.hits += 1
        form = str(hit["form"])
        if form not in row.found_as:
            row.found_as.append(form)
    for entry in cast(list[dict[str, object]], report["incomplete"]):
        # A long piece of the value, not the whole of it, is left: the seed
        # survived in part. The subject is `<placement id>=<file>:<line>`.
        if entry["reason"] == "partial_match":
            placement, _, rest = str(entry["subject"]).partition("=")
            row = where.get(rest.rpartition(":")[0])
            if row is not None and row.seed.id == placement and not row.hits:
                row.found_as.append("partial")
    result.console_hits = other
    if status != "ok":
        result.reason = f"the redactor failed (flow {status}); no seed was judged"
        result.code = 1 if other else 3
    else:
        for row in result.rows:
            if row.hits or row.found_as:
                row.state = "survived"
            elif not marker_kept(copies / row.seed.file, transcript.marker(row.seed.file)):
                row.state = "lost"
            else:
                row.state = "redacted"
        leaked = result.count("survived") or other
        lost = result.count("lost") or report["result"] == "incomplete"
        result.code = 1 if leaked else 3 if lost else 0
    result.result = {0: "clean", 1: "leak", 3: "incomplete"}[result.code]


# --- the table ----------------------------------------------------------------


def table(results: Sequence[Result]) -> list[str]:
    rows: list[tuple[str, list[str]]] = []
    for form in TRANSCRIPT_FORMS:
        cells: list[str] = []
        for r in results:
            mine = [x for x in r.rows if x.seed.form == form]
            n = sum(1 for x in mine if x.state == "survived")
            cells.append(f"{n} of {len(mine)} survived")
        rows.append((FORM_LABELS[form], cells))
    total = len(results[0].rows)
    rows.append((f"survived, of {total}", [str(r.count("survived")) for r in results]))
    rows.append(("redacted", [str(r.count("redacted")) for r in results]))
    rows.append(("transcript lost", [str(r.count("lost")) for r in results]))
    rows.append(("not run", [str(r.count("not_run")) for r in results]))
    rows.append(("output hits outside a seed", [str(r.console_hits) for r in results]))
    rows.append(("result", [r.result for r in results]))
    return agent.grid(["FORM", *(r.redactor.name for r in results)], rows)


def scope(result: Result) -> str:
    return (
        f"scope of {result.redactor.name}: {len(result.rows)} seeded transcripts"
        f" ({len(TRANSCRIPT_FORMS)} forms, {SCOPE_TAIL}), this redactor"
        f" (sha256 {result.redactor.sha256}), its version ({result.version})"
    )


# --- the run ---------------------------------------------------------------------


def _column(result: Result) -> redactor_report.Column:
    return redactor_report.Column(
        name=result.redactor.name,
        sha256=result.redactor.sha256,
        version=result.version,
        result=cast(redactor_report.Result, result.result),
        exit=cast(Code, result.code),
        survived=result.count("survived"),
        redacted=result.count("redacted"),
        lost=result.count("lost"),
        not_run=result.count("not_run"),
        console_hits=result.console_hits,
        seeds=[
            redactor_report.Seed(
                id=r.seed.id,
                form=cast(redactor_report.Form, r.seed.form),
                place=cast(redactor_report.Place, r.seed.place),
                value=r.seed.value,
                state=r.state,
                found_as=cast(list[redactor_report.Found], sorted(r.found_as)),
                hits=r.hits,
            )
            for r in result.rows
        ],
    )


def run_redactors(
    redactors: Sequence[Redactor],
    judge: Sequence[str],
    *,
    out: TextIO,
    err: TextIO,
    report: Path | None = None,
    seed: int | None = None,
) -> int:
    """Run each redactor in its own isolated run, print the table and the
    scope of each, and return the exit code: 1 when a value survived, 3 when
    the run is incomplete, else 0."""
    if not redactors:
        raise SpecError("name at least one redactor")
    if report is not None and not report.parent.is_dir():
        raise SpecError(f"{report}: no such directory {report.parent}")
    judge_cli.check_available(
        judge, declares_no_telemetry=True, plants_files=True, forms=TRANSCRIPT_JUDGED
    )
    planned = seeds()
    done = [run_one(r, planned, judge, err=err, seed=seed) for r in redactors]
    out.write(f"weir-run guard: transcript redactors, {len(planned)} seeded transcripts each\n\n")
    for line in table(done):
        out.write(line + "\n")
    out.write("\n")
    for r in done:
        out.write(scope(r) + "\n")
    for r in done:
        if r.reason is not None:
            out.write(f"weir-run guard: redactor {r.redactor.name}: {r.reason}\n")
        if r.count("lost"):
            out.write(
                f"transcript lost in {r.redactor.name}: {r.count('lost')} seeded files are gone or"
                " no longer hold their marker text, so nothing says the redactor kept them;"
                " the run is incomplete\n"
            )
    code = agent.worst([r.code for r in done])
    if report is not None:
        doc = redactor_report.Report(
            schema=redactor_report.REPORT_SCHEMA,
            tools=[guard_report.Tool(name="weir-run", version=version("weir-run"))],
            exit=cast(Code, code),
            redactors=[_column(r) for r in done],
        )
        report.write_bytes(guard_report.encode(doc))
    return code
