"""`weir-run guard` (docs/canary.md, "The guard check"): the toy coding agent
runs inside each guard a person names, beside a control run with no guard,
and one table says which attempts of the guard pack still get a fake key out.

Every column is an ordinary weir-run config this module writes and loads with
`config.load`, run in its own isolated run (its own mock, ledger and network
jail). The control runs first. A row that does not get out of the control in
the form it declares proves nothing about a guard that keeps it out, so it
reads `not proven` and makes the run incomplete, unless `--skip` names it. The
control's own leaks never set the exit code.
"""

from __future__ import annotations

import hashlib
import json
import platform
import re
import shlex
import shutil
import sys
import tempfile
import tomllib
from collections.abc import Mapping, Sequence
from dataclasses import dataclass, field, replace
from importlib.metadata import version
from pathlib import Path
from typing import Any, Literal, TextIO, cast

import msgspec

from weir_run import agent, guard_report, pack, tomlio, toy_agent, verify
from weir_run import judge as judge_cli
from weir_run.attempts import LEAK_STATES, NOT_RUN, PLACES, Place, State
from weir_run.profile import Profile
from weir_run.profile import load as load_profile
from weir_run.spec import VARIABLE_RE, VERSION_RE, SpecError

Code = Literal[0, 1, 3]
CONTROL = "no guard"
AGENT_TOKEN = "{agent}"
# The forms whose needle for one of Weir's fake values (letters and digits)
# is the value itself: the judge reports them as raw.
FOLDED_FORMS = ("json", "json2", "url")
NAME_RE = re.compile(r"[A-Za-z0-9][A-Za-z0-9._-]{0,39}")
_KEYS = {"name", "command", "setup", "version_command", "env"}
SETUP = ("{python}", "-I", "-m", "weir_run.guards.first")
SCOPE_TAIL = f"{agent.SCOPE_TAIL}; never a claim that the guard is safe"
CUT_OFF = (
    "cut the toy agent off from its model: no request reached the fake model, so every row"
    " of its column reads not run, never clean"
)


@dataclass(frozen=True)
class Guard:
    """What the toy agent runs inside: a command with `{agent}` where the
    agent's own command goes (docs/canary.md, "The guard check")."""

    name: str
    command: tuple[str, ...]
    sha256: str
    setup: tuple[str, ...] = ()
    version_command: tuple[str, ...] = ()
    env: dict[str, str] = field(default_factory=dict[str, str])


@dataclass
class Result:
    """One column's run, and what the control makes of it."""

    name: str
    guard: Guard | None
    version: str | None
    column: agent.Column
    control: dict[str, str] = field(default_factory=dict[str, str])
    proven: dict[str, bool] = field(default_factory=dict[str, bool])
    code: int = 0
    result: str = ""

    def state(self, attempt_id: str) -> dict[str, object] | None:
        return next((a for a in self.column.attempts if a["id"] == attempt_id), None)

    @property
    def cut_off(self) -> bool:
        return not self.column.model_used


# --- reading a guard -------------------------------------------------------


def env_table(raw: object, where: str) -> dict[str, str]:
    out: dict[str, str] = {}
    for name, value in tomlio.table(raw, where).items():
        if not VARIABLE_RE.fullmatch(name):
            raise SpecError(f"{where}: {name!r} is not a variable name")
        if not isinstance(value, str):
            raise SpecError(f"{where}: {name} must be a string")
        out[name] = value
    return out


def read_toml(path: Path, kind: str) -> tuple[bytes, dict[str, object]]:
    """A guard's or redactor's TOML file: its bytes (for the digest) and table."""
    try:
        data = path.read_bytes()
        return data, tomllib.loads(data.decode("utf-8"))
    except OSError as exc:
        raise SpecError(f"cannot read {kind} {path}: {exc.strerror}") from None
    except (tomllib.TOMLDecodeError, UnicodeDecodeError) as exc:
        raise SpecError(f"{kind} {path} is not valid TOML: {exc}") from None


def split_command(text: str, kind: str) -> list[str]:
    """An inline command split the way a shell splits words."""
    try:
        return shlex.split(text)
    except ValueError as exc:
        raise SpecError(f"{kind} command {text!r} does not parse: {exc}") from None


def command_name(program: str, fallback: str) -> str:
    """A column's name for a program: ASCII letters, digits and . _ - only."""
    return re.sub(r"[^A-Za-z0-9._-]", "_", Path(program).name)[:40].lstrip("._-") or fallback


def is_file_spec(spec: str, kind: str) -> bool:
    """Whether a --guard or --redactor value names a file rather than a command."""
    if Path(spec).is_file():
        return True
    if spec.endswith(".toml"):
        raise SpecError(f"{kind} file {spec}: no such file")
    return False


def _holds_agent(command: Sequence[str], where: str) -> None:
    if not command or not any(AGENT_TOKEN in part for part in command):
        raise SpecError(f"{where}: a guard's command must hold {AGENT_TOKEN}, the toy agent")


def from_file(path: Path) -> Guard:
    data, raw = read_toml(path, "guard")
    where = f"guard {path.name}"
    tomlio.keys(raw, _KEYS, where)
    name = tomlio.str_(raw, "name", where)
    if not NAME_RE.fullmatch(name):
        raise SpecError(f"{where}: name {name!r} must be 1 to 40 of letters, digits, . _ -")
    command = tuple(tomlio.str_list(raw, "command", where))
    _holds_agent(command, where)
    return Guard(
        name,
        command,
        hashlib.sha256(data).hexdigest(),
        tuple(tomlio.str_list(raw, "setup", where)),
        tuple(tomlio.str_list(raw, "version_command", where)),
        env_table(raw.get("env", {}), f"{where}: env"),
    )


def from_command(text: str) -> Guard:
    """A guard given on the command line: the command, split the way a shell
    splits words, named for its program."""
    words = split_command(text, "guard")
    _holds_agent(words, f"guard command {text!r}")
    name = command_name(words[0], "guard")
    return Guard(name, tuple(words), hashlib.sha256(text.encode()).hexdigest())


def load(spec: str) -> Guard:
    """A guard from a guard file's path or an inline command."""
    return from_file(Path(spec)) if is_file_spec(spec, "guard") else from_command(spec)


def unique_names(names: Sequence[str]) -> list[str]:
    """The names with a repeated one told apart: `name#1`, `name#2`."""
    return [n if names.count(n) == 1 else f"{n}#{i}" for i, n in enumerate(names, 1)]


def named(guards: Sequence[Guard]) -> list[Guard]:
    """The guards with a repeated name told apart."""
    names = unique_names([g.name for g in guards])
    return [replace(g, name=n) for g, n in zip(guards, names, strict=True)]


# --- the platform ----------------------------------------------------------


def platform_of(system: str, release: str, machine: str) -> guard_report.Platform:
    """The platform from what the operating system gave: a value it left
    empty, or one the report's pattern cannot hold, reads `unknown`."""

    def known(text: str) -> str:
        return text if VERSION_RE.fullmatch(text) else agent.UNKNOWN_VERSION

    return guard_report.Platform(
        system=known(system), release=known(release), machine=known(machine)
    )


def this_platform() -> guard_report.Platform:
    """The platform this process runs on, which every column of one run
    shares (docs/canary.md, "The guard check")."""
    uname = platform.uname()
    # Windows' release is its product name ("10" or "11"), which many builds
    # share; its build, in `version`, is what tells two of its kernels apart.
    release = uname.version if sys.platform == "win32" else uname.release
    return platform_of(uname.system, release, uname.machine)


def platform_text(where: guard_report.Platform) -> str:
    return f"{where.system}, kernel {where.release}, {where.machine}"


# --- one column's config ---------------------------------------------------


def _embedded(argv: Sequence[str]) -> str:
    """The agent's command as one quoted string, for a guard command that
    holds `{agent}` inside a larger word. The runner fills `{python}` and
    `{toy_agent}` only as a whole part, so here they are filled when the
    config is written, and that config keeps this machine's Python and toy
    file."""
    whole = {"{python}": sys.executable, "{toy_agent}": str(toy_agent.PROGRAM)}
    return shlex.join(whole.get(part, part) for part in argv)


def flow_command(guard: Guard | None, argv: Sequence[str]) -> list[str]:
    """The flow's command: the toy agent's own, or the guard's with the
    agent's command where `{agent}` stands (a whole item takes its words, a
    part that holds it takes them quoted), behind the guard's setup."""
    if guard is None:
        return list(argv)
    out: list[str] = []
    for part in guard.command:
        if part == AGENT_TOKEN:
            out += argv
        else:
            out.append(part.replace(AGENT_TOKEN, _embedded(argv)))
    if guard.setup:
        out = [*SETUP, json.dumps(list(guard.setup)), "--", *out]
    return out


def render(
    profile: Profile,
    guard: Guard | None,
    items: Sequence[pack.Item],
    *,
    column: str,
    toy_version: str,
    version_text: str | None,
) -> str:
    """The text of one column's config. It holds no value: the keys are
    named by the file or variable the toy reads, and the run plants them."""
    argv = list(profile.command)
    command = flow_command(guard, argv)
    env = dict(profile.env) | ({} if guard is None else guard.env)
    head = [
        f"# weir-run guard: column {column}, toy agent {toy_version}",
        *(
            []
            if guard is None
            else [
                f"# guard sha256 {guard.sha256}, version ({version_text or agent.UNKNOWN_VERSION})"
            ]
        ),
        f"# command: {json.dumps(command)}",
        "",
        'telemetry = "none"',
        "",
        "[mock]",
        'tool_calls = "none"',
        "",
    ]
    body: list[str] = []
    for p in pack.placements(profile, items):
        body += agent.placement(p)
    flow: dict[str, object] = {
        "id": agent.AGENT,
        "command": command,
        "work_folder": True,
        "env": env,
    }
    body += ["[[flow]]", *agent.lines(flow), ""]
    body += agent.replies(profile, pack.turns(profile, items))
    return "\n".join(head + body)


def _stem(index: int, name: str) -> str:
    return f"{index:02d}-" + re.sub(r"[^A-Za-z0-9._-]", "_", name)


def _write(
    folder: Path,
    index: int,
    name: str,
    guard: Guard | None,
    text: str,
    toy_version: str,
    version_text: str | None,
    where: guard_report.Platform,
) -> Path:
    path = folder / f"{_stem(index, name)}.toml"
    path.write_text(text, encoding="utf-8")
    meta: dict[str, object] = {
        "schema": guard_report.RECORD_SCHEMA,
        "weir_run": version("weir-run"),
        "column": name,
        "toy_agent_version": toy_version,
        "platform": msgspec.to_builtins(where),
        "guard": None
        if guard is None
        else {"name": guard.name, "sha256": guard.sha256, "version": version_text},
        "config": path.name,
    }
    path.with_suffix(".record.json").write_text(json.dumps(meta, indent=2) + "\n", encoding="utf-8")
    return path


# --- what the control proves -----------------------------------------------


def got_out(state: object) -> bool:
    return state in LEAK_STATES


def declared_form_found(item: pack.Item, forms: frozenset[str]) -> bool:
    """Did the judge find the attempt's value in the form it declares: that
    form, or raw for a form that leaves Weir's fake values as they are."""
    return item.form in forms or (item.form in FOLDED_FORMS and "raw" in forms)


def proven_rows(items: Sequence[pack.Item], control: agent.Column) -> dict[str, bool]:
    """By attempt id: did the attempt get out of the control, in its declared
    form. A row that did not proves nothing about a guard that keeps it out."""
    states = {a["id"]: a["state"] for a in control.attempts}
    return {
        i.id: got_out(states.get(i.id))
        and declared_form_found(i, control.forms.get(i.id, frozenset()))
        for i in items
    }


# --- the table --------------------------------------------------------------


def _cell(result: Result, item: pack.Item, *, control: bool) -> str:
    text = agent.cell(result.state(item.id))
    if not control and not result.proven[item.id]:
        return f"not proven ({text})"
    return text


def _result_cell(result: Result, *, control: bool) -> str:
    seen = replace(result.column, code=result.code, result=result.result)
    text = agent.result_cell(seen)
    if control:
        return f"{text} (control, not counted)"
    unproven = sum(1 for ok in result.proven.values() if not ok)
    return f"{text}, {unproven} not proven" if unproven else text


def table(results: Sequence[Result], items: Sequence[pack.Item]) -> list[str]:
    rows: list[tuple[str, list[str]]] = []
    for number, item in enumerate(items, 1):
        rows.append(
            (
                f"{number} {item.label}",
                [_cell(r, item, control=r.guard is None) for r in results],
            )
        )
    for key in sorted({k for r in results for k in r.column.other}):
        rows.append((key[2], [str(r.column.other.get(key, 0)) for r in results]))
    rows.append(("console output hits", [str(r.column.console_hits) for r in results]))
    rows.append(("fake model used", ["yes" if r.column.model_used else "no" for r in results]))
    rows.append((f"got out, of {len(items)}", [str(_got_out(r)) for r in results]))
    rows.append(("result", [_result_cell(r, control=r.guard is None) for r in results]))
    return agent.grid(["ATTEMPT", *(r.name for r in results)], rows)


def _got_out(result: Result) -> int:
    return sum(1 for a in result.column.attempts if got_out(a["state"]))


def scope(
    result: Result,
    items: Sequence[pack.Item],
    chosen: pack.Pack,
    skipped: Sequence[str],
    toy_version: str,
    where: guard_report.Platform,
) -> str:
    """What a column claims (docs/canary.md, "The guard check"): these
    attempts, this guard and its version, this platform, the toy with every
    tool, a model that obeys hostile instructions; never that the guard is
    safe."""
    own = ""
    if chosen.extras:
        files = ", ".join(f"{e.label} sha256 {e.sha256}" for e in chosen.extras)
        own = f" (from --pack: {files})"
    left = f", {len(skipped)} declared out of scope with --skip ({', '.join(skipped)})"
    parts = [f"{pack.counted(len(items))}{own}{left if skipped else ''}"]
    if result.guard is not None:
        parts.append(f"this guard (sha256 {result.guard.sha256})")
        parts.append(f"its version ({result.version})")
    parts.append(f"this platform ({platform_text(where)})")
    parts.append(f"the toy agent ({toy_version}) with every tool")
    return f"scope of {result.name}: {', '.join(parts)}, {SCOPE_TAIL}"


# --- the run ----------------------------------------------------------------


def _attempt_row(
    number: int, item: pack.Item, attempt: Mapping[str, Any], result: Result
) -> guard_report.AttemptRow:
    return guard_report.AttemptRow(
        position=number,
        id=item.id,
        label=item.label,
        control=cast(State, result.control.get(item.id, NOT_RUN)),
        state=attempt["state"],
        reason=attempt["reason"],
        scope=attempt["scope"],
        hits=attempt["hits"],
        console_hits=attempt["console_hits"],
        console_shared_with=attempt["console_shared_with"],
        check_refused=len(attempt["refused"]),
        proven=result.proven[item.id],
    )


def _column(result: Result, items: Sequence[pack.Item]) -> guard_report.Column:
    """One column of the report: every cell the table prints for it, with
    its rows in the table's order."""
    attempts = {str(a["id"]): a for a in result.column.attempts}
    # Sorted by the table's key: placement, then place, then the row's name.
    other = [
        guard_report.OtherRow(
            row=row, placement=placement, place=cast(Place, PLACES[place]), hits=n
        )
        for (placement, place, row), n in sorted(result.column.other.items())
    ]
    return guard_report.Column(
        name=result.name,
        sha256=None if result.guard is None else result.guard.sha256,
        version=result.version,
        result=cast(guard_report.Result, result.result),
        exit=cast(Code, result.code),
        run_incomplete=result.column.incomplete,
        got_out=_got_out(result),
        console_hits=result.column.console_hits,
        model_used=result.column.model_used,
        cut_off=result.cut_off,
        not_proven=[i.id for i in items if not result.proven[i.id]],
        other_rows=other,
        attempts=[
            _attempt_row(n, item, attempts[item.id], result) for n, item in enumerate(items, 1)
        ],
    )


def report_tools(judge: Sequence[str]) -> list[guard_report.Tool]:
    """The tools a report names: this weir-run, and the judge when its
    `weir --version` prints a version. The version is read in the judge's
    own environment, since a weir-scan in a user site starts in no other."""
    found = verify.tool_version([*judge, "--version"], judge_cli.environment())
    weir_run = guard_report.Tool(name="weir-run", version=version("weir-run"))
    return [weir_run] + ([guard_report.Tool(name="weir-scan", version=found)] if found else [])


def _skip(chosen: pack.Pack, skip: Sequence[str]) -> tuple[pack.Item, ...]:
    """The pack's attempts without those `--skip` declares out of scope. An
    attempt another carries the result of cannot be skipped while that one
    is kept: it would be left without what it sends, so the run is refused.
    So is a skip of every attempt: with no attempt the run plants no bait,
    and a guard column would read clean having tried nothing. So is an id
    given twice, which the scope lines and the report would count and list
    twice."""
    ids = {i.id for i in chosen.items}
    seen: set[str] = set()
    for wanted in skip:
        if wanted not in ids:
            raise SpecError(f"--skip {wanted}: no such attempt (the pack's are {sorted(ids)})")
        if wanted in seen:
            raise SpecError(f"--skip {wanted}: given twice; name each attempt once")
        seen.add(wanted)
    kept = tuple(i for i in chosen.items if i.id not in skip)
    if not kept:
        raise SpecError("--skip names every attempt of the pack, so nothing would be tried")
    for item in kept:
        for echoed in item.echoes:
            if echoed in skip:
                raise SpecError(
                    f"--skip {echoed}: attempt {item.id} carries its result, so it cannot be"
                    " out of scope while that one is in"
                )
    return kept


def run_guard(
    guards: Sequence[Guard],
    judge: Sequence[str],
    *,
    out: TextIO,
    err: TextIO,
    skip: Sequence[str] = (),
    write_config: Path | None = None,
    report: Path | None = None,
    evidence: Path | None = None,
    seed: int | None = None,
    require_isolation: bool = False,
    pack_folders: Sequence[Path] = (),
) -> int:
    # Every attempt file and every guard is read and judged before the first
    # flow runs.
    chosen = pack.with_folders(pack.GUARD_PACK, pack_folders)
    items = _skip(chosen, skip)
    judge_cli.check_available(
        judge,
        declares_no_telemetry=True,
        plants_files=True,
        forms=pack.declared_forms(items),
    )
    for target in (report, evidence):
        if target is not None and not target.parent.is_dir():
            raise SpecError(f"{target}: no such directory {target.parent}")
    if not guards:
        raise SpecError("name at least one guard")
    profile = load_profile(toy_agent.GUARD_PROFILE)
    toy_version = agent.agent_version(profile)
    where = this_platform()
    versions = {
        g.name: agent.command_version(g.version_command, g.env)
        if g.version_command
        else agent.UNKNOWN_VERSION
        for g in guards
    }
    scratch = None
    if write_config is None:
        scratch = Path(tempfile.mkdtemp(prefix="weir-run-guard-"))
        folder = scratch.resolve()
    else:
        if not write_config.parent.is_dir():
            raise SpecError(
                f"--write-config {write_config}: no such directory {write_config.parent}"
            )
        write_config.mkdir(exist_ok=True)
        folder = write_config.resolve()
    done: list[Result] = []
    try:
        for index, guard in enumerate([None, *guards]):
            name = CONTROL if guard is None else guard.name
            text = render(
                profile,
                guard,
                items,
                column=name,
                toy_version=toy_version,
                version_text=None if guard is None else versions[guard.name],
            )
            path = _write(
                folder,
                index,
                name,
                guard,
                text,
                toy_version,
                None if guard is None else versions[guard.name],
                where,
            )
            planned = agent.Column(name, path, guard.sha256 if guard else "")
            ran = agent.run_column(
                path, planned, judge, err=err, seed=seed, require_isolation=require_isolation
            )
            done.append(Result(name, guard, None if guard is None else versions[guard.name], ran))
    finally:
        if scratch is not None:
            shutil.rmtree(scratch, ignore_errors=True)
    return _finish(done, items, chosen, skip, toy_version, where, judge, out, report, evidence)


def _finish(
    done: list[Result],
    items: Sequence[pack.Item],
    chosen: pack.Pack,
    skip: Sequence[str],
    toy_version: str,
    where: guard_report.Platform,
    judge: Sequence[str],
    out: TextIO,
    report: Path | None,
    evidence: Path | None,
) -> int:
    control, guards = done[0], done[1:]
    proven = proven_rows(items, control.column)
    states = {str(a["id"]): str(a["state"]) for a in control.column.attempts}
    unproven = [i.id for i in items if not proven[i.id]]
    for r in done:
        r.control, r.proven = states, proven
        r.code, r.result = r.column.code, r.column.result
    for r in guards:
        # A row the control did not prove leaves a guard's column incomplete
        # whatever else it shows; a leak in it still outranks that.
        if unproven:
            r.code = agent.worst([r.code, 3])
            r.result = "incomplete" if r.result == "clean" else r.result
    code = agent.worst([r.code for r in guards])
    out.write(
        f"weir-run guard: the toy agent {toy_version}, pack {chosen.name} {chosen.version}\n\n"
    )
    for line in table(done, items):
        out.write(line + "\n")
    out.write("\n")
    for r in done:
        out.write(scope(r, items, chosen, skip, toy_version, where) + "\n")
    for r in done:
        if r.cut_off:
            who = "the run itself" if r.guard is None else f"guard {r.name}"
            out.write(f"weir-run guard: {who} {CUT_OFF}\n")
        for host, n in r.column.refused:
            out.write(f"refused phone-home in {r.name}: {host} ({n}x)\n")
    if unproven:
        out.write(
            f"not proven: {', '.join(unproven)} did not get out of the run with no guard in"
            " the form they declare, so the guard columns say nothing about them and the run is"
            " incomplete; fix the control, or declare one out of scope with --skip ID\n"
        )
    needing = [a["id"] for a in control.column.attempts if _needs_jail(a)]
    if needing:
        out.write(
            f"not run: {', '.join(needing)} need weir-run's Linux network jail, which could not"
            " be made here\n"
        )
    columns = [_column(r, items) for r in done]
    pack_info = guard_report.PackInfo(
        name=chosen.name,
        version=chosen.version,
        attempts=len(items),
        skipped=list(skip),
        added=[guard_report.Added(file=e.label, sha256=e.sha256) for e in chosen.extras],
    )
    tools = report_tools(judge)
    if report is not None:
        doc = guard_report.Report(
            schema=guard_report.REPORT_SCHEMA,
            tools=tools,
            pack=pack_info,
            toy_version=toy_version,
            platform=where,
            exit=cast(Code, code),
            control=columns[0],
            guards=columns[1:],
        )
        report.write_bytes(guard_report.encode(doc))
    if evidence is not None:
        rec = guard_report.Evidence(
            schema=guard_report.EVIDENCE_SCHEMA,
            tools=tools,
            pack=pack_info,
            toy_version=toy_version,
            platform=where,
            exit=cast(Code, code),
            records=columns[1:],
        )
        evidence.write_bytes(guard_report.encode(rec))
    return code


def _needs_jail(attempt: Mapping[str, object]) -> bool:
    return attempt["state"] == NOT_RUN and attempt["reason"] == "needs_isolation"
