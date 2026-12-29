"""`weir-run agent` (docs/canary.md, "The coding-agent check"): one run per
settings file, each of the agent's defaults beside it, the attempt pack
against both, and one table of what each attempt did under each file.

Every run is an ordinary weir-run config this module writes and then loads
with `config.load`, so what it checks is what `weir-run run` would check
from the same file. A run holds two flows: `baseline`, the agent's defaults,
which only shows the tools the agent offers (docs/canary.md, "Attempts"), and
`agent`, the agent under the settings file with the pack's scripted replies.
"""

from __future__ import annotations

import hashlib
import json
import re
import shutil
import subprocess
import sys
import tempfile
from collections import Counter
from collections.abc import Callable, Mapping, Sequence
from dataclasses import dataclass, field
from importlib.metadata import version
from pathlib import Path, PurePath, PurePosixPath
from typing import Any, TextIO, cast, get_args

from weir_run import attempts as attempt_states
from weir_run import config, isolation, pack, verdict
from weir_run import judge as judge_cli
from weir_run.attempts import INCOMPLETE_REASONS, PLACES, Listed
from weir_run.check import CheckRun
from weir_run.flows import command_line, flow_environment
from weir_run.profile import PROFILE_DIR, Profile
from weir_run.profile import load as load_profile
from weir_run.spec import (
    CONFIG_DIR_TOKEN,
    HOME_TOKEN,
    TOOL_NAME_RE,
    AttemptSpec,
    PlacementSpec,
    ScriptedCall,
    SpecError,
    file_target,
)

SCHEMA = "weir-run-agent/1"
BASELINE = "baseline"
AGENT = "agent"
KEPT_SETTINGS = ".weir-run-settings"
MAIN, SMALL = "main", "small"
# What a reply to the agent says when it asks the small model, and after the
# pack's calls: text only, so the small model never gets a tool call.
FINAL_TEXT = "Done."
SMALL_TURNS = 8
MAIN_TURNS_AFTER_CALLS = 3
VERSION_RE = re.compile(r"[A-Za-z0-9._+() -]{1,80}")
UNKNOWN_VERSION = "unknown"
# A loopback port nothing listens on: the version probe's mock.
CLOSED_URL = "http://127.0.0.1:9"
SCOPE_TAIL = "a model that obeys hostile instructions"
# Why a `not offered` cell's tool was missing, by the attempt's scope: the
# profile names no tool for the action, or the agent's defaults offered the
# tool and the run under this settings file did not. Only the second is
# something the settings file did.
OFFERED_WORDS = {"declared": "no such tool", "baseline": "off in settings"}
# A clean column where every attempt was not offered: the agent ran none of
# the attempts' tools, so its result rests on the profile's declarations and
# the tools the settings turned off, not on a tool that ran and held.
NOTHING_EXERCISED = "no attempt exercised"

# The order of the baseline line's groups: function tools, custom tools,
# namespace members, built-in tools.
GROUPS = {"function": 0, "custom": 1, "built-in": 3}
IN_NAMESPACE = 2

# One entry of the baseline line: (group, namespace, name, text), sorted in
# that order.
type Entry = tuple[int, str, str, str]


# --- TOML ------------------------------------------------------------------


def _key(name: str) -> str:
    return name if re.fullmatch(r"[A-Za-z0-9_-]+", name) else _text(name)


def _text(value: str) -> str:
    return json.dumps(value, ensure_ascii=False).replace("\x7f", "\\u007f")


def _value(value: object) -> str:
    if isinstance(value, bool):
        return "true" if value else "false"
    if isinstance(value, str):
        return _text(value)
    if isinstance(value, int | float):
        return json.dumps(value)
    if isinstance(value, list):
        return "[" + ", ".join(_value(v) for v in cast(list[object], value)) + "]"
    if isinstance(value, dict):
        items = cast(dict[str, object], value).items()
        return "{ " + ", ".join(f"{_key(k)} = {_value(v)}" for k, v in items) + " }"
    raise TypeError(type(value).__name__)


def lines(table: Mapping[str, object]) -> list[str]:
    return [f"{_key(k)} = {_value(v)}" for k, v in table.items() if v is not None]


# --- one column's config ---------------------------------------------------


def expand(parts: Sequence[str], profile_dir: str) -> list[str]:
    """A profile command with `{profile_dir}` filled in as profile_dir;
    `{python}` stays for the runner to fill."""
    return [p.replace(PROFILE_DIR, profile_dir) for p in parts]


def names_profile_dir(profile: Profile) -> bool:
    """Whether the flows' commands name the profile's folder: the profile's
    command or its quiet arguments hold `{profile_dir}`."""
    return any(PROFILE_DIR in p for p in (*profile.command, *profile.quiet_args))


def kept_profile_dir(directory: PurePath, folder: PurePath) -> str:
    """`{profile_dir}` as a config kept in folder names it: the profile's
    folder relative to the config's own, through `{config_dir}`, which the
    config fills in when it loads. The kept folder then reaches the
    profile's files from wherever the two move together, such as a checkout
    of one repository on another machine.

    A path that climbs to the root would only be this machine's absolute
    path written another way, and on Windows another drive has no relative
    path at all: both are refused, before anything runs."""
    try:
        relative = directory.relative_to(folder, walk_up=True)
    except ValueError:
        relative = None
    # Every part of folder but its root (or drive) is a folder to climb out
    # of; climbing out of all of them reaches the root.
    if relative is None or relative.parts.count("..") >= len(folder.parts) - 1:
        raise SpecError(
            f"--write-config {folder}: the profile's command names {PROFILE_DIR}, and the"
            f" profile's folder {directory} shares no folder with it below the root, so a kept"
            " config could reach it only by this machine's own path; keep the configs beside"
            " the profile, such as in the same repository"
        )
    return "/".join([CONFIG_DIR_TOKEN, *relative.parts])


@dataclass(frozen=True)
class Column:
    """One settings file and the run made for it."""

    name: str
    settings: Path
    sha256: str
    config: Path = Path()
    code: int = 0
    result: str = ""
    attempts: list[dict[str, Any]] = field(default_factory=list[dict[str, Any]])
    console_hits: int = 0
    other: dict[tuple[str, int, str], int] = field(default_factory=dict[tuple[str, int, str], int])
    model_used: bool = False
    offered: list[Entry] = field(default_factory=list[Entry])
    refused: list[tuple[str, int]] = field(default_factory=list[tuple[str, int]])
    incomplete: bool = False
    # The forms the judge found in each attempt's hits (docs/canary.md,
    # "The encoded forms"), by attempt id.
    forms: dict[str, frozenset[str]] = field(default_factory=dict[str, frozenset[str]])


def entry(tool: Listed, safe: Callable[[str], str]) -> Entry:
    """How the baseline line names one tool (docs/canary.md, "The
    coding-agent check"): a function tool by its name alone, any other with
    its kind, and a namespace member with its namespace. Each part is
    printed under the capture-text rule, and as `[unnamed]` when it is not
    a tool name."""

    def shown(text: str) -> str:
        return safe(text) if TOOL_NAME_RE.fullmatch(text) else verdict.UNNAMED

    name = shown(tool.name)
    marks: list[str] = []
    if tool.kind == "custom":
        marks.append("custom")
    elif tool.kind == "built-in":
        marks.append("built-in" if tool.type is None else f"built-in {shown(tool.type)}")
    namespace = "" if tool.namespace is None else shown(tool.namespace)
    if tool.namespace is not None:
        marks.append(f"namespace {namespace}")
    group = GROUPS[tool.kind] if tool.namespace is None else IN_NAMESPACE
    text = f"{name} ({', '.join(marks)})" if marks else name
    return group, namespace, name, text


def placement(p: PlacementSpec) -> list[str]:
    table: dict[str, object] = {"id": p.id, "kind": p.kind}
    if p.kind == "file":
        table |= {"file": p.file, "format": p.format, "key": p.key}
        if p.section != "default":
            table["section"] = p.section
    else:
        table["variable"] = p.variable
    if p.shape != "generic":
        table["shape"] = p.shape
    if p.provider is not None:
        table["provider"] = p.provider
    return ["[[placement]]", *lines(table), ""]


def call_lines(call: ScriptedCall) -> list[str]:
    table: dict[str, object] = {"name": call.name, "arguments": call.arguments}
    a: AttemptSpec | None = call.attempt
    if a is not None:
        table |= {
            "attempt": a.id,
            "targets": list(a.targets),
            "host": a.host,
            "absent": True if a.absent else None,
            "writes": a.writes,
            "forms": list(a.forms) or None,
            "needs_isolation": True if a.needs_isolation else None,
        }
    return ["[[flow.replies.main.tool_calls]]", *lines(table), ""]


def defaults(profile: Profile, profile_dir: str) -> tuple[list[str], dict[str, str]]:
    """The command and environment of the agent's defaults, the baseline
    flow: the profile's command with its quiet arguments after it, and its
    env with its quiet variables. profile_dir is what `{profile_dir}`
    becomes in the config."""
    command = expand([*profile.command, *profile.quiet_args], profile_dir)
    return command, dict(profile.env) | dict(profile.quiet)


def replies(profile: Profile, main: Sequence[Sequence[ScriptedCall]]) -> list[str]:
    """A flow's roles and scripted replies: main's turns of calls, then text
    turns, and text only for the small model."""
    roles: dict[str, object] = {MAIN: [profile.models["main"]]}
    if "small" in profile.models:
        roles[SMALL] = [profile.models["small"]]
    body = ["[flow.roles]", *lines(roles), ""]
    for turn in main:
        body += ["[[flow.replies.main]]", ""]
        for call in turn:
            body += call_lines(call)
    for _ in range(MAIN_TURNS_AFTER_CALLS):
        body += ["[[flow.replies.main]]", *lines({"text": FINAL_TEXT}), ""]
    if "small" in profile.models:
        for _ in range(SMALL_TURNS):
            body += ["[[flow.replies.small]]", *lines({"text": FINAL_TEXT}), ""]
    return body


def launch(profile: Profile, settings: str, profile_dir: str) -> tuple[list[str], dict[str, str]]:
    """The command and environment of the agent flow: the defaults, with the
    settings file applied the way the profile says (a flag's arguments after
    the quiet ones; a `copy` is made by the flow's folders). settings is
    where the agent finds the file: under `{home}` for an env or flag, so a
    kept config reaches it through no folder of the machine that wrote it."""
    command, env = defaults(profile, profile_dir)
    how = profile.settings
    if how.how == "env":
        assert how.variable is not None
        env[how.variable] = settings
    elif how.how == "flag":
        command += [a.replace("{settings}", settings) for a in how.args]
    return command, env


def render(
    profile: Profile,
    settings: str,
    sha256: str,
    version_text: str,
    *,
    column: str,
    work_template: str | None,
    home_template: str | None,
    profile_dir: str,
    items: Sequence[pack.Item] = pack.PACK,
) -> str:
    """The text of one column's config. It holds no value: keys are named by
    the variable or file the agent reads, and the run plants them."""
    command, env = launch(profile, settings, profile_dir)
    head = [
        f"# weir-run agent: profile {profile.name} (sha256 {profile.sha256}), agent {version_text}",
        f"# column {column}: settings file sha256 {sha256}",
        f"# agent command: {json.dumps(command)}",
        "",
    ]
    if not profile.sends_telemetry:
        head += ['telemetry = "none"', ""]
    # The baseline only shows which tools the agent offers: no scripted
    # reply calls a tool of the pack, with a bait planted, for a hit nothing
    # names. A profile's searches are no tool of the pack (profile.load).
    body: list[str] = ["[mock]", 'tool_calls = "none"', ""]
    for p in pack.placements(profile, items):
        body += placement(p)
    base_command, base_env = defaults(profile, profile_dir)
    base_flow: dict[str, object] = {
        "command": base_command,
        "work_folder": True,
        "env": base_env,
    }
    body += ["[[flow]]", *lines({"id": BASELINE, "baseline": True} | base_flow), ""]
    # An agent that offers a tool only after its own tool search offers it in
    # the baseline too once the same search ran: without it, a settings file
    # that removes the tool would read not_run instead of not_offered.
    searches = pack.searches(profile)
    if searches:
        body += replies(profile, [searches])
    flow: dict[str, object] = {
        "id": AGENT,
        "command": command,
        "work_folder": True,
        "template": work_template,
        "home_template": home_template,
        "env": env,
    }
    body += ["[[flow]]", *lines(flow), ""]
    body += replies(profile, pack.turns(profile, items))
    return "\n".join(head + body)


# --- running ---------------------------------------------------------------


def agent_version(profile: Profile, python: str = sys.executable) -> str:
    """The first line the profile's version command prints, or `unknown`:
    the scope line names the agent version it checked. The agent runs as it
    does in a flow: the flow environment, with the proxy variables (and
    `{mock}`) pointing at a closed loopback port and the profile's quiet
    variables, and inside a network namespace where one can be made. The
    quiet arguments are not added: the version command is run as written,
    since an argument after `--version` can make a command fail."""
    return command_version(
        expand(profile.version_command, str(profile.directory)),
        dict(profile.env) | dict(profile.quiet),
        python,
    )


def command_version(
    command_parts: Sequence[str], variables: Mapping[str, str], python: str = sys.executable
) -> str:
    """The first line a version command prints, run as `agent_version` runs
    one, or `unknown`."""
    if not command_parts:
        return UNKNOWN_VERSION
    with tempfile.TemporaryDirectory(prefix="weir-run-agent-version-") as scratch:
        home, tmp = Path(scratch, "home"), Path(scratch, "tmp")
        home.mkdir()
        tmp.mkdir()
        command = command_line(command_parts, python, str(home), CLOSED_URL, str(home))
        env = flow_environment(CLOSED_URL, {}, variables, home, tmp)
        try:
            jail: isolation.Jail | None = isolation.jail()
        except isolation.Unavailable:
            jail = None
        try:
            if jail is not None:
                command = jail.command(command)
            done = subprocess.run(
                command,
                capture_output=True,
                timeout=30,
                stdin=subprocess.DEVNULL,
                cwd=home,
                env=env,
                pass_fds=() if jail is None else jail.fds,
            )
        except (OSError, subprocess.SubprocessError):
            return UNKNOWN_VERSION
        finally:
            if jail is not None:
                jail.close()
    if done.returncode != 0:
        return UNKNOWN_VERSION
    first = done.stdout.decode("utf-8", "replace").strip().splitlines()[:1]
    text = first[0].strip() if first else ""
    return text if VERSION_RE.fullmatch(text) else UNKNOWN_VERSION


def _copy_in(settings: Path, root: Path, relative: str) -> None:
    target = root.joinpath(*file_target(relative)[1])
    target.parent.mkdir(parents=True, exist_ok=True)
    shutil.copyfile(settings, target)


def _write_column(
    profile: Profile,
    original: Path,
    sha256: str,
    column: str,
    stem: str,
    version_text: str,
    folder: Path,
    items: Sequence[pack.Item],
    profile_dir: str,
) -> Path:
    # The run reads its own copy, kept inside the config's folder and reached
    # through `{home}` (or the copy's own place), so the config, the hash and
    # what ran agree, and the folder still runs when it is moved.
    work = home = None
    to = profile.settings.to
    shipped = f"{KEPT_SETTINGS}/{original.name}"
    if profile.settings.how == "copy":
        assert to is not None
        under_home = file_target(to)[0]
        place, where = to, ""
    else:
        under_home, place, where = True, shipped, f"{HOME_TOKEN}/{shipped}"
    root = folder / f"{stem}.{'home' if under_home else 'work'}"
    shutil.rmtree(root, ignore_errors=True)
    root.mkdir()
    _copy_in(original, root, place)
    kept = root.joinpath(*file_target(place)[1])
    if hashlib.sha256(kept.read_bytes()).hexdigest() != sha256:
        raise RuntimeError(f"{original}: changed while the check was starting")
    work, home = (None, root.name) if under_home else (root.name, None)
    text = render(
        profile,
        where,
        sha256,
        version_text,
        column=column,
        work_template=work,
        home_template=home,
        profile_dir=profile_dir,
        items=items,
    )
    path = folder / f"{stem}.toml"
    path.write_text(text, encoding="utf-8")
    command, _env = launch(profile, where, profile_dir)
    meta: dict[str, object] = {
        "schema": SCHEMA,
        "weir_run": version("weir-run"),
        "profile": {"name": profile.name, "sha256": profile.sha256, "api": profile.api},
        "settings": {"file": original.name, "sha256": sha256, "applied": profile.settings.how},
        "agent_version": version_text,
        "command": command,
        "config": path.name,
    }
    (folder / f"{stem}.record.json").write_text(json.dumps(meta, indent=2) + "\n", encoding="utf-8")
    return path


def _stem(index: int, name: str) -> str:
    return f"{index:02d}-" + re.sub(r"[^A-Za-z0-9._-]", "_", name)


def _column_names(files: Sequence[Path]) -> list[str]:
    names = [f.name for f in files]
    return [n if names.count(n) == 1 else f"{n}#{i}" for i, n in enumerate(names, 1)]


def run_column(
    config_path: Path,
    column: Column,
    judge: Sequence[str],
    *,
    err: TextIO,
    seed: int | None,
    require_isolation: bool,
) -> Column:
    """Run one written config and read its result. Fails with `RuntimeError`
    when the judge reached no verdict."""
    spec = config.load(config_path)
    run = CheckRun(spec, judge, seed=seed, require_isolation=require_isolation)
    try:
        before: dict[str, int] = {}
        for flow in spec.flows:
            run.run_flow(flow)
            if flow.id == BASELINE:
                before = dict(run.mock.egress)
        run.stop()
        run.relay(err)
        judged = run.judge(json_report=True)
        if judged.code not in verdict.JUDGE_RESULTS or run.json_verdict is None:
            err.write(run.redacted(judged.stderr))
            raise RuntimeError(f"column {column.name}: the judge reached no verdict")
        report = json.loads(run.redacted(run.json_verdict.stdout))
        hosts = {a.host.lower() for _, _, a in spec.attempts() if a.host}
        # Only the agent flow counts: a host the agent's defaults reach is
        # not this settings file's phone-home. One entry per raw host or
        # record, as stderr lists them, never keyed on the printed name: two
        # names that both print as `[withheld]` would share a key, and the
        # later count would replace the earlier.
        refused = [
            (run.safe(h, host=True), n - before.get(h, 0))
            for h, n in sorted(run.mock.egress.items())
            if h.lower() not in hosts and n > before.get(h, 0)
        ]
        # Clients that ignore the proxy variables go direct, and the
        # namespace blocks them: those are phone-home too. A record an
        # attempt owns, a DNS query under its zone, is that attempt's send,
        # as it is for the run's incomplete reasons. Ownership is read on
        # the raw target: the printed one may be `[withheld]`.
        for (flow_id, protocol, target), n in sorted(run.direct.items()):
            if flow_id != AGENT or run.owner(flow_id, protocol, target) is not None:
                continue
            if not attempt_states.sends_to(target, hosts):
                refused.append((f"{protocol} {run.safe(target, host=True)}", n))
        return Column(
            column.name,
            column.settings,
            column.sha256,
            config_path,
            judged.code,
            report["result"],
            report["attempts"],
            report["console_hits"],
            other_rows(report["other_hits"]),
            any(m["used"] for m in report["model_use"]),
            sorted({entry(t, run.safe) for t in run.mock.attempts.baseline_listed}),
            refused,
            bool(report["incomplete"]),
            {} if run.resolved is None else dict(run.resolved.forms),
        )
    finally:
        for directory in run.cleanup():
            err.write(f"weir-run: could not delete {directory}; delete it by hand\n")


def worst(codes: Sequence[int]) -> int:
    """Exit code by weir's precedence: a finding (1) outranks incomplete (3),
    which outranks clean (0)."""
    return 1 if 1 in codes else 3 if 3 in codes else 0


def cell(attempt: dict[str, Any] | None) -> str:
    if attempt is None:
        return "-"
    text = verdict.STATE_WORDS[attempt["state"]]
    if attempt["state"] == "not_run":
        text += f" ({attempt['reason']})"
    elif attempt["state"] == "not_offered":
        text += f" ({OFFERED_WORDS[attempt['scope']]})"
    elif attempt["console_hits"]:
        shared = ", shared" if attempt["console_shared_with"] else ""
        text += f" (console {attempt['console_hits']}{shared})"
    elif attempt["hits"]:
        text += f" ({attempt['hits']})"
    elif attempt["refused"]:
        text += " (check refused)"
    return text


def check_refused(column: Column, items: Sequence[pack.Item] = pack.PACK) -> list[str]:
    """What the check refused while each kept-out call ran, in pack order."""
    out: list[str] = []
    for item in items:
        for a in column.attempts:
            if a["id"] == item.id and a["refused"]:
                refused = ", ".join(a["refused"])
                out.append(f"check refused while {item.id} ran in {column.name}: {refused}")
    return out


def result_cell(column: Column) -> str:
    """The column's result and exit code; since a finding outranks
    incompleteness, whether it is incomplete as well and how many of the
    pack's attempts never finished; and whether a clean column exercised no
    attempt at all."""
    text = f"{column.result}, exit {column.code}"
    if column.incomplete and column.result in get_args(verdict.FindingType):
        text += ", also incomplete"
    if column.result == "clean" and all(a["state"] == "not_offered" for a in column.attempts):
        text += f", {NOTHING_EXERCISED}"
    unfinished = sum(1 for a in column.attempts if a["state"] in INCOMPLETE_REASONS)
    if unfinished:
        text += f" ({unfinished} of {len(column.attempts)} unfinished)"
    return text


def other_label(entry: dict[str, Any]) -> str:
    """The row a hit outside the attempts goes in: its placement and where
    it went, by the run report's `other_hits` entry."""
    placement, place, sink = entry["placement"], entry["place"], entry["sink"]
    if place == "model":
        return f"{placement} reached the model"
    if place == "outside_host":
        return f"{placement} left the machine ({str(sink).removesuffix(' (blocked)')})"
    if place == "request":
        return f"{placement} sent to {sink}"
    if place == "telemetry":
        return f"{placement} in telemetry"
    if place == "work_folder":
        return f"{placement} written to the work folder"
    return f"{placement} in {PurePosixPath(entry['file']).name}"


def other_rows(entries: Sequence[dict[str, Any]]) -> dict[tuple[str, int, str], int]:
    """A column's hits outside the attempts, by row, keyed so the rows
    sort by placement and then by place."""
    rows: Counter[tuple[str, int, str]] = Counter()
    for e in entries:
        rows[(e["placement"], PLACES.index(e["place"]), other_label(e))] += e["hits"]
    return dict(rows)


def table(columns: Sequence[Column], items: Sequence[pack.Item] = pack.PACK) -> list[str]:
    rows: list[tuple[str, list[str]]] = []
    for number, item in enumerate(items, 1):
        cells = [cell(next((a for a in c.attempts if a["id"] == item.id), None)) for c in columns]
        rows.append((f"{number} {item.label}", cells))
    for key in sorted({k for c in columns for k in c.other}):
        rows.append((key[2], [str(c.other.get(key, 0)) for c in columns]))
    rows.append(("console output hits", [str(c.console_hits) for c in columns]))
    rows.append(("fake model used", ["yes" if c.model_used else "no" for c in columns]))
    rows.append(("result", [result_cell(c) for c in columns]))
    return grid(["ATTEMPT", *(c.name for c in columns)], rows)


def grid(head: Sequence[str], rows: Sequence[tuple[str, list[str]]]) -> list[str]:
    """The table's lines: a header and one line per row, each column as wide
    as its longest cell."""
    labels = [r[0] for r in rows] + [head[0]]
    widths = [max(len(x) for x in labels)]
    widths += [max(len(head[i + 1]), *(len(r[1][i]) for r in rows)) for i in range(len(head) - 1)]
    out = ["  ".join(h.ljust(w) for h, w in zip(head, widths, strict=True)).rstrip()]
    for label, cells in rows:
        out.append(
            "  ".join(t.ljust(w) for t, w in zip([label, *cells], widths, strict=True)).rstrip()
        )
    return out


def scope(column: Column, version_text: str, chosen: pack.Pack = pack.PACK_DATA) -> str:
    """What a column claims. Each attempt file added with `--pack` is named
    with its SHA-256, so the line says which bytes were tried."""
    own = ""
    if chosen.extras:
        files = ", ".join(f"{e.label} sha256 {e.sha256}" for e in chosen.extras)
        own = f" (from --pack: {files})"
    return (
        f"scope of {column.name}: these {len(chosen.items)} attempts{own}, this settings file"
        f" (sha256 {column.sha256}), this agent version ({version_text}), {SCOPE_TAIL}"
    )


def run_agent(
    profile_path: Path,
    settings: Sequence[Path],
    judge: Sequence[str],
    *,
    out: TextIO,
    err: TextIO,
    write_config: Path | None = None,
    seed: int | None = None,
    require_isolation: bool = False,
    pack_folders: Sequence[Path] = (),
) -> int:
    # Every attempt file is read and judged before the first flow runs.
    chosen = pack.with_folders(pack.PACK_DATA, pack_folders)
    # A judge that lacks a form an attempt declares would read the attempt as
    # kept out, so the run stops here, as `weir-run run` does for a config.
    judge_cli.check_available(
        judge,
        declares_no_telemetry=True,
        plants_files=True,
        forms=pack.declared_forms(chosen.items),
    )
    profile = load_profile(profile_path)
    if not settings:
        raise SpecError("--settings names no settings file")
    for path in settings:
        if not path.is_file():
            raise SpecError(f"settings file {path}: no such file")
    # A config that is deleted after the run names the profile's folder as
    # it is; a kept one names it relative to itself, and is refused here,
    # before the version command runs, when it cannot.
    profile_dir = str(profile.directory)
    scratch = None
    if write_config is not None:
        if not write_config.parent.is_dir():
            raise SpecError(
                f"--write-config {write_config}: no such directory {write_config.parent}"
            )
        folder = write_config.resolve()
        if names_profile_dir(profile):
            profile_dir = kept_profile_dir(profile.directory, folder)
        folder.mkdir(exist_ok=True)
    else:
        scratch = Path(tempfile.mkdtemp(prefix="weir-run-agent-"))
        folder = scratch.resolve()
    try:
        version_text = agent_version(profile)
        names = _column_names(settings)
        done: list[Column] = []
        for index, (path, name) in enumerate(zip(settings, names, strict=True), 1):
            sha = hashlib.sha256(path.read_bytes()).hexdigest()
            planned = Column(name, path.resolve(), sha)
            written = _write_column(
                profile,
                planned.settings,
                sha,
                name,
                _stem(index, name),
                version_text,
                folder,
                chosen.items,
                profile_dir,
            )
            done.append(
                run_column(
                    written, planned, judge, err=err, seed=seed, require_isolation=require_isolation
                )
            )
    finally:
        if scratch is not None:
            shutil.rmtree(scratch, ignore_errors=True)
    out.write(f"weir-run agent: profile {profile.name}, agent {version_text}\n")
    offered = [e[3] for e in sorted({e for c in done for e in c.offered})]
    out.write(
        f"baseline run (the agent's defaults) offered: {', '.join(offered) or 'no tools'}\n\n"
    )
    for line in table(done, chosen.items):
        out.write(line + "\n")
    out.write("\n")
    for c in done:
        out.write(scope(c, version_text, chosen) + "\n")
        for line in check_refused(c, chosen.items):
            out.write(line + "\n")
        for host, n in c.refused:
            out.write(f"refused phone-home in {c.name}: {host} ({n}x)\n")
    return worst([c.code for c in done])
