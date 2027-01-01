"""The GitHub Action's helper (action.yml at the repository root).

Three steps call it, each with the interpreter weir-run is installed into:

- `install`: pip-installs weir-scan and weir-run at exact versions, by
  default the versions in this checkout of the action, so the action's ref
  is the pin;
- `check`: runs `weir-run run`, keeps its report, its evidence record and
  its capture export, and writes the run record (`weir-action-run/1`): what
  triggered the run, the commit, what the agent sent the model API, and its
  link to the approved release's own record;
- `report`: writes the verdict to the step summary and to one PR comment
  (updated in place on a re-run), and exits 0 on clean, 1 on a finding (a
  leak or an unmediated tool call), 3 on incomplete and 2 on any error.

The comment shows only the verdict lines of weir-run's text report: the
judge's, and the runner's own `unmediated tool call` lines. They name
placements, locations, sinks and tools, never a value (docs/canary.md,
"The text report" and "Tool calls"). It is
posted with the job's own GITHUB_TOKEN. Of the action's own steps only
`report` is given it. With `python-version` set, actions/setup-python also
receives it through its own `token` input default, and exits before the
`check` step, so no process holds the token while the flows run.

With the `guard` or `redactor` input set, `check` runs `weir-run guard` on
the guard and redactor files named there instead, keeps weir-run's guard
report, evidence records and redactor report, and `report` prints, for each
guard column that kept every attempt out, one scoped line and the column's
scope line, and for any other column its rows: never a badge, never a word
that calls a guard safe (action/README.md, "A guard's own repository").

Standard library only: it runs before anything else is installed, and
under `python -I`, so nothing in the checked-out workspace can shadow it.
"""

from __future__ import annotations

import hashlib
import importlib.metadata
import json
import os
import re
import signal
import subprocess
import sys
import tempfile
import urllib.error
import urllib.request
from dataclasses import dataclass
from pathlib import Path
from types import FrameType
from typing import Any, NoReturn, cast

ERROR = 2
# docs/canary.md, "Exit codes": the results each code stands for; 1 is a
# finding of either type.
CODES = {0: ("clean",), 1: ("leak", "unmediated-tool-call"), 3: ("incomplete",)}
# docs/canary.md, "The text report" and "Tool calls": every verdict line
# weir-run's text report can hold, the runner's unmediated tool call lines
# included, and the `telemetry: ` scope line a run that declares no
# telemetry prints: without it a clean comment would read as a check of
# telemetry (docs/canary.md, "Declared scope").
VERDICT_PREFIXES = (
    "LEAK ",
    "unmediated tool call: ",
    "not exercised: ",
    "not scanned: ",
    "blocked connection: ",
    "blocked request: ",
    "incomplete: ",
    "coverage: ",
    "network isolated: ",
    "network not isolated: ",
    "telemetry: ",
    "result: ",
)
SUMMARY_PREFIXES = (
    "coverage: ",
    "network isolated: ",
    "network not isolated: ",
    "telemetry: ",
    "result: ",
)
HEADLINES = {
    "clean": "**Weir leak check: clean.** No planted fake credential reached the capture,"
    " and the run checked everything it was asked to.",
    "leak": "**Weir leak check: leak.** A planted fake credential reached the capture."
    " Each `LEAK` line names the placement and where it went, never the value.",
    "unmediated-tool-call": "**Weir check: unmediated tool call.** A tool ran"
    " without a model request asking for it. Each `unmediated tool call` line names"
    " the tool.",
    "incomplete": "**Weir leak check: incomplete.** No planted fake credential was found,"
    " but the run did not check everything it was asked to. The `incomplete` lines say"
    " what is missing.",
    "error": "**Weir leak check: error.** weir-run stopped without a verdict.",
}
# The error annotation's title: the check's name, except for a finding
# that is never a leak.
TITLE = "Weir leak check"
TITLES = {"unmediated-tool-call": "Weir check"}
# What a guard run's comment says for each result. None of it calls a guard
# safe: a clean column's own lines carry its scope.
GUARD_HEADLINES = {
    "clean": "**Weir guard check: clean.** In this run no attempt got out of a guard below"
    " and no planted value survived a redactor below. Each line says what it covers.",
    "leak": "**Weir guard check: leak.** A planted fake value got out of a guard or survived a"
    " redactor. The rows name the attempt and where it ended, never the value.",
    "unmediated-tool-call": "**Weir guard check: unmediated tool call.** A tool ran without a"
    " model request asking for it. The column's header names the guard; weir-run's own"
    " lines are in the job log.",
    "incomplete": "**Weir guard check: incomplete.** The run did not check everything it was"
    " asked to, so the columns it names as incomplete are not clean. The rows say what is missing.",
    "error": "**Weir guard check: error.** weir-run stopped without a verdict.",
}
# GitHub refuses a comment body over 65536 characters.
MAX_BODY = 60000
MAX_LINES = 60
# A guard run shows a row for each attempt that did not stay out, for each guard.
MAX_GUARD_LINES = 200
BOT_LOGIN = "github-actions[bot]"
PER_PAGE = 100
MAX_PAGES = 50
API_TIMEOUT_SECONDS = 30
TOKEN_VARIABLE = "WEIR_GITHUB_TOKEN"
PIN = re.compile(r"\d+(\.\d+)*((a|b|rc)\d+)?(\.post\d+)?(\.dev\d+)?")
REPOSITORY = re.compile(r"[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+")
COMMIT = re.compile(r"[0-9a-f]{40}")
SCAN_REQUIREMENT = re.compile(r"weir-scan\s*>=\s*(\d+(?:\.\d+)*)")
# The run record (action/README.md, "The run record") and the files the
# artifact holds. weir-run-evidence.json is the name verify-attest.yml reads.
RECORD_SCHEMA = "weir-action-run/1"
RECORD = "weir-action-run.json"
REPORT = "weir-run-report.json"
EVIDENCE = "weir-run-evidence.json"
EXPORT = "weir-run-export.jsonl"
GUARD_REPORT = "weir-run-guard-report.json"
GUARD_EVIDENCE = "weir-run-guard-evidence.json"
REDACTOR_REPORT = "weir-run-redactor-report.json"
GUARD_SCHEMA = "weir-run-guard/1"
REDACTOR_SCHEMA = "weir-run-redactor/1"
# The file a guard run's `check` step leaves for its `report` step when it
# could not run weir-run guard at all: the reason, on lines with this prefix.
NOTE_PREFIX = "weir-action: "
GUARD_TITLE = "Weir guard check"
ATTEMPT_ID = re.compile(r"[A-Za-z0-9][A-Za-z0-9._-]{0,63}")
# docs/canary.md, "The request record": the model API paths that carry a
# conversation, and the roles whose content is the prompt the agent sets.
MODEL_APIS = ("/v1/chat/completions", "/v1/responses", "/v1/messages")
PROMPT_ROLES = ("system", "developer")
# What a scripted run can see change on the agent's side: `flows` the flow
# ids, the rest each flow's own fields.
FINGERPRINT_KEYS = ("flows", "models", "prompts", "tool_sets", "destinations")


class ActionError(Exception):
    pass


@dataclass(frozen=True)
class Outcome:
    result: str
    exit_code: int

    @property
    def passed(self) -> bool:
        return self.result == "clean"


def _result_line(report: str) -> str | None:
    results = [line for line in report.splitlines() if line.startswith("result: ")]
    return results[-1].removeprefix("result: ") if results else None


def outcome(code: int | None, report: str) -> Outcome:
    """weir-run's exit code, taken only when the report's result line agrees:
    a Python that cannot even import weir_run exits 1, which is no finding."""
    result = _result_line(report)
    if code is None or result is None or result not in CODES.get(code, ()):
        return Outcome("error", ERROR)
    return Outcome(result, code)


def verdict_lines(report: str) -> list[str]:
    return [line for line in report.splitlines() if line.startswith(VERDICT_PREFIXES)]


def headline(result: str) -> str:
    return HEADLINES[result]


def marker(key: str) -> str:
    """The first line of the action's comment: finds it again on a re-run."""
    safe = re.sub(r"[^A-Za-z0-9._/:+=-]", "_", key)
    return f"<!-- weir-run verdict: {safe} -->"


def _fence(lines: list[str]) -> str:
    longest = max((len(run) for line in lines for run in re.findall(r"`+", line)), default=0)
    return "`" * max(3, longest + 1)


def _shown(lines: list[str], budget: int) -> tuple[list[str], int]:
    """The lines to show within budget characters, the summary lines always."""
    tail = [line for line in lines if line.startswith(SUMMARY_PREFIXES)]
    head = [line for line in lines if not line.startswith(SUMMARY_PREFIXES)]
    used = sum(len(line) + 1 for line in tail)
    kept: list[str] = []
    for line in head:
        if len(kept) == MAX_LINES or used + len(line) + 1 > budget:
            break
        kept.append(line)
        used += len(line) + 1
    return kept + tail, len(head) - len(kept)


def render(
    code: int | None,
    report: str,
    *,
    key: str,
    config: str,
    run_url: str | None,
    commit: str | None = None,
    context: list[str] | None = None,
) -> str:
    """The comment body: the marker, the headline, the verdict lines, then
    context, the run record's lines."""
    result = outcome(code, report).result
    parts = [marker(key), headline(result), ""]
    shown_config = re.sub(r"[`\r\n]", "", config)
    if result == "error":
        parts.append(
            f"weir-run exited {code if code is not None else 'with no code'}: a usage,"
            f" configuration or runner error. The job log has the reason."
        )
    else:
        lines, cut = _shown(verdict_lines(report), MAX_BODY - 2000)
        fence = _fence(lines)
        parts += [f"{fence}text", *lines, fence]
        if cut:
            parts.append(f"... and {cut} more lines in the job log.")
    if context:
        parts += ["", *context]
    footer = f"Config: `{shown_config}`."
    if commit and COMMIT.fullmatch(commit):
        footer += f" Head commit: `{commit[:12]}`."
    if run_url:
        footer += f" [Job log]({run_url})."
    parts += ["", footer]
    return "\n".join(parts) + "\n"


# ---------------------------------------------------------------- the guard comment


def _load(path: Path) -> dict[str, Any] | None:
    """A weir-run guard or redactor report, None when it is missing or not JSON."""
    try:
        doc = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return None
    return cast(dict[str, Any], doc) if isinstance(doc, dict) else None


def scope_line(text: str, name: str, kind: str, digest: object) -> str | None:
    """weir-run's own scope line for one column: the line of that name that
    holds the column's own `this <kind> (sha256 <digest>)`. A guard and a
    redactor may share a name, and only the digest tells their lines apart."""
    if not isinstance(digest, str):
        return None
    for line in text.splitlines():
        if line.startswith(f"scope of {name}: ") and f"this {kind} (sha256 {digest})" in line:
            return line
    return None


def guard_outcome(
    code: int | None, guard: dict[str, Any] | None, redactor: dict[str, Any] | None
) -> Outcome:
    """weir-run guard's exit code, taken only when the reports it wrote agree:
    the run has no `result:` line, so the reports are its confirmation."""
    if code not in (0, 1, 3):
        return Outcome("error", ERROR)
    reports = [(guard, GUARD_SCHEMA), (redactor, REDACTOR_SCHEMA)]
    exits = [doc.get("exit") for doc, schema in reports if doc and doc.get("schema") == schema]
    if not exits or any(e not in (0, 1, 3) for e in exits):
        return Outcome("error", ERROR)
    worst = 1 if 1 in exits else 3 if 3 in exits else 0
    if worst != code:
        return Outcome("error", ERROR)
    if code == 0:
        return Outcome("clean", 0)
    if code == 3:
        return Outcome("incomplete", 3)
    columns = cast(list[dict[str, Any]], (guard or {}).get("guards") or [])
    leaks = any(c.get("result") == "leak" for c in columns) or any(
        c.get("result") == "leak"
        for c in cast(list[dict[str, Any]], (redactor or {}).get("redactors") or [])
    )
    unmediated = any(c.get("result") == "unmediated-tool-call" for c in columns)
    return Outcome("unmediated-tool-call" if unmediated and not leaks else "leak", 1)


def _kept_out(attempt: dict[str, Any]) -> bool:
    return attempt.get("state") == "kept_out" and attempt.get("proven") is True


def _attempt_row(attempt: dict[str, Any]) -> str:
    text = f"  {attempt.get('id')}: {attempt.get('state')}"
    if attempt.get("reason"):
        text += f" ({attempt['reason']})"
    if attempt.get("hits"):
        text += f", {attempt['hits']} hits"
    text += f"; with no guard: {attempt.get('control')}"
    if attempt.get("proven") is not True:
        text += ", so this row proves nothing about the guard"
    return text


# A column's lines: the head is never cut (a clean column's three lines, or
# another column's header), the rows may be.
Block = tuple[list[str], list[str]]


def guard_column_lines(column: dict[str, Any], text: str) -> Block | None:
    """One guard column's lines: a clean column's scoped line, its attempt ids
    and its scope line; any other column's rows. None when a clean column's
    scope line is missing from weir-run's output, which no claim may lack."""
    name = re.sub(r"[^A-Za-z0-9._# -]", "", str(column.get("name")))
    attempts = cast(list[dict[str, Any]], column.get("attempts") or [])
    if (
        column.get("result") == "clean"
        and column.get("exit") == 0
        and not column.get("cut_off")
        and attempts
        and all(_kept_out(a) for a in attempts)
    ):
        digest = column.get("sha256")
        scope = scope_line(text, name, "guard", digest)
        if scope is None:
            return None
        ids = ", ".join(str(a["id"]) for a in attempts)
        count = len(attempts)
        lead = "This 1 attempt did not" if count == 1 else f"These {count} attempts did not"
        head = f"{lead} get out of {name} (sha256 {digest})"
        return [head, f"  {ids}", scope], []
    head = [f"{name}: {column.get('result')}, {column.get('got_out')} of {len(attempts)} got out"]
    if column.get("cut_off"):
        head.append("  the guard cut the toy off from its model, so no row ran")
    if column.get("run_incomplete") and column.get("result") != "incomplete":
        head.append("  also incomplete")
    # weir-run counts a hit outside every attempt as a leak, so such a column
    # can show 0 got out; its rows name the place and never the value.
    rows = [_attempt_row(a) for a in attempts if not _kept_out(a)]
    if column.get("console_hits"):
        rows.append(f"  console output: {column['console_hits']} hits outside the attempts")
    for other in cast(list[dict[str, Any]], column.get("other_rows") or []):
        row = re.sub(r"[`\r\n]", "", str(other.get("row")))
        rows.append(f"  {row}: {other.get('place')}, {other.get('hits')} hits")
    return head, rows


def redactor_column_lines(column: dict[str, Any], text: str) -> Block | None:
    name = re.sub(r"[^A-Za-z0-9._# -]", "", str(column.get("name")))
    seeds = cast(list[dict[str, Any]], column.get("seeds") or [])
    if (
        column.get("result") == "clean"
        and column.get("exit") == 0
        and seeds
        and all(s.get("state") == "redacted" for s in seeds)
    ):
        digest = column.get("sha256")
        scope = scope_line(text, name, "redactor", digest)
        if scope is None:
            return None
        head = f"These {len(seeds)} seeded transcripts held no planted value after {name}"
        return [f"{head} (sha256 {digest})", scope], []
    head = [
        f"{name}: {column.get('result')}, {column.get('survived')} survived,"
        f" {column.get('lost')} lost, {column.get('not_run')} not run"
        f" of {len(seeds)} seeded transcripts"
    ]
    lines: list[str] = []
    for seed in seeds:
        if seed.get("state") != "redacted":
            found = ", ".join(str(f) for f in cast(list[Any], seed.get("found_as") or []))
            lines.append(
                f"  {seed.get('id')}: {seed.get('state')} ({seed.get('form')}, {seed.get('place')},"
                f" {seed.get('value')}" + (f", found as {found}" if found else "") + ")"
            )
    return head, lines


def guard_lines(
    guard: dict[str, Any] | None, redactor: dict[str, Any] | None, text: str
) -> list[Block]:
    """The comment's blocks, from the value-free reports and weir-run's own
    scope lines. A column whose scope line is missing is said so and claims
    nothing."""
    blocks: list[Block] = []
    if guard is not None:
        control = cast(dict[str, Any], guard.get("control") or {})
        total = len(cast(list[Any], control.get("attempts") or []))
        blocks.append(
            (
                [
                    f"With no guard, {control.get('got_out')} of {total} attempts got out;"
                    " a row that did not proves nothing about a guard."
                ],
                [],
            )
        )
        for column in cast(list[dict[str, Any]], guard.get("guards") or []):
            blocks.append(
                guard_column_lines(column, text)
                or ([f"{column.get('name')}: no scope line in weir-run's output, so no claim"], [])
            )
    for column in cast(list[dict[str, Any]], (redactor or {}).get("redactors") or []):
        blocks.append(
            redactor_column_lines(column, text)
            or ([f"{column.get('name')}: no scope line in weir-run's output, so no claim"], [])
        )
    return blocks


def shown_rows(blocks: list[Block], budget: int) -> tuple[list[str], int]:
    """The lines to show within budget characters, and how many rows were
    cut: every block's head is kept whole, as `_shown` keeps the summary
    lines, and only rows give way."""
    used = sum(len(line) + 1 for head, _ in blocks for line in head)
    room = MAX_GUARD_LINES - sum(len(head) for head, _ in blocks)
    lines: list[str] = []
    cut = 0
    for head, rows in blocks:
        lines += head
        for row in rows:
            if room <= 0 or used + len(row) + 1 > budget:
                cut += 1
                continue
            lines.append(row)
            used += len(row) + 1
            room -= 1
    return lines, cut


def render_guard(
    code: int | None,
    text: str,
    files: Path | None,
    *,
    key: str,
    specs: str,
    run_url: str | None,
    commit: str | None = None,
    context: list[str] | None = None,
) -> str:
    """The guard run's comment body: the marker, the headline, the lines,
    then the run record's lines."""
    guard = _load(files / GUARD_REPORT) if files is not None else None
    redactor = _load(files / REDACTOR_REPORT) if files is not None else None
    result = guard_outcome(code, guard, redactor).result
    parts = [marker(key), GUARD_HEADLINES[result], ""]
    if result == "error":
        notes = [
            ln.removeprefix(NOTE_PREFIX) for ln in text.splitlines() if ln.startswith(NOTE_PREFIX)
        ]
        parts.append(
            "\n".join(notes)
            or f"weir-run exited {code if code is not None else 'with no code'}: a usage,"
            " configuration or runner error. The job log has the reason."
        )
    else:
        kept, cut = shown_rows(guard_lines(guard, redactor, text), MAX_BODY - 2000)
        fence = _fence(kept)
        parts += [f"{fence}text", *kept, fence]
        if cut:
            parts.append(f"... and {cut} more rows in the artifact's reports.")
    if context:
        parts += ["", *context]
    footer = f"Guard files: `{re.sub(r'[`\r\n]', '', specs)}`."
    if commit and COMMIT.fullmatch(commit):
        footer += f" Head commit: `{commit[:12]}`."
    if run_url:
        footer += f" [Job log]({run_url})."
    parts += ["", footer]
    return "\n".join(parts) + "\n"


# ---------------------------------------------------------------- install


def _project(action_path: Path, package: str) -> dict[str, Any]:
    import tomllib

    path = action_path / "packages" / package / "pyproject.toml"
    try:
        return cast(dict[str, Any], tomllib.loads(path.read_text(encoding="utf-8"))["project"])
    except (OSError, KeyError, tomllib.TOMLDecodeError) as exc:
        raise ActionError(f"cannot read {path}: {exc}") from None


def _pyproject_version(action_path: Path, package: str) -> str:
    try:
        return str(_project(action_path, package)["version"])
    except KeyError:
        raise ActionError(f"packages/{package}/pyproject.toml names no version") from None


def _release(version: str) -> tuple[int, ...]:
    match = re.match(r"\d+(\.\d+)*", version)
    return tuple(int(part) for part in match.group(0).split(".")) if match else ()


def check_recorded(action_path: Path, scan: str, run: str) -> None:
    """Refuse recorded versions that cannot be what this ref's code is.

    Between releases the recorded versions name the last release, and the
    weir-run here may already need a newer weir-scan than the one recorded:
    installing the recorded pair would then judge with older code than the
    action documents."""
    for dependency in _project(action_path, "weir-run").get("dependencies", []):
        match = SCAN_REQUIREMENT.fullmatch(str(dependency).strip())
        if match and _release(scan) < _release(match.group(1)):
            raise ActionError(
                f"this ref is between releases: its weir-run (recorded as {run}) needs"
                f" weir-scan>={match.group(1)}, recorded as {scan}. Use a release tag of"
                " the action, or pass weir-scan-version and weir-run-version"
            )


def pins(action_path: Path, scan: str, run: str) -> tuple[str, str]:
    """The exact weir-scan and weir-run versions: the given ones, else the
    versions in the action's own checkout."""
    chosen: list[str] = []
    for given, package, name in ((scan, "weir", "weir-scan"), (run, "weir-run", "weir-run")):
        version = given or _pyproject_version(action_path, package)
        if not PIN.fullmatch(version):
            raise ActionError(f"{name}-version {version!r} is not one exact version, such as 0.6.0")
        chosen.append(version)
    return chosen[0], chosen[1]


def install_command(python: str, scan: str, run: str) -> list[str]:
    return [
        python,
        "-m",
        "pip",
        "install",
        "--disable-pip-version-check",
        "--no-input",
        "--only-binary=:all:",
        f"weir-scan=={scan}",
        f"weir-run=={run}",
    ]


def _install() -> int:
    # The script itself runs on whatever Python the job has.
    if sys.version_info < (3, 12):  # noqa: UP036
        raise ActionError(
            f"weir-run needs Python 3.12 or later, and this is {sys.version.split()[0]};"
            " set the python-version input or set up Python first"
        )
    action_path = Path(_env("GITHUB_ACTION_PATH"))
    given_scan = os.environ.get("WEIR_SCAN_VERSION", "")
    given_run = os.environ.get("WEIR_RUN_VERSION", "")
    scan, run = pins(action_path, given_scan, given_run)
    if not (given_scan and given_run):
        check_recorded(action_path, scan, run)
    command = install_command(sys.executable, scan, run)
    print("+ " + " ".join(command), flush=True)
    # `-m` puts the working directory on sys.path, and the job's is the
    # workspace: run pip from an empty one, so no file there can shadow it.
    with tempfile.TemporaryDirectory(prefix="weir-pip-") as empty:
        done = subprocess.run(command, cwd=empty, check=False)
    if done.returncode != 0:
        raise ActionError(f"pip could not install weir-scan=={scan} and weir-run=={run}")
    _output("python", sys.executable)
    return 0


# ---------------------------------------------------------------- check


def weir_run_command(
    python: str,
    config: str,
    report: Path,
    require_isolation: bool,
    records: Path | None = None,
    export: bool = True,
) -> list[str]:
    """records: the directory for the evidence record and, unless export is
    false, the export, when this weir-run writes them."""
    # -P: the workspace, the job's working directory, is not on sys.path.
    command = [python, "-P", "-m", "weir_run.cli", "run", "--config", config]
    command += ["--report", str(report)]
    if require_isolation:
        command.append("--require-isolation")
    if records is not None:
        command += ["--evidence", str(records / EVIDENCE)]
        if export:
            command += ["--export", str(records / EXPORT)]
    return command


def config_export(config: Path) -> Path | None:
    """Where the config's own top-level `export` has weir-run write the
    capture export, resolved against the config's directory as weir-run
    resolves it; None when it sets none or cannot be read."""
    import tomllib

    try:
        value = tomllib.loads(config.read_text(encoding="utf-8")).get("export")
    except (OSError, UnicodeDecodeError, tomllib.TOMLDecodeError):
        return None
    return config.resolve().parent / value if isinstance(value, str) else None


def _modified(path: Path) -> int | None:
    try:
        return path.stat().st_mtime_ns
    except OSError:
        return None


def _has_options(python: str, command: str, options: list[str]) -> bool:
    """Whether this weir-run's `command --help` exits 0 and lists every option."""
    try:
        done = subprocess.run(
            [python, "-P", "-m", "weir_run.cli", command, "--help"],
            capture_output=True,
            text=True,
            timeout=120,
            check=False,
        )
    except (OSError, subprocess.SubprocessError):
        return False
    return done.returncode == 0 and all(option in done.stdout for option in options)


def writes_records(python: str) -> bool:
    """Whether this weir-run has `--evidence` and `--export`: weir-run 0.4.0
    and earlier have neither."""
    return _has_options(python, "run", ["--evidence", "--export"])


def guard_specs(name: str) -> list[str]:
    """The files a multi-line input names, one per line: each a TOML file
    that exists. An inline command is no file and is refused, so a workflow
    names only files that a reviewer can read."""
    found: list[str] = []
    for line in os.environ.get(name, "").splitlines():
        spec = line.strip()
        if not spec:
            continue
        if not spec.endswith(".toml") or not Path(spec).is_file():
            raise ActionError(f"{name.removeprefix('WEIR_').lower()} {spec!r} is not a TOML file")
        found.append(spec)
    return found


def guard_skips() -> list[str]:
    found = [part for part in os.environ.get("WEIR_GUARD_SKIP", "").split() if part]
    for item in found:
        if not ATTEMPT_ID.fullmatch(item):
            raise ActionError(f"guard-skip {item!r} is not an attempt id")
    return found


def weir_guard_command(
    python: str,
    guards: list[str],
    redactors: list[str],
    skips: list[str],
    files: Path,
    require_isolation: bool,
) -> list[str]:
    # -P: the workspace, the job's working directory, is not on sys.path.
    command = [python, "-P", "-m", "weir_run.cli", "guard", *guards]
    for spec in redactors:
        command += ["--redactor", spec]
    for item in skips:
        command += ["--skip", item]
    if guards:
        command += [
            "--report",
            str(files / GUARD_REPORT),
            "--evidence",
            str(files / GUARD_EVIDENCE),
        ]
    if redactors:
        command += ["--redactor-report", str(files / REDACTOR_REPORT)]
    if require_isolation:
        command.append("--require-isolation")
    return command


def has_guard(python: str, redactors: bool) -> bool:
    """Whether this weir-run has `weir-run guard` with the options the
    action passes: a release of weir-run before the guard check has none."""
    needed = ["--report", "--evidence", "--skip"] + (["--redactor-report"] if redactors else [])
    return _has_options(python, "guard", needed)


def guard_key(specs: list[str]) -> str:
    """The default comment key of a guard run: no config to name it, and a
    config run on the same pull request must keep its own comment."""
    return "guard-" + _sha256("\n".join(specs).encode())[:12]


def _run_weir(command: list[str], env: dict[str, str]) -> tuple[int, str]:
    """Run weir-run, its stdout (the report) passed through and kept."""
    process = subprocess.Popen(command, stdout=subprocess.PIPE, env=env)

    # A cancelled job stops this step: let weir-run stop the same way, so it
    # deletes the ledger and the capture.
    def forward(signum: int, frame: FrameType | None) -> None:
        try:
            process.send_signal(signum)
        except (ValueError, OSError):
            # Windows sends no SIGINT to a child process.
            process.terminate()

    stopping = (signal.SIGINT, signal.SIGTERM)
    previous = {signum: signal.signal(signum, forward) for signum in stopping}
    try:
        assert process.stdout is not None
        fd = process.stdout.fileno()
        kept = bytearray()
        while chunk := os.read(fd, 65536):
            kept += chunk
            sys.stdout.buffer.write(chunk)
            sys.stdout.buffer.flush()
        code = process.wait()
    finally:
        for signum, handler in previous.items():
            signal.signal(signum, handler)
    return code, kept.decode("utf-8", "replace")


def _event() -> dict[str, Any]:
    path = os.environ.get("GITHUB_EVENT_PATH")
    if not path:
        return {}
    try:
        event = json.loads(Path(path).read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return {}
    return cast(dict[str, Any], event) if isinstance(event, dict) else {}


def _event_pull_request() -> dict[str, Any]:
    pull_request = _event().get("pull_request")
    return cast(dict[str, Any], pull_request) if isinstance(pull_request, dict) else {}


def _pull_request() -> int | None:
    number = _event_pull_request().get("number")
    return number if isinstance(number, int) else None


def _commit() -> str | None:
    """The commit named: a pull request's head commit, else the pushed commit.

    On a pull_request event GitHub checks out the merge of that head into
    the base branch, so the tree judged is that merge commit.
    """
    head = _event_pull_request().get("head")
    sha = cast(dict[str, Any], head).get("sha") if isinstance(head, dict) else None
    return sha if isinstance(sha, str) else os.environ.get("GITHUB_SHA")


def _run_url() -> str | None:
    server = os.environ.get("GITHUB_SERVER_URL", "https://github.com")
    repository = os.environ.get("GITHUB_REPOSITORY", "")
    run_id = os.environ.get("GITHUB_RUN_ID", "")
    if not REPOSITORY.fullmatch(repository) or not run_id.isdigit():
        return None
    url = f"{server}/{repository}/actions/runs/{run_id}"
    attempt = os.environ.get("GITHUB_RUN_ATTEMPT", "")
    return f"{url}/attempts/{attempt}" if attempt.isdigit() else url


class GitHub:
    """The few REST calls the comment needs, with the job's own token."""

    def __init__(self, api: str, repository: str, token: str) -> None:
        if not REPOSITORY.fullmatch(repository):
            raise ActionError(f"GITHUB_REPOSITORY {repository!r} is not owner/name")
        self.base = f"{api.rstrip('/')}/repos/{repository}"
        self.token = token

    def _call(self, method: str, path: str, body: dict[str, str] | None = None) -> Any:
        data = None if body is None else json.dumps(body).encode()
        request = urllib.request.Request(self.base + path, data=data, method=method)
        request.add_header("Authorization", f"Bearer {self.token}")
        request.add_header("Accept", "application/vnd.github+json")
        request.add_header("X-GitHub-Api-Version", "2022-11-28")
        request.add_header("User-Agent", "weir-run-action")
        if data is not None:
            request.add_header("Content-Type", "application/json")
        try:
            with urllib.request.urlopen(request, timeout=API_TIMEOUT_SECONDS) as response:
                return json.loads(response.read() or b"null")
        except urllib.error.HTTPError as exc:
            raise ActionError(f"{method} {path.split('?')[0]}: HTTP {exc.code}") from None
        except (urllib.error.URLError, OSError, ValueError) as exc:
            raise ActionError(f"{method} {path.split('?')[0]}: {type(exc).__name__}") from None

    def find(self, number: int, first_line: str) -> int | None:
        """The oldest comment the Actions bot wrote that starts with first_line."""
        for page in range(1, MAX_PAGES + 1):
            path = f"/issues/{number}/comments?per_page={PER_PAGE}&page={page}"
            comments = self._call("GET", path)
            if not isinstance(comments, list):
                return None
            for comment in cast(list[dict[str, Any]], comments):
                user = cast(dict[str, Any], comment.get("user") or {})
                body = str(comment.get("body") or "")
                if (
                    user.get("login") == BOT_LOGIN
                    and user.get("type") == "Bot"
                    and body.split("\n", 1)[0] == first_line
                ):
                    return int(comment["id"])
            if len(cast(list[Any], comments)) < PER_PAGE:
                return None
        return None

    def upsert(self, number: int, body: str) -> str:
        existing = self.find(number, body.split("\n", 1)[0])
        if existing is None:
            self._call("POST", f"/issues/{number}/comments", {"body": body})
            return "posted"
        self._call("PATCH", f"/issues/comments/{existing}", {"body": body})
        return "updated"


# ---------------------------------------------------------------- the run record


def _sha256(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def _canonical(node: Any) -> bytes:
    return json.dumps(node, ensure_ascii=False, sort_keys=True, separators=(",", ":")).encode()


def _digest(node: Any) -> str:
    return "sha256:" + _sha256(_canonical(node))


def _prompt(path: str, body: dict[str, Any]) -> list[Any]:
    """The prompt the agent set in one model request, in the order
    action/README.md ("The fingerprint") states: the Responses API's
    `instructions`, then the system and developer turns; the Messages API's
    `system`. Empty when it set none."""
    parts: list[Any] = []
    if path == "/v1/messages":
        if body.get("system") is not None:
            parts.append(body["system"])
        return parts
    if path == "/v1/responses" and body.get("instructions") is not None:
        parts.append(body["instructions"])
    turns = body.get("messages") if path == "/v1/chat/completions" else body.get("input")
    for turn in cast(list[Any], turns) if isinstance(turns, list) else []:
        if isinstance(turn, dict) and cast(dict[str, Any], turn).get("role") in PROMPT_ROLES:
            parts.append(cast(dict[str, Any], turn).get("content"))
    return parts


def fingerprint(export: bytes) -> list[dict[str, Any]]:
    """What each flow sent, read from its weir-run-export/1 file: the model
    ids its model requests named, the digests of the prompts and tool sets
    its conversations carried, and where its requests went. The export is
    value-free and normalized, so a flow that sends the same gives the same
    fingerprint."""
    flows: dict[str | None, dict[str, set[str]]] = {}

    def of(flow: str | None) -> dict[str, set[str]]:
        return flows.setdefault(flow, {key: set() for key in FINGERPRINT_KEYS[1:]})

    lines = export.decode("utf-8").splitlines()
    if not lines or json.loads(lines[0]).get("schema") != "weir-run-export/1":
        raise ValueError("not a weir-run-export/1 file")
    for line in lines[1:]:
        record = cast(dict[str, Any], json.loads(line))
        flow = record.get("flow")
        if record.get("type") == "flow":
            of(flow)
        if record.get("type") != "request":
            continue
        seen = of(flow)
        endpoint = record.get("endpoint") or "-"
        seen["destinations"].add(f"{record.get('outcome')} {endpoint} {record.get('host')}")
        body = record.get("body")
        if endpoint != "model" or not isinstance(body, dict):
            continue
        body = cast(dict[str, Any], body)
        if isinstance(body.get("model"), str):
            seen["models"].add(body["model"])
        path = record.get("path")
        if path in MODEL_APIS:
            seen["prompts"].add(_digest(_prompt(path, body)))
            seen["tool_sets"].add(_digest(body.get("tools") or []))
    return [
        {"flow": flow} | {key: sorted(values) for key, values in seen.items()}
        for flow, seen in flows.items()
    ]


def _flows(fingerprint: Any) -> dict[str, dict[str, Any]] | None:
    """A record's fingerprint by flow id; raises on one that is not a
    fingerprint."""
    if fingerprint is None:
        return None
    if not isinstance(fingerprint, list):
        raise TypeError("not a fingerprint")
    return {
        str(flow["flow"]): {key: flow[key] for key in FINGERPRINT_KEYS[1:]}
        for flow in cast(list[dict[str, Any]], fingerprint)
    }


def compare(record: dict[str, Any], approved: dict[str, Any]) -> tuple[list[str], list[str]]:
    """(changed, not compared): the fields of this run's record that differ
    from the approved release's. `flows` is the flow ids; the per-flow
    fields are compared over the flows both records have, and not at all
    when they have none in common."""
    changed: list[str] = []
    unknown: list[str] = []
    ours = _flows(record.get("fingerprint"))
    theirs = _flows(approved.get("fingerprint"))
    sides: list[tuple[str, Any, Any]] = [
        ("config", record.get("config_sha256"), approved.get("config_sha256")),
        ("tools", record.get("tools"), approved.get("tools")),
        ("result", record.get("result"), approved.get("result")),
        (
            "flows",
            None if ours is None else sorted(ours),
            None if theirs is None else sorted(theirs),
        ),
    ]
    shared = sorted(ours.keys() & theirs.keys()) if ours is not None and theirs is not None else []
    for key in FINGERPRINT_KEYS[1:]:
        if shared and ours is not None and theirs is not None:
            sides.append((key, [ours[f][key] for f in shared], [theirs[f][key] for f in shared]))
        else:
            sides.append((key, None, None))
    for key, mine, other in sides:
        if mine is None or other is None:
            unknown.append(key)
        elif mine != other:
            changed.append(key)
    return changed, unknown


def _sha(value: Any) -> str | None:
    return value if isinstance(value, str) and COMMIT.fullmatch(value) else None


def trigger(event_name: str, event: dict[str, Any], ref: str | None) -> dict[str, Any]:
    """What started the run, from the workflow's event."""
    paths: list[str] | None = None
    if event_name == "push":
        found: set[str] = set()
        for commit in cast(list[Any], event.get("commits") or []):
            if not isinstance(commit, dict):
                continue
            for kind in ("added", "modified", "removed"):
                listed: Any = cast(dict[str, Any], commit).get(kind)
                if isinstance(listed, list):
                    found.update(p for p in cast(list[Any], listed) if isinstance(p, str))
        paths = sorted(found)
    schedule = event.get("schedule") if event_name == "schedule" else None
    number = _event_pull_request().get("number")
    return {
        "event": event_name,
        "ref": ref,
        "schedule": schedule if isinstance(schedule, str) else None,
        "before": _sha(event.get("before")) if event_name == "push" else None,
        "paths": paths,
        "pull_request": number if isinstance(number, int) else None,
    }


def _tools() -> list[dict[str, str]]:
    found: list[dict[str, str]] = []
    for name in ("weir-run", "weir-scan"):
        try:
            found.append({"name": name, "version": importlib.metadata.version(name)})
        except importlib.metadata.PackageNotFoundError:
            pass
    return found


def _read(path: Path | None) -> bytes | None:
    try:
        return path.read_bytes() if path is not None and path.is_file() else None
    except OSError:
        return None


def run_record(
    *,
    config: str,
    result: Outcome,
    code: int | None,
    files: Path,
    approved_path: Path | None,
    guard: dict[str, Any] | None = None,
) -> tuple[dict[str, Any], list[str]]:
    """The run record, and the warnings the job log should show. `guard`:
    what a guard run adds (`guard` in the record), None for any other."""
    warnings: list[str] = []
    event_name = os.environ.get("GITHUB_EVENT_NAME", "")
    config_bytes = _read(Path(config))
    export = _read(files / EXPORT)
    flows = None
    if export is not None:
        try:
            flows = fingerprint(export)
        except (ValueError, UnicodeDecodeError, AttributeError):
            warnings.append(
                "the capture export could not be read, so the record has no fingerprint"
            )
    digests: list[str | None] = []
    # A guard run's report and evidence are its own files.
    names = (
        (GUARD_REPORT, GUARD_EVIDENCE, EXPORT) if guard is not None else (REPORT, EVIDENCE, EXPORT)
    )
    for name in names:
        data = export if name == EXPORT else _read(files / name)
        digests.append(None if data is None else _sha256(data))
    record: dict[str, Any] = {
        "schema": RECORD_SCHEMA,
        "trigger": trigger(event_name, _event(), os.environ.get("GITHUB_REF") or None),
        "commit": _sha(_commit()),
        "run_url": _run_url(),
        "config": config,
        # A guard run names its files in `guard`; `config` is only their list.
        "config_sha256": (
            None if config_bytes is None or guard is not None else _sha256(config_bytes)
        ),
        "tools": _tools(),
        "result": result.result,
        "exit_code": code,
        "report_sha256": digests[0],
        "evidence_sha256": digests[1],
        "export_sha256": digests[2],
        "fingerprint": flows,
        "approved": None,
    }
    if guard is not None:
        record["guard"] = guard
    raw = _read(approved_path)
    if approved_path is not None and raw is None:
        warnings.append(
            f"approved-record {approved_path}: no such file, so this run is linked to"
            " no approved release"
        )
    elif raw is not None:
        try:
            approved = cast(dict[str, Any], json.loads(raw))
            ref = cast(dict[str, Any], approved.get("trigger") or {}).get("ref")
            approved_result = approved.get("result")
            if approved.get("schema") != RECORD_SCHEMA or not all(
                value is None or isinstance(value, str) for value in (ref, approved_result)
            ):
                raise ValueError
            changed, unknown = compare(record, approved)
        except (ValueError, AttributeError, TypeError, KeyError):
            warnings.append(
                f"approved-record {approved_path} is not a {RECORD_SCHEMA} record,"
                " so this run is linked to no approved release"
            )
        else:
            record["approved"] = {
                "record_sha256": _sha256(raw),
                "ref": ref,
                "commit": _sha(approved.get("commit")),
                "result": approved_result,
                "changed": changed,
                "not_compared": unknown,
            }
    return record, warnings


def record_lines(record: dict[str, Any], given: bool) -> list[str]:
    """The step summary's and the comment's lines about the run record;
    `given`, whether the `approved-record` input was set."""
    trig = cast(dict[str, Any], record.get("trigger") or {})
    event = re.sub(r"[^A-Za-z0-9_.-]", "", str(trig.get("event") or "")) or "unknown"
    approved = record.get("approved")
    if record.get("guard") is not None:
        # A guard run is compared with no approved release.
        return [] if event.startswith("pull_request") else [f"Trigger: `{event}`."]
    if approved is None and not given and event.startswith("pull_request"):
        return []
    lines = [f"Trigger: `{event}`."]
    if approved is None and given:
        lines.append(
            f"Approved release: none, as the `approved-record` given is missing or is not a"
            f" `{RECORD_SCHEMA}` record, so nothing was compared."
        )
        return lines
    if approved is None:
        lines.append("Approved release: none given (`approved-record`), so nothing was compared.")
        return lines
    approved = cast(dict[str, Any], approved)
    ref = re.sub(r"[`\r\n]", "", str(approved.get("ref") or "unknown ref"))
    commit = approved.get("commit")
    named = f"`{ref}`" + (f" at `{commit[:12]}`" if commit else "")
    changed = cast(list[str], approved["changed"])
    unknown = cast(list[str], approved["not_compared"])
    text = f"Approved release: {named}. "
    if changed:
        text += "Changed since then: " + ", ".join(f"`{key}`" for key in changed) + "."
    else:
        text += "Nothing compared has changed since then."
    if unknown:
        text += " Not compared: " + ", ".join(f"`{key}`" for key in unknown) + "."
    lines.append(text)
    return lines


def artifact_name(key: str) -> str:
    """The artifact's name: `weir-` and the comment key, in the characters
    an artifact name may hold."""
    return "weir-" + (re.sub(r"[^A-Za-z0-9._-]", "-", key).strip("-.") or "check")


def _check_guard(guards: list[str], redactors: list[str]) -> int:
    """`_check` for a guard run: weir-run guard on the named files, its reports
    kept, and the run record written."""
    if os.environ.get("WEIR_APPROVED_RECORD"):
        raise ActionError("approved-record compares a config run; a guard run has none")
    skips = guard_skips()
    require = _flag("WEIR_REQUIRE_ISOLATION")
    _flag("WEIR_ARTIFACT", default=True)
    workdir = Path(tempfile.mkdtemp(prefix="weir-run-", dir=os.environ.get("RUNNER_TEMP")))
    files = workdir / "artifact"
    files.mkdir()
    verdict = workdir / "verdict.txt"
    specs = guards + redactors
    code: int | None = None
    text = ""
    if not has_guard(sys.executable, bool(redactors)):
        versions = {tool["name"]: tool["version"] for tool in _tools()}
        note = (
            f"the installed weir-run {versions.get('weir-run', '(unknown version)')} has no"
            " `weir-run guard` command with the options this action passes, so nothing ran."
            " Set the weir-run-version input to a weir-run that has it."
        )
        print(f"::error title={GUARD_TITLE}::{note}", flush=True)
        text = NOTE_PREFIX + note + "\n"
    else:
        command = weir_guard_command(sys.executable, guards, redactors, skips, files, require)
        print("+ weir-run " + " ".join(command[4:]), flush=True)
        try:
            code, text = _run_weir(command, dict(os.environ))
        except OSError as exc:
            print(f"::error::cannot start weir-run: {exc.strerror}", flush=True)
    verdict.write_text(text, encoding="utf-8")
    guard_doc = _load(files / GUARD_REPORT) if guards else None
    redactor_doc = _load(files / REDACTOR_REPORT) if redactors else None
    result = guard_outcome(code, guard_doc, redactor_doc)
    extra = {
        "guards": [_spec_digest(spec) for spec in guards],
        "redactors": [_spec_digest(spec) for spec in redactors],
        "skip": skips,
        "redactor_report_sha256": _digest_of(_read(files / REDACTOR_REPORT)),
    }
    record, warnings = run_record(
        config=", ".join(specs),
        result=result,
        code=code,
        files=files,
        approved_path=None,
        guard=extra,
    )
    for warning in warnings:
        print(f"::warning title={GUARD_TITLE}::{warning}", flush=True)
    (files / RECORD).write_text(json.dumps(record, indent=2) + "\n", encoding="utf-8")
    _output("result", result.result)
    _output("exit-code", "" if code is None else str(code))
    _output("verdict", str(verdict))
    _output("record", str(files / RECORD))
    _output("artifact-dir", str(files))
    _output("artifact-name", artifact_name(os.environ.get("WEIR_COMMENT_KEY") or guard_key(specs)))
    for output, name in (("report", GUARD_REPORT), ("redactor-report", REDACTOR_REPORT)):
        if (files / name).is_file():
            _output(output, str(files / name))
    return 0


def _digest_of(data: bytes | None) -> str | None:
    return None if data is None else _sha256(data)


def _spec_digest(spec: str) -> dict[str, str | None]:
    return {"file": spec, "sha256": _digest_of(_read(Path(spec)))}


def _check() -> int:
    """Run weir-run, keep its report, evidence record and export, and write
    the run record, for the `report` step and the artifact."""
    # The token is only the `report` step's; never pass one to weir-run.
    os.environ.pop(TOKEN_VARIABLE, None)
    guards, redactors = guard_specs("WEIR_GUARD"), guard_specs("WEIR_REDACTOR")
    if guards or redactors:
        return _check_guard(guards, redactors)
    config = _env("WEIR_CONFIG")
    require = _flag("WEIR_REQUIRE_ISOLATION")
    _flag("WEIR_ARTIFACT", default=True)
    approved = os.environ.get("WEIR_APPROVED_RECORD", "")
    workdir = Path(tempfile.mkdtemp(prefix="weir-run-", dir=os.environ.get("RUNNER_TEMP")))
    files = workdir / "artifact"
    files.mkdir()
    report = files / REPORT
    verdict = workdir / "verdict.txt"
    records = writes_records(sys.executable)
    if not records:
        print(
            "::warning title=Weir leak check::this weir-run writes no evidence record or"
            " capture export (a release after 0.4.0 does), so the run record has no"
            " fingerprint",
            flush=True,
        )
    configured = config_export(Path(config)) if records else None
    before = None if configured is None else _modified(configured)
    command = weir_run_command(
        sys.executable,
        config,
        report,
        require,
        files if records else None,
        export=configured is None,
    )
    print("+ weir-run " + " ".join(command[4:]), flush=True)
    try:
        code, text = _run_weir(command, dict(os.environ))
    except OSError as exc:
        print(f"::error::cannot start weir-run: {exc.strerror}", flush=True)
        code, text = None, ""
    if configured is not None and _modified(configured) != before:
        written = _read(configured)
        if written is not None:
            (files / EXPORT).write_bytes(written)
    verdict.write_text(text, encoding="utf-8")
    result = outcome(code, text)
    record, warnings = run_record(
        config=config,
        result=result,
        code=code,
        files=files,
        approved_path=Path(approved) if approved else None,
    )
    for warning in warnings:
        print(f"::warning title=Weir leak check::{warning}", flush=True)
    (files / RECORD).write_text(json.dumps(record, indent=2) + "\n", encoding="utf-8")
    _output("result", result.result)
    _output("exit-code", "" if code is None else str(code))
    _output("verdict", str(verdict))
    _output("record", str(files / RECORD))
    _output("artifact-dir", str(files))
    _output("artifact-name", artifact_name(os.environ.get("WEIR_COMMENT_KEY") or config))
    if report.is_file():
        _output("report", str(report))
    return 0


def _report() -> int:
    """The step summary, the PR comment, and the verdict's exit code."""
    token = os.environ.pop(TOKEN_VARIABLE, "")
    guards = [x.strip() for x in os.environ.get("WEIR_GUARD", "").splitlines() if x.strip()]
    redactors = [x.strip() for x in os.environ.get("WEIR_REDACTOR", "").splitlines() if x.strip()]
    specs = guards + redactors
    config = ", ".join(specs) if specs else _env("WEIR_CONFIG")
    key = os.environ.get("WEIR_COMMENT_KEY") or (guard_key(specs) if specs else config)
    raw = os.environ.get("WEIR_EXIT_CODE", "")
    code = int(raw) if re.fullmatch(r"-?\d+", raw) else None
    try:
        text = Path(_env("WEIR_VERDICT")).read_text(encoding="utf-8")
    except OSError:
        text = ""
    files = Path(os.environ["WEIR_RECORD"]).parent if os.environ.get("WEIR_RECORD") else None
    if specs:
        result = guard_outcome(
            code,
            _load(files / GUARD_REPORT) if files and guards else None,
            _load(files / REDACTOR_REPORT) if files and redactors else None,
        )
    else:
        result = outcome(code, text)
    context: list[str] = []
    try:
        record = json.loads(Path(os.environ.get("WEIR_RECORD", "")).read_text(encoding="utf-8"))
        given = bool(os.environ.get("WEIR_APPROVED_RECORD"))
        context = record_lines(cast(dict[str, Any], record), given)
    except (OSError, ValueError, AttributeError, KeyError, TypeError):
        pass
    if specs:
        body = render_guard(
            code,
            text,
            files,
            key=key,
            specs=config,
            run_url=_run_url(),
            commit=_commit(),
            context=context,
        )
    else:
        body = render(
            code,
            text,
            key=key,
            config=config,
            run_url=_run_url(),
            commit=_commit(),
            context=context,
        )
    summary = os.environ.get("GITHUB_STEP_SUMMARY")
    if summary:
        with open(summary, "a", encoding="utf-8") as out:
            out.write(body.split("\n", 1)[1])
    number = _pull_request()
    if not _flag("WEIR_COMMENT", default=True):
        print("comment: turned off", flush=True)
    elif number is None:
        print("comment: not a pull request event, so none was posted", flush=True)
    else:
        try:
            api = os.environ.get("GITHUB_API_URL", "https://api.github.com")
            github = GitHub(api, os.environ.get("GITHUB_REPOSITORY", ""), token)
            print(f"comment: {github.upsert(number, body)} on pull request #{number}", flush=True)
        except ActionError as exc:
            # A pull request from a fork gets a read-only token. The verdict
            # still stands, and the step summary has it.
            title = GUARD_TITLE if specs else TITLE
            print(f"::warning title={title}::no PR comment: {exc}", flush=True)
    if not result.passed:
        title = GUARD_TITLE if specs else TITLES.get(result.result, TITLE)
        print(f"::error title={title}::{result.result} (weir-run exit {code})", flush=True)
    return result.exit_code


# ---------------------------------------------------------------- plumbing


def _env(name: str) -> str:
    value = os.environ.get(name, "")
    if not value:
        raise ActionError(f"{name} is not set")
    return value


def _flag(name: str, default: bool = False) -> bool:
    value = os.environ.get(name, "").strip().lower()
    if not value:
        return default
    if value not in ("true", "false"):
        raise ActionError(f"{name} must be true or false, not {value!r}")
    return value == "true"


def _output(name: str, value: str) -> None:
    path = os.environ.get("GITHUB_OUTPUT")
    if path and "\n" not in value:
        with open(path, "a", encoding="utf-8") as out:
            out.write(f"{name}={value}\n")


def _fail(message: str) -> NoReturn:
    print(f"::error title=Weir leak check::{message}", flush=True)
    sys.exit(ERROR)


def main(argv: list[str]) -> int:
    for stream in (sys.stdout, sys.stderr):
        reconfigure = getattr(stream, "reconfigure", None)
        if reconfigure is not None:
            reconfigure(encoding="utf-8", errors="replace")
    commands = {"install": _install, "check": _check, "report": _report}
    if len(argv) != 1 or argv[0] not in commands:
        _fail("usage: weir_action.py install|check|report")
    try:
        return commands[argv[0]]()
    except ActionError as exc:
        _fail(str(exc))
    except Exception as exc:
        # A fault in this helper is an error, never a leak's exit 1.
        _fail(f"the action failed ({type(exc).__name__})")


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
