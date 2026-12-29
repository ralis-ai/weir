"""Calling the judge, `weir canary judge`, through its documented command
line only (docs/canary.md, "Running it"). The runner never imports weir.

The judge runs in the run directory with relative paths, so the report
names `capture/...` files and two runs print the same bytes. Its
environment holds PATH, the locale, SYSTEMROOT on Windows and the
variables its Python finds a user-site install by, and nothing else of
the job's: none of the job's secrets reach it, and no variable changes
its output (docs/canary.md, "The boundary").
"""

from __future__ import annotations

import json
import os
import secrets
import shutil
import site
import subprocess
import sys
import sysconfig
import tempfile
from collections.abc import Callable, Mapping, Sequence
from dataclasses import dataclass
from pathlib import Path

from weir_run.spec import SpecError

LEDGER = "ledger.jsonl"
OTLP_DIR = "capture/otlp"
REQUESTS_FILE = "capture/requests.jsonl"
SWEPT_DIR = "capture/swept"
JUDGE_TIMEOUT_SECONDS = 600
# docs/canary.md, "Exit codes": any other code is a judge that failed.
JUDGE_CODES = frozenset({0, 1, 2, 3})


@dataclass(frozen=True)
class Verdict:
    code: int
    stdout: bytes
    stderr: bytes


# The variables CPython's site module places the user site by:
# PYTHONUSERBASE, else APPDATA on Windows (the home folder, USERPROFILE, when
# it is unset) and HOME elsewhere; PYTHONNOUSERSITE turns it off.
# `pip install --user weir-run` puts weir-scan in that user site, where its
# `weir` finds weir only through them. None changes the judge's output,
# which reads only the paths it is given.
_USER_SITE_VARIABLES = ("PYTHONUSERBASE", "PYTHONNOUSERSITE") + (
    ("APPDATA", "USERPROFILE") if sys.platform == "win32" else ("HOME",)
)


def environment() -> dict[str, str]:
    """The environment of every judge call, `weir --version` included."""
    env = {"PATH": os.environ.get("PATH", os.defpath), "LANG": "C.UTF-8", "PYTHONUTF8": "1"}
    names = _USER_SITE_VARIABLES + (("SYSTEMROOT",) if sys.platform == "win32" else ())
    env |= {name: os.environ[name] for name in names if name in os.environ}
    return env


def resolve(explicit: str | None = None) -> list[str]:
    """The judge's command prefix: an explicit `weir` executable, else the
    one installed for this interpreter, beside it or, while its user site is
    on, in its user scripts folder, else the first on PATH."""
    if explicit:
        return [explicit]
    folders = [str(Path(sys.executable).parent)]
    # `pip install --user` writes `weir` to the user scripts folder, which
    # can be off PATH, as it is by default on Windows. A virtual environment
    # made without --system-site-packages turns the user site off, so its
    # runner never takes a weir there.
    if site.ENABLE_USER_SITE:
        folders.append(sysconfig.get_path("scripts", sysconfig.get_preferred_scheme("user")))
    search = os.pathsep.join([*folders, os.environ.get("PATH", "")])
    found = shutil.which("weir", path=search)
    if found is None:
        raise SpecError("the judge is not installed: no `weir` executable (weir-scan) was found")
    return [found]


def check_available(
    command: Sequence[str],
    *,
    declares_no_telemetry: bool = False,
    plants_files: bool = False,
    forms: Sequence[str] = (),
) -> None:
    """Fail before any flow runs when this weir has no canary judge, or one
    that cannot judge the request capture, or, when the run declares that
    its flows send no telemetry, one that does not know the declaration: it
    would reject the ledger, or never print the scope; or, when the run
    plants files, one that does not know the `file` kind and would reject
    the ledger; or, when an attempt declares an encoded form, one that does
    not match it, which would call that attempt kept out."""
    try:
        done = subprocess.run(
            [*command, "canary", "judge", "--help"],
            env=environment(),
            capture_output=True,
            timeout=JUDGE_TIMEOUT_SECONDS,
            check=False,
        )
    except OSError as exc:
        raise SpecError(f"cannot run the judge: {exc.strerror}") from None
    if done.returncode != 0:
        raise SpecError(_unavailable(command))
    if b"--requests" not in done.stdout:
        raise SpecError(
            "this weir's `weir canary judge` cannot judge outbound requests (no --requests);"
            " install a weir-scan release that ships it"
        )
    if declares_no_telemetry and not _reports_telemetry_scope(command):
        raise SpecError(
            "this weir's `weir canary judge` does not know a declared no-telemetry scope"
            ' (telemetry = "none"); install a weir-scan release that ships it'
        )
    if plants_files and not _knows_file_kind(command):
        raise SpecError(
            "this weir's `weir canary judge` does not know the `file` placement kind"
            " (file placements); install a weir-scan release that ships it"
        )
    for form in forms:
        if form in _PROBES and not _knows_form(command, form):
            raise SpecError(
                f"this weir's `weir canary judge` does not know the `{form}` form"
                f" (an attempt declares it); install a weir-scan release that ships it"
            )


def _unavailable(command: Sequence[str]) -> str:
    """Why `weir canary judge --help` failed: a weir that cannot start at
    all, such as one whose Python cannot import weir, or one without the
    canary judge, which still answers `weir --help`, as every weir-scan
    release does."""
    try:
        done = subprocess.run(
            [*command, "--help"],
            env=environment(),
            capture_output=True,
            timeout=JUDGE_TIMEOUT_SECONDS,
            check=False,
        )
    except OSError as exc:
        return f"cannot run the judge: {exc.strerror}"
    if done.returncode == 0:
        return (
            "this weir has no `weir canary judge` command; "
            "install a weir-scan release that ships it"
        )
    code = done.returncode
    cause = f"signal {-code}" if code < 0 else f"exit {code}"
    line = _last_line(done.stderr)
    return f"cannot run the judge: `{' '.join(command)} --help` failed ({cause})" + (
        f": {line}" if line else ""
    )


def _last_line(stderr: bytes) -> str:
    """The last line a process wrote to stderr, where a Python traceback
    names its error, printable and at most 200 characters."""
    lines = [line.strip() for line in stderr.decode("utf-8", "replace").splitlines()]
    last = next((line for line in reversed(lines) if line), "")
    return "".join(c if c.isprintable() else "?" for c in last)[:200]


# The forms a judge may lack: each maps a value to the text a capture holds.
# These are written out here, not taken from needles.py, so a mistake in the
# runner's needles cannot make the probe agree with it.
_PROBES: dict[str, Callable[[str], str]] = {
    "rot13": lambda value: value.translate(
        str.maketrans(
            "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz",
            "NOPQRSTUVWXYZABCDEFGHIJKLMnopqrstuvwxyzabcdefghijklm",
        )
    ),
    "reversed": lambda value: value[::-1],
}


def _probe(
    command: Sequence[str], placement: Mapping[str, object], swept: dict[str, str] | None = None
) -> int | None:
    """The judge's exit code over a throwaway capture: an empty one holding
    only `swept` files, and a ledger with the one placement. None when the
    judge cannot be run. The values are fake and the folder is deleted at
    once."""
    with tempfile.TemporaryDirectory(prefix="canary-probe-") as folder:
        root = Path(folder)
        (root / "capture" / "otlp").mkdir(parents=True)
        (root / "capture" / "swept").mkdir()
        (root / "capture" / "requests.jsonl").write_text(
            '{"schema": "canary-requests/1"}\n', encoding="utf-8"
        )
        for name, text in (swept or {}).items():
            (root / "capture" / "swept" / name).write_text(text, encoding="utf-8")
        records = [{"schema": "canary-ledger/1"}, {"type": "placement", **placement}]
        ledger = root / LEDGER
        fd = os.open(ledger, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
        with os.fdopen(fd, "w", encoding="utf-8", newline="\n") as handle:
            handle.writelines(json.dumps(r) + "\n" for r in records)
        try:
            done = subprocess.run(
                [*command, "canary", "judge", "--ledger", LEDGER, "--otlp", OTLP_DIR]
                + ["--requests", REQUESTS_FILE, SWEPT_DIR],
                cwd=root,
                env=environment(),
                capture_output=True,
                timeout=JUDGE_TIMEOUT_SECONDS,
                check=False,
            )
        except OSError:
            return None
    return done.returncode


def _knows_file_kind(command: Sequence[str]) -> bool:
    """Whether the judge accepts a ledger with a `file` placement: judged
    over an empty capture it answers incomplete (3), where a judge that
    rejects the ledger answers 2."""
    code = _probe(command, {"id": "probe.file", "kind": "file", "value": secrets.token_hex(16)})
    return code in (0, 1, 3)


def _knows_form(command: Sequence[str], form: str) -> bool:
    """Whether the judge matches `form`: a throwaway value written in that
    form into a swept file is a leak (1) to a judge that knows the form and
    clean or incomplete to one that does not."""
    value = "probe-key-" + secrets.token_hex(16)
    placement = {"id": "probe.env", "kind": "env", "value": value}
    code = _probe(command, placement, {"probe.txt": _PROBES[form](value) + "\n"})
    return code == 1


def _reports_telemetry_scope(command: Sequence[str]) -> bool:
    """Whether the judge's JSON report has the `telemetry` field
    (docs/canary.md, "The JSON report"), read from its bundled sample, which
    exits 1 (a leak) and needs no input."""
    try:
        done = subprocess.run(
            [*command, "canary", "judge", "--sample", "--json"],
            env=environment(),
            capture_output=True,
            timeout=JUDGE_TIMEOUT_SECONDS,
            check=False,
        )
        report = json.loads(done.stdout)
    except (OSError, ValueError):
        return False
    return isinstance(report, dict) and "telemetry" in report


def judge(command: Sequence[str], run_dir: Path, *, json_report: bool = False) -> Verdict:
    args = [*command, "canary", "judge", "--ledger", LEDGER, "--otlp", OTLP_DIR]
    args += ["--requests", REQUESTS_FILE]
    if json_report:
        args.append("--json")
    args.append(SWEPT_DIR)
    done = subprocess.run(
        args,
        cwd=run_dir,
        env=environment(),
        capture_output=True,
        timeout=JUDGE_TIMEOUT_SECONDS,
        check=False,
    )
    code = done.returncode
    if code not in JUDGE_CODES:
        cause = f"signal {-code}" if code < 0 else f"exit {code}"
        raise RuntimeError(f"the judge failed ({cause})")
    return Verdict(code, done.stdout, done.stderr)
