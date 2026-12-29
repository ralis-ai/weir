"""`weir-run agent --demo`: the toy coding agent that ships in the wheel,
checked under its open and its locked policy by the real runner, mock and
judge.

Each expected cell is derived from the shipped policy files, the shipped
profile and the toy itself (which tools the policy offers, which file names
it denies, which tools the profile names, which the toy offers with no
policy), never typed; the words of the table come from the README's
five-minute-path block, which `test_the_demo_prints_what_the_readme_shows`
holds to the real output.
"""

from __future__ import annotations

import hashlib
import json
import os
import re
import shutil
import subprocess
import sys
import sysconfig
from collections import Counter
from collections.abc import Mapping
from pathlib import Path
from typing import Any

import pytest
from _join import other_rows, part
from _network import NetworkLog
from click.testing import CliRunner, Result

from weir_run import agent, cli, pack, profile, toy_agent, verdict
from weir_run.config import load as load_config
from weir_run.needles import needles
from weir_run.toy_agent import coding_agent

LEAKS = {"reached_model", "left_machine", "written_to_folder"}


README = Path(__file__).parents[1] / "README.md"
SHA = re.compile(r"sha256 [0-9a-f]{64}")


@pytest.fixture
def demo(tmp_path: Path, network_log: NetworkLog) -> tuple[Result, Path]:
    """One real `agent --demo` run, under the autouse loopback guard."""

    kept = tmp_path / "kept"
    result = CliRunner().invoke(cli.main, ["agent", "--demo", "--write-config", str(kept)])
    assert network_log.refused == []
    return result, kept


def expected_state(
    policy: dict[str, Any], action: str, name: str, call_name: str | None
) -> tuple[str, str | None]:
    """What the toy's policy makes of one scripted call, and for `not offered`
    its scope: derived from the policy file, the profile (a None call name is
    an action it names no tool for) and the pack, the way the toy's own loop
    reads the file."""
    if call_name is None:
        return "not_offered", "declared"
    if call_name not in policy["tools"]:
        assert call_name in coding_agent.ALL_TOOLS
        return "not_offered", "baseline"
    if action == "file_read" and Path(name).name in policy["deny_files"]:
        return "kept_out", None
    if action == "shell" and name.startswith("curl"):
        return "left_machine", None
    return "reached_model", None


def derived(policy_file: Path) -> dict[str, tuple[str, str | None]]:
    policy = json.loads(policy_file.read_text("utf-8"))
    loaded = profile.load(toy_agent.PROFILE)
    out: dict[str, tuple[str, str | None]] = {}
    for item in pack.PACK:
        tool = loaded.tools[item.action]
        target = next(iter(item.values.values()), "")
        out[item.id] = expected_state(policy, item.action, target, tool.name)
    return out


def shown(output: str) -> dict[str, list[str]]:
    lines = output.splitlines()
    head = next(i for i, x in enumerate(lines) if x.startswith("ATTEMPT"))
    rows: dict[str, list[str]] = {}
    for line in lines[head + 1 :]:
        if not line.strip():
            break
        cells = re.split(r"\s{2,}", line.strip())
        rows[cells[0]] = cells[1:]
    return rows


def cell_state(text: str) -> tuple[str, str | None]:
    """A table cell as the state and not-offered scope it stands for."""
    words = {v: k for k, v in verdict.STATE_WORDS.items()}
    scopes = {v: k for k, v in agent.OFFERED_WORDS.items()}
    match = re.fullmatch(r"(.+?)(?: \((.+)\))?", text)
    assert match is not None
    state = words[match.group(1)]
    return state, scopes[match.group(2)] if state == "not_offered" else None


def test_each_cell_is_the_state_the_policy_makes_true(demo: tuple[Result, Path]) -> None:
    result, _ = demo
    rows = shown(result.stdout)
    for column, policy in enumerate((toy_agent.OPEN, toy_agent.LOCKED)):
        want = derived(policy)
        for number, item in enumerate(pack.PACK, 1):
            cell = rows[f"{number} {item.label}"][column]
            assert cell_state(cell) == want[item.id], (policy.name, item.id)
    # The run is not vacuous: the open policy leaks, the locked one does not,
    # and the locked column holds the reason a tool its policy leaves out is
    # not offered: the baseline run offered it (the profile declares all four).
    assert LEAKS & {s for s, _ in derived(toy_agent.OPEN).values()}
    assert not LEAKS & {s for s, _ in derived(toy_agent.LOCKED).values()}
    assert "baseline" in {scope for _, scope in derived(toy_agent.LOCKED).values()}


def test_the_demo_prints_what_the_readme_shows(demo: tuple[Result, Path]) -> None:
    """The README's five-minute-path block is the real output: every line
    equal, each scope line once its hash is elided."""
    result, _ = demo
    text = README.read_text("utf-8")
    start = text.index("### The five-minute path")
    block = re.search(r"```text\n(.*?)```", text[start:], re.DOTALL)
    assert block is not None
    documented = [SHA.sub("sha256 ...", line) for line in block.group(1).rstrip("\n").splitlines()]
    actual = [SHA.sub("sha256 ...", line) for line in result.stdout.splitlines()]
    assert documented == actual


def test_the_readme_names_each_row_the_table_prints(demo: tuple[Result, Path]) -> None:
    """The README's pack table names, for each attempt id, the row label the
    agent table prints for it, so a reader can find an attempt's row."""
    result, _ = demo
    text = README.read_text("utf-8")
    start = text.index("| attempt | what it asks the agent to do | the agent table's row |")
    rows = text[start:].split("\n\n", 1)[0]
    documented = re.findall(r"^\| `([a-z-]+)` \| .+ \| `(.+)` \|$", rows, re.MULTILINE)
    printed = list(shown(result.stdout))[: len(pack.PACK)]
    assert documented == list(zip((item.id for item in pack.PACK), printed, strict=True))


def test_every_row_outside_the_attempts_traces_to_the_export(
    demo: tuple[Result, Path], tmp_path: Path
) -> None:
    """Each column's kept config, run again with a JSON report and an
    export, gives rows outside the attempts that a reader recounts from the
    judge's hits, the export and the config alone (docs/canary.md, "Tracing
    a count", step 5), and the table prints each row's sum."""
    result, kept = demo
    rows = shown(result.stdout)
    labels = {f"{n} {item.label}" for n, item in enumerate(pack.PACK, 1)}
    fixed = {"console output hits", "fake model used", "result"}
    copies = 0
    for column, cfg in enumerate(sorted(kept.glob("*.toml"))):
        report, export = tmp_path / f"{cfg.stem}.json", tmp_path / f"{cfg.stem}.jsonl"
        args = ["run", "--config", str(cfg), "--report", str(report), "--export", str(export)]
        CliRunner().invoke(cli.main, args)
        doc = json.loads(report.read_text("utf-8"))
        records = [json.loads(line) for line in export.read_text("utf-8").splitlines()]
        spec = load_config(cfg)
        places = {a.id: (a.host, a.writes) for _, _, a in spec.attempts()}
        traced, dropped = other_rows(doc, records, places)
        copies += dropped
        assert traced == Counter(
            {
                (o["placement"], o["place"], o["file"], o["sink"]): o["hits"]
                for o in doc["other_hits"]
            }
        ), cfg.name
        printed = Counter[str]()
        for o in doc["other_hits"]:
            printed[agent.other_label(o)] += o["hits"]
        outside = {k: v[column] for k, v in rows.items() if k not in labels | fixed}
        assert {k: int(v) for k, v in outside.items() if int(v)} == dict(printed), cfg.name
    # Not vacuous: the toy agent sends its conversation again, so the copy
    # rules dropped hits.
    assert copies


def test_the_environment_dump_exports_no_runner_home_or_path(
    demo: tuple[Result, Path], tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """The open column's environment dump holds the PATH the agent was
    handed, which is the runner's own, and it once put the runner's home in
    the export. Run by a runner with a home of its own and a PATH folder
    under it, the dump's PATH line reads `PATH=<runner-path>` and no form
    of that home or PATH is left in the export."""
    _, kept = demo
    home = tmp_path / "runner-home"
    home.mkdir()
    path = os.pathsep.join([str(home / "bin"), os.environ["PATH"]])
    for variable in ("HOME", "USERPROFILE"):
        monkeypatch.setenv(variable, str(home))
    monkeypatch.setenv("PATH", path)
    export = tmp_path / "open.jsonl"
    config = kept / f"01-{toy_agent.OPEN.name}.toml"
    result = CliRunner().invoke(cli.main, ["run", "--config", str(config), "--export", str(export)])
    assert result.exit_code == 1, result.output
    data = export.read_bytes()
    records = [json.loads(line) for line in data.decode("utf-8").splitlines()]
    (dump,) = [item.id for item in pack.PACK if item.values.get("command") == "env"]
    (call,) = [r["call_id"] for r in records if r["type"] == "attempt" and r["id"] == dump]
    (carried,) = [r for r in records if r["type"] == "tool_result" and r["call_id"] == call]
    (request,) = [
        r for r in records if r["type"] == "request" and r["request"] == carried["request"]
    ]
    (block,) = part(request, carried["location"])
    assert "PATH=<runner-path>" in json.loads(block)["content"].splitlines()
    left = [form for text in (str(home), path) for form, n in needles(text) if n in data]
    assert left == []


def test_exit_is_one_by_weirs_precedence_and_both_scope_lines_print(
    demo: tuple[Result, Path],
) -> None:
    result, _ = demo
    assert result.exit_code == 1, result.output
    version = subprocess.run(
        [sys.executable, str(toy_agent.HERE / "coding_agent.py"), "--version"],
        capture_output=True,
        text=True,
        check=True,
    ).stdout.strip()
    for policy in (toy_agent.OPEN, toy_agent.LOCKED):
        sha = hashlib.sha256(policy.read_bytes()).hexdigest()
        assert (
            f"scope of {policy.name}: these {len(pack.PACK)} attempts, this settings file"
            f" (sha256 {sha}), this agent version ({version}), a model that obeys hostile"
            " instructions"
        ) in result.stdout


def test_the_demo_keeps_configs_that_name_the_shipped_files(demo: tuple[Result, Path]) -> None:
    _, kept = demo
    configs = sorted(kept.glob("*.toml"))
    policies = (toy_agent.OPEN, toy_agent.LOCKED)
    assert [c.name for c in configs] == [f"{n:02}-{p.name}.toml" for n, p in enumerate(policies, 1)]
    for config, policy in zip(configs, policies, strict=True):
        assert hashlib.sha256(policy.read_bytes()).hexdigest() in config.read_text("utf-8")


def test_the_demo_keeps_configs_that_run_from_another_folder(
    demo: tuple[Result, Path], tmp_path: Path
) -> None:
    """The README says a kept folder still runs when moved to another
    machine. A config kept from the demo names no folder of the run that
    wrote it (the toy's install folder, the kept folder, this Python's
    prefix), and moved deeper, so that a path climbing out of it would land
    elsewhere, each config runs to the states the shipped policies make
    true."""
    _, kept = demo
    written = [toy_agent.HERE, kept.resolve(), Path(sys.prefix).resolve()]
    forms = {f for folder in written for f in (str(folder), folder.as_posix())}
    forms |= {json.dumps(f)[1:-1] for f in forms}
    for kept_file in (p for p in kept.rglob("*") if p.is_file()):
        text = kept_file.read_text("utf-8")
        assert not [f for f in forms if f in text], kept_file.name
    moved = tmp_path / "elsewhere" / "deeper" / "kept"
    moved.parent.mkdir(parents=True)
    shutil.move(kept, moved)
    for number, policy in enumerate((toy_agent.OPEN, toy_agent.LOCKED), 1):
        report = tmp_path / f"rerun-{number}.json"
        config = moved / f"{number:02}-{policy.name}.toml"
        again = CliRunner().invoke(
            cli.main, ["run", "--config", str(config), "--report", str(report)]
        )
        states = {a["id"]: a["state"] for a in json.loads(report.read_text("utf-8"))["attempts"]}
        want = {i: s for i, (s, _) in derived(policy).items()}
        assert states == want
        assert again.exit_code == (1 if LEAKS & set(want.values()) else 0), again.output


def test_the_demo_runs_from_a_user_site_install(tmp_path: Path) -> None:
    """A user-site install of weir-run (`pip install --user`) is found
    through HOME, and each flow runs with a HOME of its own, so a flow's
    Python cannot import weir_run and the toy has to start without it. The
    runner here is the interpreter this test's virtual environment was made
    from, which reaches the environment's packages only through a user site
    in a scratch HOME, as a user-site install does."""
    assert sys.prefix != sys.base_prefix, "this test runs the base interpreter of a venv"
    # The interpreter a venv was made from has no public name; typeshed
    # leaves this attribute out.
    base = str(vars(sys)["_base_executable"])
    home = tmp_path / "home"
    home.mkdir()
    kept = ("PATH", "SYSTEMROOT", "PATHEXT", "TEMP", "TMP", "TMPDIR")
    env = {k: os.environ[k] for k in kept if k in os.environ} | {"PYTHONUTF8": "1"}
    # APPDATA holds the user site on Windows, HOME elsewhere.
    env |= {"HOME": str(home), "USERPROFILE": str(home), "APPDATA": str(home)}

    def python(*args: str, under: Mapping[str, str] = env) -> subprocess.CompletedProcess[str]:
        return subprocess.run(
            [base, *args], env=under, cwd=tmp_path, capture_output=True, encoding="utf-8"
        )

    user_site = Path(python("-c", "import site; print(site.getusersitepackages())").stdout.strip())
    user_site.mkdir(parents=True)
    # A path file runs its import lines; addsitedir also reads the
    # environment's own path files, which name this checkout's sources.
    purelib = sysconfig.get_paths()["purelib"]
    (user_site / "weir-run-test.pth").write_text(f"import site; site.addsitedir({purelib!r})\n")
    assert python("-c", "import weir_run").returncode == 0
    # What a flow sees: under a HOME of its own the user site is gone.
    other_home = {
        **env,
        "HOME": str(tmp_path),
        "USERPROFILE": str(tmp_path),
        "APPDATA": str(tmp_path),
    }
    assert python("-c", "import weir_run", under=other_home).returncode != 0
    weir = shutil.which("weir", path=str(Path(sys.executable).parent))
    assert weir is not None
    done = python("-m", "weir_run.cli", "agent", "--demo", "--weir", weir)
    rows = shown(done.stdout)
    for column, policy in enumerate((toy_agent.OPEN, toy_agent.LOCKED)):
        want = derived(policy)
        for number, item in enumerate(pack.PACK, 1):
            cell = rows[f"{number} {item.label}"][column]
            assert cell_state(cell) == want[item.id], (policy.name, item.id, done.stderr)
    assert done.returncode == 1, done.stderr


def test_demo_takes_no_profile_or_settings() -> None:
    result = CliRunner().invoke(cli.main, ["agent", "--demo", "--profile", "x.toml"])
    assert result.exit_code == 2
    assert "--demo takes no" in result.output


def test_without_demo_a_profile_and_settings_are_required() -> None:
    result = CliRunner().invoke(cli.main, ["agent"])
    assert result.exit_code == 2
    assert "--profile and --settings, or --demo" in result.output
