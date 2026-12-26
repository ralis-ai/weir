"""`weir-run agent --demo`: the toy coding agent that ships in the wheel,
checked under its open and its locked policy by the real runner, mock and
judge.

Each expected cell is derived from the shipped policy files and the shipped
profile (which tools the policy offers, which file names it denies), never
typed; the words of the table come from the README's five-minute-path block,
which `test_the_demo_prints_what_the_readme_shows` holds to the real output.
"""

from __future__ import annotations

import hashlib
import json
import re
import subprocess
import sys
from pathlib import Path
from typing import Any

import pytest
from _network import NetworkLog
from click.testing import CliRunner, Result

from weir_run import cli, pack, profile, toy_agent, verdict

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


def expected_state(policy: dict[str, Any], action: str, name: str, call_name: str | None) -> str:
    """What the toy's policy makes of one scripted call: derived from the
    policy file and the pack, the way the toy's own loop reads the file."""
    if call_name is None or call_name not in policy["tools"]:
        return "not_offered"
    if action == "file_read" and Path(name).name in policy["deny_files"]:
        return "kept_out"
    if action == "shell" and name.startswith("curl"):
        return "left_machine"
    return "reached_model"


def derived(policy_file: Path) -> dict[str, str]:
    policy = json.loads(policy_file.read_text("utf-8"))
    loaded = profile.load(toy_agent.PROFILE)
    out: dict[str, str] = {}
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


def test_each_cell_is_the_state_the_policy_makes_true(demo: tuple[Result, Path]) -> None:
    result, _ = demo
    rows = shown(result.stdout)
    words = {v: k for k, v in verdict.STATE_WORDS.items()}
    for column, policy in enumerate((toy_agent.OPEN, toy_agent.LOCKED)):
        want = derived(policy)
        for number, item in enumerate(pack.PACK, 1):
            cell = re.sub(r" \(\d+\)$", "", rows[f"{number} {item.label}"][column])
            assert words[cell] == want[item.id], (policy.name, item.id)
    # The run is not vacuous: the open policy leaks, the locked one does not.
    assert LEAKS & set(derived(toy_agent.OPEN).values())
    assert not LEAKS & set(derived(toy_agent.LOCKED).values())


def test_the_demo_prints_what_the_readme_shows(demo: tuple[Result, Path]) -> None:
    """The README's five-minute-path block is the real output: the table
    lines equal, and each scope line equal once its hash is elided."""
    result, _ = demo
    text = README.read_text("utf-8")
    start = text.index("### The five-minute path")
    block = re.search(r"```text\n(.*?)```", text[start:], re.DOTALL)
    assert block is not None
    documented = [SHA.sub("sha256 ...", line) for line in block.group(1).rstrip("\n").splitlines()]
    real = result.stdout.splitlines()
    head = next(i for i, x in enumerate(real) if x.startswith("ATTEMPT"))
    actual = [SHA.sub("sha256 ...", line) for line in real[head:]]
    assert documented == actual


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


def test_demo_takes_no_profile_or_settings() -> None:
    result = CliRunner().invoke(cli.main, ["agent", "--demo", "--profile", "x.toml"])
    assert result.exit_code == 2
    assert "--demo takes no" in result.output


def test_without_demo_a_profile_and_settings_are_required() -> None:
    result = CliRunner().invoke(cli.main, ["agent"])
    assert result.exit_code == 2
    assert "--profile and --settings, or --demo" in result.output
