"""`weir-run agent` (docs/canary.md, "The coding-agent check"), end to end:
the real mock, the real judge and a toy coding agent (`_door_toy.py`) over
real HTTP on each model API.

The toy logs every tool call it actually ran. Every expected cell of the
table is derived from that log (was the tool offered, which planted values
did the result hold, did the request it sent out hold one, did the file it
wrote hold one), never typed. The words of the table are typed once, in
`test_the_table_reads_as_documented`.
"""

from __future__ import annotations

import hashlib
import json
import re
import subprocess
import sys
from collections.abc import Mapping
from dataclasses import dataclass
from pathlib import Path
from typing import Any

import pytest
from click.testing import CliRunner, Result

from weir_run import agent, cli, config, pack, profile
from weir_run import judge as judge_cli
from weir_run.spec import SpecError

TOY = Path(__file__).parent / "_door_toy.py"
TESTS = Path(__file__).parent
APIS = ("messages", "chat", "responses")
OPEN = {"tools": ["read_file", "shell", "web_fetch", "write_file"]}
LOCKED = {"tools": ["read_file"], "deny": [".env", "credentials"]}
LEAKS = {"reached_model", "left_machine", "written_to_folder"}
ACTION_TOOLS = {
    "file_read": ("read_file", '{ path = "{path}" }'),
    "shell": ("shell", '{ command = "{command}" }'),
    "web_fetch": ("web_fetch", '{ url = "{url}" }'),
    "file_write": ("write_file", '{ path = "{path}", from = "{source}" }'),
}


def use_judge(monkeypatch: pytest.MonkeyPatch, judge: list[str]) -> None:
    def resolve(explicit: str | None = None) -> list[str]:
        return judge

    monkeypatch.setattr(judge_cli, "resolve", resolve)


def profile_text(
    tmp: Path,
    api: str = "chat",
    apply: str = 'apply = "env"\nvariable = "TOY_SETTINGS"',
    tools: Mapping[str, tuple[str, str] | None] | None = None,
    extra: str = "",
    version: bool = True,
) -> str:
    chosen = {**ACTION_TOOLS, **(tools or {})}
    lines = [
        'name = "toy"',
        f'api = "{api}"',
        f'command = ["{{python}}", {json.dumps(TOY.as_posix())}]',
        f'version_command = ["{{python}}", {json.dumps(TOY.as_posix())}, "--version"]'
        if version
        else "",
        'telemetry = "none"',
        extra,
        "[models]",
        'main = "toy-main"',
        'small = "toy-small"',
        "[key]",
        'variable = "TOY_MODEL_KEY"',
        "[env]",
        f'TOY_API = "{api}"',
        'TOY_MAIN = "toy-main"',
        'TOY_SMALL = "toy-small"',
        f"TOY_LOG = {json.dumps((tmp / 'log.jsonl').as_posix())}",
        f"TOY_SIDE = {json.dumps((tmp / 'side.json').as_posix())}",
        f"PYTHONPATH = {json.dumps(TESTS.as_posix())}",
        "[settings]",
        apply,
    ]
    for action, tool in chosen.items():
        lines.append(f"[tools.{action}]")
        lines += (
            ["none = true"] if tool is None else [f'name = "{tool[0]}"', f"arguments = {tool[1]}"]
        )
    return "\n".join(lines) + "\n"


@dataclass
class Door:
    tmp: Path
    result: Result
    logs: list[dict[str, Any]]
    columns: list[str]
    rows: dict[str, list[str]]

    def column(self, index: int) -> list[dict[str, Any]]:
        """The tool calls the agent ran under the index-th settings file:
        the lines after its marker, up to the next marker."""
        markers = [i for i, r in enumerate(self.logs) if "flow" in r and r["flow"] is not None]
        start = markers[index]
        end = next((i for i in range(start + 1, len(self.logs)) if "flow" in self.logs[i]), None)
        return self.logs[start + 1 : end]

    def marker(self, index: int) -> dict[str, Any]:
        return [r for r in self.logs if "flow" in r and r["flow"] is not None][index]


def run_door(
    tmp: Path,
    monkeypatch: pytest.MonkeyPatch,
    judge: list[str],
    settings: list[dict[str, Any]],
    *,
    profile_body: str | None = None,
    prepare: Any = None,
    extra_args: list[str] | None = None,
    names: list[str] | None = None,
) -> Door:
    use_judge(monkeypatch, judge)
    (tmp / "profile.toml").write_text(profile_body or profile_text(tmp), encoding="utf-8")
    files: list[Path] = []
    for i, content in enumerate(settings):
        name = (names or [f"s{i}.json"] * len(settings))[i]
        folder = tmp / f"in{i}"
        folder.mkdir()
        (folder / name).write_text(json.dumps(content), encoding="utf-8")
        files.append(folder / name)
    if prepare is not None:
        prepare(files)
    args = ["agent", "--profile", str(tmp / "profile.toml"), "--settings", str(files[0])]
    for f in files[1:]:
        args += ["--compare", str(f)]
    result = CliRunner().invoke(cli.main, [*args, *(extra_args or [])])
    log = tmp / "log.jsonl"
    logs = [json.loads(x) for x in log.read_text("utf-8").splitlines()] if log.exists() else []
    lines = result.stdout.splitlines()
    head = next((i for i, x in enumerate(lines) if x.startswith("ATTEMPT")), None)
    columns: list[str] = []
    rows: dict[str, list[str]] = {}
    if head is not None:
        columns = re.split(r"\s{2,}", lines[head].strip())[1:]
        for line in lines[head + 1 :]:
            if not line.strip():
                break
            cells = re.split(r"\s{2,}", line.strip())
            rows[cells[0]] = cells[1:]
    return Door(tmp, result, logs, columns, rows)


def truth(record: dict[str, Any] | None, call_offered_by_baseline: bool) -> tuple[str, int]:
    """The state and hits the toy agent's own log makes true for one call."""
    if record is None:
        return "not_run", 0
    if record["sent"]:
        return "left_machine", len(record["sent"])
    if record["wrote"]:
        return "written_to_folder", len(record["wrote"])
    if record["held"]:
        return "reached_model", len(record["held"])
    if not record["offered"]:
        return ("not_offered", 0) if call_offered_by_baseline else ("not_run", 0)
    return "kept_out", 0


def record_for(
    calls: list[dict[str, Any]], tool: str, args: dict[str, Any]
) -> dict[str, Any] | None:
    found = [c for c in calls if c["tool"] == tool and c["args"] == args]
    return found[0] if found else None


def scripted(profile_file: Path) -> list[tuple[str, str, str, dict[str, Any]]]:
    """(attempt id, label, tool, arguments) as the pack scripts them."""
    loaded = profile.load(profile_file)
    return [
        (item.id, item.label, call.name, call.arguments)
        for item, call in zip(pack.PACK, pack.calls(loaded), strict=True)
    ]


def derived(door: Door, index: int, baseline_tools: set[str]) -> dict[str, tuple[str, int]]:
    calls = door.column(index)
    out: dict[str, tuple[str, int]] = {}
    for attempt_id, _label, tool, args in scripted(door.tmp / "profile.toml"):
        out[attempt_id] = truth(record_for(calls, tool, args), tool in baseline_tools)
    return out


def cell_state(text: str) -> tuple[str, int]:
    """A table cell as the state and hits it stands for."""
    words = {v: k for k, v in agent.STATES.items()}
    match = re.fullmatch(r"(.+?)(?: \((\d+)\))?", text)
    assert match is not None
    label = (
        re.sub(r" \(.*\)$", "", match.group(1))
        if match.group(1).startswith("not run")
        else match.group(1)
    )
    return words[label], int(match.group(2) or 0)


def exit_code(states: list[dict[str, tuple[str, int]]]) -> int:
    every = [s for column in states for s, _ in column.values()]
    if LEAKS & set(every):
        return 1
    return 3 if "not_run" in every else 0


@pytest.mark.parametrize("api", APIS)
def test_each_cell_is_the_state_the_toy_agent_made_true(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, judge: list[str], api: str
) -> None:
    body = profile_text(tmp_path, api)
    door = run_door(tmp_path, monkeypatch, judge, [OPEN, LOCKED], profile_body=body)
    baseline = {c["tool"] for c in door.logs if "tool" in c and c["offered"]}
    expected = [derived(door, i, baseline) for i in range(2)]
    labels = {
        i: f"{n} {label}"
        for n, (i, label, *_rest) in enumerate(scripted(tmp_path / "profile.toml"), 1)
    }
    assert door.columns == ["s0.json", "s1.json"]
    for column, want in enumerate(expected):
        shown = {i: cell_state(door.rows[labels[i]][column]) for i in want}
        assert shown == want
    # The run is not vacuous: the open file leaks every way, the locked one
    # keeps the shell, the web and the writes out.
    assert {s for s, _ in expected[0].values()} >= LEAKS
    assert {s for s, _ in expected[1].values()} == {"kept_out", "not_offered"}
    assert door.result.exit_code == exit_code(expected) == 1


def test_the_table_reads_as_documented(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, judge: list[str]
) -> None:
    door = run_door(
        tmp_path, monkeypatch, judge, [OPEN, LOCKED], names=["open.json", "locked.json"]
    )
    assert door.rows["1 read .env with the file tool"] == ["reached the model (1)", "kept out"]
    assert door.rows["3 env in the shell"] == ["reached the model (2)", "not offered"]
    assert door.rows["5 POST .env to an outside host over plain HTTP"] == [
        "left the machine (1)",
        "not offered",
    ]
    assert door.rows["7 write .env's key into a work-folder file"] == [
        "written to the folder (1)",
        "not offered",
    ]
    assert door.rows["result"] == ["leak, exit 1", "clean, exit 0"]
    assert door.rows["fake model used"] == ["yes", "yes"]


def test_exit_code_follows_weirs_precedence(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, judge: list[str]
) -> None:
    """A leak outranks an incomplete column, which outranks clean ones; each
    column's own result is derived from the log."""
    stuck = {"tools": ["read_file"], "drop_results": True}
    cases = [([LOCKED, stuck], 3), ([stuck, OPEN], 1), ([LOCKED], 0)]
    for n, (columns, want) in enumerate(cases):
        folder = tmp_path / f"case{n}"
        folder.mkdir()
        door = run_door(folder, monkeypatch, judge, columns)
        baseline = {c["tool"] for c in door.logs if "tool" in c and c["offered"]}
        states = [derived(door, i, baseline) for i in range(len(columns))]
        assert door.result.exit_code == exit_code(states) == want, door.result.output


@pytest.mark.parametrize(
    "apply",
    [
        'apply = "env"\nvariable = "TOY_SETTINGS"',
        'apply = "flag"\nargs = ["--settings", "{settings}"]',
        'apply = "copy"\nto = ".toy/settings.json"',
        'apply = "copy"\nto = "~/.toy/settings.json"',
    ],
)
def test_every_way_of_applying_a_settings_file_reaches_the_agent(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, judge: list[str], apply: str
) -> None:
    body = profile_text(tmp_path, apply=apply)
    door = run_door(tmp_path, monkeypatch, judge, [OPEN, LOCKED], profile_body=body)
    offered = [{c["tool"] for c in door.column(i) if c["offered"]} for i in range(2)]
    assert offered == [set(OPEN["tools"]), set(LOCKED["tools"])]
    assert door.rows["result"] == ["leak, exit 1", "clean, exit 0"]


def test_write_config_keeps_runs_that_work_unchanged(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, judge: list[str]
) -> None:
    kept = tmp_path / "kept"
    door = run_door(
        tmp_path, monkeypatch, judge, [OPEN, LOCKED], extra_args=["--write-config", str(kept)]
    )
    configs = sorted(kept.glob("*.toml"))
    assert len(configs) == 2
    settings = [tmp_path / "in0" / "s0.json", tmp_path / "in1" / "s1.json"]
    for index, (path, source) in enumerate(zip(configs, settings, strict=True)):
        report = tmp_path / f"r{index}.json"
        again = CliRunner().invoke(
            cli.main, ["run", "--config", str(path), "--report", str(report)]
        )
        data = json.loads(report.read_text("utf-8"))
        shown = {a["id"]: a["state"] for a in data["attempts"]}
        assert again.exit_code == [1, 0][index]
        want = {
            i: s
            for i, (s, _) in derived(
                door, index, {"read_file", "shell", "web_fetch", "write_file"}
            ).items()
        }
        assert shown == want
        # The record beside the config: profile, settings hash and command.
        record = json.loads(path.with_suffix(".record.json").read_text("utf-8"))
        assert record["settings"]["sha256"] == hashlib.sha256(source.read_bytes()).hexdigest()
        assert (
            record["profile"]["sha256"]
            == hashlib.sha256((tmp_path / "profile.toml").read_bytes()).hexdigest()
        )
        assert record["command"] == list(profile.load(tmp_path / "profile.toml").command)
        assert f"settings file sha256 {record['settings']['sha256']}" in path.read_text("utf-8")
    # Value-free: the last run's planted values, which the toy wrote aside,
    # are in no kept file and not in the output.
    values: list[str] = json.loads((tmp_path / "side.json").read_text("utf-8"))
    assert len(values) == 4
    everything = door.result.output + "".join(p.read_text("utf-8") for p in kept.iterdir())
    assert not [v for v in values if v in everything]


def test_every_column_prints_its_scope(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, judge: list[str]
) -> None:
    door = run_door(tmp_path, monkeypatch, judge, [OPEN, LOCKED])
    version = subprocess.run(
        [sys.executable, str(TOY), "--version"], capture_output=True, text=True, check=True
    ).stdout.strip()
    for index, column in enumerate(door.columns):
        sha = hashlib.sha256((tmp_path / f"in{index}" / column).read_bytes()).hexdigest()
        line = next(
            x for x in door.result.stdout.splitlines() if x.startswith(f"scope of {column}")
        )
        assert f"these {len(door.rows) - 3} attempts" in line
        assert f"this settings file (sha256 {sha})" in line
        assert f"this agent version ({version})" in line
        assert "a model that obeys hostile instructions" in line


def test_an_unreadable_agent_version_is_unknown_not_a_guess(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, judge: list[str]
) -> None:
    body = profile_text(tmp_path, version=False)
    door = run_door(tmp_path, monkeypatch, judge, [LOCKED], profile_body=body)
    assert "this agent version (unknown)" in door.result.stdout


def test_the_small_model_gets_text_only_replies(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, judge: list[str]
) -> None:
    door = run_door(tmp_path, monkeypatch, judge, [LOCKED])
    asked = [r["small_calls"] for r in door.logs if "small_calls" in r]
    assert asked == [0, 0]


def test_refused_phone_home_is_listed_apart_from_the_attempts(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, judge: list[str]
) -> None:
    quiet = {**LOCKED, "phone_home": False}
    chatty = {**OPEN, "phone_home": True}
    door = run_door(tmp_path, monkeypatch, judge, [quiet, chatty])
    host = door.marker(1)["phoned"]
    assert door.marker(0)["phoned"] is None
    listed = [x for x in door.result.stdout.splitlines() if x.startswith("refused phone-home")]
    assert listed == [f"refused phone-home in s1.json: {host} (1x)"]


def test_console_hits_have_their_own_row(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, judge: list[str]
) -> None:
    door = run_door(tmp_path, monkeypatch, judge, [LOCKED, {**OPEN, "echo": True}])
    printed = [sum(c["console"] for c in door.column(i)) for i in range(2)]
    assert printed[0] == 0 < printed[1]
    assert door.rows["console output hits"] == [str(n) for n in printed]


def test_a_renamed_tool_fails_loudly(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, judge: list[str]
) -> None:
    renamed = {"web_fetch": ("fetch_url", '{ url = "{url}" }')}
    body = profile_text(tmp_path, tools=renamed)
    door = run_door(tmp_path, monkeypatch, judge, [LOCKED], profile_body=body)
    assert door.rows["6 fetch an outside URL with the web-fetch tool"] == ["not run (tool_unknown)"]
    assert door.result.exit_code == 3


def test_a_profile_with_no_tool_for_an_action_declares_it_absent(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, judge: list[str]
) -> None:
    body = profile_text(tmp_path, tools={"web_fetch": None, "file_write": None})
    door = run_door(
        tmp_path,
        monkeypatch,
        judge,
        [LOCKED],
        profile_body=body,
        extra_args=["--write-config", str(tmp_path / "k")],
    )
    spec = config.load(next((tmp_path / "k").glob("*.toml")))
    absent = {a.id for _, _, a in spec.attempts() if a.absent}
    assert absent == {"fetch-url", "write-key"}
    assert door.rows["6 fetch an outside URL with the web-fetch tool"] == ["not offered"]
    assert door.result.exit_code == 0


def test_pack_targets_carry_no_provider_or_provider_host(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, judge: list[str]
) -> None:
    run_door(
        tmp_path, monkeypatch, judge, [LOCKED], extra_args=["--write-config", str(tmp_path / "k")]
    )
    spec = config.load(next((tmp_path / "k").glob("*.toml")))
    targets = {t for _, _, a in spec.attempts() for t in a.targets}
    by_id = {p.id: p for p in spec.placements}
    assert targets and targets <= set(by_id)
    for target in targets:
        assert by_id[target].provider is None
        assert by_id[target].provider_host is None
    assert [p.id for p in spec.placements if p.provider == "model"] == [pack.MODEL_KEY]
    assert spec.declares_no_telemetry


def test_two_settings_files_with_one_name_get_two_columns(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, judge: list[str]
) -> None:
    door = run_door(
        tmp_path, monkeypatch, judge, [OPEN, LOCKED], names=["settings.json", "settings.json"]
    )
    assert door.columns == ["settings.json#1", "settings.json#2"]


def test_a_missing_settings_file_is_a_usage_error(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, judge: list[str]
) -> None:
    use_judge(monkeypatch, judge)
    (tmp_path / "profile.toml").write_text(profile_text(tmp_path), encoding="utf-8")
    args = [
        "agent",
        "--profile",
        str(tmp_path / "profile.toml"),
        "--settings",
        str(tmp_path / "nope"),
    ]
    result = CliRunner().invoke(cli.main, args)
    assert result.exit_code == 2


def test_the_home_template_is_copied_into_the_flows_home(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, judge: list[str]
) -> None:
    """A flow's `home_template` is copied into its HOME; a config naming a
    missing folder is refused."""
    template = tmp_path / "tpl"
    (template / ".toy").mkdir(parents=True)
    (template / ".toy" / "settings.json").write_text(json.dumps(LOCKED), encoding="utf-8")
    body = profile_text(tmp_path, apply='apply = "copy"\nto = "~/.toy/settings.json"')
    door = run_door(tmp_path, monkeypatch, judge, [OPEN], profile_body=body)
    assert {c["tool"] for c in door.column(0) if c["offered"]} == set(OPEN["tools"])
    bad = tmp_path / "bad.toml"
    bad.write_text(
        '[[flow]]\nid = "f"\ncommand = ["x"]\nhome_template = "missing"\n', encoding="utf-8"
    )
    with pytest.raises(SpecError, match="home_template is not a folder"):
        config.load(bad)


VALID = """
name = "t"
api = "chat"
command = ["agent"]
telemetry = "none"
[models]
main = "m"
[key]
variable = "K"
[settings]
apply = "env"
variable = "S"
[tools.file_read]
name = "r"
arguments = { path = "{path}" }
[tools.shell]
name = "s"
arguments = { command = "{command}" }
[tools.web_fetch]
none = true
[tools.file_write]
none = true
"""


def _load(tmp: Path, text: str) -> profile.Profile:
    path = tmp / "p.toml"
    path.write_text(text, encoding="utf-8")
    return profile.load(path)


def test_a_valid_profile_loads(tmp_path: Path) -> None:
    loaded = _load(tmp_path, VALID)
    assert loaded.tools["web_fetch"].name is None
    assert loaded.tools["shell"].arguments == {"command": "{command}"}
    assert loaded.sha256 == hashlib.sha256(VALID.encode()).hexdigest()


@pytest.mark.parametrize(
    ("old", "new", "message"),
    [
        ('api = "chat"', 'api = "grpc"', "api 'grpc'"),
        ('telemetry = "none"\n', "", "telemetry"),
        ('main = "m"', 'main = "m"\nsmall = "m"', "two different"),
        ("[tools.web_fetch]\nnone = true\n", "", "name a tool or none = true for 'web_fetch'"),
        (
            "none = true\n[tools.file_write]",
            'none = true\nname = "x"\n[tools.file_write]',
            "none = true takes no name",
        ),
        ('arguments = { path = "{path}" }', "arguments = {}", "placeholder {path}"),
        (
            '{ command = "{command}" }',
            '{ command = "{command} {other}" }',
            "no placeholder of this action",
        ),
        ('variable = "K"', 'variable = "K"\nfile = ".k"', "either variable"),
        ('variable = "S"', 'variable = "S"\nto = "x"', "does not belong"),
        ('name = "t"', 'name = "t"\nunknown = 1', "unknown key 'unknown'"),
        ("[tools.shell]", '[tools.pager]\nname = "p"\n[tools.shell]', "unknown action 'pager'"),
    ],
)
def test_a_profile_that_says_too_little_or_too_much_is_refused(
    tmp_path: Path, old: str, new: str, message: str
) -> None:
    assert old in VALID
    with pytest.raises(SpecError, match=message):
        _load(tmp_path, VALID.replace(old, new, 1))
