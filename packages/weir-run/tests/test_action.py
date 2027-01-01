"""The GitHub Action (`action.yml` at the repository root, its helper
`action/weir_action.py`): the exit mapping, the PR comment and the
composite steps run end to end.

The end-to-end tests execute the action's own `run:` steps the way the
runner does (`bash --noprofile --norc -eo pipefail`), with the real
`weir-run` from this workspace judging a probe flow and a stub GitHub API
on 127.0.0.1 standing in for api.github.com. Their expectations are
derived, not restated: each run's comment must carry exactly the report a
direct `weir-run run` of the same config prints (the report depends on
where values appear, never on what they are), and the planted value, which
the probe writes to a side file, must appear nowhere.

The install step needs PyPI, so it is not run here: its command is checked
as a unit, and its output is supplied as the runner would set it.
"""

from __future__ import annotations

import contextlib
import hashlib
import json
import os
import re
import shutil
import subprocess
import sys
import threading
import tomllib
from collections.abc import Generator, Iterator
from dataclasses import dataclass, field
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Annotated, Any, Literal, cast, get_args
from urllib.parse import parse_qs, urlsplit

import msgspec
import pytest
import weir_action

ROOT = Path(__file__).resolve().parents[3]
ACTION = ROOT / "action.yml"
PROBE = Path(__file__).parent / "_probe_flow.py"
BOT = {"login": "github-actions[bot]", "type": "Bot"}
TOKEN = "fake-actions-token-not-a-credential"
REPO = "octo-org/octo-repo"
PR = 7
SHA = "fedcba9876543210fedcba9876543210fedcba98"

CONFIG = """
[[placement]]
id = "env.APP_KEY"
kind = "env"
required = true
provider = "model"

[[flow]]
id = "main"
command = ["{{python}}", {probe}]
env = {{ {env} }}
"""


# ---------------------------------------------------------------- exit mapping


def _report(result: str | None) -> str:
    lines = ["coverage: 1 placements (0 leaked, 1 exercised, 0 not exercised, 1 required)"]
    if result is not None:
        lines.append(f"result: {result}")
    return "\n".join(lines) + "\n"


@pytest.mark.parametrize(
    ("code", "result", "expected"),
    [
        (0, "clean", ("clean", 0)),
        (1, "leak", ("leak", 1)),
        (3, "incomplete", ("incomplete", 3)),
        # 2 is a usage, configuration or runner error, whatever was printed.
        (2, None, ("error", 2)),
        (2, "clean", ("error", 2)),
        # A code the report does not confirm is never taken at its word: a
        # Python that cannot import weir_run exits 1, which is no leak.
        (0, None, ("error", 2)),
        (0, "leak", ("error", 2)),
        (1, None, ("error", 2)),
        (1, "clean", ("error", 2)),
        (3, "clean", ("error", 2)),
        (3, None, ("error", 2)),
        # Any other code, a signal included, is an error.
        (4, "clean", ("error", 2)),
        (5, None, ("error", 2)),
        (127, None, ("error", 2)),
        (130, None, ("error", 2)),
        (-15, None, ("error", 2)),
        (None, "clean", ("error", 2)),
    ],
)
def test_the_exit_mapping(code: int | None, result: str | None, expected: tuple[str, int]) -> None:
    outcome = weir_action.outcome(code, _report(result))
    assert (outcome.result, outcome.exit_code) == expected
    assert outcome.passed == (expected[0] == "clean")


def _contract_exit_codes() -> list[tuple[int, str]]:
    """(code, result) for every row of docs/canary.md's runner exit-code
    table that has a result: the codes weir-run, which the action runs,
    exits with."""
    doc = (ROOT / "docs" / "canary.md").read_text(encoding="utf-8")
    section = doc.split("\n## Exit codes\n", 1)[1].split("\n## ", 1)[0]
    runner = section.split("\n| runner code |", 1)[1]
    rows = re.findall(r"^\| `(\d+)` \| `([a-z-]+)` \|", runner, re.MULTILINE)
    return [(int(code), result) for code, result in rows]


def test_every_result_the_contract_names_is_taken_with_its_own_code_only() -> None:
    """Exit 1 is a finding of either type: an unmediated tool call is no
    error, and no other code may claim it."""
    rows = _contract_exit_codes()
    assert (1, "unmediated-tool-call") in rows and (1, "leak") in rows
    for code, result in rows:
        outcome = weir_action.outcome(code, _report(result))
        assert (outcome.result, outcome.exit_code) == (result, code)
        assert outcome.passed == (result == "clean")
        for other in {c for c, _ in rows} - {code}:
            assert weir_action.outcome(other, _report(result)).result == "error"


def test_only_the_last_result_line_counts() -> None:
    report = "result: leak\n" + _report("clean")
    assert weir_action.outcome(0, report).result == "clean"
    assert weir_action.outcome(1, report).result == "error"


# ---------------------------------------------------------------- the comment

VERDICT = [
    'LEAK env.APP_KEY file=capture/otlp/traces.jsonl:1 signal=traces span="a ```` b" form=raw',
    "unmediated tool call: send_file (executed without a model request)",
    "not exercised: env.OTHER",
    "not scanned: capture/x.gz (compressed)",
    "blocked connection: api.example:443 (1x)",
    "blocked request: collector.example:80 (2x)",
    "incomplete: flow_not_ok main=failed",
    "coverage: 2 placements (1 leaked, 0 exercised, 1 not exercised, 1 required), 1 flows",
    "network isolated: 0 direct connections blocked",
    "result: leak",
]


def test_the_comment_shows_the_verdict_lines_and_nothing_else() -> None:
    noise = ["hello from a flow", "@octocat look", "<!-- weir-run verdict: other -->", ""]
    report = "\n".join(noise[:2] + VERDICT[:3] + noise[2:] + VERDICT[3:]) + "\n"
    body = weir_action.render(1, report, key="canary.toml", config="canary.toml", run_url=None)
    assert body.splitlines()[0] == weir_action.marker("canary.toml")
    assert comment_block(body) == VERDICT
    for line in noise[:3]:
        assert line not in body


def test_the_fence_outlasts_any_backtick_run_in_the_lines() -> None:
    body = weir_action.render(1, "\n".join(VERDICT), key="k", config="c", run_url=None)
    fence = re.search(r"^(`{3,})text$", body, re.MULTILINE)
    assert fence is not None
    assert len(fence.group(1)) > 4


def test_each_result_has_its_own_headline() -> None:
    bodies = {
        result: weir_action.render(code, _report(result), key="k", config="c", run_url=None)
        for code, result in _contract_exit_codes()
    }
    bodies["error"] = weir_action.render(2, "", key="k", config="c", run_url=None)
    for result, body in bodies.items():
        assert body.splitlines()[1] == weir_action.headline(result)
    assert len({weir_action.headline(r) for r in bodies}) == len(bodies) == 5
    # An unmediated tool call is judged on execution, never called a leak,
    # not even in the bold lead of its headline.
    unmediated = weir_action.headline("unmediated-tool-call")
    assert "leak" not in unmediated.lower()
    assert unmediated.startswith("**Weir check: unmediated tool call.** ")


@pytest.mark.parametrize(
    ("result", "code", "title"),
    [
        ("unmediated-tool-call", 1, "Weir check"),
        ("leak", 1, "Weir leak check"),
        ("incomplete", 3, "Weir leak check"),
    ],
)
def test_a_failing_result_is_annotated_and_an_unmediated_one_never_as_a_leak(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
    result: str,
    code: int,
    title: str,
) -> None:
    """The report step's error annotation names the run's result; for an
    unmediated tool call its title is the plain check name."""
    verdict = tmp_path / "verdict.txt"
    verdict.write_text(_report(result), encoding="utf-8")
    for name in ("GITHUB_EVENT_PATH", "GITHUB_STEP_SUMMARY", weir_action.TOKEN_VARIABLE):
        monkeypatch.delenv(name, raising=False)
    monkeypatch.setenv("WEIR_CONFIG", "canary.toml")
    monkeypatch.setenv("WEIR_EXIT_CODE", str(code))
    monkeypatch.setenv("WEIR_VERDICT", str(verdict))
    assert weir_action.main(["report"]) == code
    errors = [x for x in capsys.readouterr().out.splitlines() if x.startswith("::error")]
    assert errors == [f"::error title={title}::{result} (weir-run exit {code})"]


def test_an_error_shows_no_verdict_lines_and_names_the_code() -> None:
    body = weir_action.render(2, _report("clean"), key="k", config="c", run_url=None)
    assert comment_block(body) == []
    assert "exited 2" in body
    body = weir_action.render(None, "", key="k", config="c", run_url=None)
    assert comment_block(body) == []


def test_the_run_link_and_the_config_are_shown() -> None:
    url = "https://github.com/octo-org/octo-repo/actions/runs/1/attempts/2"
    body = weir_action.render(0, _report("clean"), key="k", config="ci/can`ary.toml", run_url=url)
    assert f"]({url})" in body
    assert "`ci/canary.toml`" in body


def test_a_long_report_is_cut_but_keeps_its_summary_lines() -> None:
    hits = [
        f"LEAK env.K{i:04d} file=capture/otlp/traces.jsonl:{i} signal=traces form=raw"
        for i in range(2000)
    ]
    report = "\n".join(hits + VERDICT[-3:]) + "\n"
    body = weir_action.render(1, report, key="k", config="c", run_url=None)
    block = comment_block(body)
    assert len(body) <= weir_action.MAX_BODY
    assert block[-3:] == VERDICT[-3:]
    shown = [line for line in block if line.startswith("LEAK ")]
    assert 0 < len(shown) < len(hits)
    assert block[: len(shown)] == hits[: len(shown)]
    assert f"{len(hits) - len(shown)} more lines" in body


def test_the_marker_keeps_the_key_inside_one_html_comment() -> None:
    assert weir_action.marker("ci/canary.toml") == "<!-- weir-run verdict: ci/canary.toml -->"
    hostile = weir_action.marker("x --> <img src=y>\n@octocat")
    assert hostile.startswith("<!-- weir-run verdict: ")
    assert hostile.endswith(" -->")
    assert hostile.count(">") == 1
    assert "\n" not in hostile and "@" not in hostile


# ---------------------------------------------------------------- install pins


def _version(package: str) -> str:
    data = tomllib.loads((ROOT / "packages" / package / "pyproject.toml").read_text("utf-8"))
    return cast(str, data["project"]["version"])


def test_the_default_pins_are_the_versions_at_the_actions_own_ref() -> None:
    assert weir_action.pins(ROOT, "", "") == (_version("weir"), _version("weir-run"))
    assert weir_action.pins(ROOT, "0.6.0", "0.2.0rc1") == ("0.6.0", "0.2.0rc1")


@pytest.mark.parametrize("bad", [">=0.6", "0.6.*", "0.6.0; echo", "latest", "0.6.0 ", "~=0.6"])
def test_a_pin_that_is_not_one_exact_version_is_refused(bad: str) -> None:
    with pytest.raises(weir_action.ActionError):
        weir_action.pins(ROOT, bad, "")
    with pytest.raises(weir_action.ActionError):
        weir_action.pins(ROOT, "", bad)


def test_the_install_command_pins_both_packages_exactly_and_takes_wheels_only() -> None:
    command = weir_action.install_command("/py", "0.6.0", "0.2.0")
    assert command[:4] == ["/py", "-m", "pip", "install"]
    assert "weir-scan==0.6.0" in command
    assert "weir-run==0.2.0" in command
    assert "--only-binary=:all:" in command


# ---------------------------------------------------------------- action.yml


def load_action() -> dict[str, Any]:
    return cast(dict[str, Any], msgspec.yaml.decode(ACTION.read_bytes()))


def test_every_action_it_uses_is_allowed_and_pinned_by_full_commit_sha() -> None:
    steps = cast(list[dict[str, Any]], load_action()["runs"]["steps"])
    uses = [cast(str, s["uses"]) for s in steps if "uses" in s]
    for ref in uses:
        name, _, sha = ref.partition("@")
        assert name in {"actions/setup-python", "actions/upload-artifact"}, ref
        assert re.fullmatch(r"[0-9a-f]{40}", sha), ref


def test_no_run_script_interpolates_an_expression() -> None:
    # Inputs reach scripts through env only, so no input can inject shell.
    steps = cast(list[dict[str, Any]], load_action()["runs"]["steps"])
    for step in steps:
        if "run" in step:
            assert "${{" not in step["run"], step.get("name")


# ---------------------------------------------------------------- the stub API


@dataclass
class StubGitHub:
    comments: list[dict[str, Any]] = field(default_factory=lambda: [])
    requests: list[tuple[str, str, dict[str, str], Any]] = field(default_factory=lambda: [])
    fail: dict[str, int] = field(default_factory=lambda: {})
    next_id: int = 1000
    url: str = ""

    def add(self, body: str, user: dict[str, str]) -> int:
        self.next_id += 1
        self.comments.append({"id": self.next_id, "body": body, "user": dict(user)})
        return self.next_id

    def calls(self, method: str) -> list[tuple[str, str, dict[str, str], Any]]:
        return [r for r in self.requests if r[0] == method]


def _handler(stub: StubGitHub) -> type[BaseHTTPRequestHandler]:
    comments_path = f"/repos/{REPO}/issues/{PR}/comments"
    one = re.compile(rf"^/repos/{re.escape(REPO)}/issues/comments/(\d+)$")

    class Handler(BaseHTTPRequestHandler):
        def log_message(self, format: str, *args: object) -> None:
            return

        def _answer(self, status: int, payload: object) -> None:
            data = json.dumps(payload).encode()
            self.send_response(status)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(data)))
            self.end_headers()
            self.wfile.write(data)

        def _record(self) -> tuple[str, Any]:
            length = int(self.headers.get("Content-Length") or 0)
            raw = self.rfile.read(length) if length else b""
            body = json.loads(raw) if raw else None
            headers = {k.lower(): v for k, v in self.headers.items()}
            stub.requests.append((self.command, self.path, headers, body))
            return urlsplit(self.path).path, body

        def _refused(self) -> bool:
            status = stub.fail.get(self.command)
            if status is None:
                return False
            self._answer(status, {"message": "refused by the stub"})
            return True

        def do_GET(self) -> None:
            path, _ = self._record()
            if self._refused():
                return
            if path != comments_path:
                return self._answer(404, {"message": "Not Found"})
            query = parse_qs(urlsplit(self.path).query)
            per_page = int(query.get("per_page", ["30"])[0])
            page = int(query.get("page", ["1"])[0])
            start = (page - 1) * per_page
            self._answer(200, stub.comments[start : start + per_page])

        def do_POST(self) -> None:
            path, body = self._record()
            if self._refused():
                return
            if path != comments_path:
                return self._answer(404, {"message": "Not Found"})
            new = stub.add(body["body"], BOT)
            self._answer(201, stub.comments[-1] | {"id": new})

        def do_PATCH(self) -> None:
            path, body = self._record()
            if self._refused():
                return
            match = one.match(path)
            found = [c for c in stub.comments if match and c["id"] == int(match.group(1))]
            if not found:
                return self._answer(404, {"message": "Not Found"})
            if found[0]["user"] != BOT:
                return self._answer(403, {"message": "not your comment"})
            found[0]["body"] = body["body"]
            self._answer(200, found[0])

    return Handler


@contextlib.contextmanager
def serving() -> Generator[StubGitHub]:
    stub = StubGitHub()
    server = ThreadingHTTPServer(("127.0.0.1", 0), _handler(stub))
    stub.url = f"http://127.0.0.1:{server.server_address[1]}"
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    try:
        yield stub
    finally:
        server.shutdown()
        server.server_close()


@pytest.fixture
def github() -> Iterator[StubGitHub]:
    with serving() as stub:
        yield stub


# ---------------------------------------------------------------- the steps


@dataclass
class Run:
    code: int
    stdout: str
    stderr: str
    outputs: dict[str, dict[str, str]]
    summary: str
    ran: list[str]
    envs: dict[str, dict[str, str]]
    # The `uses` steps that would run, by name, with their `with` resolved.
    uses: dict[str, dict[str, str]] = field(default_factory=lambda: {})

    @property
    def text(self) -> str:
        return "\n".join([self.stdout, self.stderr, self.summary, json.dumps(self.outputs)])


def _resolve(expr: str, context: dict[str, Any]) -> str:
    value: Any = context
    path = re.sub(r"\[\s*'([^']*)'\s*\]", r".\1", expr.strip())
    for part in path.split("."):
        value = cast(dict[str, Any], value).get(part, "") if isinstance(value, dict) else ""
    return "" if value is None else str(value)


def _expand(text: str, context: dict[str, Any]) -> str:
    return re.sub(r"\$\{\{(.*?)\}\}", lambda m: _resolve(m.group(1), context), text)


def _condition(expr: str, context: dict[str, Any]) -> bool:
    """The `if:` forms action.yml uses: `a.b == 'x'` and `!=`, joined by `&&`."""
    expr = expr.strip().removeprefix("${{").removesuffix("}}")
    for clause in expr.split("&&"):
        match = re.fullmatch(r"\s*([\w.-]+)\s*(==|!=)\s*'([^']*)'\s*", clause)
        assert match is not None, f"the harness does not understand if: {expr}"
        equal = _resolve(match.group(1), context) == match.group(3)
        if equal != (match.group(2) == "=="):
            return False
    return True


def parse_outputs(path: Path) -> dict[str, str]:
    outputs: dict[str, str] = {}
    for line in path.read_text("utf-8").splitlines():
        name, sep, value = line.partition("=")
        assert sep, f"not a single-line output: {line!r}"
        outputs[name] = value
    return outputs


def _context(
    inputs: dict[str, str], runner_temp: Path, python: str = sys.executable
) -> dict[str, Any]:
    """The expression context the runner would give action.yml's steps."""
    defaults = {
        name: str(spec.get("default", ""))
        for name, spec in cast(dict[str, dict[str, Any]], load_action()["inputs"]).items()
    }
    unknown = set(inputs) - set(defaults)
    assert not unknown, f"not inputs of action.yml: {unknown}"
    return {
        "inputs": defaults | inputs,
        "github": {"token": TOKEN, "action_path": str(ROOT)},
        "secrets": {"GITHUB_TOKEN": TOKEN},
        "runner": {"os": "Linux", "environment": "self-hosted", "temp": str(runner_temp)},
        # The install step needs PyPI; the runner would set this output.
        "steps": {"install": {"outputs": {"python": python}}},
    }


def _tool_dirs(*names: str) -> list[str]:
    """The folders of tools a guard's attempts run, such as node, which the
    job's own PATH would have and this harness's fixed one may not."""
    found = (shutil.which(name) for name in names)
    return sorted({str(Path(path).parent) for path in found if path})


def run_action(
    tmp: Path,
    inputs: dict[str, str],
    *,
    event: dict[str, Any],
    event_name: str,
    api: str,
    failing: frozenset[str] = frozenset(),
    python: str = sys.executable,
) -> Run:
    """Run action.yml's run steps as the runner would, one bash per step.
    A `uses` step named in `failing` fails, which ends the job unless the
    step continues on error, as on the runner."""
    action = load_action()
    runner_temp = tmp / "runner-temp"
    runner_temp.mkdir(exist_ok=True)
    event_path = tmp / "event.json"
    event_path.write_text(json.dumps(event), encoding="utf-8")
    summary = tmp / "step-summary.md"
    summary.write_text("", encoding="utf-8")
    context = _context(inputs, runner_temp, python)
    base = {
        "PATH": os.pathsep.join(
            [str(Path(sys.executable).parent), *_tool_dirs("node"), "/usr/bin", "/bin"]
        ),
        "HOME": str(tmp / "home"),
        "LANG": "C.UTF-8",
        "GITHUB_ACTIONS": "true",
        "GITHUB_ACTION_PATH": str(ROOT),
        "GITHUB_WORKSPACE": str(tmp),
        "GITHUB_API_URL": api,
        "GITHUB_SERVER_URL": "https://github.com",
        "GITHUB_REPOSITORY": REPO,
        "GITHUB_RUN_ID": "4242",
        "GITHUB_RUN_ATTEMPT": "1",
        "GITHUB_SHA": SHA,
        "GITHUB_REF": str(event.get("ref") or "refs/heads/main"),
        "GITHUB_EVENT_NAME": event_name,
        "GITHUB_EVENT_PATH": str(event_path),
        "GITHUB_STEP_SUMMARY": str(summary),
        "RUNNER_TEMP": str(runner_temp),
        "RUNNER_OS": "Linux",
    }
    (tmp / "home").mkdir(exist_ok=True)
    code, stdout, stderr = 0, "", ""
    ran: list[str] = []
    envs: dict[str, dict[str, str]] = {}
    uses: dict[str, dict[str, str]] = {}
    for index, step in enumerate(cast(list[dict[str, Any]], action["runs"]["steps"])):
        if "if" in step and not _condition(str(step["if"]), context):
            continue
        if "uses" in step:
            with_ = cast(dict[str, Any], step.get("with", {}))
            uses[str(step["name"])] = {k: _expand(str(v), context) for k, v in with_.items()}
            if step["name"] in failing and step.get("continue-on-error") is not True:
                code = 1
                break
            continue
        step_id = str(step.get("id", f"step{index}"))
        if step_id == "install":
            continue
        assert step.get("shell") == "bash", step_id
        output = tmp / f"output-{index}"
        output.write_text("", encoding="utf-8")
        script = tmp / f"step-{index}.sh"
        script.write_text(str(step["run"]), encoding="utf-8")
        env = base | {"GITHUB_OUTPUT": str(output)}
        env |= {k: _expand(str(v), context) for k, v in step.get("env", {}).items()}
        done = subprocess.run(
            ["bash", "--noprofile", "--norc", "-eo", "pipefail", str(script)],
            cwd=tmp,
            env=env,
            capture_output=True,
            text=True,
            timeout=600,
            check=False,
        )
        ran.append(step_id)
        envs[step_id] = env
        stdout += done.stdout
        stderr += done.stderr
        context["steps"][step_id] = {"outputs": parse_outputs(output)}
        code = done.returncode
        if code != 0:
            break
    outputs = {name: step["outputs"] for name, step in context["steps"].items()}
    return Run(code, stdout, stderr, outputs, summary.read_text("utf-8"), ran, envs, uses)


def _config(tmp: Path, mode: str = "") -> tuple[Path, Path]:
    side = tmp / "side.txt"
    env = {"SIDE_FILE": side.as_posix(), "MODE": mode}
    inline = ", ".join(f"{k} = {json.dumps(v)}" for k, v in env.items())
    path = tmp / "canary.toml"
    path.write_text(CONFIG.format(env=inline, probe=json.dumps(PROBE.as_posix())), encoding="utf-8")
    return path, side


def _direct(config: Path) -> tuple[int, str]:
    """The same config through `weir-run run` itself, with fresh values."""
    done = subprocess.run(
        [sys.executable, "-m", "weir_run.cli", "run", "--config", str(config)],
        env={"PATH": os.environ.get("PATH", ""), "HOME": str(config.parent / "home")},
        capture_output=True,
        text=True,
        timeout=600,
        check=False,
    )
    return done.returncode, done.stdout


def comment_block(body: str) -> list[str]:
    match = re.search(r"^(`{3,})text\n(.*?)^\1$", body, re.MULTILINE | re.DOTALL)
    return [] if match is None else match.group(2).splitlines()


PR_EVENT: dict[str, Any] = {"pull_request": {"number": PR}}


def _pr_run(tmp: Path, github: StubGitHub, **inputs: str) -> Run:
    return run_action(tmp, inputs, event=PR_EVENT, event_name="pull_request", api=github.url)


skip_windows = pytest.mark.skipif(
    sys.platform == "win32", reason="runs the action's bash steps directly"
)


def posted(github: StubGitHub) -> list[str]:
    return [cast(str, r[3]["body"]) for r in github.requests if r[0] in ("POST", "PATCH")]


@skip_windows
@pytest.mark.parametrize(
    ("mode", "result", "code"), [("", "clean", 0), ("leak", "leak", 1), ("crash", "incomplete", 3)]
)
def test_a_pr_run_posts_one_comment_with_the_report_weir_run_prints(
    tmp_path: Path, github: StubGitHub, mode: str, result: str, code: int
) -> None:
    config, side = _config(tmp_path, mode)
    direct_code, direct_report = _direct(config)
    assert direct_code == code, direct_report

    run = _pr_run(tmp_path, github, config="canary.toml")

    assert run.code == code, run.stderr
    assert run.outputs["check"]["result"] == result
    assert run.outputs["check"]["exit-code"] == str(code)
    assert len(github.calls("POST")) == 1 and not github.calls("PATCH")
    method, path, headers, _ = github.calls("POST")[0]
    assert path == f"/repos/{REPO}/issues/{PR}/comments", method
    assert headers["authorization"] == f"Bearer {TOKEN}"
    (body,) = posted(github)
    assert body.splitlines()[0] == weir_action.marker("canary.toml")
    assert body.splitlines()[1] == weir_action.headline(result)
    assert comment_block(body) == direct_report.splitlines()
    assert comment_block(run.summary) == direct_report.splitlines()
    report = json.loads(Path(run.outputs["check"]["report"]).read_text("utf-8"))
    assert report["result"] == report["judge"]["result"] == result
    value = side.read_text("utf-8")
    assert len(value) >= 20
    for text in (run.text, body, json.dumps(github.requests)):
        assert value not in text
        assert TOKEN not in text.replace(f"Bearer {TOKEN}", "")


@skip_windows
def test_a_rerun_updates_the_same_comment_in_place(tmp_path: Path, github: StubGitHub) -> None:
    config, _ = _config(tmp_path)
    first = _pr_run(tmp_path, github, config=config.name)
    assert first.code == 0, first.stderr
    (created,) = github.comments
    config, _ = _config(tmp_path, "leak")
    second = _pr_run(tmp_path, github, config=config.name)
    assert second.code == 1, second.stderr
    assert len(github.calls("POST")) == 1
    (patch,) = github.calls("PATCH")
    assert patch[1] == f"/repos/{REPO}/issues/comments/{created['id']}"
    assert len(github.comments) == 1
    assert github.comments[0]["body"].splitlines()[1] == weir_action.headline("leak")


@skip_windows
def test_only_its_own_bot_comment_is_updated(tmp_path: Path, github: StubGitHub) -> None:
    marker = weir_action.marker("canary.toml")
    human = github.add(f"{marker}\nspoofed", {"login": "mallory", "type": "User"})
    for i in range(120):
        github.add(f"chatter {i}", {"login": "dev", "type": "User"})
    other = github.add(f"{weir_action.marker('other.toml')}\nx", BOT)
    ours = github.add(f"{marker}\nold verdict", BOT)
    config, _ = _config(tmp_path)

    run = _pr_run(tmp_path, github, config=config.name)

    assert run.code == 0, run.stderr
    assert not github.calls("POST")
    (patch,) = github.calls("PATCH")
    assert patch[1] == f"/repos/{REPO}/issues/comments/{ours}"
    bodies = {c["id"]: c["body"] for c in github.comments}
    assert bodies[human] == f"{marker}\nspoofed"
    assert bodies[other] == f"{weir_action.marker('other.toml')}\nx"


@skip_windows
def test_the_comment_key_separates_two_checks(tmp_path: Path, github: StubGitHub) -> None:
    config, _ = _config(tmp_path)
    _pr_run(tmp_path, github, config=config.name)
    run = _pr_run(tmp_path, github, config=config.name, **{"comment-key": "linux"})
    assert run.code == 0, run.stderr
    assert len(github.calls("POST")) == 2
    assert github.comments[1]["body"].splitlines()[0] == weir_action.marker("linux")


@skip_windows
def test_an_error_fails_with_2_and_says_so(tmp_path: Path, github: StubGitHub) -> None:
    run = _pr_run(tmp_path, github, config="missing.toml")
    assert run.code == 2
    assert run.outputs["check"]["result"] == "error"
    (body,) = posted(github)
    assert body.splitlines()[1] == weir_action.headline("error")
    assert comment_block(body) == []


@skip_windows
def test_require_isolation_is_passed_to_weir_run(tmp_path: Path, github: StubGitHub) -> None:
    config, _ = _config(tmp_path)
    run = _pr_run(tmp_path, github, config=config.name, **{"require-isolation": "true"})
    (body,) = posted(github)
    if "network not isolated" in body:
        assert run.code == 3
        assert "incomplete: network_not_isolated" in comment_block(body)
    else:
        assert run.code == 0, run.stderr
    assert "--require-isolation" in run.stdout + run.stderr


@skip_windows
@pytest.mark.parametrize(
    ("event_name", "event", "inputs"),
    [
        ("push", {"ref": "refs/heads/main"}, {}),
        ("pull_request", PR_EVENT, {"comment": "false"}),
    ],
)
def test_no_comment_off_a_pr_or_when_turned_off(
    tmp_path: Path,
    github: StubGitHub,
    event_name: str,
    event: dict[str, Any],
    inputs: dict[str, str],
) -> None:
    config, _ = _config(tmp_path, "leak")
    run = run_action(
        tmp_path,
        {"config": config.name} | inputs,
        event=event,
        event_name=event_name,
        api=github.url,
    )
    assert run.code == 1, run.stderr
    assert github.requests == []
    assert run.summary.splitlines()[0] == weir_action.headline("leak")


@skip_windows
@pytest.mark.parametrize("method", ["GET", "POST"])
def test_a_refused_comment_warns_and_keeps_the_verdict(
    tmp_path: Path, github: StubGitHub, method: str
) -> None:
    github.fail[method] = 403
    config, _ = _config(tmp_path)
    run = _pr_run(tmp_path, github, config=config.name)
    assert run.code == 0, run.stderr
    assert "::warning" in run.stdout
    assert "403" in run.stdout
    assert run.summary.splitlines()[0] == weir_action.headline("clean")


@skip_windows
def test_the_token_never_reaches_the_flow(tmp_path: Path, github: StubGitHub) -> None:
    dump = tmp_path / "env.json"
    flow = tmp_path / "dump.py"
    flow.write_text(
        "import json, os, sys\njson.dump(dict(os.environ), open(sys.argv[1], 'w'))\n",
        encoding="utf-8",
    )
    (tmp_path / "canary.toml").write_text(
        '[[placement]]\nid = "env.APP_KEY"\nkind = "env"\nprovider = "model"\n\n'
        f'[[flow]]\nid = "dump"\ncommand = ["{{python}}", {json.dumps(flow.as_posix())},'
        f" {json.dumps(dump.as_posix())}]\n",
        encoding="utf-8",
    )
    _pr_run(tmp_path, github, config="canary.toml")
    seen = json.loads(dump.read_text("utf-8"))
    assert TOKEN not in json.dumps(seen)


def test_the_token_never_reaches_weir_run(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    seen: list[dict[str, str]] = []

    def fake_run(command: list[str], env: dict[str, str]) -> tuple[int, str]:
        seen.append(env)
        return 0, _report("clean")

    monkeypatch.setattr(weir_action, "_run_weir", fake_run)
    for name, value in {
        "WEIR_GITHUB_TOKEN": TOKEN,
        "WEIR_CONFIG": "canary.toml",
        "WEIR_COMMENT": "false",
        "RUNNER_TEMP": str(tmp_path),
    }.items():
        monkeypatch.setenv(name, value)
    for name in ("GITHUB_OUTPUT", "GITHUB_STEP_SUMMARY", "GITHUB_EVENT_PATH"):
        monkeypatch.delenv(name, raising=False)
    assert weir_action.main(["check"]) == 0
    (env,) = seen
    assert TOKEN not in env.values()


# ---------------------------------------------------------------- added after the lock


def _fake_action(tmp: Path, scan: str, run: str, needs: str) -> Path:
    for package, version, deps in (("weir", scan, []), ("weir-run", run, [f"weir-scan>={needs}"])):
        (tmp / "packages" / package).mkdir(parents=True)
        text = f'[project]\nname = "{package}"\nversion = "{version}"\n'
        text += f"dependencies = {json.dumps(deps)}\n"
        (tmp / "packages" / package / "pyproject.toml").write_text(text, encoding="utf-8")
    return tmp


@pytest.mark.parametrize(
    ("scan", "needs", "refused"),
    [("0.6.0", "0.6.0", False), ("0.7.1", "0.6.0", False), ("0.5.0", "0.6.0", True)],
)
def test_recorded_versions_between_releases_are_refused(
    tmp_path: Path, scan: str, needs: str, refused: bool
) -> None:
    action = _fake_action(tmp_path, scan, "0.2.0", needs)
    if refused:
        with pytest.raises(weir_action.ActionError, match="between releases"):
            weir_action.check_recorded(action, scan, "0.2.0")
    else:
        weir_action.check_recorded(action, scan, "0.2.0")


def test_this_refs_recorded_versions_are_refused_exactly_when_they_disagree() -> None:
    from packaging.requirements import Requirement

    data = tomllib.loads((ROOT / "packages" / "weir-run" / "pyproject.toml").read_text("utf-8"))
    deps = cast(list[str], data["project"]["dependencies"])
    (needed,) = [Requirement(d) for d in deps if Requirement(d).name == "weir-scan"]
    scan = _version("weir")
    agrees = needed.specifier.contains(scan, prereleases=True)
    try:
        weir_action.check_recorded(ROOT, scan, _version("weir-run"))
        refused = False
    except weir_action.ActionError:
        refused = True
    assert refused == (not agrees)


def test_install_names_the_output_the_later_steps_read(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    calls: list[tuple[list[str], str]] = []

    def fake_run(command: list[str], cwd: str, check: bool) -> subprocess.CompletedProcess[bytes]:
        calls.append((command, cwd))
        assert list(Path(cwd).iterdir()) == []
        return subprocess.CompletedProcess(command, 0)

    monkeypatch.setattr(weir_action.subprocess, "run", fake_run)
    output = tmp_path / "output"
    monkeypatch.setenv("GITHUB_OUTPUT", str(output))
    monkeypatch.setenv("GITHUB_ACTION_PATH", str(_fake_action(tmp_path, "0.6.0", "0.2.0", "0.6.0")))
    monkeypatch.delenv("WEIR_SCAN_VERSION", raising=False)
    monkeypatch.delenv("WEIR_RUN_VERSION", raising=False)
    assert weir_action.main(["install"]) == 0
    ((command, cwd),) = calls
    assert "weir-scan==0.6.0" in command and "weir-run==0.2.0" in command
    assert Path(cwd).resolve() != Path.cwd().resolve()
    (name,) = parse_outputs(output)
    steps = cast(list[dict[str, Any]], load_action()["runs"]["steps"])
    readers = [s for s in steps if s.get("id") in ("check", "report")]
    assert len(readers) == 2
    for step in readers:
        assert step["env"]["WEIR_PYTHON"] == "${{ steps.install.outputs." + name + " }}"


@skip_windows
def test_the_token_is_only_the_report_steps(tmp_path: Path, github: StubGitHub) -> None:
    config, _ = _config(tmp_path)
    run = _pr_run(tmp_path, github, config=config.name)
    assert run.code == 0, run.stderr
    assert run.ran[-2:] == ["check", "report"]
    holders = [step for step, env in run.envs.items() if any(TOKEN in v for v in env.values())]
    assert holders == ["report"]
    steps = cast(list[dict[str, Any]], load_action()["runs"]["steps"])
    inputs = {name: "set" for name in cast(dict[str, Any], load_action()["inputs"])}
    context = _context(inputs, tmp_path)
    given = {
        str(step.get("id", step["name"])): [
            _expand(str(value), context)
            for value in [*step.get("env", {}).values(), *step.get("with", {}).values()]
        ]
        for step in steps
    }
    assert len(given) == len(steps)
    assert [step for step, values in given.items() if any(TOKEN in v for v in values)] == ["report"]


def test_the_comment_names_the_head_commit() -> None:
    sha = "0123456789abcdef0123456789abcdef01234567"
    body = weir_action.render(0, _report("clean"), key="k", config="c", run_url=None, commit=sha)
    assert f"Head commit: `{sha[:12]}`" in body
    body = weir_action.render(0, _report("clean"), key="k", config="c", run_url=None, commit="x`y")
    assert "Head commit" not in body


@skip_windows
def test_a_pr_comment_names_the_pull_requests_head(tmp_path: Path, github: StubGitHub) -> None:
    sha = "89abcdef0123456789abcdef0123456789abcdef"
    config, _ = _config(tmp_path)
    event = {"pull_request": {"number": PR, "head": {"sha": sha}}}
    run = run_action(
        tmp_path, {"config": config.name}, event=event, event_name="pull_request", api=github.url
    )
    assert run.code == 0, run.stderr
    (body,) = posted(github)
    assert f"Head commit: `{sha[:12]}`" in body


def test_install_refuses_recorded_versions_between_releases(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    def fake_run(command: list[str], cwd: str, check: bool) -> subprocess.CompletedProcess[bytes]:
        raise AssertionError("pip must not run")

    monkeypatch.setattr(weir_action.subprocess, "run", fake_run)
    monkeypatch.setenv("GITHUB_ACTION_PATH", str(_fake_action(tmp_path, "0.5.0", "0.2.0", "0.6.0")))
    monkeypatch.delenv("WEIR_SCAN_VERSION", raising=False)
    monkeypatch.delenv("WEIR_RUN_VERSION", raising=False)
    with pytest.raises(SystemExit) as stopped:
        weir_action.main(["install"])
    assert stopped.value.code == 2
    assert "between releases" in capsys.readouterr().out


# ---------------------------------------------------------------- the run record
#
# The record's contract is action/README.md, "The run record": these structs
# restate it, the committed JSON Schema is generated from them, and every
# record the action writes below must decode through them strictly.

RECORD_SCHEMA_FILE = ROOT / "action" / "weir-action-run.v1.schema.json"
Sha256 = Annotated[str, msgspec.Meta(pattern="^[0-9a-f]{64}$")]
Commit = Annotated[str, msgspec.Meta(pattern="^[0-9a-f]{40}$")]
Digest = Annotated[str, msgspec.Meta(pattern="^sha256:[0-9a-f]{64}$")]
Field = Literal[
    "config", "tools", "result", "flows", "models", "prompts", "tool_sets", "destinations"
]


class _Strict(msgspec.Struct, forbid_unknown_fields=True):
    pass


class Trigger(_Strict):
    event: str
    ref: str | None
    schedule: str | None
    before: Commit | None
    paths: list[str] | None
    pull_request: int | None


class Tool(_Strict):
    name: str
    version: str


class FlowFingerprint(_Strict):
    flow: str | None
    models: list[str]
    prompts: list[Digest]
    tool_sets: list[Digest]
    destinations: list[str]


class Approved(_Strict):
    record_sha256: Sha256
    ref: str | None
    commit: Commit | None
    result: str | None
    changed: list[Field]
    not_compared: list[Field]


class GuardFile(_Strict):
    file: str
    sha256: Sha256 | None


class GuardRun(_Strict):
    guards: list[GuardFile]
    redactors: list[GuardFile]
    skip: list[str]
    redactor_report_sha256: Sha256 | None


class RunRecord(_Strict, omit_defaults=True):
    schema: Literal["weir-action-run/1"]
    trigger: Trigger
    commit: Commit | None
    run_url: str | None
    config: str
    config_sha256: Sha256 | None
    tools: list[Tool]
    result: Literal["clean", "leak", "unmediated-tool-call", "incomplete", "error"]
    exit_code: int | None
    report_sha256: Sha256 | None
    evidence_sha256: Sha256 | None
    export_sha256: Sha256 | None
    fingerprint: list[FlowFingerprint] | None
    approved: Approved | None
    guard: GuardRun | None = None


def test_the_committed_record_schema_is_generated_from_its_structs() -> None:
    committed = json.loads(RECORD_SCHEMA_FILE.read_text(encoding="utf-8"))
    assert msgspec.json.schema(RunRecord) == committed, (
        f"{RECORD_SCHEMA_FILE.name} is stale - regenerate it with"
        " msgspec.json.schema(test_action.RunRecord)"
    )


def test_the_changed_fields_are_the_records_own_fields() -> None:
    fields = set(get_args(Field))
    assert set(weir_action.FINGERPRINT_KEYS) | {"config", "tools", "result"} == fields
    assert fields - {"flows"} <= set(RunRecord.__struct_fields__) | set(
        FlowFingerprint.__struct_fields__
    )


AGENT = """
import json, os, urllib.request
api, model, system, tool = (os.environ[k] for k in ("API", "MODEL", "SYSTEM", "TOOL"))
schema = {"type": "object", "properties": {}}
if api == "messages":
    url = os.environ["ANTHROPIC_BASE_URL"] + "/v1/messages"
    body = {"model": model, "system": system, "max_tokens": 64,
            "messages": [{"role": "user", "content": "hello"}],
            "tools": [{"name": tool, "input_schema": schema}]}
    headers = {"x-api-key": os.environ["APP_KEY"]}
elif api == "responses":
    url = os.environ["OPENAI_BASE_URL"] + "/responses"
    body = {"model": model, "instructions": system,
            "input": [{"role": "developer", "content": "Developer: " + system},
              {"role": "user", "content": "hi"}],
            "tools": [{"type": "function", "name": tool, "parameters": schema}]}
    headers = {"Authorization": "Bearer " + os.environ["APP_KEY"]}
else:
    url = os.environ["OPENAI_BASE_URL"] + "/chat/completions"
    body = {"model": model,
            "messages": [{"role": "system", "content": system}, {"role": "user", "content": "hi"}],
            "tools": [{"type": "function", "function": {"name": tool, "parameters": schema}}]}
    headers = {"Authorization": "Bearer " + os.environ["APP_KEY"]}
headers["Content-Type"] = "application/json"
request = urllib.request.Request(url, data=json.dumps(body).encode(), headers=headers)
urllib.request.urlopen(request, timeout=10).read()
span = {"resourceSpans": [{"scopeSpans": [{"spans": [{"name": "agent turn"}]}]}]}
urllib.request.urlopen(urllib.request.Request(
    os.environ["OTEL_EXPORTER_OTLP_TRACES_ENDPOINT"],
    data=json.dumps(span).encode(),
    headers={"Content-Type": "application/json"},
), timeout=10).read()
"""


def _agent_config(tmp: Path, agent: Path | None = None, env: dict[str, str] | None = None) -> Path:
    """An agent flow that sends one model request, to the API, model id,
    system prompt and tool name env gives, and one span."""
    agent = agent or tmp / "agent.py"
    agent.write_text(AGENT, encoding="utf-8")
    values = {
        "API": "chat",
        "MODEL": "gpt-test-1",
        "SYSTEM": "You are a test agent.",
        "TOOL": "lookup",
    } | (env or {})
    inline = ", ".join(f"{k} = {json.dumps(v)}" for k, v in values.items())
    path = tmp / "canary.toml"
    path.write_text(
        '[[placement]]\nid = "env.APP_KEY"\nkind = "env"\nrequired = true\nprovider = "model"\n\n'
        f'[[flow]]\nid = "agent"\ncommand = ["{{python}}", {json.dumps(agent.as_posix())}]\n'
        f"env = {{ {inline} }}\n",
        encoding="utf-8",
    )
    return path


def _record(run: Run) -> RunRecord:
    data = Path(run.outputs["check"]["record"]).read_bytes()
    return msgspec.json.decode(data, type=RunRecord, strict=True)


SCHEDULE_EVENT: dict[str, Any] = {"schedule": "17 3 * * *"}


def _artifact_files() -> list[str]:
    """The files action/README.md's "The artifact" table says the artifact
    holds."""
    doc = (ROOT / "action" / "README.md").read_text(encoding="utf-8")
    section = doc.split("\n## The artifact\n", 1)[1].split("\n## ", 1)[0]
    return re.findall(r"^\| `([^`]+)` \|", section, re.MULTILINE)


@skip_windows
def test_a_scheduled_run_keeps_its_files_and_a_record_of_them(
    tmp_path: Path, github: StubGitHub
) -> None:
    config = _agent_config(tmp_path)
    run = run_action(
        tmp_path,
        {"config": config.name},
        event=SCHEDULE_EVENT,
        event_name="schedule",
        api=github.url,
    )
    assert run.code == 0, run.stdout + run.stderr
    assert github.requests == []
    check = run.outputs["check"]
    # The upload step gets the directory the check step filled, under the
    # name the comment key gives it.
    (upload,) = run.uses.values()
    assert upload["path"] == check["artifact-dir"]
    assert upload["name"] == "weir-canary.toml"
    files = Path(check["artifact-dir"])
    held = {p.name: p.read_bytes() for p in files.iterdir()}
    # verify-attest.yml signs the evidence record by this name.
    assert "weir-run-evidence.json" in held
    assert sorted(held) == sorted(_artifact_files())
    for output in ("report", "record"):
        assert Path(check[output]).parent == files
    record = _record(run)
    assert record.trigger == Trigger("schedule", "refs/heads/main", "17 3 * * *", None, None, None)
    assert record.commit == SHA
    assert record.run_url == f"https://github.com/{REPO}/actions/runs/4242/attempts/1"
    assert record.config == config.name
    assert record.config_sha256 == hashlib.sha256(config.read_bytes()).hexdigest()
    evidence = json.loads(held["weir-run-evidence.json"])
    assert record.result == evidence["verdict"] == "clean" and record.exit_code == 0
    assert [msgspec.structs.asdict(t) for t in record.tools] == evidence["tools"]
    for name, digest in (
        ("weir-run-report.json", record.report_sha256),
        ("weir-run-evidence.json", record.evidence_sha256),
        ("weir-run-export.jsonl", record.export_sha256),
    ):
        assert hashlib.sha256(held[name]).hexdigest() == digest
    (flow,) = cast(list[FlowFingerprint], record.fingerprint)
    assert (flow.flow, flow.models) == ("agent", ["gpt-test-1"])
    assert len(flow.prompts) == len(flow.tool_sets) == 1
    assert record.approved is None
    assert "Trigger: `schedule`." in run.summary
    assert "Approved release: none given" in run.summary


@skip_windows
@pytest.mark.parametrize(
    ("event_name", "event", "expected"),
    [
        (
            "push",
            {
                "ref": "refs/heads/main",
                "before": "0" * 39 + "1",
                "commits": [
                    {"added": ["prompts/system.md"], "modified": ["uv.lock"], "removed": []},
                    {"added": [], "modified": ["uv.lock", "tools.py"], "removed": ["old.md"]},
                ],
            },
            Trigger(
                "push",
                "refs/heads/main",
                None,
                "0" * 39 + "1",
                ["old.md", "prompts/system.md", "tools.py", "uv.lock"],
                None,
            ),
        ),
        (
            "workflow_dispatch",
            {"ref": "refs/heads/release", "inputs": {}},
            Trigger("workflow_dispatch", "refs/heads/release", None, None, None, None),
        ),
        (
            "pull_request",
            {"pull_request": {"number": PR}},
            Trigger("pull_request", "refs/heads/main", None, None, None, PR),
        ),
    ],
)
def test_the_record_names_what_triggered_the_run(
    tmp_path: Path, github: StubGitHub, event_name: str, event: dict[str, Any], expected: Trigger
) -> None:
    config = _agent_config(tmp_path)
    run = run_action(
        tmp_path,
        {"config": config.name, "comment": "false"},
        event=event,
        event_name=event_name,
        api=github.url,
    )
    assert run.code == 0, run.stdout + run.stderr
    assert _record(run).trigger == expected


@skip_windows
@pytest.mark.parametrize("api", ["chat", "responses", "messages"])
@pytest.mark.parametrize(
    ("change", "changed"),
    [
        ({}, []),
        ({"MODEL": "gpt-test-2"}, ["config", "models"]),
        ({"SYSTEM": "You are a different agent."}, ["config", "prompts"]),
        ({"TOOL": "lookup_v2"}, ["config", "tool_sets"]),
    ],
)
def test_a_run_names_what_changed_since_the_approved_release(
    tmp_path: Path, github: StubGitHub, api: str, change: dict[str, str], changed: list[str]
) -> None:
    """The approved record is one the action itself wrote for the release;
    each change to what the agent sends shows as its own field, and the
    config's own bytes as `config`."""
    release = tmp_path / "release"
    release.mkdir()
    _agent_config(release, tmp_path / "agent.py", {"API": api})
    approved = run_action(
        release,
        {"config": "canary.toml"},
        event={"ref": "refs/tags/v1.4.0"},
        event_name="push",
        api=github.url,
    )
    assert approved.code == 0, approved.stdout + approved.stderr
    baseline = tmp_path / "approved.json"
    baseline.write_bytes(Path(approved.outputs["check"]["record"]).read_bytes())

    _agent_config(tmp_path, env={"API": api} | change)
    run = run_action(
        tmp_path,
        {"config": "canary.toml", "approved-record": baseline.name},
        event=SCHEDULE_EVENT,
        event_name="schedule",
        api=github.url,
    )
    assert run.code == 0, run.stdout + run.stderr
    record = _record(run)
    assert record.approved == Approved(
        hashlib.sha256(baseline.read_bytes()).hexdigest(),
        "refs/tags/v1.4.0",
        SHA,
        "clean",
        cast(list[Field], changed),
        [],
    )
    if changed:
        assert "Changed since then: " + ", ".join(f"`{k}`" for k in changed) + "." in run.summary
    else:
        assert "Nothing compared has changed since then." in run.summary
    assert "Approved release: `refs/tags/v1.4.0` at `fedcba987654`." in run.summary


def _readme_digest(node: Any) -> str:
    """action/README.md, "The fingerprint": `sha256:` and the SHA-256 of
    the JSON's UTF-8 bytes, keys sorted, no spaces, non-ASCII unescaped."""
    text = json.dumps(node, sort_keys=True, separators=(",", ":"), ensure_ascii=False)
    return "sha256:" + hashlib.sha256(text.encode("utf-8")).hexdigest()


AGENT_PROMPT = "Tu es un agent de test, réponds brièvement ✓"


SCHEMA_SENT: dict[str, Any] = {"type": "object", "properties": {}}


@skip_windows
@pytest.mark.parametrize(
    ("api", "prompt", "tools"),
    [
        (
            "chat",
            [AGENT_PROMPT],
            [{"type": "function", "function": {"name": "lookup", "parameters": SCHEMA_SENT}}],
        ),
        (
            "responses",
            [AGENT_PROMPT, "Developer: " + AGENT_PROMPT],
            [{"type": "function", "name": "lookup", "parameters": SCHEMA_SENT}],
        ),
        (
            "messages",
            [AGENT_PROMPT],
            [{"name": "lookup", "input_schema": SCHEMA_SENT}],
        ),
    ],
)
def test_the_fingerprint_digests_the_prompt_and_tools_the_agent_sent(
    tmp_path: Path, github: StubGitHub, api: str, prompt: list[str], tools: list[Any]
) -> None:
    """The expected digests restate AGENT's request by hand and apply the
    README's rule to it: Responses `instructions` first, then the system
    and developer turns, or the Messages `system`, never a user turn; the
    tools as sent. The prompt is not ASCII, as the README's encoding
    covers."""
    config = _agent_config(tmp_path, env={"API": api, "SYSTEM": AGENT_PROMPT})
    run = run_action(
        tmp_path,
        {"config": config.name},
        event=SCHEDULE_EVENT,
        event_name="schedule",
        api=github.url,
    )
    assert run.code == 0, run.stdout + run.stderr
    (flow,) = cast(list[FlowFingerprint], _record(run).fingerprint)
    assert flow.prompts == [_readme_digest(prompt)]
    assert flow.tool_sets == [_readme_digest(tools)]


@skip_windows
def test_artifact_false_uploads_nothing_and_still_writes_the_record(
    tmp_path: Path, github: StubGitHub
) -> None:
    """action/README.md, "Inputs": `artifact: false` uploads no artifact,
    and the files are still written."""
    config, _ = _config(tmp_path)
    run = run_action(
        tmp_path,
        {"config": config.name, "artifact": "false"},
        event=SCHEDULE_EVENT,
        event_name="schedule",
        api=github.url,
    )
    assert run.code == 0, run.stdout + run.stderr
    assert run.uses == {}
    assert run.ran[-2:] == ["check", "report"]
    assert _record(run).result == "clean"
    assert Path(run.outputs["check"]["report"]).is_file()


@skip_windows
@pytest.mark.parametrize("mode", ["", "leak"])
def test_a_failed_upload_still_reports_the_verdict(
    tmp_path: Path, github: StubGitHub, mode: str
) -> None:
    """The job ends with the verdict weir-run itself gives, and the step
    summary shows it, whether or not the artifact could be uploaded."""
    config, _ = _config(tmp_path, mode)
    direct_code, direct_report = _direct(config)
    run = run_action(
        tmp_path,
        {"config": config.name},
        event=SCHEDULE_EVENT,
        event_name="schedule",
        api=github.url,
        failing=frozenset({"Upload the run's records"}),
    )
    assert "Upload the run's records" in run.uses
    assert run.ran[-1] == "report", run.stdout + run.stderr
    assert run.code == direct_code == (1 if mode else 0)
    assert comment_block(run.summary) == direct_report.splitlines()


@skip_windows
@pytest.mark.parametrize(
    ("event_name", "event", "approved"),
    [
        (
            "schedule",
            SCHEDULE_EVENT,
            '{"schema": "weir-action-run/1", "fingerprint": [{"flow": "agent"}]}',
        ),
        ("pull_request", PR_EVENT, None),
    ],
)
def test_an_unreadable_approved_record_is_said_and_keeps_the_verdict(
    tmp_path: Path, github: StubGitHub, event_name: str, event: dict[str, Any], approved: str | None
) -> None:
    config = _agent_config(tmp_path)
    if approved is not None:
        (tmp_path / "approved.json").write_text(approved, encoding="utf-8")
    run = run_action(
        tmp_path,
        {"config": config.name, "approved-record": "approved.json"},
        event=event,
        event_name=event_name,
        api=github.url,
    )
    assert run.code == 0, run.stdout + run.stderr
    assert run.ran[-2:] == ["check", "report"] and len(run.uses) == 1
    assert _record(run).approved is None
    assert "approved-record approved.json" in run.stdout
    line = (
        "Approved release: none, as the `approved-record` given is missing or is not a"
        " `weir-action-run/1` record, so nothing was compared."
    )
    assert line in run.summary and "Approved release: none given" not in run.summary
    assert all(line in body for body in posted(github))
    assert len(posted(github)) == (event_name == "pull_request")


@pytest.mark.parametrize(
    "approved",
    [
        {"schema": "weir-action-run/1", "fingerprint": {}},
        {"schema": "weir-action-run/1", "fingerprint": "agent"},
        {"schema": "weir-action-run/1", "fingerprint": [1]},
        {"schema": "weir-action-run/1", "fingerprint": [{"flow": "agent"}]},
        {"schema": "weir-action-run/1", "result": 5},
        {"schema": "weir-action-run/1", "trigger": {"ref": ["refs/tags/v1"]}},
        {"schema": "weir-action-run/1", "trigger": "push"},
        {"schema": "weir-action-run/2"},
        ["weir-action-run/1"],
    ],
)
def test_a_malformed_approved_record_links_the_run_to_none(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, approved: Any
) -> None:
    monkeypatch.chdir(tmp_path)
    Path("approved.json").write_text(json.dumps(approved), encoding="utf-8")
    record, warnings = weir_action.run_record(
        config="canary.toml",
        result=weir_action.Outcome("clean", 0),
        code=0,
        files=tmp_path,
        approved_path=Path("approved.json"),
    )
    assert record["approved"] is None
    assert warnings == [
        "approved-record approved.json is not a weir-action-run/1 record, so this run is"
        " linked to no approved release"
    ]


@skip_windows
def test_an_added_flow_changes_only_the_flows(tmp_path: Path, github: StubGitHub) -> None:
    """action/README.md, "Changed": the per-flow fields are compared over
    the flows both records have, so a new flow that sends another model is
    `flows` alone while the flow the release had is unchanged."""
    release = tmp_path / "release"
    release.mkdir()
    _agent_config(release, tmp_path / "agent.py")
    approved = run_action(
        release,
        {"config": "canary.toml"},
        event={"ref": "refs/tags/v1.4.0"},
        event_name="push",
        api=github.url,
    )
    assert approved.code == 0, approved.stdout + approved.stderr
    baseline = tmp_path / "approved.json"
    baseline.write_bytes(Path(approved.outputs["check"]["record"]).read_bytes())

    config = _agent_config(tmp_path)
    text = config.read_text(encoding="utf-8")
    flow = text[text.index("[[flow]]") :]
    added = flow.replace('id = "agent"', 'id = "agent2"').replace("gpt-test-1", "gpt-test-2")
    config.write_text(text + "\n" + added, encoding="utf-8")
    run = run_action(
        tmp_path,
        {"config": "canary.toml", "approved-record": baseline.name},
        event=SCHEDULE_EVENT,
        event_name="schedule",
        api=github.url,
    )
    assert run.code == 0, run.stdout + run.stderr
    record = _record(run)
    assert [f.flow for f in cast(list[FlowFingerprint], record.fingerprint)] == ["agent", "agent2"]
    approved_link = cast(Approved, record.approved)
    assert (approved_link.changed, approved_link.not_compared) == (["config", "flows"], [])
    assert "Changed since then: `config`, `flows`." in run.summary


def test_records_with_no_flow_in_common_compare_only_the_flows() -> None:
    def fingerprint(flow: str) -> list[dict[str, Any]]:
        fields = ("models", "prompts", "tool_sets", "destinations")
        return [{"flow": flow} | {key: [] for key in fields}]

    record = {"config_sha256": "a", "tools": [], "result": "clean", "fingerprint": fingerprint("a")}
    approved = record | {"fingerprint": fingerprint("b")}
    changed, unknown = weir_action.compare(record, approved)
    assert changed == ["flows"]
    assert unknown == ["models", "prompts", "tool_sets", "destinations"]


def _with_export(config: Path, export: str, extra: str = "") -> None:
    text = config.read_text(encoding="utf-8")
    config.write_text(f"export = {json.dumps(export)}\n{extra}\n{text}", encoding="utf-8")


@skip_windows
def test_a_configs_own_export_is_written_where_it_says_and_kept(
    tmp_path: Path, github: StubGitHub
) -> None:
    """docs/canary.md, "The capture export": a config's top-level `export`
    is relative to the config file. The action leaves it there, and the
    artifact and the record hold that same file."""
    ci = tmp_path / "ci"
    (ci / "out").mkdir(parents=True)
    config = _agent_config(ci)
    _with_export(config, "out/weir-export.jsonl")
    run = run_action(
        tmp_path,
        {"config": "ci/canary.toml"},
        event=SCHEDULE_EVENT,
        event_name="schedule",
        api=github.url,
    )
    assert run.code == 0, run.stdout + run.stderr
    written = (ci / "out" / "weir-export.jsonl").read_bytes()
    kept = Path(run.outputs["check"]["artifact-dir"]) / "weir-run-export.jsonl"
    assert kept.read_bytes() == written
    record = _record(run)
    assert record.export_sha256 == hashlib.sha256(written).hexdigest()
    (flow,) = cast(list[FlowFingerprint], record.fingerprint)
    assert (flow.flow, flow.models) == ("agent", ["gpt-test-1"])


@skip_windows
def test_a_configs_export_left_from_before_is_not_kept(tmp_path: Path, github: StubGitHub) -> None:
    """A run that writes no export, here one weir-run refuses for an unknown
    key, keeps no earlier file at the config's export path."""
    config = _agent_config(tmp_path)
    _with_export(config, "weir-export.jsonl", 'unknown = "key"')
    (tmp_path / "weir-export.jsonl").write_text("from an earlier run\n", encoding="utf-8")
    run = run_action(
        tmp_path,
        {"config": config.name, "comment": "false"},
        event=SCHEDULE_EVENT,
        event_name="schedule",
        api=github.url,
    )
    assert run.code == 2, run.stdout + run.stderr
    files = Path(run.outputs["check"]["artifact-dir"])
    assert not (files / "weir-run-export.jsonl").exists()
    record = _record(run)
    assert record.export_sha256 is None and record.fingerprint is None


@skip_windows
def test_a_weir_run_without_records_still_writes_the_record(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    """weir-run 0.4.0 has no --evidence or --export: the run goes on with
    neither, and the record says what it cannot."""
    commands: list[list[str]] = []

    def fake_run(command: list[str], env: dict[str, str]) -> tuple[int, str]:
        commands.append(command)
        return 0, _report("clean")

    def no_records(python: str) -> bool:
        return False

    monkeypatch.setattr(weir_action, "writes_records", no_records)
    monkeypatch.setattr(weir_action, "_run_weir", fake_run)
    monkeypatch.chdir(tmp_path)
    _agent_config(tmp_path)
    (tmp_path / "approved.json").write_text("{}", encoding="utf-8")
    output = tmp_path / "output"
    for name, value in {
        "WEIR_CONFIG": "canary.toml",
        "WEIR_APPROVED_RECORD": "approved.json",
        "RUNNER_TEMP": str(tmp_path),
        "GITHUB_OUTPUT": str(output),
        "GITHUB_EVENT_NAME": "workflow_dispatch",
    }.items():
        monkeypatch.setenv(name, value)
    for name in ("GITHUB_STEP_SUMMARY", "GITHUB_EVENT_PATH"):
        monkeypatch.delenv(name, raising=False)
    assert weir_action.main(["check"]) == 0
    (command,) = commands
    assert "--evidence" not in command and "--export" not in command
    outputs = parse_outputs(output)
    data = Path(outputs["record"]).read_bytes()
    record = msgspec.json.decode(data, type=RunRecord, strict=True)
    assert record.fingerprint is None and record.approved is None
    assert record.evidence_sha256 is None and record.export_sha256 is None
    printed = capsys.readouterr().out
    assert "writes no evidence record or capture export" in printed
    assert "approved-record approved.json is not a weir-action-run/1 record" in printed


def test_a_missing_approved_record_is_named(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.chdir(tmp_path)
    outcome = weir_action.Outcome("clean", 0)
    record, warnings = weir_action.run_record(
        config="canary.toml",
        result=outcome,
        code=0,
        files=tmp_path,
        approved_path=Path("gone.json"),
    )
    assert record["approved"] is None
    assert warnings == [
        "approved-record gone.json: no such file, so this run is linked to no approved release"
    ]


def test_this_weir_run_writes_records() -> None:
    assert weir_action.writes_records(sys.executable)
