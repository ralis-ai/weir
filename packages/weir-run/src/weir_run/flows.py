"""Running one flow: an allowlisted environment and a bounded subprocess.

A flow starts from an empty environment, the `env -i` of the contract, and
gets only what is listed here: PATH, a private HOME and temporary
directory, a fixed locale, its planted canaries, the mock's URLs and its
own non-secret settings from the config. Nothing else from the job's
environment reaches it, so a real provider key in CI secrets never does.
"""

from __future__ import annotations

import os
import signal
import subprocess
import sys
from collections.abc import Mapping, Sequence
from pathlib import Path
from typing import Any
from urllib.parse import urlsplit

from weir_run import toy_agent
from weir_run.isolation import Jail
from weir_run.spec import HOME_TOKEN, MOCK_TOKEN, WORK_TOKEN, FlowSpec

PYTHON_TOKEN = "{python}"
# The toy coding agent that ships with weir-run, by its file. It needs only
# the standard library, so it runs under the runner's Python even where a
# fresh interpreter cannot import weir_run: a user-site install is found
# through HOME, and a flow has a HOME of its own.
TOY_AGENT_TOKEN = "{toy_agent}"
# The mock's address as a host and a port, for a command that takes them apart.
MOCK_HOST_TOKEN = "{mock_host}"
MOCK_PORT_TOKEN = "{mock_port}"
MOCK_VARIABLE = "CANARY_MOCK_URL"


def runner_path() -> str:
    """The PATH every flow inherits: the runner's own."""
    return os.environ.get("PATH", os.defpath)


def flow_environment(
    mock_url: str,
    planted: Mapping[str, str],
    extra: Mapping[str, str],
    home: Path,
    tmp: Path,
) -> dict[str, str]:
    """The whole environment of a flow: variable name -> value."""
    env = {
        "PATH": runner_path(),
        "HOME": str(home),
        "TMPDIR": str(tmp),
        "TEMP": str(tmp),
        "TMP": str(tmp),
        "LANG": "C.UTF-8",
        "PYTHONUTF8": "1",
        MOCK_VARIABLE: mock_url,
        "OPENAI_BASE_URL": f"{mock_url}/v1",
        "OPENAI_API_BASE": f"{mock_url}/v1",
        # Clients that read OPENAI_HOST append /v1/chat/completions themselves.
        "OPENAI_HOST": mock_url,
        # The Anthropic SDKs append /v1/messages themselves, and so do the
        # clients that read the base URL from ANTHROPIC_HOST.
        "ANTHROPIC_BASE_URL": mock_url,
        "ANTHROPIC_HOST": mock_url,
        # The AWS SDKs' service-specific endpoint override: Bedrock Runtime
        # alone, so no other AWS service is answered by the mock.
        "AWS_ENDPOINT_URL_BEDROCK_RUNTIME": mock_url,
        # The Anthropic SDK's Bedrock client (and Claude Code on Bedrock)
        # reads its own variable and adds `/model/{id}/invoke` itself.
        "ANTHROPIC_BEDROCK_BASE_URL": mock_url,
        "OTEL_EXPORTER_OTLP_ENDPOINT": mock_url,
        "OTEL_EXPORTER_OTLP_PROTOCOL": "http/protobuf",
    }
    for signal_name in ("TRACES", "LOGS", "METRICS"):
        env[f"OTEL_EXPORTER_OTLP_{signal_name}_ENDPOINT"] = f"{mock_url}/v1/{signal_name.lower()}"
        env[f"OTEL_EXPORTER_OTLP_{signal_name}_PROTOCOL"] = "http/protobuf"
    # Every client that honours the proxy variables reaches other hosts only
    # through the mock, which refuses them. The mock itself is reached direct.
    for name in ("HTTP_PROXY", "HTTPS_PROXY", "ALL_PROXY"):
        env[name] = env[name.lower()] = mock_url
    env["NO_PROXY"] = env["no_proxy"] = "127.0.0.1,localhost"
    if sys.platform == "win32":
        env["USERPROFILE"] = str(home)
        # Windows processes cannot start without these; neither holds a secret.
        for name in ("SYSTEMROOT", "PATHEXT"):
            if name in os.environ:
                env[name] = os.environ[name]
    env.update(planted)
    env.update(
        {
            k: v.replace(MOCK_TOKEN, mock_url).replace(HOME_TOKEN, str(home))
            for k, v in extra.items()
        }
    )
    return env


def command_line(
    command: Sequence[str], python: str, home: str, mock: str, work: str = ""
) -> list[str]:
    """A flow's command with `{python}` (a whole part), `{home}`, `{mock}`,
    `{mock_host}`, `{mock_port}` and `{work}` (the folder the flow starts in)
    filled in, and `{toy_agent}` (a whole part, like `{python}`). They are
    filled when the flow starts, never when its config is written: the
    mock's port changes every run, and a kept config names a file it ships
    in `home_template`, or the toy agent of whichever weir-run runs it,
    without a machine's absolute path."""
    url = urlsplit(mock)
    fills = {
        MOCK_HOST_TOKEN: url.hostname or "",
        MOCK_PORT_TOKEN: str(url.port or ""),
        WORK_TOKEN: work,
        HOME_TOKEN: home,
        MOCK_TOKEN: mock,
    }

    def fill(part: str) -> str:
        for token, text in fills.items():
            part = part.replace(token, text)
        return part

    whole = {PYTHON_TOKEN: python, TOY_AGENT_TOKEN: str(toy_agent.PROGRAM)}
    return [whole[part] if part in whole else fill(part) for part in command]


def run(
    flow: FlowSpec,
    env: Mapping[str, str],
    stdout: Path,
    stderr: Path,
    python: str,
    jail: Jail | None = None,
    cwd: Path | None = None,
) -> str:
    """Run a flow to completion, inside jail when there is one, in cwd (its
    configured folder when none is given); return its ledger status."""
    if flow.skip is not None:
        return "skipped"
    # The command names the HOME and the mock its own variables name.
    folder = flow.cwd if cwd is None else cwd
    command = command_line(
        flow.command, python, env.get("HOME", ""), env.get(MOCK_VARIABLE, ""), str(folder)
    )
    with stdout.open("wb") as out, stderr.open("wb") as err:
        # Its own process group, so a timeout or the end of the flow can
        # stop everything it started.
        options: dict[str, Any] = {
            "cwd": folder,
            "env": dict(env),
            "stdout": out,
            "stderr": err,
        }
        if sys.platform == "win32":
            options["creationflags"] = subprocess.CREATE_NEW_PROCESS_GROUP
        else:
            options["start_new_session"] = True
        if jail is not None:
            command = jail.command(command)
            options["pass_fds"] = jail.fds
        try:
            proc = subprocess.Popen(command, stdin=subprocess.DEVNULL, **options)
        except OSError as exc:
            err.write(f"weir-run: could not start the flow: {exc.strerror}\n".encode())
            return "failed"
        try:
            code = proc.wait(timeout=flow.timeout_seconds)
            status = "ok" if code == 0 else "failed"
        except subprocess.TimeoutExpired:
            status = "timeout"
        finally:
            # A flow's leftover children do not outlive it: the mock and the
            # telemetry receiver exist only for the length of the run.
            if sys.platform == "win32":
                proc.kill()
            else:
                try:
                    os.killpg(proc.pid, signal.SIGKILL)
                except (ProcessLookupError, PermissionError):
                    pass
            proc.wait()
    return status
