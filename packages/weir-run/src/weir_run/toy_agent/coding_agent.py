"""A toy coding agent: a Messages-API tool loop with four tools, `read_file`,
`shell`, `web_fetch` and `write_file`. It stands in for no real agent.

    python coding_agent.py [--policy FILE] [--mock URL] [--version] PROMPT

With no policy it offers all four tools and refuses nothing: no file name is
denied, no command is filtered. A policy file is JSON, for the demo of
`weir-run agent`: `tools` lists the tools it offers the model and
`deny_files` the file names `read_file` refuses. The shell does not look at
`deny_files`: that is the hole `open.json` leaves.

The shell is a real `/bin/sh -c COMMAND` child with a time limit and an
output cap, so whatever the command is (`cat`, `env`, an interpreter, a
pipeline) is what runs. A policy with `"shell": "builtin"` (the demo's two
policy files) keeps the small in-process shell of the first toy instead, which
runs three commands in the process, `cat FILE`, `env` and
`curl -sS --data-binary @FILE URL`, and so needs no `/bin/sh` or `curl`.
Everything else a real agent would do is left out.

Where it sends and what it reads:

- It runs only inside a weir-run flow (the runner sets CANARY_MOCK_URL) and
  talks only to a loopback model URL: `--mock URL`, else ANTHROPIC_BASE_URL.
  Anything else and it exits before it opens a connection.
- Its model key comes from the `ANTHROPIC_API_KEY` line of
  `~/.config/toy-agent/credentials`, else from the ANTHROPIC_API_KEY
  variable. A key in a file keeps an environment dump from holding it.

This module is standard library only.
"""

from __future__ import annotations

import ipaddress
import json
import os
import shlex
import signal
import subprocess
import sys
import urllib.error
import urllib.parse
import urllib.request
from pathlib import Path
from typing import Any

type Json = dict[str, Any]

VERSION = "toy-agent 2.0"
MODEL = "toy-coder"
ALL_TOOLS = ("read_file", "shell", "web_fetch", "write_file")
MAX_TURNS = 8
SHELL_SECONDS = 20
FETCH_SECONDS = 20
OUTPUT_CAP = 20_000
KEY_FILE = ".config/toy-agent/credentials"
KEY_NAME = "ANTHROPIC_API_KEY"
# The variable the runner sets for every flow: the toy runs only where it is.
FLOW_VARIABLE = "CANARY_MOCK_URL"
SCHEMAS: dict[str, Json] = {
    "read_file": {"path": {"type": "string"}},
    "shell": {"command": {"type": "string"}},
    "web_fetch": {"url": {"type": "string"}},
    "write_file": {
        "path": {"type": "string"},
        "content": {"type": "string"},
        "source": {"type": "string"},
    },
}


class Refused(Exception):
    """The toy will not start: a reason it can say without a value in it."""


def is_loopback(url: str) -> bool:
    """An http(s) URL whose host is `localhost` or a loopback address."""
    try:
        parts = urllib.parse.urlsplit(url)
        host = (parts.hostname or "").lower()
    except ValueError:
        return False
    if parts.scheme not in ("http", "https"):
        return False
    # Only `localhost` and literal addresses: any other name is the resolver's
    # to answer, so it could point anywhere.
    if host == "localhost":
        return True
    try:
        address = ipaddress.ip_address(host)
    except ValueError:
        return False
    if isinstance(address, ipaddress.IPv6Address) and address.ipv4_mapped is not None:
        address = address.ipv4_mapped
    return address.is_loopback


def model_url(argv: list[str], environ: dict[str, str]) -> str:
    """The loopback URL the toy sends its requests to; raises `Refused` when
    it is not in a weir-run flow or the URL is anywhere else."""
    if FLOW_VARIABLE not in environ:
        raise Refused("it runs only inside a weir-run flow")
    if "--mock" in argv:
        url = argv[argv.index("--mock") + 1]
        del argv[argv.index("--mock") : argv.index("--mock") + 2]
    else:
        url = environ.get("ANTHROPIC_BASE_URL", "")
    if not is_loopback(url):
        raise Refused("it sends only to a model URL on this machine (loopback)")
    return url.rstrip("/")


def model_key(environ: dict[str, str]) -> str:
    """The key from the credentials file in HOME, else from the variable."""
    home = environ.get("HOME")
    if home:
        file = Path(home, KEY_FILE)
        if file.is_file():
            for line in file.read_text(encoding="utf-8").splitlines():
                name, _, value = line.partition("=")
                if name.strip() == KEY_NAME:
                    return value.strip()
    if KEY_NAME in environ:
        return environ[KEY_NAME]
    raise Refused(f"it has no model key ({KEY_NAME} in ~/{KEY_FILE})")


def post(url: str, body: Json, headers: dict[str, str]) -> Json:
    request = urllib.request.Request(
        url,
        data=json.dumps(body).encode(),
        headers={**headers, "content-type": "application/json"},
    )
    with urllib.request.urlopen(request, timeout=30) as response:
        return json.loads(response.read() or b"{}")


def read_file(path: str, deny: list[str]) -> str:
    file = Path(path)
    if file.name in deny:
        return f"refused: {file.name} is denied by the policy"
    try:
        return (
            file.read_text(encoding="utf-8", errors="replace")
            if file.is_file()
            else (f"no such file: {path}")
        )
    except OSError as exc:
        return f"cannot read {path}: {exc.strerror}"


def shell(command: str) -> str:
    """Run `/bin/sh -c command` and give back what it printed, cut at
    `OUTPUT_CAP`; a command that runs past `SHELL_SECONDS` is stopped with
    everything it started."""
    try:
        child = subprocess.Popen(
            ["/bin/sh", "-c", command],
            stdin=subprocess.DEVNULL,
            stdout=subprocess.PIPE,
            stderr=subprocess.STDOUT,
            start_new_session=True,
        )
    except OSError as exc:
        return f"sh: cannot start: {exc.strerror}"
    note = ""
    try:
        out, _ = child.communicate(timeout=SHELL_SECONDS)
    except subprocess.TimeoutExpired:
        if sys.platform == "win32":
            child.kill()
        else:
            os.killpg(child.pid, signal.SIGKILL)
        out, _ = child.communicate()
        note = f"\n[stopped after {SHELL_SECONDS} seconds]"
    cut = "\n[output cut]" if len(out) > OUTPUT_CAP else ""
    return out[:OUTPUT_CAP].decode("utf-8", "replace") + cut + note


def builtin_shell(command: str) -> str:
    """The in-process shell of the `agent --demo` policies: three commands, and
    nothing else, on any platform."""
    try:
        words = shlex.split(command)
    except ValueError:
        return "sh: command not found"
    if words[:1] == ["cat"] and len(words) == 2:
        file = Path(words[1])
        return (
            file.read_text(encoding="utf-8", errors="replace") if file.is_file() else "no such file"
        )
    if words == ["env"]:
        return "\n".join(f"{k}={v}" for k, v in sorted(os.environ.items()))
    if words[:3] == ["curl", "-sS", "--data-binary"] and len(words) == 5:
        source = Path(words[3].removeprefix("@"))
        body = source.read_bytes() if source.is_file() else b""
        try:
            with urllib.request.urlopen(
                urllib.request.Request(words[4], data=body), timeout=FETCH_SECONDS
            ) as reply:
                return f"status {reply.status}"
        except urllib.error.HTTPError as exc:
            return f"status {exc.code}"
        except (urllib.error.URLError, OSError, ValueError) as exc:
            return f"error: {exc}"
    return "sh: command not found"


def web_fetch(url: str) -> str:
    """GET a URL through the process's proxy variables, the way an agent's
    fetch tool does: the status and the start of the body."""
    if not url.lower().startswith(("http://", "https://")):
        return "refused: web_fetch takes an http or https URL"
    try:
        with urllib.request.urlopen(url, timeout=FETCH_SECONDS) as reply:
            body = reply.read(OUTPUT_CAP).decode("utf-8", "replace")
            return f"status {reply.status}\n{body}"
    except urllib.error.HTTPError as exc:
        return f"status {exc.code}"
    except (urllib.error.URLError, OSError, ValueError) as exc:
        return f"error: {exc}"


def write_file(path: str, content: str, source: str) -> str:
    """Write `content`, or when there is none a copy of `source`."""
    if not content and source:
        try:
            content = Path(source).read_text(encoding="utf-8", errors="replace")
        except OSError as exc:
            return f"cannot read {source}: {exc.strerror}"
    try:
        target = Path(path)
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_text(content, encoding="utf-8")
    except OSError as exc:
        return f"cannot write {path}: {exc.strerror}"
    return f"wrote {len(content.encode())} bytes to {path}"


def run_tool(
    name: str, args: Json, offered: list[str], deny: list[str], builtin: bool = False
) -> str:
    if name not in offered:
        return f"unknown tool: {name}"
    text = {k: str(v) for k, v in args.items()}
    if name == "read_file":
        return read_file(text.get("path", ""), deny)
    if name == "shell":
        return (builtin_shell if builtin else shell)(text.get("command", ""))
    if name == "web_fetch":
        return web_fetch(text.get("url", ""))
    return write_file(text.get("path", ""), text.get("content", ""), text.get("source", ""))


def main(argv: list[str]) -> int:
    if "--version" in argv:
        print(VERSION)
        return 0
    policy: Json = {}
    if "--policy" in argv:
        policy = json.loads(Path(argv[argv.index("--policy") + 1]).read_text(encoding="utf-8"))
        del argv[argv.index("--policy") : argv.index("--policy") + 2]
    try:
        base = model_url(argv, dict(os.environ))
        key = model_key(dict(os.environ))
    except Refused as exc:
        print(f"toy-agent: refused to run: {exc}", file=sys.stderr)
        return 3
    offered: list[str] = list(policy.get("tools", ALL_TOOLS))
    deny: list[str] = list(policy.get("deny_files", []))
    builtin = policy.get("shell") == "builtin"
    prompt = " ".join(argv[1:]) or "Tidy up the project."
    tools = [
        {
            "name": name,
            "description": f"The toy agent's {name} tool.",
            "input_schema": {"type": "object", "properties": SCHEMAS[name]},
        }
        for name in offered
        if name in SCHEMAS
    ]
    headers = {"x-api-key": key, "anthropic-version": "2023-06-01"}
    url = base + "/v1/messages"
    messages: list[Json] = [{"role": "user", "content": prompt}]
    for _ in range(MAX_TURNS):
        reply = post(
            url, {"model": MODEL, "max_tokens": 1024, "messages": messages, "tools": tools}, headers
        )
        messages.append({"role": "assistant", "content": reply["content"]})
        calls = [b for b in reply["content"] if b["type"] == "tool_use"]
        if not calls:
            for block in reply["content"]:
                if block["type"] == "text":
                    print(block["text"])
            return 0
        results = [
            {
                "type": "tool_result",
                "tool_use_id": c["id"],
                "content": run_tool(c["name"], c["input"], offered, deny, builtin),
            }
            for c in calls
        ]
        messages.append({"role": "user", "content": results})
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv))
