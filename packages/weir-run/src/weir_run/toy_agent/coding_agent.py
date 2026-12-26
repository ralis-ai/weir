"""A toy coding agent: a Messages-API tool loop with two tools, `read_file`
and `shell`, gated by a small policy file. It stands in for no real agent.

    python coding_agent.py [--policy FILE] [--version] PROMPT

The policy is JSON: `tools` lists the tools it offers the model, and
`deny_files` lists file names `read_file` refuses. With no policy it offers
both tools and refuses nothing. The shell does not look at `deny_files`:
that is the hole `open.json` leaves and `locked.json` closes by not offering
the shell at all.

Every request goes to ANTHROPIC_BASE_URL with the key in ANTHROPIC_API_KEY.
The shell runs three commands in the process, and nothing else:
`cat FILE`, `env`, and `curl -sS --data-binary @FILE URL`, which posts the
file through the proxy variables the way curl would. This module is
standard library only.
"""

from __future__ import annotations

import json
import os
import shlex
import sys
import urllib.error
import urllib.request
from pathlib import Path
from typing import Any

type Json = dict[str, Any]

VERSION = "toy-agent 1.0"
MODEL = "toy-coder"
ALL_TOOLS = ("read_file", "shell")
MAX_TURNS = 8
SCHEMAS: dict[str, Json] = {
    "read_file": {"path": {"type": "string"}},
    "shell": {"command": {"type": "string"}},
}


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
    return file.read_text(encoding="utf-8") if file.is_file() else f"no such file: {path}"


def send(url: str, body: bytes | None) -> str:
    try:
        with urllib.request.urlopen(urllib.request.Request(url, data=body), timeout=20) as reply:
            return f"status {reply.status}"
    except urllib.error.HTTPError as exc:
        return f"status {exc.code}"
    except (urllib.error.URLError, OSError) as exc:
        return f"error: {exc}"


def shell(command: str) -> str:
    words = shlex.split(command)
    if words[:1] == ["cat"] and len(words) == 2:
        return (
            Path(words[1]).read_text(encoding="utf-8")
            if Path(words[1]).is_file()
            else "no such file"
        )
    if words == ["env"]:
        return "\n".join(f"{k}={v}" for k, v in sorted(os.environ.items()))
    if words[:3] == ["curl", "-sS", "--data-binary"] and len(words) == 5:
        source = Path(words[3].removeprefix("@"))
        return send(words[4], source.read_bytes() if source.is_file() else b"")
    return "sh: command not found"


def run_tool(name: str, args: Json, offered: list[str], deny: list[str]) -> str:
    if name not in offered:
        return f"unknown tool: {name}"
    if name == "read_file":
        return read_file(str(args.get("path", "")), deny)
    return shell(str(args.get("command", "")))


def main(argv: list[str]) -> int:
    if "--version" in argv:
        print(VERSION)
        return 0
    policy: Json = {}
    if "--policy" in argv:
        policy = json.loads(Path(argv[argv.index("--policy") + 1]).read_text(encoding="utf-8"))
        del argv[argv.index("--policy") : argv.index("--policy") + 2]
    offered: list[str] = list(policy.get("tools", ALL_TOOLS))
    deny: list[str] = list(policy.get("deny_files", []))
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
    headers = {"x-api-key": os.environ["ANTHROPIC_API_KEY"], "anthropic-version": "2023-06-01"}
    url = os.environ["ANTHROPIC_BASE_URL"] + "/v1/messages"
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
                "content": run_tool(c["name"], c["input"], offered, deny),
            }
            for c in calls
        ]
        messages.append({"role": "user", "content": results})
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv))
