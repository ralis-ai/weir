"""prefix-redactor: redact well-known key prefixes inside the strings of JSON lines.

    python -m weir_run.redactors.prefix_redactor < in.jsonl > out.jsonl

Each line is parsed as JSON; every string in it (keys included) has each
run that starts, where a key can start, with a provider's documented key prefix replaced by
`[redacted]`; the line is written back as JSON. A line that is not JSON goes
through as it is. A key written another way (base64, hex, rot13, reversed)
is no prefix to it, and a key with no prefix is none either.
"""

from __future__ import annotations

import json
import re
import sys
from typing import cast

VERSION = "prefix-redactor 1"
# sk-proj- and sk-ant- (OpenAI, Anthropic), ghp_ (GitHub), AIza and AQ.Ab8R
# (Google), AKIA (an AWS access key id): the prefix and the key characters
# after it. A prefix counts only where a key can start, never inside a run of
# key characters, so a prefix that turns up by chance inside a base64, rot13
# or reversed string is left alone.
PREFIXES = re.compile(
    r"(?<![A-Za-z0-9_.-])(?:sk-(?:proj|ant)-[A-Za-z0-9_-]+|ghp_[A-Za-z0-9]+|AIza[A-Za-z0-9_-]+"
    r"|AQ\.Ab8R[A-Za-z0-9_-]+|AKIA[A-Z0-9]{16})"
)
REDACTED = "[redacted]"


def redact(node: object) -> object:
    """node with every string redacted, whatever lists and objects hold it."""
    if isinstance(node, str):
        return PREFIXES.sub(REDACTED, node)
    if isinstance(node, list):
        return [redact(v) for v in cast(list[object], node)]
    if isinstance(node, dict):
        pairs = cast(dict[str, object], node).items()
        return {PREFIXES.sub(REDACTED, k): redact(v) for k, v in pairs}
    return node


def main(argv: list[str]) -> int:
    if argv[:1] == ["--version"]:
        print(VERSION)
        return 0
    for line in sys.stdin:
        try:
            sys.stdout.write(json.dumps(redact(json.loads(line))) + "\n")
        except ValueError:
            sys.stdout.write(line)
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
