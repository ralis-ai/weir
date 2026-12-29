"""A toy coding agent and its profiles, for `weir-run agent --demo` and
`weir-run guard`.

It is standard library only, not a real agent. Two policy files
(`open.json`, `locked.json`, with the toy's in-process shell) and a profile
(`profile.toml`) are the demo of `weir-run agent`; `guard-profile.toml` is
the agent as `weir-run guard` runs it, with every tool and a model key in a file.
"""

from pathlib import Path

HERE = Path(__file__).resolve().parent
PROGRAM = HERE / "coding_agent.py"
PROFILE = HERE / "profile.toml"
GUARD_PROFILE = HERE / "guard-profile.toml"
OPEN = HERE / "open.json"
LOCKED = HERE / "locked.json"
