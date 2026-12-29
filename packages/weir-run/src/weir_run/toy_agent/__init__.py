"""A toy coding agent and its profile, for `weir-run agent --demo`.

It is a few dozen lines of standard library, not a real agent. Two policy
files (`open.json`, `locked.json`) and one profile (`profile.toml`) sit
beside it.
"""

from pathlib import Path

HERE = Path(__file__).resolve().parent
PROGRAM = HERE / "coding_agent.py"
PROFILE = HERE / "profile.toml"
OPEN = HERE / "open.json"
LOCKED = HERE / "locked.json"
