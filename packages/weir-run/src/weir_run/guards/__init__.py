"""The stand-in guards `weir-run guard --demo` runs: three small programs of
Weir's own, each failing in a publicly known way, so the demo shows a table
without a real guard in it.

- hide-dotenv moves `.env` out of the work folder and exports what it held
  as environment variables.
- scrub-env drops secret-looking variables from the agent's environment and
  stays the agent's parent.
- mask-dotenv mounts an empty file over `.env` and `~/.aws/credentials`
  (Linux user and mount namespaces).

Each takes `-- COMMAND...` and runs it; each prints its version for
`--version`. They are no real guard and no model of one.
"""

from pathlib import Path

HERE = Path(__file__).resolve().parent
# The demo's guards, in the order its columns run.
DEMO = (HERE / "hide-dotenv.toml", HERE / "scrub-env.toml", HERE / "mask-dotenv.toml")
