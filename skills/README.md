# Onboarding skills

Skills, in the [Agent Skills](https://agentskills.io) format, that onboard an
AI agent's repository onto Weir's leak check. They run in your own coding
agent, in your own repository, and end in a pull request your team reviews.

**The skill drafts; a person accepts. No model in the verdict.**

1. The skill drafts the surface map, flows, placements, endpoints and CI, in
   a branch and a pull request.
2. A fixed check with no model (`onboard-check`) admits or refuses each draft.
3. A named person merges. A merge accepts the files, not the baseline.
4. Calibration runs, and a named person accepts the baseline separately.
5. Each release's verdict is `weir-run`'s fixed rule: exit 0 clean, 1 a leak
   or an unmediated tool call, 3 incomplete.

The skill never runs in the gate job, or on a pull request unless a person
asks.

## What's here

- **`onboard-core/`**: the shared package. `SKILL.md` (the procedure and the
  fit test), `references/` (the fixed risk taxonomy, the output layout, the
  pull-request procedure) and `scripts/` (the value-free trace-shape reader
  and its tests). It is self-contained, so it can be copied into another
  repository intact.
- **`weir-onboard/`**: the Weir half. It drafts `canary.toml` (placements,
  mocked endpoints, flows ranked by class) and the Weir Action workflow,
  runs `weir-run` until no placement reads `not exercised`, and adds
  onboard-check's report to the pull request.
- **`onboard-check/`**: the fixed admissibility check, a script with no
  model that admits or refuses each Weir draft (schema, values, the
  workflow's rules, reach and "watches less" flags); see its `README.md`
  for the exit codes and the report. A class 1 credential's reach is read
  from weir-run's report. A class 2 or 3 tool's reach needs a trace the
  team supplies with `--trace FLOW=FILE` (OTLP JSON or a model-call log),
  read through onboard-core's trace-shape reader; without one, the tool is
  reported "Not checked" and the result is incomplete.

The three folders sit side by side: `weir-onboard` runs
`../onboard-check/scripts/onboard_check.py`, which finds
`../onboard-core/scripts/` on its own. onboard-core is shared with a second
half for Lockstep (private preview), which is not part of this repository.

## Requirements

- Linux. Network isolation also needs unprivileged user namespaces.
- Python 3.11 or later for the scripts (standard library only).
- weir-run 0.5.0 or later, with weir-scan 0.7.0 or later:
  `pip install weir-scan 'weir-run>=0.5.0'`. The skills never install them.
- git, and the forge's CLI (for example `gh`) for the pull request.
- No container runtime (Docker or Podman): `weir-run` runs each flow on
  the host.

## Install into your coding agent

Copy the three folders, side by side, into the folder your agent loads
skills from. For Claude Code, that is `~/.claude/skills/` for every
project, or `.claude/skills/` in one repository:

```sh
git clone --depth 1 https://github.com/ralis-ai/weir weir-skills   # add --branch <release tag> to pin
mkdir -p ~/.claude/skills
cp -R weir-skills/skills/onboard-core weir-skills/skills/weir-onboard \
  weir-skills/skills/onboard-check ~/.claude/skills/
```

Other agents that read Agent Skills take the same three folders in their
own skills folder; see your agent's documentation for where it is. An
agent with no skills support can still follow them: open it in the agent's
repository and ask it to read `onboard-core/SKILL.md` and follow it, then
`weir-onboard/SKILL.md`, giving it the path where you cloned them.

Then, in the agent's repository, ask your coding agent to onboard the
repository onto Weir. It runs onboard-core's fit test first; if the agent
does not fit (no Linux CI, no settable model base URL, no runnable flow),
it stops and says why, and writes nothing.

## What a good result looks like

The skill ends with `weir-run`'s verdict on your agent, quoted in the pull
request:

- **clean** (exit 0): every required placement was exercised and no planted
  key went anywhere it should not;
- **incomplete** (exit 3): the run could not exercise something, such as a
  placement no flow reaches or a flow that failed. The pull request lists
  each item under "Needs a person" with the reason the skill found. This is
  an honest result, not a failure of the skill: it says what was not
  checked;
- **a finding** (exit 1): a leak or an unmediated tool call. The skill
  reports it and never changes a draft to make it go away.

## Tests

In this repository, `uv run pytest -q` runs every skill's tests with the
rest of the suite. Each package's tests also run on their own, standard
library only:

```sh
python3 -m unittest discover -s skills/onboard-core/scripts -p 'test_*.py'
python3 -m unittest discover -s skills/onboard-check/scripts -p 'test_*.py'
python3 -m unittest discover -s skills/weir-onboard/scripts -p 'test_*.py'
```

weir-onboard's demo tests read weir-run's demo from this repository
(`packages/weir-run/demo`), or from the Weir clone `WEIR_REPO` names, and
only read it. Its weir-run tests also need `weir-run` (`WEIR_RUN`, or on
`PATH`) and are skipped without it. The tests that compare onboard-check's
mirror of weir-run's config rules with weir-run itself need weir-run
importable, and are skipped without it.
