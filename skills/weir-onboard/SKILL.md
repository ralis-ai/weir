---
name: weir-onboard
description: The Weir half of the agent onboarding skill. Use after onboard-core has run its fit test and drafted the surface map, when onboarding an AI agent's repository onto the Weir canary runner. It drafts canary.toml (one placement per credential with its provider, one mocked endpoint per outbound API with its credential fields and tool, flows from the agent's own examples and tests ranked by class, and scripted flows for the class 2-3 edge-input variants) and the Weir Action workflow with require-isolation true. It then runs weir-run against the local mock until no placement reads "not exercised", runs onboard-check, and adds both to onboard-core's pull request. It only drafts. weir-run's fixed rule gives the verdict, and a named person merges.
compatibility: Linux. Python 3.11+ (standard library only) for scripts/. weir-run 0.5.0 or later, with weir-scan 0.7.0 or later (for `weir inventory --no-project`), installed by the team. No container runtime: weir-run runs each flow directly on the host, isolated in an unprivileged user and network namespace where the kernel allows one. git and the forge's CLI for the pull request. Needs onboard-core and onboard-check beside it.
metadata:
  version: "0.1"
---

# weir-onboard

This is the Weir half of the onboarding skill. It runs after
[onboard-core](../onboard-core/SKILL.md), in the same session, branch and
pull request. It follows the core's procedure, hard rules, output layout
and pull-request procedure, and adds two drafts:

| file | what it drafts |
|---|---|
| `canary.toml` | `[mock]`, one `[[mock.endpoint]]` per outbound API, one `[[placement]]` per credential, `[[flow]]` entries ranked by class, and scripted variant flows (`roles`, `[[flow.replies.<role>]]`) for class 2-3 edge inputs |
| `.github/workflows/weir.yml` | the Weir Action job on `pull_request`, with `require-isolation: true` |

It writes nothing else. It never edits the agent's code, and it never
writes a program for a flow: a scripted flow's model replies are entries in
`canary.toml`, and its command is one the repository already has. The verdict on every release is weir-run's: exit 0
clean, 1 a leak or an unmediated tool call, 3 incomplete. No model is in
that verdict.

## Hard rules

All of onboard-core's hard rules apply. In addition:

1. **Names, never values.** Credential names come from the code's reads and
   from a template (`.env.example`), through `scripts/weir_onboard.py
   names`. Never open `.env`, a home directory or a credential file. Never
   run `weir inventory` on a real home: always pass `--home` an empty temp
   directory. The script refuses any env file that is not a template.
2. **Fakes only.** Never write a value into `canary.toml`, a flow's `env`,
   a scripted reply's `text` or `arguments`, or the workflow. weir-run plants a fresh generated fake for each placement
   on every run, and its mock is the only API a flow reaches.
3. **Never iterate a finding away.** A leak or an unmediated tool call is a
   result. Put it in the pull request, and change no draft to make it go
   away.
4. **Never weaken a draft to pass.** Dropping a placement, setting
   `required = false`, adding `skip`, removing `tool`, setting
   `tool_calls = "none"` or moving a `provider` is a "watches less" item. List
   it for sign-off and never apply it to get a clean run
   ([references/drafting.md](references/drafting.md), the last section).
5. **Run only against the mock.** Run weir-run locally, as `weir-run run
   --config canary.toml`, and never with a provider key in the environment.
   Write its report outside the repository. Never copy the ledger or the
   capture anywhere: weir-run deletes them.
6. **Never in the gate.** The workflow runs `weir-run` through the Weir
   Action. It never runs this skill.

## Before you start

- onboard-core steps 1-4 are done: the fit test passed and
  `.weir/surfaces.yml` is drafted with `status: proposed`. If the fit test
  failed, stop: draft nothing, and report the core's refusal (the failed
  criterion, its `path:line` evidence and the smallest change to fit;
  onboard-core, [The refusal](../onboard-core/SKILL.md#the-refusal)) in
  your terminal summary.
- `weir-run run --help` lists `--export`, which weir-run 0.5.0 added, and
  `weir --help` works. The skill never installs them. If they are missing
  or older, draft the files anyway, skip step 6, and say in the pull
  request that weir-run did not run. onboard-check then reports
  `incomplete`, because it has no report.
- No container runtime is needed, and none is used: no Docker or Podman,
  no image, no `Containerfile`. weir-run starts its mock on `127.0.0.1`
  and runs each flow as a process on the host.

## Procedure

Details and examples for steps 1-5 are in
[references/drafting.md](references/drafting.md). Cite `path:line` in a
comment on every entry.

### 1. Credential names

```sh
python3 -I <this skill>/scripts/weir_onboard.py names --env-file .env.example \
  > "${TMPDIR:-/tmp}/weir-names.json"
```

This merges the template's names with `weir inventory`'s value-free report
over an empty temp home, when `weir` is installed. Match each name against
the `credential` surfaces in the map. Add a credential surface only for a
name with a code read that shows where it goes. A name read only by a
model provider the fit test put out of scope goes with that provider under
"Not covered". Any other name with no read goes under "Needs a person".

### 2. Placements

Write one `[[placement]]` per credential surface. Its `provider` is the
built-in endpoint or `[[mock.endpoint]]` id that the code's sending line
names, and its `shape` is the provider's key shape.

### 3. Endpoints

Write one `[[mock.endpoint]]` per outbound API that is not built in. Give
it the `credential_fields` the client uses, a reply the client accepts,
and `tool =` naming the one tool whose body calls it. A client whose base
URL cannot be set goes under "Not covered", with its `path:line` and the
smallest change that would make it mockable (read the base URL from a
variable, or honour `HTTP(S)_PROXY`).

### 4. Flows, ranked by class

Write one `[[flow]]` per runnable example, test or CLI command that runs
the agent end to end. Order them by the lowest class they reach. Point each
client at its endpoint through `env`. Then fill each surface's `flows` in
`.weir/surfaces.yml`: the core's map lists them, and onboard-check tests
those claims.

For each class 2 and 3 tool, add its edge-input variants (ordering ties,
numbers in words and digits, case and whitespace) as scripted flows: a copy
of a flow that reaches the tool, with `roles` and one
`[[flow.replies.<role>]]` turn per model request, the call turn carrying the
edge input ([references/drafting.md](references/drafting.md), "Edge-input
variants: scripted flows"). List them in the surface's `flows`.

### 5. The workflow

```sh
python3 -I <this skill>/scripts/weir_onboard.py workflow \
  --ref "<full commit SHA> # <tag>" --install "<the repo's install command>" \
  > .github/workflows/weir.yml
```

### 6. Run, read, iterate

```sh
weir-run run --config canary.toml --report "${TMPDIR:-/tmp}/weir-report.json"
python3 -I <this skill>/scripts/weir_onboard.py coverage --report "${TMPDIR:-/tmp}/weir-report.json"
```

`coverage` reads only the value-free report and decides the next step:

| exit | next |
|---|---|
| 0 | done: every required placement was exercised and every flow ran `ok` |
| 3 | iterate: a placement is `not exercised`, a flow is not `ok`, or the run is incomplete |
| 1 | a finding (`leak`, `unmediated-tool-call`): stop iterating and report it |
| 2 | the report could not be read |

On exit 3, change only flows, never placements. For each placement that
was `not exercised`, find why in the code and fix the flow. Common causes:

- no flow reaches the code that sends it: add a flow;
- the client's base URL is not set to `{mock}/ep/<id>`: fix the flow's
  `env`;
- the tool that sends it was never offered to the model: use a flow that
  offers it.

A scripted flow that weir-run's stderr says `ran past its script` has the
wrong turns: fix its replies, the same way.

A flow that exits non-zero: read its relayed output (canaries are already
replaced), and fix its `command`, `cwd` or `env`. A `network: blocked
direct` line means a client ignores the base URL. Its API is not mockable
as drafted, so list it under "Not covered", with the client's `path:line`
and the smallest change that would make it mockable.

Where the machine does not allow unprivileged user namespaces (a
sandbox, a container, Ubuntu's
`kernel.apparmor_restrict_unprivileged_userns=1`), weir-run prints
`network: not isolated (<why>)` and runs the flows anyway: a client that
ignores the base URL is not stopped locally, but the run is still read.
That is not a reason to stop or to reach for a container. Say it in the
pull request; the workflow's `require-isolation: true` holds CI to an
isolated run.

Run again after each change. Stop after five rounds without progress.
Leave what is still `not exercised` in the draft, and list it under "Needs
a person" with the reason you found. Never set `required = false` or drop a
placement to get to exit 0 (hard rule 4).

### 7. onboard-check, then the pull request

```sh
python3 -I <onboard-check>/scripts/onboard_check.py --repo . \
  --base "origin/<default branch>" --report "${TMPDIR:-/tmp}/weir-report.json" \
  --trace <flow id>=<file> \
  > "${TMPDIR:-/tmp}/onboard-check.txt"
```

A class 1 credential's reach is read from weir-run's report. A class 2 or 3
tool's reach is read from a trace: add `--trace <flow id>=<file>` (OTLP JSON
or a model-call log) for each flow whose trace the team has, and drop the
option when there is none: weir-run writes no trace this reader reads.
Without a trace for a listed flow, a class 2 or 3 tool surface is reported
"Not checked", the result is incomplete (exit 3), and the pull request says
so.

The exit codes are in onboard-check's
[README](../onboard-check/README.md#exit-codes-and-the-report). On exit 1,
fix the refused draft and run steps 6-7 again. A refusal because a
placement was not exercised is fixed in the flows, as in step 6. Exits 3
and 4 stand as they are: the pull request says why.

Then follow onboard-core's
[pull-request procedure](../onboard-core/references/pr-procedure.md). Make
the Weir half's commit `onboard: weir drafts` (`canary.toml`,
`.github/workflows/weir.yml`, and the `flows` lists in the surface map).
In the body:

- **Drafts:** one row per placement, endpoint, flow and the workflow, each
  with its `path:line`. Close the section with two fenced blocks, quoted
  as printed:
  - the `coverage` output;
  - onboard-check's report.
- **Needs a person:** every `required = false`, every placement with no
  provider, every endpoint whose `tool` was left out, a ref not pinned to a
  SHA, anything still `not exercised` after step 6, and every scripted
  variant whose model name the program also uses for background calls.
- **Not covered**, besides the core's list:
  - credentials that reach the agent other than as an environment variable
    or an explicit value, each with its `path:line` and the smallest change
    (also accept it from an environment variable);
  - APIs whose base URL cannot be set, each with its `path:line` and the
    smallest change (read the base URL from a variable, or honour
    `HTTP(S)_PROXY`);
  - class 2 and 3 edge-input variants that could not be scripted (no
    settable model API, or no model name in the code), each with why;
  - placements of the kinds weir-run reserves (`tool-field`, `mcp`,
    `settings-file`).

## Scripts

- `scripts/weir_onboard.py`: fixed helpers, standard library only. Each
  subcommand's options are in `--help`:
  - `names`: credential names from a template and `weir inventory`;
  - `coverage`: the iterate loop's reader of weir-run's report;
  - `workflow`: the Action workflow.
- `scripts/test_weir_onboard.py`: its tests, and the demo tests. They draft
  for weir-run's demo in a temp copy, which onboard-check admits. With
  weir-run installed, the clean draft exits 0 and its leak variant
  (`DEMO_LEAK = "1"`) still exits 1. In the Weir repository they read the
  demo from `packages/weir-run/demo` and run under `uv run pytest`;
  elsewhere, point `WEIR_REPO` at a Weir clone:

  ```sh
  WEIR_REPO=<a Weir clone> python3 -m unittest discover -s weir-onboard/scripts -p 'test_*.py'
  ```

  `WEIR_REPO` is only read: the demo is copied out of it first. The weir-run
  tests use `WEIR_RUN`, or `weir-run` on `PATH`. Without it they are
  skipped.
