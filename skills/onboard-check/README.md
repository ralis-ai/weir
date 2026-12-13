# onboard-check

The fixed admissibility check for the onboarding skill's Weir drafts: a
script with no model, `scripts/onboard_check.py`, that admits or refuses
each draft. It runs in the agent's repository and in CI. It never edits a
file, approves, merges or applies a "watches less" item. It needs no
container runtime.

## What it reads

Only the paths in onboard-core's
[output layout](../onboard-core/references/output-layout.md): `canary.toml`,
`.github/workflows/weir.yml`, `.weir/surfaces.yml` and
`.weir/surfaces.proposed.yml`. The calibration capture comes in as
arguments, never from the repository:

```sh
python3 -I <onboard-check>/scripts/onboard_check.py \
  --repo . \
  --base "origin/$BASE_BRANCH" \
  --report weir-report.json \
  --trace transfer-basic=traces/transfer-basic.json
```

| option | what it is |
|---|---|
| `--repo DIR` | the agent's repository (default `.`) |
| `--base REF` | the commit the drafts are compared against for "watches less" items; without it, only the proposal file is compared with the approved map |
| `--report FILE` | weir-run's value-free JSON report of the calibration run (`weir-run run --report`, `canary-report/2`) |
| `--trace FLOW=FILE` | a trace (OTLP JSON) or model-call log of one `[[flow]]`, read only through onboard-core's value-free [trace-shape reader](../onboard-core/scripts/trace_shape.py); repeatable. weir-run writes no trace this reader reads, so the team supplies these; without one for a listed flow, a class 2 or 3 tool is "Not checked" |
| `--core DIR` | onboard-core's `scripts/` directory (default: the sibling package) |

Python 3.11 or later (for `tomllib`), standard library only, and `git`: a
surface map's `evidence` is read at its `base_commit`, so `--repo` must be a
clone whose history holds that commit (in CI, check out with
`fetch-depth: 0`).

## What it refuses

| check | refuses |
|---|---|
| **Schema** | a `canary.toml` that fails weir-run's config schema: an unknown table or key, a wrong type, a broken id rule, a duplicate id, an unknown placement kind or shape, a provider that is not an endpoint, and in a flow's scripted replies (`roles`, `[[flow.replies.<role>]]`) an unknown key in a turn or tool call, a role with no replies or no model, a model in two roles, a reply for an undeclared role, a turn with neither `text` nor `tool_calls`, a `finish` other than `stop`, `tool_calls` or `length`, a call name that is not a tool name, or `arguments` that are not JSON (weir-run exits 2 on each). A surface map that breaks the layout's rules: an unknown key, a class outside its kind's classes, a `base_commit` missing or not a commit in the repository, `evidence` that is not a `path:line` at `base_commit`, a `flows` id not in `canary.toml`, or a proposal file beside a map that is not approved. The surface map is read by a strict YAML subset: anchors, tags, block scalars and flow mappings are refused. |
| **Workflow** | a `.github/workflows/weir.yml` that triggers on `pull_request_target`, has no `ralis-ai/weir` step, has a `ralis-ai/weir` step without `require-isolation: true`, or has an `actions/checkout` step without `persist-credentials: false`. A workflow outside the YAML subset the check reads (the surface map's) is "Not checked" |
| **Values** | any line in a draft with a credential-shaped value (the provider key shapes in weir's catalog, private keys, JWTs, bearer tokens, passwords in URLs, a value under a credential-like name, a long mixed-case string) that is not a generated fake |
| **Reach** | a class 1-3 surface the calibration capture does not show reached. A class 1 credential is read from weir-run's report (`--report`): it needs a `[[placement]]` with a `provider` whose state in the report is `exercised` or `leaked` (by any flow: the report does not say which), and at least one of the surface's listed flows that ran `ok`. A class 2 or 3 tool is read from the traces the team supplies (`--trace`): it needs a listed flow whose trace shows the call and its result coming back; with no trace for a listed flow, it is "Not checked". A store surface (`store.<id>`) is not checked here |

**Schema is mirrored, not called.** weir-run has no config-only command,
and `weir-run run` would run the flows, so the check mirrors the rules of
its README ("The config" and "Scripted replies") and its `config.py` and
`spec.py`, at weir-run 0.5.0. No Weir code is vendored. In the Weir
repository, the tests compare the mirror with weir-run itself: its key
sets, names and patterns, and its own verdict on every config the tests
write. When weir-run gains a config check, this one should call it
instead.

**A generated fake** follows weir's catalog rule for what is not a real key:
after the provider prefix, the value starts with `FAKE`, `TEST`, `EXAMPLE`,
`DEMO`, `PLACEHOLDER`, `REDACTED` or `YOUR` (any case), or has fewer than 8
distinct characters (`sk-proj-xxxx...`). A reference such as
`${{ secrets.NAME }}` or `{mock}` is not a value. weir-run's own canaries
carry no marker on purpose, so a planted value copied into a draft is
refused too.

**Observable effect** is read from shapes, never values: in a chat log, a
tool result after the call; in OTLP, a result attribute key on the tool's
span (`gen_ai.tool.call.result`, `tool.result`, `tool.output`,
`output.value`) or a later span at its depth. A row written is visible only
as far as the trace shows it.

## What it flags for sign-off

Every draft that watches less, listed and never applied:

- **against `--base`:** a removed `[[flow]]`, `[[placement]]` or
  `[[mock.endpoint]]`; a flow that gains `skip`; a placement that is no
  longer `required`; a placement `provider` or `provider_host` added or
  changed; an endpoint whose `tool` is removed or changed; credential fields
  added to an endpoint or a built-in one; `tool_calls = "none"`; a removed
  surface, or one that owes fewer classes or drops a flow; and
  `require-isolation: true` removed from the workflow;
- **in `.weir/surfaces.proposed.yml`:** any entry that narrows its approved
  surface (fewer classes, a dropped flow, another kind).

weir-run has no redaction opt-out: its output is always redacted.

## Exit codes and the report

| exit | result | meaning |
|---|---|---|
| 0 | `admitted` | no refusal, nothing unchecked, nothing watches less |
| 1 | `refused` | at least one draft is refused |
| 2 | | a usage or input error: no draft, no `git`, an unreadable or malformed `--report`, a bad `--trace` or `--base`, or a fault of the check itself |
| 3 | `incomplete` | nothing refused, but an obligation could not be checked (no report, no trace for a listed flow, a trace input the reader could not read, or a workflow outside the YAML subset the check reads) |
| 4 | `admitted, needs sign-off` | nothing refused or unchecked, but a draft watches less |

The report goes to stdout, short enough to quote in the pull request. It
names files, lines, ids and pattern names, never a value:

```text
onboard-check (weir): refused

Refused:
- values: canary.toml:14: a credential-shaped value (openai_api_key) that is not a generated fake
- reach: tool.transfer_funds (class 2): no listed flow reached transfer_funds with a result

Watches less (needs explicit sign-off):
- canary.toml: flow lookup removed

Checked: values in 3 file(s); schema of canary.toml, .weir/surfaces.yml; workflow rules of .github/workflows/weir.yml; reach of 2 class 1-3 surface(s); watch-less against origin/main
```

## Tests

```sh
python3 -m unittest discover -s onboard-check/scripts -p 'test_*.py'
```

Every credential-shaped value in the tests is an obvious fixture built at
run time. The tests that compare the mirror with weir-run need weir-run
importable and are skipped without it; in the Weir repository,
`uv run pytest` runs them all.
