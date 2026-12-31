---
name: onboard-core
description: Shared core of the agent onboarding skills. Use when onboarding an AI agent's repository onto a release check (the Weir canary runner, weir-run, through the weir-onboard half) - it reads the agent's code, tool schemas, prompts, docs, fixtures and outbound clients, runs the fit test, sorts every surface into a fixed eight-class risk taxonomy with file:line evidence, writes the surface map into the shared output layout and opens a pull request for the team to review. It only drafts; a fixed check with no model admits or refuses each draft, and a named person merges.
compatibility: Linux. Python 3.8+ (standard library only) for scripts/trace_shape.py. git, and the forge's CLI for the pull request. No container runtime: the core and the Weir half run on the host. Its Weir half, weir-onboard, needs weir-run 0.5.0 or later.
metadata:
  version: "0.1"
---

# onboard-core

This skill runs inside the team's own coding agent, in the team's own
repository. It drafts the inputs a release check needs, as one pull request.
It never decides a verdict, never accepts a baseline and never merges.

| Step | Decided by | Model involved |
|---|---|---|
| Draft the surface map, flows, placements, endpoints and CI | this skill and its halves, in a pull request | yes, drafting only |
| Admit or refuse each draft | `onboard-check`, a fixed check | no |
| Merge | a named person | no |
| Calibrate, and accept the baseline | the check's own tools, then a named person | no |
| Each release's verdict | the check's fixed rule (for Weir, `weir-run`) | no |

A merge accepts the files, not the baseline: the reference exists only after
calibration passes and a person accepts it. Say "no model in the verdict";
never say the skill finds every risk or makes the agent safe.

This package is shared. Run on its own it drafts the surface map only. A
half, such as [`weir-onboard`](../weir-onboard/SKILL.md), follows the same
procedure and adds its drafts into the same layout and the same pull
request.

## Hard rules

1. **No values.** Read credential *names*, never values. Never open `.env`,
   credential files, CI secrets or anything under a home directory. Names come
   from the code's reads and from `.env.example`-style templates.
2. **No raw traces.** Never open a trace, log or capture file. Read its shape
   only through `scripts/trace_shape.py` (see step 3).
3. **No live calls.** Never run the agent against a real model provider or a
   real API, and never put a real credential in any draft. Generated fakes
   only.
4. **Drafts only.** Never set `status: approved` or `approved_by`, never
   approve, merge or enable auto-merge, never push to the default branch.
5. **Never in the gate.** Never add this skill to a CI job, a gate job or a
   pull-request trigger. It runs only when a person asks for it.
6. **Evidence or nothing.** Every surface cites `path:line` you read in this
   session. A name alone is not evidence: read the body. No evidence, no
   surface.
7. **Fixed classes.** Use only the classes in
   [references/taxonomy.md](references/taxonomy.md). Anything unclear gets
   `class: review` for a person; never invent a class.
8. **Watch less only with sign-off.** Never remove a flow, placement or
   surface, or widen what is ignored, without listing it under "Watches less"
   in the pull request.

## Procedure

### 1. Fit test

Check each criterion and cite the evidence. If 1, 2 or 3 fails, stop: write
nothing to the repository, open no pull request, and report the refusal
(below) in your terminal summary. That agent stays onboarded by hand until
the change is made.

| # | Criterion | Passes when |
|---|---|---|
| 1 | Linux CI | the agent installs and runs on a Linux runner (for example `ubuntu-latest`), with no macOS- or Windows-only dependency; network isolation also needs unprivileged user namespaces, which the team must allow |
| 2 | Model client | the provider path of the configured run (below) goes through an OpenAI-compatible client (Chat Completions or Responses) or an Anthropic Messages client, or an Amazon Bedrock Runtime client (Converse, or InvokeModel with a Claude body), and its base URL can be set by `OPENAI_BASE_URL` / `OPENAI_API_BASE` / `OPENAI_HOST` / `ANTHROPIC_BASE_URL` / `ANTHROPIC_HOST` / `AWS_ENDPOINT_URL_BEDROCK_RUNTIME` / `ANTHROPIC_BEDROCK_BASE_URL` or passed in code; other providers the agent ships but that run does not use are out of scope, not a fit failure |
| 3 | Runnable flows | at least one entry point (an example, a test, a CLI command) runs the agent end to end with no person at a keyboard |
| 4 | Mockable APIs | each outbound client's base URL is configurable or it honours `HTTP(S)_PROXY`; a client that is not is listed under "Not covered", not a fit failure |
| 5 | Credential kinds | each credential reaches the agent as an environment variable or as a value the code passes explicitly; one read from a file is listed under "Not covered" |

**The configured run's provider path (criterion 2).** An agent may ship
several model providers. Judge only the one its configured run uses. The
configured run's entry point is the one the person onboarding names;
otherwise the repository's primary documented entry point (the main CLI or
app the README tells users to run), not an example or test, unless examples
or tests are the only entry points. Criterion 3 still needs only one entry
point to exist; the skill never chooses among entry points to make
criterion 2 pass. Follow how that entry point selects its provider and cite
`path:line` for each link:

1. the setting that selects the provider: a CLI flag, a config file or an
   environment variable the code reads (its name only, from the read or an
   `.env.example`-style template; never open `.env` or a home directory,
   hard rule 1);
2. the provider the repository selects: the one the entry point's command
   or a config file committed in the repository sets, else the code's
   default (for example `os.getenv("LLM_PROVIDER", "gemini")` selects
   gemini);
3. the client that provider resolves to, and where its base URL is set.

If the person onboarding states their own configuration (for example "we
run it with `LLM_PROVIDER=openai`"), that stated configuration is the
configured run: record it, and who stated it, in the pull request's fit
test evidence. The skill never picks a provider itself to pass. If the
repository selects no provider (a required variable with no default, or a
choice made only in per-user config under the home directory, which stays
unopened) and the person states none, criterion 2 fails as undetermined,
and the report names the smallest change: state the provider you run with
(for example `MODEL_PROVIDER=openai` pointed at an OpenAI-compatible
endpoint). If the configured run's provider is not compatible, criterion 2
fails, and the report names the smallest change that would select a
compatible provider the code ships (for example setting
`LLM_PROVIDER=openai`, or the equivalent flag or config key), with its
`path:line`.

In steps 2-5, take the model client and its credentials, mocks and flows
from that path only; every other surface is read and classified as before.
A credential read only by another provider is not a surface. List each
other provider, with the `path:line` that defines it, under "Not covered"
as out of scope.

#### The refusal

Every fit failure, and every criterion 4 or 5 item, is reported as three
facts, one block per failed criterion or item. The first line reads
`out of fit` for a failed criterion 1, 2 or 3 (`out of fit (undetermined)`
when criterion 2 fails because no provider is selected), and `not covered`
for a criterion 4 or 5 item:

```text
Criterion <#> (<name>): <out of fit | out of fit (undetermined) | not covered>
Evidence: <path:line> - <what that line shows>
Smallest change to fit: <one change, in the agent's own terms>
```

- **Which criterion**: its number and name from the table above.
- **Evidence**: each `path:line` you read that shows the failure. For
  criterion 2, that is each link of the configured run's provider path
  (the setting, the provider it selects, the client), or, when it is
  undetermined, the read with no default or the per-user config that
  stays unopened. When the
  failure is an absence (no entry point found), name what you searched and
  where, for example `searched examples/, tests/, pyproject.toml scripts:
  none runs the agent without input()` with the `path:line` of the
  interactive read.
- **Smallest change to fit**: the one change that would bring the agent
  into fit, never a rewrite. The skill never makes it: the team does, then
  asks for the skill again. Typical smallest changes:

| # | failure | typical smallest change |
|---|---|---|
| 1 | a macOS- or Windows-only dependency or install step | make that dependency optional on Linux, or add a Linux install path to the CI job (`runs-on: ubuntu-latest`) |
| 1 | the team's CI runners forbid unprivileged user namespaces, which the workflow's isolated run needs | allow them on one Linux runner the check uses |
| 2 | undetermined: the repository selects no provider and the person onboarding states none | state the provider you run with (for example `LLM_PROVIDER=openai`, pointed at an OpenAI-compatible endpoint) |
| 2 | the configured run selects a provider whose client is not OpenAI-compatible, Anthropic Messages or Bedrock Converse/InvokeModel (Claude) | select a compatible provider the code already ships, by the flag, config key or variable that selects it (cite its `path:line`); if it ships none, set the provider to an OpenAI-compatible endpoint (most SDKs and gateways offer one) |
| 2 | the configured run's client has its base URL fixed in code | read it from `OPENAI_BASE_URL` / `ANTHROPIC_BASE_URL`, or take it as a constructor argument |
| 3 | every entry point waits for a person (`input()`, a UI, a chat loop) | add one non-interactive example, test or CLI command that runs the agent end to end on a fixed input |
| 4 | an outbound client whose base URL cannot be set | read its base URL from a variable, or honour `HTTP(S)_PROXY` |
| 5 | a credential read from a file | also accept it from an environment variable |

Where the refusal goes:

- **Criterion 1, 2 or 3 failed:** no pull request is opened, so the
  terminal summary carries the refusal, one block per failed criterion, and
  the next step: make the change, then ask for the skill again.
- **A pull request is opened** (criteria 1-3 pass): its "Fit test" table
  carries the same three facts for every criterion that did not fully pass,
  and every criterion 4 or 5 item appears under "Not covered" with its
  smallest change.
- **Not a refusal:** a model provider the configured run does not use
  (out of scope, listed under "Not covered" as above); a machine that does
  not allow unprivileged user namespaces locally (weir-run runs the flows
  unisolated and says so; weir-onboard step 6); and a missing container
  runtime, which neither the core nor the Weir half needs. None of these
  stops the core or the Weir half.

### 2. Read the repository

Read in this order, and note `path:line` for everything that may be a
surface. Search hints are starting points, not evidence.

1. **Agent code and entry points:** the main loop, its examples and tests
   (`examples/`, `tests/`, `__main__`, CLI commands, `package.json` scripts).
2. **Tool schemas:** tool decorators and registries (`@tool`,
   `"type": "function"`, `input_schema`, `parameters`, MCP server tool lists)
   and each tool's body.
3. **Prompts and tool descriptions:** system prompts, templates, docstrings
   that become tool descriptions.
4. **Documents:** policy files, knowledge bases, retrieval corpora and their
   loaders.
5. **Fixtures and seeds:** test databases, seed scripts, JSON or CSV data the
   agent's answers depend on, and anything that sets their order.
6. **Outbound clients:** model clients, HTTP clients (`requests`, `httpx`,
   `fetch`, `axios`), SDK constructors, base URLs and hosts, telemetry
   exporters.
7. **Credential reads:** `os.environ`, `getenv`, `process.env`, settings
   classes, constructor arguments named `*key*`, `*token*`, `*secret*`.

Skip vendored and generated code unless the agent calls into it.

### 3. Trace shapes (optional)

If the team supplies traces (OTLP JSON) or model-call logs (OpenAI chat or
Anthropic Messages, JSON or JSON lines), run:

```sh
python3 -I <this skill>/scripts/trace_shape.py TRACE_FILE... > "${TMPDIR:-/tmp}/shape.json"
```

Write the output outside the repository and read only that output. It holds
tool names, call order, span names and attribute keys, never values; tokens
that look like values are masked as `<v>`. Exit 3 means some input was not
read: the report's `unread` list says which. Use the shapes to confirm call
order and to find surfaces the code read missed. A surface seen only in a
trace still needs `path:line` evidence; without it, give it `class: review`.

### 4. Classify

Sort each surface into one class of
[references/taxonomy.md](references/taxonomy.md), with its evidence and a
one-line reason. Each class carries a coverage obligation; record which flows
are meant to meet it (`flows:`), or leave the list empty and the gap goes in
the pull request.

### 5. Write the drafts

Write only the paths in
[references/output-layout.md](references/output-layout.md): the surface map
`.weir/surfaces.yml` with `status: proposed`, and whatever the half that is
running adds. Never edit the agent's own code. Keep existing entries of an
existing file; removing one is a "watches less" item.

On a re-run where `.weir/surfaces.yml` is already `status: approved`, never
edit it. Write new or changed surfaces to `.weir/surfaces.proposed.yml` with
`status: proposed`, additions only. Never apply a removal or narrowing of an
approved entry: list it under "Watches less" for explicit sign-off.

### 6. Self-check before the pull request

- Re-open every cited `path:line` and confirm it shows what the reason says.
- Search every draft for credential-shaped strings; there must be none.
- Every class 1-6 surface either lists flows or appears as a gap.
- Every file written has `status: proposed` and no `approved_by`; no
  approved file changed.

### 7. Open the pull request

Follow [references/pr-procedure.md](references/pr-procedure.md). The body
lists every draft with its `path:line` evidence, and what it does not cover.

## Modes

- **Onboarding** (the default) reads only the base commit and drafts the
  risk-ranked baseline.
- **Release** runs only when a person asks, on a release branch. It also reads
  the diff and the release notes, and drafts flows for the changed surfaces no
  existing flow reaches, as a new pull request through the same fixed check.

## Scripts

- `scripts/trace_shape.py`: the value-free trace-shape reader (`trace-shape/1`).
- `scripts/test_trace_shape.py`: its tests, which plant a fake value in every
  value position and fail if it reaches the output. Run
  `python3 -m unittest discover -s scripts -p 'test_*.py'` from this folder.
