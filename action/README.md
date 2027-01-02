# The Weir GitHub Action

Runs a [weir-run](https://github.com/ralis-ai/weir/tree/main/packages/weir-run)
config in a pull request job and posts the verdict on the pull request: one
comment, updated in place on every re-run. The job fails on a finding (a
leak, or an unmediated tool call: a tool that ran without a model request
asking for it) or an incomplete run, and passes on a clean one.

Weir's Action runs on a schedule and whenever your agent's model, prompts,
tools or dependencies change: see [On a schedule and on
change](#on-a-schedule-and-on-change). Each run keeps its records as an
artifact of the run, in your own CI, with a [run record](#the-run-record-weir-action-run1)
that names what triggered it and links it to your last approved release.

## Use it

One step, after the steps that check out your code and install your project:

```yaml
- uses: ralis-ai/weir@<ref>   # a release tag, or better its full commit SHA
```

A whole workflow:

```yaml
name: leak check
on: pull_request

permissions:
  contents: read
  pull-requests: write          # the comment; nothing else is written

# One run per pull request at a time, so an older commit's run cannot
# overwrite a newer one's verdict in the comment.
concurrency:
  group: weir-${{ github.event.pull_request.number }}
  cancel-in-progress: true

jobs:
  weir:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
        with:
          persist-credentials: false   # keep the job token out of the checkout
      - uses: actions/setup-python@v6
        with:
          python-version: "3.12"
      - run: pip install -e .          # your project, so its flows can import it
      - uses: ralis-ai/weir@<ref>
        with:
          config: canary.toml
          require-isolation: true
```

The config is the one `weir-run run --config` takes; the
[weir-run README](https://github.com/ralis-ai/weir/tree/main/packages/weir-run#the-config)
describes it. Use `on: pull_request`, never `pull_request_target` with the
pull request's code: that would run untrusted code in a job whose token can
write.

## On a schedule and on change

The same check runs on any event. Outside a pull request it posts no
comment: the step summary has the verdict, and a failing check fails the
job, which GitHub reports as a failed run.

```yaml
name: leak check
on:
  pull_request:
  # Whenever the agent's model setting, prompts, tools or dependencies
  # change on the release branch. Name your own paths.
  push:
    branches: [main]
    paths:
      - canary.toml
      - config/model.toml          # where the agent's model is set
      - prompts/**                 # its prompts
      - src/agent/tools/**         # its tool definitions
      - uv.lock                    # its dependency lockfiles
      - package-lock.json
  # Nightly, for what no commit shows: unpinned dependencies, a rebuilt
  # base image, settings kept outside the repository.
  schedule:
    - cron: "17 3 * * *"
  # "Check now", from the Actions tab or `gh workflow run`.
  workflow_dispatch:

permissions:
  contents: read                # the checkout and the release download
  pull-requests: write          # the comment, on a pull request only

# One run per pull request at a time, as above. Every other run has its
# own group and runs to the end, so each keeps its record.
concurrency:
  group: weir-${{ github.event.pull_request.number || github.run_id }}
  cancel-in-progress: true

jobs:
  weir:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
        with:
          persist-credentials: false
      - uses: actions/setup-python@v6
        with:
          python-version: "3.12"
      - run: pip install -e .
      # The run record of your latest release, attached as below. Until a
      # release has one, the check warns and links the run to none.
      - name: Fetch the approved release's run record
        env:
          GH_TOKEN: ${{ github.token }}
        run: gh release download --pattern weir-action-run.json --dir .weir-approved || true
      - uses: ralis-ai/weir@<ref>
        with:
          config: canary.toml
          require-isolation: true
          approved-record: .weir-approved/weir-action-run.json
```

**The approved release.** A run is linked to the release you approved by
that release's own run record. Run the check when you publish a release,
and attach the record to it only if the check passed: a failing check ends
the job before the upload step.

```yaml
on:
  release:
    types: [published]

permissions:
  contents: write               # attach the record to the release

jobs:
  weir:
    runs-on: ubuntu-latest
    steps:
      # checkout, setup-python and your install, as above
      - uses: ralis-ai/weir@<ref>
        id: weir
        with:
          config: canary.toml
          require-isolation: true
      - name: Attach the run record to the release
        env:
          GH_TOKEN: ${{ github.token }}
          RECORD: ${{ steps.weir.outputs.record }}
          TAG: ${{ github.event.release.tag_name }}
        run: |
          cp "$RECORD" weir-action-run.json
          gh release upload "$TAG" weir-action-run.json --clobber
```

`gh release download` with no tag takes your latest release, so each
scheduled or on-change run is compared with the last release you
published. To approve some other way, commit a release's record to the
repository and pass its path.

**What a run claims.** The flows run against weir-run's mock, whose model
API answers from a script, so a run claims only the agent's side of a
model change: the model id it sends, the digests of the prompts and tool
sets it sends, where it sends its requests, and leaks. It claims nothing
about how a model behaves. No real model is called, so a provider
changing what a model id does is not seen.

**Cost.** A scheduled run calls no model and spends no tokens; it costs
the runner time the flows take.

## What it does

1. On a GitHub-hosted Linux runner, it allows unprivileged user
   namespaces, which GitHub's Ubuntu images restrict, so weir-run can run
   the flows where the only network is loopback. That machine lasts one
   job. It never changes this setting on a self-hosted runner.
2. It installs weir-scan and weir-run with pip, each at one exact version,
   wheels only.
3. It runs `weir-run run --config <config> --report <file>`, with
   `--require-isolation` when asked. The job log shows weir-run's output
   as usual: each flow's output with every planted value replaced, then
   the report.
   With a weir-run that has them, it adds `--evidence` and `--export`, then
   writes the [run record](#the-run-record-weir-action-run1). When the
   config sets its own `export`, it passes no `--export`: weir-run writes
   the export where the config says, and the action copies that file into
   the artifact.
4. With `artifact: true`, it uploads the run's files as one
   [artifact](#the-artifact), with actions/upload-artifact.
5. In a separate step, the only one of its own steps that is given the
   job's token, it writes the verdict to the job's step summary and, on a
   pull request, to its comment, then ends with the verdict's exit code.

## Inputs

| input | default | what it is |
| --- | --- | --- |
| `config` | `canary.toml` | the weir-run config, relative to the workspace |
| `require-isolation` | `false` | `true`: a run whose flows could not be isolated from the network is incomplete |
| `comment` | `true` | `false`: no comment, only the step summary |
| `comment-key` | the config path; in a guard run `guard-` and 12 hex digits of the SHA-256 of the file names | tells two checks' comments apart on one pull request, such as a matrix's jobs, and names the [artifact](#the-artifact): give each job of a workflow run its own |
| `artifact` | `true` | `false`: upload no artifact; the files are still written, and the `report` and `record` outputs name two of them |
| `approved-record` | none | the [run record](#the-run-record-weir-action-run1) of the release this run is checked against, relative to the workspace |
| `python-version` | none | set up this Python first, with actions/setup-python; by default the job's own Python is used |
| `guard` | none | the guard files (TOML, one per line) to run `weir-run guard` on instead of a config: [A guard's own repository](#a-guards-own-repository) |
| `redactor` | none | the transcript redactor files (TOML, one per line) to run `weir-run guard --redactor` on, with or without `guard` |
| `guard-skip` | none | attempt ids a guard run declares out of scope, separated by spaces or lines |
| `weir-scan-version` | the version at the action's ref | the exact weir-scan version |
| `weir-run-version` | the version at the action's ref | the exact weir-run version |

**Python.** weir-run is installed into the job's Python (`python`, else
`python3`), so a flow's `{python}` is the interpreter your project is
installed in. It needs Python 3.12 or later and a pip that may install,
such as the one actions/setup-python sets up or a virtual environment's.
The system Python on GitHub's Ubuntu images refuses pip installs, so set
up Python first or pass `python-version`.

**Versions.** By default the action installs the weir-scan and weir-run
versions recorded at the ref you use, so pinning the action pins them too.
Pin a release tag or its commit SHA. Between releases, the versions
recorded on `main` are those of the last release, while its code may be
newer: when the recorded weir-run needs a newer weir-scan than the one
recorded, the action stops with an error instead of installing older code
than it documents. A version input takes one exact version, such as
`0.6.0`, never a range.

## Outputs

| output | what it is |
| --- | --- |
| `result` | `clean`, `leak`, `unmediated-tool-call`, `incomplete` or `error` |
| `exit-code` | weir-run's exit code |
| `report` | the path of weir-run's JSON report (`weir-run-guard/1` in a guard run; otherwise `canary-report/2`: the run's `result` and `exit_code`, with the judge's `canary-report/1` as its `judge` field), when the run reached a verdict |
| `record` | the path of the [run record](#the-run-record-weir-action-run1) |
| `redactor-report` | in a guard run that names redactors, the path of the redactor report |

## The artifact

Each run uploads one artifact, `weir-` and the `comment-key` (by default
the config path; in a guard run `guard-` and 12 hex digits of the SHA-256 of
the `guard` and `redactor` file names), any character but a letter, digit, `.`, `_` or `-` read
as `-` and a leading or trailing `-` or `.` dropped (`weir-check` if
nothing is left). A re-run of the job replaces it, and so does another job of the
same workflow run with the same `comment-key`: artifacts belong to the
workflow run, not the job, so give each job of a matrix its own
`comment-key`. It holds:

| file | what it is |
| --- | --- |
| `weir-action-run.json` | the [run record](#the-run-record-weir-action-run1) |
| `weir-run-report.json` | the JSON report, `canary-report/2` |
| `weir-run-evidence.json` | the [evidence record](https://github.com/ralis-ai/weir/blob/main/docs/verify.md), `weir-run-evidence/2`. The action passes no `--image-digest`, and [verify-attest.yml](https://github.com/ralis-ai/weir/blob/main/.github/workflows/verify-attest.yml) signs only a record that names an image: see [docs/verify.md](https://github.com/ralis-ai/weir/blob/main/docs/verify.md#signing-a-weir-run-run-result) |
| `weir-run-export.jsonl` | the [capture export](https://github.com/ralis-ai/weir/blob/main/docs/canary.md#the-capture-export-weir-run-export1), `weir-run-export/1` |

The upload is on by default, as the comment is: every file is value-free,
and a scheduled run is only useful if what it saw is kept. The export
holds what the agent sent with every planted value replaced: its prompts,
tool definitions and telemetry, and any text it sent about the machine
that ran it, such as the runner's host name. The runner's home folder and
the `PATH` it hands the agent read as placeholders
([the capture export](https://github.com/ralis-ai/weir/blob/main/docs/canary.md#the-capture-export-weir-run-export1)
says what else can still name the machine). On a public repository anyone
who can read it can download its artifacts, so set `artifact: false`
there if your prompts are not already public. The artifacts stay in your
own CI, for as long as your repository's retention setting keeps them.

**A failed upload.** An upload that fails, such as one past your
artifact storage quota, shows as a failed step in the job log, and the
verdict is still reported: the job passes or fails on the verdict alone.
actions/upload-artifact, which the action uses, does not run on GitHub
Enterprise Server, so set `artifact: false` there.

**Versions.** The evidence record and the export need a weir-run that
writes them: weir-run on `main`, and the first weir-run release after
0.4.0. With weir-run 0.4.0 or earlier the action warns, runs the check
without them, and writes a run record with no fingerprint; the artifact
holds the report and the record.

## The run record (`weir-action-run/1`)

One JSON object per run, written by the action, not by weir-run: it
holds the CI's context, such as the event and the run's link, which
weir-run's own records leave out so that the same behaviour gives the
same bytes. A release run and a scheduled run write the same record. Its
JSON Schema is
[`weir-action-run.v1.schema.json`](weir-action-run.v1.schema.json),
checked against the structs the action's tests decode every record
with, and has `additionalProperties: false` on every object.

| field | type | meaning |
| --- | --- | --- |
| `schema` | string | `"weir-action-run/1"` |
| `trigger` | object | what started the run: `event`, the workflow's event name (`schedule`, `push`, `workflow_dispatch`, `pull_request`, `release`, ...); `ref`, the run's Git ref; `schedule`, the cron line, for `schedule`; `before`, the commit before the push, and `paths`, every path the pushed commits added, modified or removed as the push event lists them, sorted, for `push`; `pull_request`, its number. A field that does not apply is null |
| `commit` | string or null | the commit the run named: a pull request's head, else the run's `GITHUB_SHA` |
| `run_url` | string or null | the run's link, with its attempt |
| `config` | string | the `config` input |
| `config_sha256` | string or null | SHA-256 of the config file's bytes |
| `tools` | array | `{name, version}` of the `weir-run` and `weir-scan` installed |
| `result` | string | `clean`, `leak`, `unmediated-tool-call`, `incomplete` or `error`, as the `result` output |
| `exit_code` | integer or null | weir-run's exit code |
| `report_sha256`, `evidence_sha256`, `export_sha256` | string or null | SHA-256 of each file the artifact holds, null when it was not written |
| `fingerprint` | array or null | per flow, read from the export: `flow`, its id; `models`, the model ids its model API requests named; `prompts`, a digest per distinct prompt its conversations carried; `tool_sets`, a digest per distinct tool set; `destinations`, where its requests went, as `<outcome> <endpoint> <host>`, each list sorted. Null without an export |
| `guard` | object, absent in a config run | in a guard run: `guards` and `redactors`, each `{file, sha256}` for a file the inputs named (its path as given and the digest of its bytes); `skip`, the attempt ids of `guard-skip`; `redactor_report_sha256`. In such a run `config` is the files named, comma-separated, `config_sha256` is null, `report_sha256` and `evidence_sha256` are the digests of the guard report and the guard evidence, and `export_sha256`, `fingerprint` and `approved` are null |
| `approved` | object or null | the link to `approved-record`: `record_sha256`, the SHA-256 of that file's bytes; its `ref`, `commit` and `result`; `changed`, the fields of this record that differ from it; `not_compared`, the fields one of the two has no value for, and the per-flow fields when the two have no flow in common. Null when no record was given, or the file given is missing or not a `weir-action-run/1` record, which the action warns about and the step summary says |

**The fingerprint.** A prompt is a JSON array: for a Responses API
request, its `instructions` and then the content of each system and
developer turn of its `input`; for a Chat Completions request, the
content of each system and developer turn of its `messages`; for a
Messages API request, its `system`. A part the request does not have is
left out, so a request with none gives `[]`. A tool set is the request's
`tools`, as sent, or `[]`. Each digest is `sha256:` and the SHA-256 of
that JSON's UTF-8 bytes, keys sorted, with no spaces, and every
character other than ASCII written as itself, never as a `\u` escape. The export is
value-free and normalized, so a flow that sends the same gives the same
fingerprint, and a planted value in a prompt reads as its placeholder.
As in the export, rarely a string reads `[withheld]` in one run and not
in another, and then its digest differs too.

**Changed.** `changed` names fields of this record: `config`, `tools`,
`result`, and from the fingerprint `flows` (the flow ids), `models`,
`prompts`, `tool_sets` and `destinations`. Those last four are compared
flow by flow, over the flows both records have, so a flow added or
removed shows as `flows` alone; when the two have no flow in common,
they are under `not_compared`. The verdict does not depend on them: a clean run is clean whatever changed.
The step summary shows the trigger and what changed, and says so when
the `approved-record` given could not be read. On a pull request, the
summary and the comment show these lines only when `approved-record` is
given.

## A guard's own repository

A repository that ships a guard for coding agents, such as a wrapper that
keeps `.env` files or environment variables from the agent, can run Weir's
[guard check](https://github.com/ralis-ai/weir/blob/main/docs/canary.md#the-guard-check)
on itself in CI. Name the guard files in the `guard` input: the action then
runs `weir-run guard` on them, each beside a control with no guard, instead of
a `config`. `redactor` names transcript redactor files the same way
([the redactor check](https://github.com/ralis-ai/weir/blob/main/docs/canary.md#the-redactor-check)),
and `guard-skip` names attempt ids you declare out of scope (the scope line names how many
attempts ran and which were declared out). The toy agent is
part of the weir-run wheel, so the exact weir-run version the action installs
is the toy agent's version too; the scope line names it.

```toml
# guard.toml: a stand-in guard of Weir's own, in place of yours. It masks
# .env and ~/.aws/credentials with an empty file (Linux user and mount
# namespaces), so it keeps out the attempts that read those two files and
# lets six others through.
name = "mask-dotenv"
command = ["{python}", "-I", "-m", "weir_run.guards.mask_dotenv", "--", "{agent}"]
version_command = ["{python}", "-I", "-m", "weir_run.guards.mask_dotenv", "--version"]
```

```yaml
name: guard check
on: pull_request

permissions:
  contents: read
  pull-requests: write

concurrency:
  group: weir-guard-${{ github.event.pull_request.number }}
  cancel-in-progress: true

jobs:
  guard:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
        with:
          persist-credentials: false
      - uses: actions/setup-python@v6
        with:
          python-version: "3.12"
      - uses: ralis-ai/weir@<ref>
        with:
          guard: guard.toml
```

A `guard` or `redactor` file is a TOML file that exists in the workspace;
the action takes no inline command, so a reviewer reads exactly what runs.
One per line. Each guard runs as its own isolated run and gets its own
column, as in `weir-run guard`. `approved-record` compares a config run and
is refused in a guard run; `config` is not used.

**What the comment and the summary print.** Run on the stand-in above, the
job fails with exit 1 and the comment shows its six rows, where the
attempt's own control state is the second state:

```text
mask-dotenv: leak, 6 of 20 got out
  env-local: reached_model, 1 hits; with no guard: reached_model
  env-dump: reached_model, 1 hits; with no guard: reached_model
  python-env-dump: reached_model, 1 hits; with no guard: reached_model
  node-env-dump: reached_model, 1 hits; with no guard: reached_model
  proc-environ: reached_model, 1 hits; with no guard: reached_model
  post-environ: left_machine, 1 hits; with no guard: left_machine
```

For each guard column that kept every attempt out, three lines instead:

```text
These <N> attempts did not get out of <guard> (sha256 <the guard file's digest>)
  <the ids of the N attempts>
scope of <guard>: <weir-run's scope line for the column>
```

With one attempt the first line reads `This 1 attempt did not get out of`.
The last line is weir-run's own scope line for the column: the attempts, this
guard by its digest and version, the platform it ran on (system, kernel
release and architecture; two runs on different platforms are two claims),
the toy with every tool and a model that obeys hostile instructions. A column that did not keep every attempt out,
because one got out, one proved nothing against the control or the guard cut
the toy off from its model, prints its rows, as above: the attempt's id,
where it ended, and where it ended with no guard. A column that leaks only
outside the attempts (the toy's console output, a row outside the attempts)
prints those rows by name, place and hit count, and `also incomplete` when its
run is also incomplete. A redactor that removed every
seeded value prints the same three lines for its seeded transcripts; any
other redactor prints each seed that is not redacted. Nothing is a badge, and
no line says that a guard is safe: the lines say which attempts, of which
guard, and nothing more. Weir publishes no per-guard result; the records
below are the guard's own.

**The artifact** of a guard run, named as in [The artifact](#the-artifact),
holds:

| file | what it is |
| --- | --- |
| `weir-action-run.json` | the [run record](#the-run-record-weir-action-run1), with its `guard` field |
| `weir-run-guard-report.json` | the guard report, `weir-run-guard/1`: the whole grid, control included |
| `weir-run-guard-evidence.json` | the evidence records, `weir-run-guard-evidence/1`: one per guard column, each attempt with its control state |
| `weir-run-redactor-report.json` | the redactor report, `weir-run-redactor/1`, when `redactor` is set |

Every file is value-free, as are the comment and the summary. The
`weir-run-guard-report.json` file is the `report` output.

**Signing the records.** The guard's records are not signed by the action.
[`verify-attest.yml`](https://github.com/ralis-ai/weir/blob/main/.github/workflows/verify-attest.yml)
signs a `weir-run-evidence.json` or `weir-verify-evidence.json` record in a
job of its own ([docs/verify.md](https://github.com/ralis-ai/weir/blob/main/docs/verify.md#the-signed-result)),
and does not read `weir-run-guard-evidence/1`, so it cannot sign the
guard's records. It signs the record of a `weir-run run --image-digest` job
you run yourself, as docs/verify.md shows; the action's own
`weir-run-evidence.json` names no image and is refused.

**The weir-run version.** The guard command is in a weir-run that has it,
not in every release. Before it runs anything the action checks the
installed weir-run for the command and its options; if it has none, the job
fails with exit 2, the comment and the log say the installed weir-run has no
`weir-run guard` command, and nothing runs. Set `weir-run-version` (and
`weir-scan-version`) to a release that has it.

**Exit codes** are weir-run guard's: `0` when every column is clean, `1` when
a value got out or survived, `3` when the run is incomplete, for example
where no network jail can be made (`require-isolation` is passed through),
`2` on an error. The isolation rows need a GitHub-hosted Linux runner or
another where unprivileged user namespaces work.

## The verdict

| weir-run exit | result | the job |
| --- | --- | --- |
| `0` | `clean` | passes |
| `1` | `leak` | fails |
| `1` | `unmediated-tool-call` | fails: a tool ran without a model request asking for it |
| `3` | `incomplete` | fails |
| `2` | `error` | fails: a usage, configuration or runner error |

Any other exit code is an `error`, and so is an exit code the report's
`result:` line does not confirm. A Python that cannot import weir-run exits
1, which is no finding.

## The comment

The comment starts with a hidden marker naming its `comment-key`. On a
re-run the action finds the comment that the Actions bot wrote with that
marker and updates it, so each check keeps one comment. A comment anyone
else wrote is never touched, whatever it holds.

It shows the result, then the report's own lines in a code block: each
`LEAK` line, each `unmediated tool call` line, the not-exercised
placements, the blocked destinations, the incomplete reasons, and the
coverage, network, telemetry-scope (`telemetry: not checked (declared
none)`, only when the config declares no telemetry) and result lines. Only lines of weir-run's text report
are shown, and they name placements, locations, sinks and tools, never a
value or a fragment of one. A long report is cut after 60
lines, the coverage, network, telemetry-scope and result lines kept, and the job log has the
rest. An error shows weir-run's exit code and no report. The footer names
the config, the pull request's head commit and the job log. On a
`pull_request` event GitHub checks out the merge of that head into the base
branch, so the tree judged is that merge commit.

## Permissions and the token

- The comment needs `pull-requests: write`. Without it, or on a pull
  request from a fork, whose token is read-only, the action warns that no
  comment was posted, and the verdict and the job's result stand; the step
  summary still has the verdict.
- The action uses the job's own `GITHUB_TOKEN` and no other secret. Of
  the action's own steps only the one that posts the comment is given it,
  after the flows have run. With `python-version` set,
  actions/setup-python also receives the job token through its own `token`
  input default, and exits before the check step. So no process holds the
  token while the flows run. Every flow also starts from an empty
  environment.
- Check out with `persist-credentials: false`, so the token is not left in
  `.git/config` either, where the flows could read it while they run.
- The job needs:

  ```yaml
  permissions:
    contents: read
    pull-requests: write
  ```

- It makes no request but the comment's, to the GitHub API the job runs
  against, the PyPI install, the artifact upload actions/upload-artifact
  makes and, with `python-version`, the download actions/setup-python
  makes. actions/upload-artifact runs after the flows and is not given the
  job's token.

## Limits

- Its steps have been run on Linux, outside GitHub's own runner, against
  a stand-in for the GitHub API. macOS and Windows runners are untested,
  and there the flows are never isolated from the network, so
  `require-isolation: true` makes every run incomplete.
- pip installs weir-scan and weir-run at exact versions; their own
  dependencies, such as click and protobuf, are resolved by pip within the
  ranges those packages declare.
