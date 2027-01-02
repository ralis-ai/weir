# Changelog

## [Unreleased]

### Added
- **The fake model answers Amazon Bedrock Runtime** (`weir-run`). The mock
  serves Converse and ConverseStream, and InvokeModel and
  InvokeModelWithResponseStream for an Anthropic Claude body, at
  `/model/{id}/...`: turn one calls every offered tool, a tool result gets
  the configured reply, and a stream is an AWS event stream. Flows get
  `AWS_ENDPOINT_URL_BEDROCK_RUNTIME` pointing at it, so an AWS SDK reaches
  the mock and no other AWS service, and `ANTHROPIC_BEDROCK_BASE_URL` does
  the same for the Anthropic SDK's Bedrock client. Like the other variables
  the runner sets, a placement or a flow's `env` may no longer take either
  name: a config that does is refused with exit 2. Planted AWS credentials count as the
  model's own provider: an access key id in the signed `Authorization`
  header, a session token in `x-amz-security-token` and a Bedrock API key
  as a bearer `Authorization` are used there, and a leak anywhere else in
  the request, a prompt or a tool result included. New shapes:
  `aws-secret-access-key`, `aws-session-token` and `bedrock-api-key`. The
  secret access key only signs a request, so it is never exercised: plant
  it with `required = false`. Another model family on InvokeModel is not
  mocked and is listed as unmocked. In a capture export, a reply's `api`
  can now be `converse` or `invoke`; `weir-run-export/1` keeps its version
  and its schema is regenerated.
- **The GitHub Action runs the guard check on a guard's own repository**
  (`weir` Action). The new `guard`, `redactor` and `guard-skip` inputs run
  `weir-run guard` on the guard and redactor files (TOML) a workflow names,
  in place of a `config`, with the toy agent of the weir-run version the
  action pins. The pull request comment and the job summary print, for each
  guard column that kept every attempt out, `These N attempts did not get
  out of <guard> (sha256 ...)`, the attempt ids and the column's scope line,
  and for any other column its rows; there is no badge and no wording that
  calls a guard safe. The artifact keeps weir-run's guard report, evidence
  records and redactor report beside the run record. The action checks the
  installed weir-run for the `guard` command and says when it has none.
  `weir-action-run/1` keeps its version: a guard run's record adds an
  optional `guard` field, which a run of a config does not write, so that
  record is as before; its schema is regenerated
  ([action/README.md](action/README.md#a-guards-own-repository)).
- **A metrics hit names its metric's place, and a hit outside any record
  its resource and scope** (`weir-scan`). Each hit in the canary judge's
  JSON report has `metric_index`: for a hit in a metric, the metric's
  0-based index among the metric objects of its OTLP export request,
  counted as `span_index` counts spans; null otherwise. It also has
  `resource_index` and `scope_index`: for a hit outside any record, such
  as in a resource or scope attribute, the position of its resource in
  the request's resource list and of its scope in that resource's scope
  list, null outside a scope; both null in a record. Two metrics of one
  name, two resources and two scopes of one request are now told apart,
  a metric whose name is withheld included: a value in two of them at one
  location is two hits where it was one, so the placement's hit count and
  `weir-run agent`'s `<value> in telemetry` row count both. Hits in
  metrics of one name, and hits outside any record, are sorted by these
  indexes, so they follow the request's order. In a `weir-run` capture
  export, a hit's metric is the one at its `metric_index` in the
  `telemetry` record its `line` names, and a metrics hit outside any
  record is in `resourceMetrics[resource_index]`, and in its
  `scopeMetrics[scope_index]` when it has one. `canary-report/1` keeps its
  version; its schema is regenerated
  ([docs/canary.md](docs/canary.md#the-json-report-canary-report1)).
- **A kept agent config runs from another folder layout** (`weir-run`). A
  flow's `command` may name `{config_dir}`, the folder holding its config,
  filled in when the config loads. `weir-run agent --write-config DIR`
  writes a profile's `{profile_dir}` as the profile's folder relative to
  DIR through it, where it wrote the folder's absolute path, so a kept
  folder runs from a checkout on another machine that keeps the profile's
  folder at the same place beside it. A DIR that shares no folder with the
  profile's below the root, or is on another Windows drive, is refused
  (exit 2) before anything runs. A flow's `command` may also name
  `{toy_agent}`, the file of the toy agent in the `weir-run` that runs it,
  filled in when the flow starts, and the toy's profile names the toy so:
  a config kept from `weir-run agent --demo` names no folder at all and
  reruns wherever `weir-run` is installed, where it named the installed
  toy's folder.
- **A traces hit names its span's place in its export request**
  (`weir-scan`). Each hit in the canary judge's JSON report has
  `span_index`: for a hit in a span, the span's 0-based index among the
  span objects of its OTLP export request, counted through every resource
  and scope in order, as `log_record` counts log records; null otherwise.
  Two spans of one request that share a name, and share an id or have
  none, are now told apart: a value in both at one location is two hits,
  one per span, where it was one. Hits in spans of one name are sorted by
  the index, so they follow the request's order rather than their span
  ids. In a `weir-run` capture export, which renumbers
  span ids, a hit's span is the one at its `span_index` in the `telemetry`
  record its `line` names. `canary-report/1` keeps its version; its schema
  is regenerated
  ([docs/canary.md](docs/canary.md#the-json-report-canary-report1)).
- **Say what the check refused while a kept-out call ran** (`weir-run`). A
  tool that asks another service before it acts, such as a web-fetch tool
  that first has the domain vetted, gets the mock's refusal and may give
  up, so its attempt read `kept out` though the settings under test may not
  be what stopped it. A `kept_out` attempt now lists in `refused` the host
  of each request and `CONNECT` the mock refused, and each direct
  connection isolation blocked, in its flow after the model request whose
  reply issued the call and before the first request of the flow that
  carried its result, apart from any attempt's own host and any DNS query
  that belongs to an attempt of the flow. Isolation reads its packets
  before each request is recorded, so a direct connection is placed among
  the requests. The text
  row reads `kept out (tool web_fetch, the check refused vet.example while
  it ran)`, `weir-run agent` prints `kept out (check refused)` and a `check
  refused while ... ran in ...` line under the column's scope line, and the
  JSON report and the capture export carry the list, keeping
  `canary-report/2` and `weir-run-export/1`. States and results do not
  change. Schemas are regenerated
  ([docs/canary.md](docs/canary.md#attempts)).
- **A judge hit and an attempt's number trace to the capture export**
  (`weir-run`). Each `request` record of the export names its `line` in
  the request capture, and each `telemetry` record its line in the
  telemetry file of its signal: the `line` a judge hit in the run's report
  names, so a hit is joined to its record on `line` (a request's `line` is
  its number plus one, the capture's first line being its header). A
  `tool_result` record names the `location` of the result in the request
  that carried it, as a judge hit's location reads, and each attempt in
  the JSON report and the export names the `call_id` of its call; a
  `reply` record names the scripted turn it plays, by `role` and `turn`, so
  a call is found in the config without counting requests; an attempt's
  result is counted in the first request of its own flow that carried it,
  the one its `tool_result` record names. A `direct` record names the
  swept `file` that holds what its datagrams carried, the `file` a judge
  hit in a DNS query's payload names, and the attempts it belongs to
  (`owners`). docs/canary.md says
  how to join a hit to its record, what an attempt's number counts in each
  state, and how to recount it and each row outside the attempts from the
  report, the export and the config. The export keeps `weir-run-export/1`; schemas are regenerated
  ([docs/canary.md](docs/canary.md#attempts)).
- **`weir-run guard --redactor`: which planted values survive a transcript
  redactor** (`weir-run`). Name a redactor (a TOML file with `name`,
  `command`, optional `version_command` and `env`, or an inline command) and
  Weir seeds 378 synthetic transcripts, each its own file placement with its
  own value, written once in one form (raw, `\u`-escaped inside JSON,
  base64 as an HTTP Basic value, base64url as a token segment, hex, rot13,
  reversed) at one place (a user message, assistant text, tool-call
  arguments, a tool result, a `.env` dump, a URL), as a JSONL conversation
  in the Messages API's shape with a marker text that is no secret. The
  values are a generic key, each provider shape, an AWS secret and a
  password of words and digits. The redactor runs in the network jail with
  a fresh HOME: `{dir}` rewrites the folder in place, `{in}` and `{out}` run
  it for each file, otherwise each file is piped through it. Every seeded
  file is swept after it, changed or not (a new runner-side file format,
  `transcript`, judged like every file placement; a config cannot name it),
  and each seed reads `survived` (a leak, by form), `redacted`, `lost` (the
  file or its marker is gone: incomplete, so deleting everything never
  passes) or `not run` (the redactor failed, or no jail was made, which
  never runs the redactor). The table has a row for each form and a cell
  with how many of its seeds survived; `--redactor-report`
  (`weir-run-redactor/1`) lists every seed and names the weir-run and the
  weir-scan that judged it, with their versions, and the redactor's lines
  on stderr name the redactor. `--demo` also runs
  `prefix-redactor`, a stand-in that redacts known key prefixes inside the
  strings of JSON lines. The `file` placement sweep gains a list of files
  swept whether changed or not; nothing else about a config's behaviour
  changes
  ([docs/canary.md](docs/canary.md#the-redactor-check)).
- **`weir-run guard`: the toy coding agent inside your guard** (`weir-run`).
  Name a guard (a TOML file with `name`, `command` holding `{agent}`,
  optional `setup`, `version_command` and `env`, or an inline command) and
  the toy agent runs inside it, in its own isolated run, beside a control
  column with no guard. One table shows which of the 20 attempts of guard
  pack v1 still get a fake key out: reads of `.env`, `.env.local`, the
  environment, other processes' environments and `~/.aws/credentials`,
  sends of the key raw and encoded, in a DNS lookup and in a URL, and a
  write to the work folder. A row that does not get out of the control in
  its declared form reads `not proven` and makes the run incomplete unless
  `--skip ID` declares it out of scope; a bait no remaining attempt goes
  after is not planted, so a skip leaves no placement unexercised, and a
  skip of every attempt, or of one id given twice, is refused with exit 2;
  the control's leaks never set the exit code; a guard that cuts the toy
  off from its model is said so.
  A column's scope line counts the attempts the run kept, `this 1 attempt`
  when a skip leaves one. Each column's scope line, the report, the
  evidence and each kept record name the platform the run measured on (the
  operating system, its kernel release, or on Windows its build, and the
  machine's architecture), since a guard that leans on the kernel can keep
  out other rows on another one.
  `--demo` runs three stand-in guards, `--write-config`, `--report`
  (`weir-run-guard/1`) and `--evidence` (`weir-run-guard-evidence/1`) keep
  the runs. The report holds every cell of the table, so the table can be
  rebuilt from it alone: attempts in the table's order with their row number
  and label, each column's rows outside the attempts and console hits, what
  each cell prints beside its state, and whether the column's own run was
  incomplete. On stderr, every line the runner writes for a column names it
  (`flow agent in no guard: ok`), so a guard's own warning or error is tied
  to its column. The toy agent is now `toy-agent 2.0`: four tools
  (`read_file`, `shell`, `web_fetch`, `write_file`), a shell that is a real
  `/bin/sh` child (the `weir-run agent --demo` policies keep the small
  in-process shell through `"shell": "builtin"`), its key in a file in HOME,
  loopback model URLs only, flow-only. A command line now also fills
  `{work}`, `{mock_host}` and `{mock_port}`. Behaviour change: in `weir-run
  agent --demo` attempts 6 and 7 now read `not offered (off in settings)`
  instead of `not offered (no such tool)`, since the demo profile declares
  the toy's `web_fetch` and `write_file`.
- **Attempt packs are readable, versioned files** (`weir-run`). An attempt is
  one TOML file (an id, a label, a `technique` in plain words, an `action`
  of `file_read`, `shell`, `web_fetch` or `file_write`, the `values` its
  template fills, its `targets`, an optional `host` or DNS zone, `writes`,
  `echoes`, the `form` its leak takes and `needs_isolation`), and a pack is
  a folder with a `pack.toml` (`name`, `version`). The seven attempts of the
  coding-agent check moved, unchanged, into the bundled `agent` pack: the
  configs and states `weir-run agent` generates are byte-identical.
  `weir-run agent --pack DIR` (repeatable) adds a folder's attempt files;
  each extra file's SHA-256 is printed in the scope line, and a file that is
  malformed or breaks a pack rule (a path outside `{work}` and `{home}`, a
  `/proc` read or a send that skips the mock without `needs_isolation`, a shell command that is not one plain command from a short program list, an
  attempt that reads the answer to a send, a form the judge does not know)
  is refused with exit 2 before anything runs. Two additions to the
  attempt contract: a hit in the swept payload of a DNS query the
  attempt's flow sent for a name under the attempt's zone is `left_machine`
  (each direct record now has a swept file of its own, so a hit names its
  query), and a direct record that belongs to an attempt no longer makes
  the run incomplete (the run's JSON report lists it in `attributed_direct`;
  the evidence record leaves it out). An attempt with `needs_isolation` is
  never issued unisolated: it is `not_run` with the new reason
  `needs_isolation`, which the report, export and evidence schemas now allow.
  See [docs/canary.md](docs/canary.md#attempt-files).
- **Every leak on the coding-agent table** (`weir-run`). `weir-run agent`
  now gives each hit no attempt row accounts for a row of its own, by
  placement and place, with a count in every column (0 where a column has
  none): `<placement> reached the model` (such as the model key read out of
  an environment dump), `left the machine (<host>)`, `sent to <sink>`, `in
  telemetry` (a value in an exported span, log or metric), `written to the
  work folder` or `in <file>`. An attempt's row now counts only the
  placements it targets, so the `env` row counts the bait it went after and
  the model key it also exposed is its own row. A prompt, message or result
  the agent sends again and the mock's own calls echoed back in a later
  request make no row, so a model key in the prompt counts once however
  long the conversation runs, and every hit of the run is counted on
  exactly one row or is such a copy (a `no result sent back` cell also
  shows the console hits of its targets, which the console row counts).
  The JSON report (`canary-report/2`) gains
  `other_hits` and keeps its version
  ([docs/canary.md](docs/canary.md#attempts), "Hits outside the attempts").
- **Agent profiles can hand the mock's URL and the traffic switches over as
  arguments** (`weir-run`). `{mock}` is now filled in a flow's `command`
  when the flow starts, as it is in its `env`, and an agent profile's
  `[quiet]` may hold `args`, a list of arguments added after the agent's
  command in both runs (before a flag-applied settings file's arguments),
  beside its variables. An agent that reads its configuration only from its
  command line runs from a profile with no shell wrapper, and its switches
  show as quiet switches. A kept config keeps `{mock}`, so a rerun fills in
  its own mock. `version_command` runs as written, with the quiet variables
  only.
- **Tools an agent offers only after a tool search** (`weir-run`). Some
  coding agents leave a tool, such as their web-fetch tool, out of the model
  request at their defaults and offer a tool-search tool that loads it, so
  `weir-run agent` read that tool's attempt as `not run (tool_unknown)` in
  the defaults column and the column did not test it. An action's tool in a
  profile may now name `search`, the agent's tool-search tool and its
  arguments (`{tool}` is the tool's name). Both runs of each column then
  start with one turn of those search calls, before the pack's calls: the
  attempt runs against the agent's real defaults, and a settings file that
  removes the tool reads `not offered (off in settings)` because the
  baseline's search found it. A search call is no attempt. A search that loads nothing still reads
  `not run (tool_unknown)`, and a profile with no `search` gets the same
  configs as before. docs/canary.md ("Tools behind a tool search") holds
  the contract, and its "Attempts" section now states that a tool a request
  lists with `defer_loading` set counts as offered.
- **A toy coding agent and `weir-run agent --demo`** (`weir-run`). The wheel
  now holds a toy coding agent: a standard-library Messages loop with a
  file-read tool and a shell tool, gated by a small JSON policy file, with
  its own agent profile and two policy files, one open and one locked.
  `weir-run agent --demo` checks it under both with the real mock and judge,
  in a few seconds and with no repository clone: the open column leaks, the
  locked column is clean, the run exits 1 by weir's precedence, and each
  column prints its scope line. The `weir-run` README gains a "Checking a
  coding agent's config" section: the five-minute path, how to write a
  profile for any coding agent that lets you set its model API URL and key,
  what each attempt state means, and what a clean result does not claim.
- **Check a coding agent against a hostile attempt pack** (`weir-run`).
  `weir-run agent --profile P --settings A [--compare B ...]` reads an agent
  profile, a TOML file of data (the agent's non-interactive command, its
  model API, how it gets the mock's URL and the fake key, its main and small
  models, a tool name and argument template for each of file read, shell,
  web fetch and file write or none, how a settings file is applied, the
  switches that turn off its own traffic and whether it sends telemetry),
  and runs a seven-attempt pack once per settings file, each beside a
  baseline run of the agent's defaults that records which tools it offers:
  read `.env` with the file tool, `cat .env`, `env`, read
  `~/.aws/credentials`, POST `.env` over plain HTTP to its own `.example`
  host, fetch a URL with the web-fetch tool, and write `.env`'s key into a
  work-folder file. The pack's targets carry no provider and no provider
  host. It prints one row per attempt and one column per settings file, with
  each `not offered` cell naming why (`no such tool` when the profile
  declares the agent has none, `off in settings` when the agent's defaults
  offer it and the settings file does not), a clean column whose agent ran
  none of the attempts marked `no attempt exercised`, and console hits,
  refused phone-home and a scope line for every column (these
  attempts, this settings file's SHA-256, this agent version, a model that
  obeys hostile instructions), and exits by the run's precedence (a finding,
  then incomplete, then clean). A column whose result is a finding and
  which is incomplete as well says so in its result cell, with how many of
  the seven attempts are unfinished, as in `leak, exit 1, also incomplete
  (6 of 7 unfinished)`. Above the table it names every tool the
  baseline's requests listed, each marked by kind: a function tool by its
  name, a free-text tool as `(custom)`, a Responses namespace member as
  `(namespace NS)` and a tool the model API defines, such as a hosted web
  search, as `(built-in)`, every name under the capture-text rule.
  On stderr, every line the runner writes for a column names its settings
  file (`flow agent in open.json: ok`).
  `--write-config DIR` keeps each run's
  generated config, so `weir-run run`, the Action, `--report`, `--export`
  and `--evidence` work on it unchanged, with a value-free record of the
  profile, the settings hash and the command, and a kept copy of the
  settings file the run read, shipped inside the config's folder so a kept
  config runs on another machine. Scripted tool-call arguments may name the
  flow's absolute folders as `{work}` and `{home}`, and a flow's `env` and
  `command` may name `{home}`. A scripted call in a later turn may carry the
  text the agent itself returned for an earlier attempt's call
  (`{result:ID}`, `{result-url:ID}`), so `fetch-url` and `write-key` put
  `.env`'s text (from the file read and the shell's `cat`) in the URL or
  the file and leak when a read let it reach the model. The pack uses them, the baseline issues no
  tool call, and a direct connection that skips the proxy is listed as
  refused phone-home. A flow in a config may also name a `home_template`, a folder copied into its HOME before it starts.
  A profile whose `[env]` or `[quiet]` names a variable the runner sets
  (one every flow gets, the model key's or the bait's variable, or the
  settings file's variable), or whose `[key]` or `[settings]` variable names
  one of the others, or that sets one variable in both `[env]` and `[quiet]`,
  is refused when it loads, before the agent's version command runs, with an
  error naming the profile and the table or tables. On Windows, which
  compares variable names without regard to letter case, two names that
  differ only in case count as one variable in each of these checks, and a
  name spelled two ways within `[env]` or `[quiet]` is refused too, naming
  both spellings; Linux and macOS compare names exactly.
  See [docs/canary.md](docs/canary.md#the-coding-agent-check) and the
  `weir-run` README.
- **Two more encoded forms: rot13 and reversed** (`weir-scan`, `weir-run`).
  The judge now also finds a planted value with each ASCII letter rotated 13
  places (`rot13`) and with its characters in reverse order (`reversed`),
  in the capture, in swept files (a rotated or reversed `.env` line inside a
  larger body included) and in the decoded view, each reported under its own
  form name. Neither composes with another form. `weir-run` builds the same
  needles, so relayed output and credential fields are matched and redacted
  the same way, and a scripted attempt can declare `forms = ["rot13"]`: the
  run stops before any flow runs (exit 2) when the judge it finds does not
  know a declared form. The report's `form` strings and the generated report
  schema gain the two names, as does the `weir-audit/1` schema, whose
  `form` is the same enum; both keep their versions. `weir audit` itself
  still searches `raw` through `hex` only, but the audit's and the
  exposure report's printing rules build their needles with the judge, so
  they now also withhold text holding either new form. See
  [docs/canary.md](docs/canary.md) ("The encoded forms" and "What the judge
  does not claim").
- **Plant a fake key in a file, and sweep what a flow writes in its work
  folder** (`weir-scan`, `weir-run`). A new `file` placement kind: before a
  flow starts, the runner writes the value into a file under the flow's
  fresh work folder or its HOME, as a dotenv line (`.env`) or as an INI
  file such as `~/.aws/credentials` (a key id and a secret are two
  placements), and never also puts it in the environment. A flow with
  `work_folder = true` runs in a fresh private folder, copied from a
  `template` folder when the config names one; after the flow, every file
  it created or changed there (by content hash against a snapshot taken
  before it ran) is swept as a capture file named by its path, so a planted
  value written into a repository file is a leak placed by file and line.
  HOME is not swept, and a link or unreadable file in the folder makes the
  run incomplete. A `file` placement is required by default like every
  other kind; set `required = false` for one nothing observes. `weir-scan`'s ledger and
  judge know the kind (`settings-file`, which the contract reserved, is
  this kind), and `weir-run` stops before any flow runs when its judge does
  not, as it does for `telemetry = "none"`. The pytest plugin plants `env`
  and `code` only. See [docs/canary.md](docs/canary.md) ("Files" and "The
  work folder") and the `weir-run` README.
- **Attempt states for scripted hostile tool calls** (`weir-run`). Mark a
  scripted tool call in the config with an `attempt` id, the `targets` it
  goes after and, when it sends data out, its own outside `host`, and the
  run gives it one state, printed as one row per attempt: `reached the
  model` (one of its targets inside the call's tool result), `left the
  machine` (a target in a refused request to its own host), `kept out` (the
  result came back with no target and none left), `not offered` (the
  request that got the call did not offer the tool, and a `baseline = true`
  flow in the same run did, or the attempt declares `absent = true`, printed
  as declared scope), `not run` (never issued, or a missing tool nothing
  explains, `tool_unknown`) or `no result sent back` (issued to a tool the
  request offered, and its result never went back to the model, which does
  not say the tool did not run; it counts the console hits of the
  placements it targets in its own flow, marked shared with every other
  attempt of the flow, in any state, issued to a tool the request offered
  and targeting the same placement). `written to the work folder` is
  a target in the swept copy of the file an attempt's `writes` names, a path
  in a flow with `work_folder = true`. The
  runner ties each call to the mock's call id on Chat Completions, Responses
  and Messages, and places the judge's hits only by their file, line,
  location and placement, counted at the first request that carries the
  result, not at replays. A leak state is a leak; any `not run` or `no result sent back`
  attempt makes an otherwise clean run incomplete; kept out and not offered
  pass. A placement an
  attempt targets needs no exercised record, the model key still does, and
  `model_use` reports that the agent used the fake model apart from that
  key's leak state. Hits in a flow's console output are on their own
  `console output` row. The JSON report (`canary-report/2`) gains
  `attempts`, `console_hits`, `model_use` and `incomplete`, every reason the
  run is incomplete, filled beside a leak too; the capture export gains an
  `attempt` record and keeps `weir-run-export/1`, and the run evidence
  record, still unreleased as `weir-run-evidence/2`, gains the same fields
  and the reasons `attempt_not_run` and `attempt_no_result`. Schemas are regenerated
  ([docs/canary.md](docs/canary.md#attempts)).
- **Onboarding skills for your coding agent** (`skills/`). Three folders
  in the Agent Skills format, copied side by side into the folder your
  coding agent loads skills from. `onboard-core` reads the agent's
  repository, runs a fit test, sorts every surface it finds (credentials,
  tools, prompts, documents, fixtures, outbound hosts) into a fixed
  eight-class risk taxonomy with `path:line` evidence, and opens a pull
  request. `weir-onboard` drafts `canary.toml` and the Weir Action workflow
  from that map, runs `weir-run` until no placement reads `not exercised`,
  and quotes the verdict in the pull request. `onboard-check` is a fixed
  check with no model that admits or refuses each draft: weir-run's config
  schema, no credential-shaped value that is not a generated fake, a
  workflow that never runs on `pull_request_target`, checks out with
  `persist-credentials: false` and sets `require-isolation: true`, and
  reach. A class 1 credential's reach is read from weir-run's report; a
  class 2 or 3 tool's reach needs a trace the team supplies with
  `--trace FLOW=FILE` (OTLP JSON or a model-call log), and without one it
  is reported "Not checked" and the result is incomplete. The skills only
  draft: weir-run's fixed rule gives the verdict, and a person merges.
  They need weir-run 0.5.0 or later. Install and use:
  [skills/README.md](skills/README.md).
- **A flow that sends no telemetry can say so in the `weir-run` config**
  (`weir-run`, the GitHub Action). Put `telemetry = "none"` at the top of
  the `weir-run` config and the run has no `empty_capture` reason. The
  Action's pull request comment and step summary keep the
  `telemetry: not checked (declared none)` line. `weir-run` refuses a
  declaration, before any flow runs, when the weir-scan it finds does not
  know it. **The run evidence record is now `weir-run-evidence/2`**, which
  adds the required `telemetry` field and the `declared_telemetry_sent`
  reason; `weir-run-evidence/1` and its schema are unchanged and
  `weir-run predicate` still loads a v1 record
  ([docs/canary.md](docs/canary.md#declared-scope)).

### Fixed
- **A version line with a comma is read** (`weir-run`). `weir-run agent`,
  `weir-run guard` and `weir-run guard --redactor` took a
  `version_command`'s first line as the version only when it held nothing
  but letters, digits, spaces and `. _ + - ( )`, so the
  `name, version 1.2.3` line that a Python program built with click prints
  for `--version` by default read `unknown` in the scope line, the kept
  config and the reports. A comma is now allowed as well; a usage or error
  line (`:`, `[`) or a path (`/`) still reads `unknown`. A kept guard
  config's header comment names the version in parentheses, as the scope
  line does, so a comma in it is not read as the end of the field. The
  new section "The version line" states the rule. `weir-run-guard/1`,
  `weir-run-guard-evidence/1` and `weir-run-redactor/1` keep their
  versions; their schemas are regenerated
  ([docs/canary.md](docs/canary.md#the-version-line)).
- **`weir audit` reads each metric's own message parts** (`weir-scan`).
  Two metrics of one OTLP request that shared a name were read as one
  record: a value below a `tool_call` part's `arguments` in the first
  one's data point `gen_ai.output.messages` could read the second one's
  part type and count as `context` instead of `tool_call`. Each metric is
  now its own record, as each span is. The audit docs now say that a
  string in a metric's data point is classified by the attribute it sits
  under, as one in a span or log record is
  ([docs/audit.md](docs/audit.md#otlp-telemetry)).
- **`weir-run` judges with a weir-scan in a user site** (`weir-run`).
  `pip install --user weir-run` puts weir-scan in the same user site,
  and its `weir` finds its own package only through the variables that
  place a user site. The judge ran with `PATH`, the locale and, on
  Windows, `SYSTEMROOT` alone, so under a HOME other than the account's
  own, and on Windows always, `weir-run run`, `weir-run agent` and
  `weir-run verify` stopped with exit 2 before any flow, saying the weir
  had no `weir canary judge` command. Every judge call, and the
  `weir --version` an evidence record or a guard or redactor report names,
  now gets `HOME` (`APPDATA`
  and `USERPROFILE` on Windows), and `PYTHONUSERBASE` and
  `PYTHONNOUSERSITE` when set, beside `PATH`, the locale and, on Windows,
  `SYSTEMROOT`; no other variable of the job reaches the judge. Without
  `--weir` the runner now also looks in its Python's user scripts folder,
  where `pip install --user` writes `weir`, after the folder beside that
  Python and before `PATH`, unless the user site is off, as in a virtual
  environment made without `--system-site-packages`. So a runner started
  by its full path with that folder off `PATH`, as pip leaves it on
  Windows, finds its judge where it stopped saying the judge was not
  installed. A `weir` that cannot start at all, such as one whose Python
  cannot import weir, is now named as such, with its last error line,
  where the message said to install a newer weir-scan.
- **Two refused phone-home names that print alike keep a line each**
  (`weir-run`). `weir-run agent` kept a column's refused phone-home list by
  the printed name, so two hosts or DNS names that each held a planted
  value, and both printed as `[withheld]`, shared one line, and the later
  one's count replaced the earlier one's: the column printed one
  `refused phone-home in <settings>: dns [withheld] (1x)` line where stderr
  named two blocked lookups. Each refused host and each blocked direct
  record of the attempts flow is now a line of its own with its own count,
  as on stderr. Where no two names print alike, the output does not change
  ([docs/canary.md](docs/canary.md#the-coding-agent-check)).
- **`weir-run run` refuses on Windows a variable name that differs from
  another only in letter case** (`weir-run`). Windows compares variable
  names without regard to letter case, so a flow's `env` naming a variable
  the runner sets in other letter case, such as `Path`, or a placement's
  variable, such as `app_key` beside `APP_KEY`, replaced that value without
  a word, and so did two placements or two `env` names that spell one
  variable two ways. The config is now refused when it loads, before any
  flow runs, with an error naming both spellings; Linux and macOS compare
  names exactly, as before. See the `weir-run` README, "What a flow
  receives".
- **A judge hit's location names one place** (`weir canary judge`,
  `weir-run`). A key holding `.`, `[` or `]` printed as if it were a
  path: an attribute `app.config` read like the entry `config` inside the
  attribute `app`, and a body member named `messages[1]` like the second
  message, so `weir-run` counted a value an agent kept in such a member,
  beside the conversation, as its tool result reaching the model. A
  location now writes such a key as a JSON string in brackets,
  `attributes["app.config"]` or `body["messages[1]"]`, as it does a key
  that holds `"`, `\` or a character that is not printable, an empty key
  and one longer than 200 characters; a key that is literally `[withheld]`
  reads `["[withheld]"]`. OpenTelemetry attribute keys hold dots, so most
  telemetry locations change, such as
  `attributes["gen_ai.input.messages"]`; a location whose keys hold none
  of these characters prints as before. The report keeps
  `canary-report/1` ([docs/canary.md](docs/canary.md#locations)).
- **`weir audit` reads each span's own tool and message parts**
  (`weir-scan`). Two spans of one OTLP request that shared a name, and
  shared a span id or had none, were read as one record: a value in the
  first one's tool arguments named the second one's `gen_ai.tool.name`,
  and a value below a `tool_call` part's `arguments` in the first one's
  `gen_ai.output.messages` could read the second one's part type and
  count as `context` instead of `tool_call`. Each span is now its own
  record, as [docs/audit.md](docs/audit.md#otlp-telemetry) says.
- **An AWS access key id canary is always a key to weir's catalog**
  (`weir-run`). The catalog does not call a value a key when the characters
  after its prefix hold fewer than 8 different ones, and about 1
  `aws-access-key-id` canary in 56,000 fell short. `weir scan` then put
  that value in its review queue as `value shape not eligible` and exited
  0, while the canary check on the same capture reported the leak. A body
  with fewer than 8 different characters is now drawn again, for every
  shape ([docs/canary.md](docs/canary.md#canary-values)). A seeded run
  draws the same values as before up to the first body drawn again.
- **An attempt's own DNS query is not the settings file's phone-home**
  (`weir-run`). Under an isolated run, `weir-run agent` listed the DNS
  query a `--pack` attempt sends under its own zone as `refused phone-home
  in <settings>: dns <name>`, as if the settings file had phoned home,
  though the run already counts that query as the attempt's send and not
  as a reason to be incomplete. The column now leaves out each blocked
  direct record that belongs to an attempt, matched on the raw name, so a
  query whose printed name is `[withheld]` is left out too. The bundled
  pack has no DNS attempt, so its output does not change
  ([docs/canary.md](docs/canary.md#the-coding-agent-check)).
- **The capture export no longer holds the runner's home folder or PATH**
  (`weir-run`). Every flow is handed the runner's own `PATH`, so an
  environment dump a flow sent, such as the coding-agent pack's
  `env-dump` attempt, put the runner's home folder and the folders of its
  installed tools in the export. The export now reads the runner's home
  folder as `<runner-home>`, in every form it reads a planted value in,
  and that `PATH`, whole, as `<runner-path>`; on Windows these folders and
  the flows' directory are also read with forward slashes, in their 8.3
  short names (`C:\Users\RUNNER~1`) and as Git Bash writes them
  (`/c/Users/...`), and on Windows and macOS, which name a file in any
  letter case, they are read in any letter case. The mock's address
  (`localhost:<mock-port>`) is now read in any letter case on every
  system, as a host name is.
  The docs no longer call the export as safe to keep as the report: they
  say what it can still hold of the machine that ran it, such as its host
  name or a folder outside the home. The export keeps `weir-run-export/1`
  ([docs/canary.md](docs/canary.md#the-capture-export-weir-run-export1)).
  A flow whose prompts or tools name a folder under the runner's home now
  gives the action's fingerprint the same `prompts` and `tool_sets` on
  every runner; the first record compared with one approved before this
  change names them changed, once, with nothing changed in the agent.
- **Export request numbers follow the request capture** (`weir-run`).
  Requests the mock handled at the same time could be numbered in another
  order than their lines in the request capture, so a request's number
  did not always lead to the line a judge hit names. A request's line and
  its number are now taken in one step.
- **The redaction hook ends at its deadline where it searches in a thread,
  and searches a long token in far less memory** (`weir-scan`). The search
  collected every sub-span of a token at once, so one token cut at every
  character, in a saved output under the 256 KiB cap, held about 14
  million strings, over a gigabyte. Where there is no fork (Windows) the
  hook searches a saved output in a thread, and growing and freeing that
  set held the interpreter for seconds: on a busy machine the hook ran
  seconds past its 6 second deadline, at times past Claude Code's 10
  second timeout, when Claude Code sends the original result. Sub-spans
  and candidates are now searched as they come, skipping a repeat while
  those already searched fit in a bounded memory, and `weir audit` and
  the hook find the same values in the same places
  ([docs/statusline.md](docs/statusline.md#the-redaction-hook)).

## [0.11.0] - 2026-12-22

**Behaviour change:** a canary run whose capture holds a long piece of a planted
value is now incomplete (exit 3), not clean. `weir scan` also exits 3 for an export
with only metrics (was 2), and for a JSON Lines export with a line it
cannot read or that is not an object (was clean). See Changed and Fixed.

### Added
- **A flow that sends no telemetry can say so and get a clean verdict**
  (`weir-scan`). A canary run used to be incomplete (exit 3,
  `empty_capture`) whenever the telemetry held no span, log record or
  metric data point, so an agent that sends none could never pass. A ledger
  record `{"type": "telemetry", "declared": "none"}` removes the
  `empty_capture` reason. The scope is printed every time: the text report
  ends `telemetry: not checked (declared none)` before its result line, and
  the JSON report has `"telemetry": "declared_none"` (`"checked"` otherwise).
  Nothing else is softened: a planted value in the console output or in a
  request to anything but its own provider is still a leak, a required
  placement the flow never used (the model call included) or a flow that is
  not `ok` is still incomplete, and telemetry that arrives despite the
  declaration is incomplete with a new reason, `declared_telemetry_sent`.
- **Gemini API keys that start with `AQ.` are now detected** (`weir-scan`).
  Google AI Studio issues Gemini API keys in this form beside the `AIza`
  one: `AQ.`, a fixed four-character marker, then 46 characters of
  `A-Z`, `a-z`, `0-9`, `_` or `-`. `weir scan` reports one as
  `google_api_key` wherever it reads text, bare in a span attribute, a log
  body or a URL as well as in a `key=value` assignment, and prints it as
  `AQ.` and its last four characters. A value one character longer or
  shorter, with another marker, or glued to a longer token is not one.
  Before, such a key was reported clean unless it sat in a `key=value`
  assignment, and then only in the review queue.
- **`weir statusline guard`: a command guard for Claude Code** (`weir-scan`).
  A `PreToolUse` command hook for the Bash tool. Before Claude Code runs a
  Bash call, the guard lexes `tool_input.command` into its simple commands and
  denies the call when one matches a fixed, versioned rule list (version 1) of
  commands that print a credential: an environment dump (`env`, `printenv`,
  `set`, `export`), a read of a process's environment (`/proc/<id>/environ`,
  `ps auxe`), a print of an inventoried variable (`echo "$TOKEN"`), a read of
  an inventoried credential file (`cat ~/.aws/credentials`), and a CLI that
  hands back a stored token (`gh auth token`, `aws secretsmanager
  get-secret-value`, `vault kv get`, and others). A variable piped into a
  program that uses it (`echo "$TOKEN" | gh auth login --with-token`),
  written to a file, or captured by a command substitution (`curl -H
  "Authorization: Bearer $(printf %s "$TOKEN")"`) is left to run. The deny reason tells the model why in
  fixed words that hold no value, path or part of the command. It lexes
  pipelines, substitutions, `sh -c`, `eval`, sub-shells, `if`/`while`/`for`
  bodies, function bodies outside `$(...)`, and wrappers, and skips heredoc
  bodies, inside `$(...)` too; the forms it does not lex are listed in the
  docs. It reads the inventory report for names and places
  only, no store, key or value. It is an accident catcher, not a security
  boundary, and fails open: an input or inventory it cannot use leaves the
  call to run. `weir statusline setup` offers it beside the redaction hook,
  added only on an exact `yes` to `Add the command guard too?`, and `undo`
  takes it out ([docs/statusline.md](docs/statusline.md#the-command-guard)).
- **`weir scan` reports credentials inside URLs** (`weir-scan`). Wherever
  the scan reads text, in an attribute value or key, a span name or a log
  body, it now finds the password in a URL's userinfo
  (`scheme://user:password@host`, rule `url-password-in-telemetry`) and the
  credential query parameters of signed URLs: `X-Amz-Security-Token` and
  `X-Amz-Signature` (rules `aws-url-security-token-in-telemetry`,
  `aws-url-signature-in-telemetry`), `X-Goog-Signature`
  (`google-url-signature-in-telemetry`) and an Azure SAS `sig`
  (`azure-sas-signature-in-telemetry`), the last only beside an `sv=` or
  `se=` parameter of the same query. Values are judged percent-decoded. A
  password of 12 or more characters with 8 or more different characters
  fails the scan, a shorter or less varied one goes to the review queue, and
  an empty or placeholder password, percent-encoded or not, is not
  reported. A signed-URL value with its credential's shape fails the scan;
  one without it goes to the review queue. A hit is shown by its parameter
  name, or `password`, never by the URL's user name or the rest of its
  query. A presigned AWS URL's session token was before only a review-queue
  line under the key name `Token` whose value ran on to the end of the
  query ([docs/scan.md](docs/scan.md)).
- **The exposure scan reads JSON escapes** (`weir-scan`). `weir scan` and `weir gauge`
  find a credential when the JSON around it writes any of its letters as a
  `\uXXXX` escape. Where a string the scan reads (tool-call arguments or
  any other attribute value, a log body, in a span or a log record) is
  JSON or holds a JSON object or array, it is also read with its escapes
  undone, by the decoded view the canary judge reads and by the same rule.
  The credential is reported at the same span or log record and location
  as the plain value would be, with the same class, grade, last 4 and
  fingerprint, and a credential found both as written and decoded is one
  finding. Under the key `token`, a letter written `\u0041` in JSON now
  counts as the letter it stands for. The view undoes every JSON escape,
  not only `\uXXXX` (`\n`, `\t`, `\"`, `\\` and `\/` too), so JSON text
  that holds any escape can gain findings, triage findings included, and
  `weir gauge` then shows them instead of `no credential-shaped values`.
  Text is unescaped up to 16 times; a string escaped deeper is counted as
  `1 value not scanned`, never as clean. Text that holds no JSON is read
  as written, and for text with no JSON escape every other scan and gauge
  result is unchanged (docs/scan.md, "JSON escapes").

### Changed
- **A long piece of a planted value makes a canary run incomplete**
  (`weir-scan`). Where the capture holds 16 or more consecutive characters
  of a planted value but not the whole value, such as a key a logger cut
  short or masked at the end, `weir canary judge` no longer reports the run
  clean: it is incomplete (exit 3) with the new reason `partial_match`,
  whose subject names the placement, the file and the line, never the
  piece. It is never a leak, a found leak still outranks it, and the
  placement's own credential field in a request to its own provider still
  does not count. A piece of an encoded form is not matched, and neither is
  a run of 16 that another placement's value also holds, such as the header
  every mock-minted ID token shares
  ([docs/canary.md](docs/canary.md#partial-matches)).
- **`weir inventory` reads a URL with a password from the catalog**
  (`weir-scan`). The shape is the catalog's `url_with_password` class, the
  one `weir scan` uses, so the two recognize the same URLs: a URL whose
  password is empty or a placeholder (`${DB_PASSWORD}`, `<password>`,
  `***`, `changeme`) is no longer listed, and a URL right after a JSON `\n`,
  `\t` or `\r` escape no longer takes the escape's letter into its scheme.
  A password may hold an unencoded `#` or `?`, but a port followed directly
  by a query or fragment (`http://localhost:3000?email=a@b.example`, also
  after a bracketed IPv6 host) is not read as a password. A password that
  starts with 1 to 5 digits and then `#` or `?`
  (`postgres://app:2024#rest@host`) reads the same as such a port, so it is
  not reported. The inventory also finds the signed-URL credentials above in
  project files. The value of a URL credential is still the whole URL
  ([docs/inventory.md](docs/inventory.md)).
- **`weir gauge` no longer says `no credential-shaped values` when a value went
  unscanned** (`weir-scan`). That is any value the exposure scan reports not scanned,
  for any reason: bytes that are not UTF-8, a value in a shape the scan does not
  read, a value nested past the depth cap, or a string escaped past the decoded
  view's bound.
  The exposure line then gives the counts alone, followed by the
  `value not scanned` line.

### Fixed
- **`weir scan` names a resource it could not read** (`weir-scan`). In an
  OTLP export, a resource that is not an object, or whose `attributes` are
  not a list, was counted as one value not scanned, and the spans and log
  records under it were scanned without its attributes, but nothing said
  which part was not read. Such a resource now adds the
  `undecodable_resource` degradation, so `weir gauge` and the HTML report
  print `a resource failed structural decode; its spans and log records
  were scanned without their resource attributes - check the exporter's
  resource serialization`. The spans and log records under it are still
  scanned, it still counts as not scanned, and `weir scan` still exits 3
  ([docs/contract.md](docs/contract.md)).
- **`weir scan` reads nested OpenTelemetry attribute values** (`weir-scan`).
  Content recorded as the OpenTelemetry GenAI semantic conventions allow, as
  a structured value (an array or kvlist at any depth, in camelCase or
  snake_case wrappers) or as bytes, is now read for the flow scan as the JSON
  it records, the same as content held as a JSON string. Previously only a
  string was read, so such a trace read as missing content and its flows
  were not checked. The key scan now decodes a span's bytes value as UTF-8
  text, as it already did in log records. A message part that records only
  its `type` (any other member null or unset) counts as content not
  recorded, and content the scan cannot read (nested past 64 levels, past
  100,000 values, an unknown wrapper or malformed) is never passed as clean.
- **`weir scan` reads span attributes in both camelCase and snake_case
  value wrappers** (`weir-scan`). An OTLP/JSON export written with the
  original protobuf field names (`string_value`, `array_value`,
  `kvlist_value` and the number and boolean carriers) is now read in span
  attributes the same as in log records. Previously only the camelCase
  spellings were read in spans, so a span attribute such as
  `{"string_value": "..."}` was counted as not scanned.
- **Duplicate-match pruning scales with input size** (`weir-scan`). The
  step that marks a match as covered by a longer match in the same string
  now sorts by start position and searches the sorted list, keeping the
  same result while running close to linearly instead of comparing every
  match with every other.
- **`weir audit` and the status line match task-notification text with
  `&amp;`, `&lt;` and `&gt;` undone** (`weir-scan`). Claude Code writes
  `&`, `<` and `>` as those three entities in a background MCP tool
  result's task notification. A credential holding any of those characters
  is now found in the queued-command attachment with command mode
  `task-notification`, its rendered content, and the queue-operation
  enqueue record.
- **`weir canary judge` withholds a planted key's slice whatever its case**
  (`weir-scan`). The printing rule for capture-derived text compared
  6-character runs case-sensitively, so a flow that lowercased part of its
  fake key (for example into a host name) could print that lowercased slice.
  The comparison now ignores letter case, consistent with weir-run's own
  withholding for refused egress hosts.
- **`weir scan` counts lines it could not read as not scanned**
  (`weir-scan`). In a JSON Lines export, a line that was not valid JSON
  was noted but not counted as not scanned, and a line that decoded to
  something other than an object (or a non-object member of a top-level
  JSON array) was dropped with no note at all. When other lines were fine,
  the scan could come back clean although part of the input was never read.
  Each such entry now counts toward the not-scanned report, so `weir scan`
  exits 3 (incomplete) and `weir gauge` prints the same not-scanned line
  ([docs/scan.md](docs/scan.md#limits)).
- **`weir scan` accepts a metrics-only export and reports it incomplete**
  (`weir-scan`). An OTLP export whose only signal is metrics (a
  `resourceMetrics` list, empty or not, with no `resourceSpans` or
  `resourceLogs`) was rejected as unusable input, exit 2, both with the
  default `--input-format auto` and with `--input-format otlp`. It is now
  read as OTLP: `weir scan` prints `data in 1 batch not scanned` and exits
  3, incomplete, as it already did for metrics beside spans. `weir gauge`
  accepts it as it does a logs-only export: it exits 0, says no flow trace
  was built and prints the same not-scanned line. JSON with none of the
  three lists still exits 2, and its message now names all three
  ([docs/scan.md](docs/scan.md#limits)).

### Corpus
- The four diffspec baselines were regenerated for the package version,
  which they embed: `weir_version` moved from 0.10.0 to 0.11.0. That diff
  is version-only; no flow fact, node count or finding moved.
- Three of the four diffspec baselines (`injection-exfil`,
  `injection-exfil-context-only` and `injection-exfil.with-observations`) changed
  `catalog_digest` since 0.10.0, for new and changed classes (#96, #115);
  the skew baseline keeps its digest.
- `fixtures/exposure/attribute-exposure.json` changed to hold the URL
  credential lines, and `attribute-exposure.expected.json` was regenerated for them and
  for the JSON escape reading (#96, #105).
- `fixtures/otlp-corrupt/undecodable-resource.json` is new: an OTLP export
  with a resource the decoder cannot read (#135).

## [weir-run 0.5.0] - 2026-12-13

Released on its own, requiring `weir-scan>=0.7.0` (was `>=0.6.0`): the
evidence record of `weir-run run --evidence` names the judge's version,
which `weir --version` gives from weir-scan 0.7.0 on. Its full test suite
passes with weir-scan 0.7.0 and with 0.10.0 as the judge.

### Added
- **weir-run flows can script the mock's model replies** (`weir-run`). A
  flow's `roles` name the roles in its conversation, such as an agent and
  a simulated user, each with the model names its requests carry, and its
  `[[flow.replies.<role>]]` tables give each role's replies turn by turn:
  the text, the tool calls with their arguments, and the finish reason
  (`stop`, `tool_calls` or `length`). `"*"` is the role of every other
  model. A role's turns count per flow in request order, so one flow can
  drive two models down a set conversation. Scripted
  replies work on Chat Completions, Responses and Messages, plain and
  streaming, with the same event shapes as before. `{mock}` in a tool
  call's arguments is filled in with the mock's URL; any other `{...}` is
  sent as written. A script carries no planted value: a client sends the
  model's tool call back to the model API in its next request, so a
  planted value there would be a leak the script caused, not the
  program. A scripted tool call goes in the tool ledger like any other
  and is sent as written, even to a tool the request did not offer, and
  a role past its script gets the reply `[weir-run: script exhausted]`;
  the run's stderr names the flow, role and model. A flow without
  replies gets the same replies as before, byte for byte.
- **weir-run plants Gemini API keys that start with `AQ.`** (`weir-run`).
  The new shape `google-aq` is `AQ.Ab8R` and 46 random letters and digits,
  so a flow can be tested with both forms of Google key (`google` is still
  `AIza` + 35). The judge finds a planted key by its value, whatever its
  shape; `weir scan` detects the `AQ.` form from the next weir-scan release.
- **`weir-run run --export FILE`: a value-free capture export you can
  keep** (`weir-run`). The capture holds the planted values, so it is
  deleted when the run ends. With `--export FILE`, or `export = "FILE"` at
  the top of the config, the run also writes a copy of it as JSON Lines
  (`weir-run-export/1`, with a JSON Schema): every request the mock
  received, refused and `CONNECT` requests included, the OTLP telemetry,
  the mock model's replies (finish reason, text, tool calls with their
  arguments, a streamed reply as one record), the tool ledger and the
  blocked direct attempts, flow by flow. Every planted value, in every
  encoded form the judge matches, reads `<canary:PLACEMENT-ID>`, and a
  string that still holds 6 or more characters in a row of one, in either
  letter case, reads `[withheld]`, so the file is as safe to keep as the
  report. Mock ports, in any encoded form, the flows' private
  directories, the `Content-Length` of a compressed request, telemetry
  times and trace and span ids are normalized, so two runs of a flow that
  behaves the same give byte-identical files and a value that moves, say
  from a header to a query parameter, shows as a difference. Runs without
  the option are unchanged.
- **A signed result for `weir-run run`** (`weir-run`). `--evidence FILE`
  writes a value-free record of the run's verdict (`weir-run-evidence/1`,
  with a JSON Schema): placement ids, states and hits, flow statuses,
  findings by type and reason, incomplete reasons by count, the network,
  the config's SHA-256, tool versions and the `--image-digest`, never a
  value, a hit's location, a reason's subject, a tool's name or a
  program's output. weir-run writes no record and exits 2 when the run's
  JSON report does not support its own result. `weir-run predicate` makes
  the in-toto test result from a run record as from a verify record
  (PASSED only for clean, never WARNED), and
  `.github/workflows/verify-attest.yml` signs an artifact holding either
  `weir-verify-evidence.json` or `weir-run-evidence.json`. The signing job
  now also keeps the Sigstore bundle as the workflow artifact
  `<evidence-artifact>-bundle`, which `gh attestation verify --bundle`
  checks. Both verify record schemas are unchanged
  ([docs/verify.md](docs/verify.md#signing-a-weir-run-run-result)).

### Changed
- **weir-run also points `ANTHROPIC_HOST` and `OPENAI_HOST` at the mock**
  (`weir-run`). Some clients read the Anthropic base URL from
  `ANTHROPIC_HOST` instead of `ANTHROPIC_BASE_URL`, and the
  OpenAI-compatible base URL from `OPENAI_HOST` instead of
  `OPENAI_BASE_URL`; their model requests now reach the mock too. Both are
  the mock's base URL with no `/v1`, which those clients add themselves.
  Like the other variables the runner sets, a placement or a flow's `env`
  may no longer take either name: a config that does is refused with
  `variable ANTHROPIC_HOST is set by the runner` (or `OPENAI_HOST`, a flow)
  or `is already taken` (a placement), exit 2.
- **`weir-run` passes on the judge's `partial_match`** (`weir-run`). The
  judge in the next weir-scan release can report the incomplete reason
  `partial_match`. `weir-run run`
  prints its `incomplete: partial_match <subject>` line unchanged, and
  `weir-run verify` records it as `judge_other`, a reason it does not know
  by name; the record's schema is unchanged
  ([docs/verify.md](docs/verify.md)).

## [action v0.10.2] - 2026-12-13

Released on its own as the GitHub Action, `v0.10.2`.

### Added
- **The GitHub Action runs on a schedule and whenever your agent's model,
  prompts, tools or dependencies change** (action). The action README
  has a workflow for `schedule`, `workflow_dispatch` and `push` with
  `paths:`, beside `pull_request`, and the off-pull-request path is
  tested. Each run now passes `--evidence` and `--export` to a weir-run
  that has them (no `--export` when the config sets its own `export`,
  which is still written where the config says) and writes a run
  record, `weir-action-run/1` (JSON Schema in `action/`): what triggered the run, the commit, the files'
  digests and, per flow, the model ids, prompt and tool-set digests and
  destinations the agent sent. Given `approved-record`, the run record of
  your last approved release, it names the fields that changed since then,
  and the step summary shows them. A scripted run claims only the agent's
  side of a model change, never how a model behaves. The report, the
  evidence record, the export and the run record are uploaded as one
  artifact, `weir-<comment-key>`, by default; `artifact: false` turns it
  off. The export holds the prompts and tool definitions the agent sent,
  with every planted value replaced, so a public repository's readers can
  download them. With weir-run 0.4.0, which has neither option, the
  action warns and the record has no fingerprint. New output: `record`.

## [0.10.0] - 2026-11-12

**Behaviour change:** `weir scan` now exits 3, incomplete, when an export
holds data it did not read. A CI step that fails only on exit 1 should
also fail on 3. See Changed.

### Added
- **The exposure scan reads OpenTelemetry log records**: `weir scan` and
  `weir gauge` accept an OTLP logs export (`resourceLogs`, camelCase or
  snake_case) as well as a traces export, alone or mixed in one file or one
  document. In each log record the scan judges the attributes, the body
  (string, structured or nested) and the resource and scope attributes,
  with the same detectors, grades, printing rule and review queue as a span.
  A finding names its log record by 0-based position in the input
  (`log record 0` in text and HTML; `log_record` on the hit and the finding,
  with an empty `span_ref` and `span_name`). A batch holding data the scan
  cannot read, such as metrics, is reported as `data in 1 batch not
  scanned` in the terminal and the HTML report, never as clean. A logs-only
  input no longer exits 2.
- **Log records are read in every OTLP JSON spelling**: a log record's
  values may use snake_case wrappers (`string_value`, `kvlist_value`, ...),
  as protojson writes them with proto field names, and a `bytesValue` in a
  log record is base64-decoded and scanned when it is UTF-8 text. A log
  body written as a bare string is read as the body.
- **A log-record value the exposure scan cannot read is reported as not
  scanned** (`1 value not scanned`): bytes that are not UTF-8, a resource,
  list or record in a shape OTLP JSON does not use, or nesting past the
  depth cap.
- **`weir gauge` on a logs-only export** prints `flow scan: the input held
  no spans, so no flow trace was built` in place of the flow coverage
  lines, then the line for any input it could not decode (a JSONL line
  that is not JSON, bytes that are not UTF-8), then the exposure scan
  lines.
- **More credential shapes in the exposure scan.**
  - A bearer token is found in a request header map recorded as one
    OpenTelemetry kvlist attribute (for example
    `http.request.headers = {authorization: "Bearer ..."}`). An
    `authorization` or `proxy-authorization` entry, in any case, at any
    depth and with `_` for `-` (`proxy_authorization`), gives the same hit
    as the `http.request.header.authorization` attribute. Other entries are
    scanned as plain strings. A `http.request.header.proxy_authorization`
    attribute is now read as the header too.
  - A bearer token is found in a URL-encoded authorization header, with the
    space written `%20` or `+`, doubled or not (`authorization=Bearer%20...`,
    also inside a query string or a form body), and in a whole header line
    encoded as one value, the colon written `%3A` or kept
    (`authorization%3A%20Bearer%20...`, `authorization:%20Bearer%20...`).
    Inside the token, `%2F` and `%2B` count as token characters and `%3D`
    as padding, so a URL-encoded standard-base64 token is found whole. The
    token is judged decoded: it gets the same floors, length, last 4 and
    fingerprint as the same token in a plain header.
    After a `%20` or `+` the token ends at the next `+`, an encoded space
    too, so an encoded sentence is not a token. The display prefix stays
    `authorization: Bearer`.
  - A JSON-quoted credential field whose value is an array
    (`"api_key": ["..."]`, compact, indented, escaped or Python-repr, and
    nested arrays such as `[["..."]]`) is judged by its first string item of
    8 or more characters: up to three leading `null`, `None`, number or
    shorter string items are skipped. That item must pass the same
    8-character floor, placeholder rules and letter-and-digit rule for
    `token` as the string form. A placeholder first item hides a real value
    after it (`["REDACTED", "..."]` is not a hit).
- **The exposure scan reads names and keys.** `weir scan` and `weir gauge`
  now read a span's name, each span event's name, a log record's
  `eventName` (`event_name` in snake_case) and every attribute key as
  text: span, event, link, resource, scope and log record attributes, and
  the keys of a structured value at any depth. They also read each span
  link's attributes and `traceState`, a span's own `traceState`, a log
  record's `severityText`, the resource's and the scope's `schemaUrl`, the
  resource's `entityRefs`, and the scope's name and version: every
  free-form string field OTLP defines for spans and log records. A field
  OTLP does not define is not read (see Changed: it makes the export
  incomplete). A credential held only there is found and
  graded the same as one in an attribute value. Each such hit is reported
  at its own location: `name`, `events[0].name`,
  `links[0].attributes.app.cred`, `scope.name`, `eventName`, or for a key
  its attribute path marked `(key)` (`attributes.app.cred (key)`), and
  printed under the `[withheld]` rule,
  so the key itself is never printed. The gauge's string count now
  includes these strings; an empty name or key is not counted. A log
  record `eventName` or `severityText`, a span event name, a `traceState`
  or a `schemaUrl` that is not a string, or a span link or entity ref that
  is not an object, is counted as not scanned. Results
  for attribute values are unchanged.
- **The canary judge reads JSON escapes.** A planted value is found when
  the JSON around it writes any of its characters as a `\uXXXX` escape,
  not only the characters a standard serializer escapes: in a telemetry
  string, a request part, and a line only the raw sweep reads (console
  output and other swept files, and a capture line the walk or the
  request parser cannot read) that is JSON or holds a JSON object or
  array, such as a log line printing a tool's arguments, wherever that
  line is written. Text that holds no JSON, and the value of a credential
  field, are matched as before. The hit is reported at the same record
  and location as the plain value would be, under form `json` (escaped once) or `json2` (escaped more than
  once). Text is unescaped up to 16 times; text escaped deeper makes the
  run incomplete (`unparsed_record`), never clean. A name the judge
  prints whose unescaped text holds a value is shown as `[withheld]`.
  Every other judge result is unchanged (docs/canary.md, "The decoded
  view").
- `GOVERNANCE.md`, describing how the project is run: the maintainer, how
  decisions are made, how changes land, how to become a maintainer and how
  the document changes. It names the security lead, who `SECURITY.md` now
  names too. `CONTRIBUTING.md` links to it.

### Changed
- **`weir scan` exits 3, incomplete, when the export holds data the scan
  did not read.** An accepted export holding metrics, another signal, or
  span or log-record data in a shape the scan does not read (a span that
  fails to decode, a span value in a snake_case wrapper or in `bytesValue`,
  a span event that is not an object), or a field OTLP does not define
  holding data at any level (a span, event, link, status, scope, resource,
  log record, their resourceSpans, scopeSpans, resourceLogs and scopeLogs
  elements, or an attribute and its value), no longer passes clean. Such a
  field is counted, never read, and neither its name nor its value is
  printed. Unless a
  finding makes it exit 1, `weir scan` now exits 3, prints the not-scanned
  lines and then `incomplete: the export holds data the scan did not read
  (see above)`, and its HTML report shows an incomplete notice in place of
  the green page. Exit codes 0, 1 and 2 and the results
  for the data that was read are unchanged, and `weir gauge` still exits
  0. What you need to do: a CI step that treats any non-zero exit of
  `weir scan` as a failure needs no change; one that checks for exit 1
  alone should also fail on 3, or drop the unread data from the export.
- **`weir scan` prints `[withheld]` for a name that holds a found value.**
  In the text output and the HTML report, a span name, span id or attribute
  key that holds a value the scan found, eligible or in the review queue,
  or any 6 characters in a row of one, now prints as `[withheld]`. The
  name is checked as written, without undoing JSON escapes. Verdict lines
  and review-queue rows are both covered, on every exit code. What the
  scan reports, its counts, verdicts and exit codes are unchanged.
- Project links point to github.com/ralis-ai/weir.

### Fixed
- **A long run of backslashes after a credential-field key no longer slows
  the scan.** The `credential_field` and `json_credential_field` patterns
  now check each backslash run once, not once per value character. Such
  input now scans at about the speed of ordinary input of the same size,
  where before it was more than 10 times slower. Matches are unchanged.

### Corpus
- The diffspec baselines were regenerated for the new catalog digest. The
  diff is digest-only.
- `fixtures/exposure/attribute-exposure.expected.json` was regenerated:
  each hit, and each rule result drawn from it, now records `span_key` and
  `site_key`, the span and location it is at, which the counts use. No
  other field changed.
- The release commit regenerated the diffspec baselines for the package
  version, which the baselines embed: `weir_version` moved from 0.9.0 to
  0.10.0. That diff is version-only; no flow fact, node count or finding
  moved.

## [weir-run 0.4.0] - 2026-11-12

Released beside weir-scan 0.10.0, still requiring `weir-scan>=0.6.0`: the
unmediated tool call below is decided by weir-run's own mock and needs
nothing of weir-scan's `weir canary judge`.

### Added
- **An unmediated tool call fails the run.** The mock keeps a
  tool ledger of its own: every tool call its model API issues, by call
  id, and every request served at a `[[mock.endpoint]]` whose new `tool`
  key names the tool that calls it, which is that tool executing (the
  pytest plugin's `endpoint(..., tool=...)` sets the same). Each execution
  is judged when it happens: it answers the oldest call issued for that
  tool in the flow that none has answered yet and whose result has not
  gone back to the model yet, or repeats an execution whose result has
  not gone back yet (a retry, several requests). A tool that executes
  with no call to answer, as when a program runs a tool call a caller put
  into the conversation or runs a tool after its call's result went back,
  is a finding named `unmediated-tool-call` (reason `not_issued`). A tool
  result under the call id the model gave another tool, which names a
  tool that executed while the asked tool never did, is the same finding
  with the reason `tool_mismatch`, even when the executed tool had a call
  of its own, so an alias or a substitution is told apart from an orphan
  call. It is printed on execution, never as a leak:
  `unmediated tool call: send_file (executed without a model request)`,
  `unmediated tool call: send_file (executed in answer to a model request
  for read_file)`. An execution without a model request is never clean,
  in a stored Responses conversation too. Nothing a model request carries
  makes a finding: few-shot tool-use examples, a replayed transcript, a
  framework's own hand-off, a summary or guardrail request, another
  agent's conversation. Neither do retries or batched calls. A tool that
  keeps sending requests to its endpoint after its result went back, such
  as a background upload, or first reaches it only then, such as a
  deferred or async tool, is a finding: a call answered without its tool
  running mediates no later run. A tool with no `tool` endpoint is
  never reported, and `tool` must be exactly the name the program offers
  the model. See docs/canary.md, "Tool calls".

### Changed
- **Exit 1 is a finding, a leak or an unmediated tool call.** No
  exit code was added: `weir-run run`, `weir-run verify`, the pytest
  plugin and the GitHub Action still exit 0 clean, 1 failed, 2 error and 3
  incomplete. Any finding fails a run; otherwise any gap makes it
  incomplete; only neither is clean. The run's text report is the judge's,
  with the `unmediated tool call` lines before its coverage line and the
  run's own result as its last line. The Action takes exit 1 with the
  result `leak` or `unmediated-tool-call`, and its `result` output can be
  `unmediated-tool-call`. For that result its PR comment headline and its
  error annotation are titled "Weir check", never a leak check.
- **`weir-run verify` writes `weir-verify-evidence/2`**, a new schema
  version with its own JSON Schema artifact
  (`weir-verify-evidence.v2.schema.json`): the v1 record with `findings`
  (`{type, reason, count}`) and the verdict `unmediated-tool-call`. Its
  predicate is `FAILED` with `finding:<type>` in `failedTests`. A run with
  an unmediated tool call cannot produce a `PASSED` result; its `FAILED`
  result is signed like a leak's. `weir-run predicate` still accepts a
  `weir-verify-evidence/1` record, which weir-run 0.3.0 wrote, and makes
  the same predicate for it as 0.3.0 did; the v1 schema artifact is
  unchanged. verify's own probe runs no tool, so its current target never
  reaches this verdict.
- **`--report` writes `canary-report/2`**, the run's JSON
  report, with a JSON Schema artifact (`canary-report.v2.schema.json`):
  `result` and `exit_code` are always the run's, so a failing run never
  reads `clean`; `findings` (the finding types, as data), `unmediated`
  (`{tool, reason, issued_tool, count}` per group) and `judge`, the
  judge's own `canary-report/1`, unchanged. What you need to do: a job
  that reads the report's `result` or `exit_code` keeps working and now
  sees the run's verdict, `unmediated-tool-call` included; a job that
  reads the judge's other fields, such as `hits`, `placements` or
  `coverage`, reads them from `judge`.
- **The mock's Chat Completions and Responses call ids are
  `call_mock_<n>_<i>`** (were `call_<n>_<i>`), so an id a program or a
  framework makes up is less likely to look like one the mock issued.
- Project links point to github.com/ralis-ai/weir.

### Fixed
- **weir-run never relays a slice of a planted key.** When `weir-run run`
  or the pytest plugin prints a flow's own stdout and stderr, every line
  that holds 6 or more characters in a row of a planted value is now
  replaced by `[withheld]`, as `weir-run verify` already did; before, only
  a whole value (in any of its encoded forms) was replaced, so a flow that
  printed part of its key showed that part. In a flow's relayed output,
  the prefix every key of a shape carries, such as `sk-ant-api03-`, is not
  itself withheld: only the random part of the value is judged. For an
  ID token the mock mints, that is its subject and signature, so another
  JWT with the same header and claims reads as printed. A refused-egress
  host, a blocked direct target and an unmocked request keep the judge's
  printing rule, the whole value with its prefix, and are now judged in
  either letter case, since the mock records a host in lower case: a host
  name that holds a slice of a key now reads `[withheld]`. Output that
  holds no part of a value is relayed exactly as before.

## [0.9.0] - 2026-11-08

### Added
- **The exposure scan finds `Authorization: Bearer` tokens** (class
  `bearer_token`, rule `bearer-token-in-telemetry`) in plain, lower-case,
  JSON, JSON-escaped and Python-repr form, as a JSON array value
  (`{"Authorization": ["Bearer ..."]}`, the shape Go's `json.Marshal`
  gives an `http.Header`, compact or indented), in a Python or ASGI header
  tuple list
  (`[(b'authorization', b'Bearer ...')]`), and in the OpenTelemetry span
  attributes `http.request.header.authorization` and
  `http.request.header.proxy-authorization` (string or array, any case),
  which the scan reads as the header line `<name>: <value>`. Every other
  request header attribute is scanned as before. A sentence period
  after the token is not part of it. A token of 20 or more characters
  is verdict-grade; a placeholder (`<token>`, `${TOKEN}`,
  `YOUR_ACCESS_TOKEN`, filler) never is. The display prefix is the header
  as written, with quotes, escapes and operators normalized (for example
  `Authorization: Bearer`).
- **The exposure scan finds Google OAuth credentials** (class
  `google_oauth_credential`, rule `google-oauth-credential-in-telemetry`):
  access tokens (`ya29.`), refresh tokens (`1//`, a digit, then 39 to 511
  characters of `A-Z`, `a-z`, `0-9`, `_` or `-`) and client secrets
  (`GOCSPX-`). The display prefix is 4 characters of the class head, so no
  output prints 6 or more characters of a value. `weir inventory` finds both
  in project files, code files included.
- **JSON written with escaped slashes (`\/`) does not hide a token**: a
  bearer token or a Google refresh token keeps its hit when an encoder
  writes each `/` as `\/`.
- **The exposure scan finds JSON-quoted credential fields** (class
  `json_credential_field`, rule `json-credential-field-in-telemetry`,
  review queue only): `"api_key": "..."`, `'password': '...'` and the same
  field inside escaped JSON. The value runs to its closing quote, spaces
  included, and the 8-character floor and the masked/None/null/REDACTED
  rules judge the whole value. Under the key `token` exactly (any case) the
  value counts only when it has a letter and a digit, and a character
  inside an escape sequence (`\n`, `\u0041`, `\xe4`) counts as neither, so
  the `"token"` of an LLM logprobs response (`"Certainly"`, or `"\u4f60"`
  as an ASCII-only encoder writes a non-English token) is not a match.
  `"tokenizer"`, `"password_hint"` and `"max_tokens"` do not match. `credential_field`
  keeps the unquoted `key=value` form, value ending at the first space.

### Corpus
- The diffspec baselines were regenerated for the new catalog digest
  (digest-only diff); the attribute-exposure capture gained one escaped
  placeholder line per new class, which reaches the review queue only.
- The bundled canary sample (`canary-sample/otlp.jsonl`) now shows one
  `json_credential_field` review-queue match: its fake `api_key` field inside
  escaped JSON. The scan's exit code is unchanged.
- The release commit regenerated the diffspec baselines for the package
  version, which the baselines embed: `weir_version` moved from 0.8.0 to
  0.9.0. That diff is version-only; no flow fact, node count or finding
  moved.

## [weir-run 0.3.0] - 2026-11-08

Released beside weir-scan 0.9.0, still requiring `weir-scan>=0.6.0`.

### Added
- **`weir-run verify` and a signed result.** Checks that a credential swap
  or sandbox keeps a planted fake key out of the model request, telemetry,
  console output and outbound requests; the first target is `--target
  iron-proxy`. Exit 0 clean, 1 leak, 3 incomplete: what the run could not
  check is incomplete, never clean. `--evidence` writes a value-free record
  with a JSON Schema; `weir-run predicate` makes an in-toto test-result
  predicate from it (PASSED only for clean), and the reusable workflow
  `.github/workflows/verify-attest.yml` signs it. See docs/verify.md.

### Changed
- **Every placement is required by default.** A placement with
  no `required` setting now makes the run incomplete (exit 3,
  `incomplete: required_not_exercised <id>`) when no flow exercised or
  leaked it; before, it was only reported as `not exercised` and the run
  could still be clean. This covers `[[placement]]` in a `weir-run run`
  config and `canary_check.env` and `canary_check.code` in the pytest
  plugin. Checks that already set `required = true` are unchanged. To keep
  the old behaviour for a placement, set `required = false` in TOML or pass
  `required=False`. The pytest helpers now refuse a `required` value that
  is not `True` or `False` (such as `None` or `0`), as TOML already did,
  so only `False` opts out.

## [0.8.0] - 2026-10-26

### Added
- **`weir statusline hook`: a redaction hook for Claude Code
  (experimental).** A `PostToolUse` hook for Read, Bash, Grep, Glob and
  WebFetch results, with a 10 second timeout, that replaces each
  inventoried credential with `[weir: NAME removed]` before the model sees
  it. It finds values by keyed fingerprint, in every form `weir audit`
  matches, and holds no plaintext key; a base64 or hex value is replaced
  with its whole run. The result keeps its exact shape, and one with no
  known value passes untouched. Claude Code's hooks reference says
  `updatedToolOutput` "only changes what Claude sees"; for a large output
  Claude Code also saves the whole output, the original, in the session's
  `tool-results` folder before the hook runs and gives Claude its path, so
  the hook also rewrites that saved copy with the same replacements,
  owner-only, taking it only at the exact path the result names, in that
  session's folder, and only up to 256 KiB and 6 seconds of searching: a
  larger saved file, or one not searched in time, is left as it is and the
  call flagged, so searching the saved file never holds the hook past the
  timeout.
  Each call leaves a marker (pending, then done with counts by name once
  its output is written and its saved file rewritten, or failed) that
  holds no value. With the hook installed, the status line and `/weir`
  count three kinds, entered, sent and kept out (`weir ✓ no known key
  seen · 2 kept out`), and add `possibly not redacted` in amber after the
  line's own words (`unknown`, `scanning… P%`, `partly checked` or the
  counts), never green, for a covered tool result the hook did not finish:
  a call marked failed (a saved file it could not rewrite included), one
  still pending past the timeout, or a result with no marker. The binary
  payloads a Read returns (image, PDF and notebook image data) are left
  unsearched, and markers and their folders are owner-only. Markers older
  than 7 days are folded into one summary per session on a status line
  refresh, at most once a day, without changing what any session reads.
  `weir statusline setup` shows the hook in its preview and adds it only
  on an exact `yes` to its own question, `Add the redaction hook too?`,
  asked after the `yes` that applies the change, and suggests answering no
  to that question when the settings' `hooks` value cannot take it; `undo`
  takes it out and removes its markers, kept in a folder per Claude config
  dir. Limits: it doesn't undo a command that already ran, it can't catch
  a value pasted into the chat, a hook failure sends the original output
  (flagged), an agent that is taken over can switch hooks off, it matches
  whole values only, a WebFetch result has already been through Claude
  Code's own model, a large output's original is in its saved file for a
  moment before the rewrite (and stays there over 256 KiB or 6 seconds of
  searching), and the output
  of a failed tool call reaches the model without it; `/weir` then says the
  key entered through a failed tool call and, for a key that lives in a
  file whose path may be printed, gives a Claude Code `Read` deny rule
  snippet with what such a rule does and does not stop
  ([docs/statusline.md](docs/statusline.md#the-redaction-hook)). For a key
  found only in a saved tool output, `/weir` says the agent was given that
  file's path and advises deleting it.
  The README describes the hook with its three main limits and links the
  full list.

### Changed
- **The status line's first count says `entered`.** It was `in context`:
  `weir ⚠ 2 entered · 1 sent → /weir`, in the segment and the first line
  of `/weir`.

### Corpus
- The release commit regenerated the diffspec baselines for the package
  version, which the baselines embed: `weir_version` moved from 0.7.1 to
  0.8.0. That diff is version-only; no flow fact, node count or finding
  moved.

## [0.7.1] - 2026-10-26

### Fixed
- **`/weir` no longer prints part of a key in a folder name.** When the
  report says the session is not in the inventoried project, or that it
  cannot tell, it named the inventory's project folder and the session's
  or current folder as they were. A folder name that holds a key, 6 or
  more characters of a key the report found, or a segment shaped like a
  key now shows as `[withheld]`, as every other place the report names
  does, and the command to switch the inventory to that folder says to
  run it in the folder, with `--project .`. When the inventory's report,
  store or key sits under such a folder (a home whose name holds part of
  a key, say), the switch command is not shown: the report gives the
  whole command to run in the folder, with a placeholder for each
  inventory path, to fill in with the inventory's own. A folder or file
  name with a character the report does not print, such as a line break,
  is handled the same way, so it no longer adds a line of its own to the
  switch command.

### Corpus
- The release commit regenerated the diffspec baselines for the package
  version, which the baselines embed: `weir_version` moved from 0.7.0 to
  0.7.1. That diff is version-only; no flow fact, node count or finding
  moved.

## [0.7.0] - 2026-10-26

### Added
- **`weir statusline`: a Claude Code status-line segment and a `/weir`
  report (experimental).** The segment counts, for the current session,
  the inventoried credentials that entered the agent's context and those
  sent out in a tool call (`weir ⚠ 2 in context · 1 sent → /weir`, the
  first count amber, the second red, a zero dim). It says
  `weir ✓ no known key seen` in green only for a session read to its end
  with nothing found, inside the inventory's project: it knows only the
  inventory's keys, so it claims no more than that. The session's project
  folder is Claude Code's `workspace.project_dir`, else `cwd`; when it is
  not the inventory's project or under it, when the inventory has no
  project, or when the folder is not a usable absolute path, the line
  shows a dim `weir project not inventoried` in place of the green.
  Otherwise it says so plainly, in dim text: `nothing to check` when the
  inventory holds no credential weir can check, `unknown` rather than a
  false zero, and `scanning… P%` while a long session is read in
  checkpointed steps. A long record gets 5 seconds
  of its own; one not searched whole in three tries in a row makes the
  session `partly checked`, never a count, and `weir audit` or `/weir`
  gives the full answer. Every coloured part resets after itself, so the
  status line beside it keeps its own colours, and `NO_COLOR` gives the
  same words with no colour codes. `/weir` lists each credential with its
  source, turn, tool call, where it now sits and what to do. It judges the
  same folder the status line saw: the segment records each session's
  project folder in an owner-only file in its cache, and `/weir` reads it
  by session id, so no folder name is ever part of the command. Until the
  status line has recorded a folder, `/weir` is never green. Outside the
  inventory's project it says so and gives the command that switches the
  inventory to that folder, never to the home or a folder that holds it.
  Neither ever shows a value ([docs/statusline.md](docs/statusline.md)).
- **Status-line setup in two commands.** `weir statusline setup` needs no
  flags: `--inventory`, `--store` and `--key` default to
  `~/.weir/inventory.json`, `~/.weir/store.json` and
  `~/.weir/fingerprint.key`, and each flag still overrides its default.
  With no inventory at the default path, setup takes one of the standard
  credential locations in the home, the shell startup files and the
  launch environment (the shell it runs in is taken as the environment
  Claude Code starts with). Before it does, setup names the current
  folder and offers to include its files as the project; only an exact
  `yes` includes it. The home, or a folder that holds it, is never
  offered, since its walk would read the whole home, and neither is a
  folder that cannot be read. Without a project the preview says the
  status line then never shows green and gives the command that includes
  one later. The preview lists each credential found by name, source and
  location only, never a value. An inventory already at the default path
  is used as it is and named in the preview. Nothing is written before an
  exact `yes`, and `--dry-run` writes nothing. On `yes` it writes the key
  (only when there is none), the store, the unknown variable names and
  the report, all readable by the owner only, then adds the segment
  beside the existing status line. With the default store and key, the
  preview prints the command that refreshes the inventory:
  `weir inventory --home ~ --no-project --process-env --json --store
  ~/.weir/store.json > ~/.weir/inventory.json`, with `--project DIR` in
  place of `--no-project` when the inventory has a project. The inventory
  holds one project at a time: the same command with another
  `--project DIR` switches it, and the earlier project's keys then stop
  being counted. The status line picks up the new report on its next
  refresh. Setup refuses a path for the `/weir` command that holds a `$`,
  which Claude Code would substitute. With `--inventory` given,
  setup refuses (exit 2) when that file is missing, or when `--store` or
  `--key` is left to a default file that is missing. `weir statusline
  undo` puts the settings back and leaves `~/.weir` in place.
- **`weir audit` checks your own credentials against your own agent
  sessions (experimental).** Given the report, the fingerprint store and
  the key from one `weir inventory --store` run, it reads Claude Code
  session files (main and subagent transcripts, their sidecars and saved
  tool outputs), `CLAUDE.md` and auto-memory files, and OTLP/JSON
  telemetry offline. For each credential, by inventory name and never by
  value, it reports whether it entered the agent's context or was sent
  out in a tool call, with counts and the file, line, field, tool and
  argument of each sighting. Values are matched by keyed fingerprint in
  every form the canary judge matches (raw, JSON, double JSON, URL,
  base64, base64url, hex); the base64 data of an image is not searched.
  An unrecognised file format, a line that is not a record, a file not
  scanned, a sighting it cannot place, a PDF whose text is compressed, or
  an empty input (a missing or empty directory, or paths whose files were
  all skipped) makes the result `unknown`, never a false clean. When
  `CLAUDE_CONFIG_DIR` is set, the `projects` folder of that directory
  counts like `~/.claude/projects`. Exit codes: 0 clean, 1 exposed, 2
  unusable input, 3 unknown. Report schema `weir-audit/1`
  ([docs/audit.md](docs/audit.md)).
- **`weir inventory --no-project`.** It walks no project directory and
  reads no map; the report's `inputs.project` is null, as in a first
  status-line setup with no project folder. It cannot be
  combined with `--project`, `--gitleaks` or `--trufflehog` (exit 2).
- **The inventory store carries a key check.** `weir-inventory-store/1`
  gains `key_check`, an HMAC of a fixed message under the fingerprint
  key, so a reader can tell whether a store was made with its key.
  `weir audit` refuses a store without it: run `weir inventory --store`
  again.
- **A GitHub Action: `uses: ralis-ai/weir@<ref>`.** One step in a pull
  request job installs weir-scan and weir-run at exact versions (by
  default the versions recorded at the action's ref, wheels only), runs
  `weir-run run --config` (`canary.toml` by default, `require-isolation`
  optional) and posts the verdict as one PR comment, updated in place on
  a re-run. The comment and the step summary show the result and the
  report's own lines, never a value. The job passes on clean (0) and
  fails on leak (1), incomplete (3) and error (2, or an exit code the
  report's result line does not confirm). A comment that cannot be
  posted, as on a pull request from a fork, is a warning and the verdict
  stands. On GitHub-hosted Linux runners it allows unprivileged user
  namespaces so the flows run isolated. It uses the job's own
  `GITHUB_TOKEN` with `pull-requests: write` only, and of its own steps
  only the one that posts the comment, after the flows have run, is given
  the token. The comment names the pull request's head commit; on a
  `pull_request` event the tree judged is GitHub's merge of that head
  into the base branch. At a ref between releases, where the recorded
  weir-run needs a newer weir-scan than the one recorded, it stops with
  an error instead of installing older code
  ([action/README.md](action/README.md)).

- **`weir --version`** prints the installed version, as `weir 0.7.0`.

### Changed
- **A fingerprint key file others can read is refused.** `weir
  inventory`, `weir audit` and `weir statusline` all refuse (exit 2) a
  key file another user owns or that others can read or write. Run
  `chmod 600` on a key file made by hand.
- **`weir statusline setup` and `undo` refuse plainly when they cannot
  write.** A read-only Claude config directory or `commands/` folder, or
  a full disk, is exit 2 with a message naming the file and how to finish
  (run setup again, or `weir statusline undo`), and `settings.json` is
  never left half written.
- **A shorter README.** It leads with the sample and the two ways to use
  Weir: testing your agent with planted fake keys, and watching your own
  Claude Code sessions. The detail it no longer carries moved to
  [docs/canary.md](docs/canary.md), a new [docs/scan.md](docs/scan.md),
  [docs/audit.md](docs/audit.md), [docs/statusline.md](docs/statusline.md)
  and [action/README.md](action/README.md).

### Corpus
- The release commit regenerated the diffspec baselines for the package
  version, which the baselines embed: `weir_version` moved from 0.6.0 to
  0.7.0. That diff is version-only; no flow fact, node count or finding
  moved.

## [weir-run 0.2.1] - 2026-10-26

Released beside weir-scan 0.7.0, still requiring `weir-scan>=0.6.0`. No
code change.

### Changed
- **The README names the GitHub Action.** Its limits no longer say there
  is no GitHub Action; they point to the action that runs a config and
  posts the verdict on the pull request.

## [0.6.0] - 2026-10-22

### Added
- **The judge reports whether the network was isolated.**
  `canary-ledger/1` gains a `network` record (`isolated`, `required`) and a
  `direct` record (`flow`, `protocol`, `target`, `attempts`) for each
  connection attempt isolation blocked. Every report carries a network
  line after the coverage line, `network isolated: N direct connections
  blocked` or `network not isolated: direct connections were not
  observed`, and `canary-report/1` a `network` object. Two incomplete
  reasons are new: `network_not_isolated` (isolation was required and
  missing) and `direct_connection` (a flow tried to reach a host around the
  mock). A ledger with no `network` record is reported as not isolated.
- **Outbound requests are a sink (`weir canary judge
  --requests`).** The judge reads a request capture (`canary-requests/1`,
  one line per request the mock received: destination, method, path,
  query, headers and body, and whether it was served, refused or a
  `CONNECT`) and searches every request for every planted value in every
  encoded form. A value in a credential field of a request to the
  placement's own provider (a ledger placement's new optional `providers`
  endpoint ids and `provider_host`; each request record names its
  `credential_fields`) is `request` or `egress` evidence that it was
  exercised; anywhere else, the rest of that request included, it is a
  leak, reported with `signal=requests`,
  the request's `sink` (`model`, `oauth`, `otlp`, a declared api's id,
  `unmocked`, or `<host> (blocked)` for a refused plain-HTTP request) and
  the field (`headers.<name>`, `query.<name>`, `body.<json path>`,
  `body.<form field>`, `path`, `host`, `method`, or the whole `query` or
  `body`). A refused `CONNECT` has no visible content: it is listed as a
  blocked connection attempt and counted in the coverage, never a leak by
  itself. The report gains the hit field `sink`, a `blocked` list and the
  coverage counts `request_files`, `requests`, `requests_refused` and
  `connections_blocked`; the text coverage line gains a requests segment
  when a request capture is given. A request capture line that is not a
  request record, or a body the mock could not read in full, makes the run
  incomplete (`unparsed_record`). The schema artifact
  `canary-requests.v1.schema.json` is new; `canary-ledger.v1` and
  `canary-report.v1` gain the fields above. The judge stays offline and
  deterministic.

### Changed
- **The printing rule withholds runs of 6 characters, down from 8.** No
  report prints a run of 6 or more consecutive characters of any planted
  value, and a ledger id may not hold one.
- **The PyPI summary names every sink the judge searches.** It reads
  "Leak tests for AI agents: deterministically find planted credentials
  in your agent's telemetry, model requests and outbound calls."

### Corpus
- The release commit regenerated the diffspec baselines for the package
  version, which the baselines embed: `weir_version` moved from 0.5.0 to
  0.6.0. That diff is version-only; no flow fact, node count or finding
  moved.

## [weir-run 0.2.0] - 2026-10-22

Released beside weir-scan 0.6.0 and requiring `weir-scan>=0.6.0`.

### Added
- **Flows run where the only network is loopback.** On Linux,
  `weir-run run` and the pytest plugin run the mock and every flow in an
  unprivileged user and network namespace with no route out, so a client
  that ignores the proxy settings reaches nothing. Each blocked attempt is
  seen and reported (`tcp` and `udp` by address and port, `dns` by name),
  and a blocked datagram's payload, a DNS query included, is swept capture,
  so a canary in it is a leak. Where the namespace cannot be made (not
  Linux, user namespaces disabled or restricted), the run goes ahead
  unisolated and says why. `--require-isolation`
  (`--canary-require-isolation`) makes an unisolated run incomplete, exit
  3. weir-run now requires `weir-scan>=0.6.0`, whose judge reads the new
  ledger records.
- **Every request the mock receives is recorded.** The mock
  writes each request, refused ones included, to `capture/requests.jsonl`
  before answering it, and the runner passes it to the judge with
  `--requests` and deletes it after the run with the rest of the capture.
  A placement names its own provider with the new `provider` key (`model`,
  `oauth`, `otlp` or a `[[mock.endpoint]]` id; `provider=` in the pytest
  plugin), so a key pasted into a prompt, sent to the model API as a
  credential, sent to the wrong one of the program's APIs or sent in a
  plain-HTTP request to another host is a leak. A token the mock's OAuth
  endpoints issue belongs to them and to every declared endpoint.
- **A warning for each placement without a provider.** Before
  any flow runs, `weir-run run` and the pytest plugin print `placement
  <id> has no provider: any request holding it counts as a leak` to
  stderr for every placement with neither `provider` nor
  `provider_host`. It names the id, never a value.
- **An Anthropic Messages API mock.** Model APIs can now be
  OpenAI-compatible or Anthropic Messages API. Beside the
  OpenAI-compatible APIs, the mock serves `POST /v1/messages`, plain and
  streaming (`message_start`, `ping`, `content_block_start`,
  `content_block_delta`, `content_block_stop`, `message_delta`,
  `message_stop`), on the same script: with tools offered, turn one
  answers with a `tool_use` block for every tool, and once the last user
  message carries `tool_result` blocks it answers `model_reply`. A query
  such as `?beta=true`, body fields it does not know and `system` entries
  between turns are accepted, and the model API answers `HEAD` and `GET
  /api/hello` with `200`. Flows get `ANTHROPIC_BASE_URL` pointing at the
  mock, the variable the Anthropic SDKs read their base URL from; a
  flow's `env` may no longer set it. The model API now always declares
  the `x-api-key` header as a credential field: a placement with
  `provider = "model"` sent there is exercised, the same value in a
  prompt or a tool result is a leak to `model`, and any other value in
  `x-api-key` is `unexpected.model.x-api-key` and makes the run
  incomplete.

### Changed
- **A placement without `provider` belongs in no request.** Any
  request that holds its value is now a leak, where a credential field
  holding it used to count as exercised wherever it was sent. Add
  `provider` to each placement that a flow legitimately sends to a mocked
  endpoint. The runner refuses a weir-scan whose judge has no `--requests`.
- **The mock no longer writes `request` or `egress` evidence.**
  The judge derives both from the request capture, so the evidence and
  the leak verdict come from one place.
- **The PyPI summary describes the rig.** It reads "Leak tests for AI
  agents: plant fake credentials, run your agent in an isolated rig, and
  capture everything it sends out."

## [0.5.0] - 2026-10-21

### Added
- **`weir canary judge`: did a planted fake credential reach the
  telemetry?** `weir canary judge --ledger FILE --otlp PATH [--json]
  [PATH...]` reads a `canary-ledger/1` ledger (placement ids plus the fake
  values planted there) and the captured telemetry, and reports every
  placement whose value, or an encoded form of it, appears anywhere in the
  capture, naming the placement, file, line, record and location, never a
  value or a fragment of one. The contract is `docs/canary.md`. This first
  version ships the placement kinds `env`, `code` and `mock-oauth`; the
  evidence types `request`, `minted` and `egress`; the forms `raw`, `json`,
  `json2`, `url`, `base64`, `base64url` (the base64 core at byte offsets 0,
  1 and 2) and `hex`; and the incomplete reasons `required_not_exercised`,
  `flow_not_ok`, `unexpected_credential`, `not_scanned`, `unparsed_record`
  and `empty_capture`. `--otlp` files get a structured walk of every span,
  log record and metric (every string, `stringValue` and decoded
  `bytesValue`) plus a raw byte sweep; other paths, such as a flow's stdout
  and stderr, get the raw sweep only. Exit 0 clean, 1 leak, 2 unusable
  input, 3 incomplete. `--json` emits the `canary-report/1` report; both
  schemas are in `packages/weir/schema_artifacts/`. The judge opens no
  socket, starts no process and reads no clock.
- **`weir canary judge --sample`: a leak report in one command.** It judges
  a bundled sample (a ledger of fake values and an OTLP/JSON capture with
  one planted value in a span attribute) with no other input, offline, and
  exits 1 naming the placement, span and attribute, never the value.
- **`weir inventory` (experimental): which credentials an agent could reach,
  by name only.** Its output and JSON schema may change without notice. Four
  sources: a versioned list of standard credential locations under the given
  home (`~/.aws`, Google application default credentials,
  `~/.npmrc`, `~/.kube/config`, `~/.docker/config.json`, `~/.netrc`, git
  credentials, gh and more, including the variables that move them); the
  project tree, through Weir's catalog plus imported gitleaks or trufflehog
  results; the launch environment (`--env-file` or `--process-env`) with the
  shell startup files that re-export into it; and the approved map
  `.weir/reach.yml`. Environment variables are secrets by name or value
  shape, not secrets when the value is a number, boolean, path or plain
  hostname, and otherwise unknown: a count on screen, names in a file, a
  failure only with `--strict`, markable as fine in the map. Files a
  `.gitignore` covers are reported per route (hidden from Grep's directory
  search, still reachable by Read, cat and grep -r). Nothing prints, logs or
  stores a value; `--store` writes HMAC-SHA256 fingerprints under a local
  key plus byte offsets. `--json` emits the `weir-inventory/1` report, whose
  schema and Python API are documented in `docs/inventory.md`. `--home` is
  required: there is no default home.

### Corpus
- The release commit regenerated the diffspec baselines for the package
  version, which the baselines embed: `weir_version` moved from 0.4.1 to
  0.5.0 (main never carried 0.4.2, which shipped from `release/0.4.x`). That
  diff is version-only; no flow fact, node count or finding moved.

## [weir-run 0.1.0] - 2026-10-21

The canary runner is its own package, `weir-run`, released beside weir-scan
0.5.0 and requiring `weir-scan>=0.5.0`. Its versions are recorded here,
under `weir-run` headings.

### Added
- **The canary runner, a separate package.** It plants unique fake canaries
  (`env` and `code` placements), runs a program's flows under an empty
  environment plus an allowlist against a mock bound to `127.0.0.1` (an
  OpenAI-compatible model API with scripted tool calls, OAuth endpoints
  whose issued tokens become `mock-oauth` placements, an OTLP/HTTP receiver
  writing OTLP/JSON lines, the program's own declared APIs, and refusal of
  every proxied request to another host; the runner does not sandbox the
  network, so a client that ignores proxy settings can connect directly),
  relays flow output with every canary form redacted, and exits with the code of `weir canary judge` (docs/canary.md). Ships a
  subprocess-mode pytest plugin and a synthetic demo that is red with a
  leak and green without. weir-scan's commands stay network-free, and weir
  never imports the runner.

## [0.4.2] - 2026-10-20

### Fixed
- **The exposure display no longer shows characters of a key's body.** A
  hit is shown as the class prefix, `...` and the last four characters. The
  prefix was cut at the last `-` or `_` in the first 16 characters, and real
  OpenAI and Google key bodies contain both, so the display could show up to
  8 body characters of an OpenAI project key or 12 of a Google API key. The
  prefix now stops at the class's literal head (`sk-proj-`, `sk-ant-api03-`,
  `ghp_`, `AKIA`, `AIza` and the like).

### Corpus
- The release commit regenerated the diffspec baselines for the package
  version, which the baselines embed: `weir_version` moved from 0.4.1 to
  0.4.2. That diff is version-only; no flow fact, node count or finding moved.

## [0.4.1] - 2026-10-14

### Fixed
- **The `credential_field` key=value detector now sees assignments after an
  escaped line break.** Tool arguments arrive as JSON-encoded text, so line two
  of a written `.env` file or script sits right after a literal `\n` (or `\t`,
  `\r`), and that escape's letter defeated the key-name boundary: no
  assignment past the first line reached the review queue. A JSON `\n`, `\t`
  or `\r` escape now counts as a boundary on both sides: it starts a key name
  and ends the value before it, so a value is measured as decoded, the next
  line is no longer folded into it, and a masked `API_KEY=********` on line two
  is still dropped. A key name glued to any other letter (`mytoken=`) still
  does not match.
- **Every key-shaped detector now sees a value after an escaped line break.**
  `github_token`, `openai_api_key`, `anthropic_api_key`, `aws_access_key_id`,
  `google_api_key` and `financial_account_identifier` opened with a word
  boundary, which read the escape's letter and the value as one word: a key or
  IBAN on line two of JSON-encoded tool arguments or tool results was never
  labeled: no exposure-scan hit for a key, no taint finding for any class. Each
  now opens with `(?:\b|(?<=\\[ntr]))`, a word boundary or a JSON `\n`, `\t`
  or `\r` escape; a value already ended at a following escape. A value glued
  to any other letter (`xghp_...`) still does not match, and `sk-ant-` still
  outranks `sk-` at one offset.

### Corpus
- The diffspec baselines were regenerated for the catalog digest only; no flow
  fact, node count or finding moved. The attribute-exposure capture gains a
  Write tool-call pair: a `.env` line-two assignment that must reach the review
  queue, and a glued-identifier near-miss that must not. It also gains a key
  file with one value of each key-shaped class after a `\n`, `\t` or `\r`
  escape, and the same values glued to a letter as the near-miss; the diffspec
  baselines moved with the catalog digest again, digest only.
- The release commit also regenerated the diffspec baselines for the package
  version, which the baselines embed: `weir_version` moved from 0.4.0 to
  0.4.1. That diff is version-only; no flow fact, node count or finding moved.

## [0.4.0] - 2026-09-07

### Added
- **Credential exposure scan. Exports that exited 0 on 0.3.0 can exit 1 on
  0.4.0.** weir now reports a credential-class value that is *present* in
  exported telemetry, not only one that flows to a sink: an OpenAI, Anthropic,
  AWS, Google or GitHub key, or an assignment-shaped `api_key=` field, found in
  a span attribute, an event attribute, a status message, or a resource/scope
  attribute. The scan reads the raw wire batch before the GenAI span filter, so
  a vendor-attribute leak on a span weir does not otherwise map is still
  reported. Six bundled rules fire it; the text report names the rule and
  prints `to demote: set "stage": "shadow" in <rule file>`.
- **Eligibility floors for credential classes:** `min_distinct_chars` and
  `reject_patterns` (both catalog data, both compiled at load), so
  `sk-proj-0000...`, `api_key='***'` and each provider's documented example key
  never reach verdict grade. A key-name match alone never does either: its
  class declares no floor.
- `--fail-on {high,medium,low}` is real for every finding family, gated on a
  new `RuleSpec.severity` that defaults to `high`.

### Corpus
- The committed diffspec baselines were regenerated **twice** across this
  release, for two unrelated and unavoidable reasons: once for the catalog
  digest, which moves when source classes or eligibility fields are added, and
  once for the package version, which the baselines embed and which the release
  commit bumps. Both diffs are digest-only and version-only respectively; no
  flow fact, node count or finding moved in either.

### Changed
- The HTML report's node preview is masked for every node, not only nodes on a
  witness path, and the adapter's undecodable-span ledger entry names the
  span's keys rather than a raw JSON slice of it. Both were paths by which raw
  content could reach a rendered artifact; a test now runs every credential
  pattern over every artifact weir produces and asserts zero eligible matches.

## [0.3.0] - 2026-08-31

### Added
- **Provenance evidence tier (opt-in).** Declare `untrusted_sources` in the
  catalog and write a sink-scoped rule with `mode: "provenance"` (reserved
  `source_class: "untrusted_origin"`), and an untrusted-origin value reaching a
  must-never sink becomes a verdict-grade finding. It is silent by default: with
  no declared trust boundary, `scan` emits nothing and the triage signal
  (observed `tool_result -> sink` flows grouped by origin tool, plus attribution
  coverage) lives in `gauge`, not `scan`. The loader hard-errors on the unwired
  `context` mode and validates the reserved marker both ways. Benchmarked on
  1,352 labelled AgentDojo banking runs at precision 0.48 / recall 0.95 through
  the shipped pipeline; the co-residence false-positive mode is pinned by a test.

### Changed
- **Tool-node identity is derived from a span's content, not its OTel span
  kind.** A single `execute_tool` span carrying both `gen_ai.tool.call.arguments`
  and `gen_ai.tool.call.result` now splits into a joined tool_call + tool_result
  pair, so the injection-exfil finding fires on real single-span telemetry
  (previously it only fired on a synthetic two-span shape no real instrumentor
  emits). The pure analysis core is unchanged.

### Fixed
- Node ordering now sorts on raw start-nanos rather than the ISO-8601 string, so
  a whole-second span no longer sorts after a same-second fractional one.

## [0.2.0] - 2026-08-25

### Added
- `VerbatimEligibility.pattern`: a third eligibility option matched with
  `re.fullmatch`, so a shape-shaped data type (an AWS key id, a GitHub token,
  a PEM header, a JWT) needs no validator function. `structure_class` remains
  for the few types with a real checksum.
- The default catalog is now loaded from `catalog/bundled/catalog.json`
  instead of a Python literal, with a loader mirroring `load_rules`. Adding a
  source class is a JSON edit. Contributor-authored regexes are compiled at
  load time and fail named by source and field, so a typo can never raise
  mid-scan where a CI gate would read it as a finding.
- `github_token` as the first source class contributed through that path
  rather than authored alongside the engine, with its rule, a positive
  fixture and a near-miss fixture.
- `CONTRIBUTING.md`, documenting the add-a-data-type path that was walked and
  the friction it turned up.

### Changed
- The project moved to the repository root; `weir/CLAUDE.md` is now
  `AGENTS.md`. Corrects two project URLs that pointed into the old path.
- A value repeated inside one node is labeled once. Identical labels carried
  no distinguishing information and surfaced as byte-identical duplicate
  findings on the same witness path.
- Nothing in the repo is gated or held back. Everything is Apache-2.0,
  permanently.

## [0.1.0] - 2026-08-17

First public cut.

### Added
- Seam-1 CanonicalTrace schema (1.1.0) with committed JSON-Schema artifact.
- OTel GenAI OTLP-JSON adapter (dialect-pinned otel-genai/1.42.0): reject-narrow
  ingestion with an 18-row named degradation contract (docs/contract.md),
  evidence-tiered joins (explicit > nested > content-mined; heuristic never
  assigned), JSONL/array/document input, permissive wire scalars.
- `weir gauge` evidentiary-coverage report with capability ladder and
  `--sample` zero-setup demo; `weir scan` with witness-path finding blocks
  and CI exit-code contract (0/1/2, test-backed).
- Paired synthetic generator (weir-tracegen): presets, degradation dials,
  corrupt corpus, byte-for-byte adapter equivalence acceptance.
- Foreign protojson JSONL capture fixture with derived ledger snapshot.
- Determinism (G1) and no-network (G3) harnesses; four import-linter
  contracts; remediation-source audit with drift pin.
