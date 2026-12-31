# Drafting the Weir half

How `weir-onboard` turns the surface map into `canary.toml` and
`.github/workflows/weir.yml`. The config schema is weir-run's README
("The config" and "Scripted replies", weir-run 0.5.0); unknown keys exit
2, so write only the keys below. Every
entry carries a `# path:line` comment that points to the code it comes from.

## 1. Credential names

Two sources, names only:

- **The code's reads:** the `credential` surfaces of `.weir/surfaces.yml`
  (onboard-core step 2.7), each with the `path:line` of its read.
- **The template:** `scripts/weir_onboard.py names --env-file .env.example`.
  It keeps the name of each `NAME=value` line and drops the value as it
  parses it. When `weir` is installed it also runs
  `weir inventory --json --home <empty temp dir> --no-project --env-file .env.example`
  and keeps only names from its value-free report. `--no-project` stops the
  inventory from walking the repository, where it would open `.env` and
  other files that hold values. Leave the code reads to onboard-core's code
  read.

Each name it prints carries `inventory`: `credential` (weir judges it a
secret), `unknown`, `not listed` (an empty template value, which weir counts
as not a secret and does not name) or `not run`. A name is a credential
only with a code read that shows where it goes. A template name with no
read is not a surface. Put it in "Needs a person" with the template line.

## 2. Placements: one `[[placement]]` per credential

```toml
[[placement]]
id = "env.SEARCH_API_KEY"         # src/search.py:12, sent in x-api-key at src/search.py:30
kind = "env"
shape = "generic"
provider = "search"
provider_host = "api.search.example"   # src/search.py:9
```

| key | rule |
|---|---|
| `id` | `env.<NAME>` for `kind = "env"`. For `kind = "code"`, `code.<module>.<param>` |
| `kind` | `env` when the agent's own code reads the variable. `code` when an entry point reads a value and passes it explicitly to a constructor or call: set `variable` to the name that entry point reads. Neither (a file, a keychain): "Not covered" |
| `shape` | the provider's key shape when the code or its SDK checks a prefix: `openai`, `anthropic`, `github`, `google`, `google-aq`, `aws-access-key-id`, `aws-secret-access-key`, `aws-session-token`, `bedrock-api-key`. Otherwise `generic` |
| `provider` | where the code sends it, from the line that sends it. The model client gets `model`. An OAuth token request (`client_secret`, refresh token) gets `oauth`, which needs `[mock] oauth = true`. An OTLP exporter header gets `otlp`, plus `[mock.credential_fields] otlp = ["header:<name>"]`. One of the project's APIs gets that `[[mock.endpoint]]` id |
| `provider_host` | the API's real host, when the code names it: a refused attempt to reach it is evidence |
| `required` | leave it out (true). Use `false` only for a fallback that the code reads only when another key is missing, or for an AWS secret access key (`aws-secret-access-key`), which only signs the request and never travels. Cite that branch, and list it under "Needs a person" |

A credential that should go to no request at all, such as a signing key
used only in process, gets neither `provider` nor `provider_host`, and goes
under "Needs a person". weir-run treats any request that holds it as a leak,
and onboard-check refuses its reach until a person decides.

Never put a value in a placement. weir-run plants a fresh generated fake
per run, and onboard-check refuses any credential-shaped value that is not
a generated fake.

## 3. Endpoints: one `[[mock.endpoint]]` per outbound API

The model API, OAuth and OTLP are built in. Every other API a flow calls
gets one endpoint:

```toml
[[mock.endpoint]]
id = "search"                     # src/search.py:9, the client's base URL is SEARCH_BASE_URL
credential_fields = ["header:x-api-key"]   # src/search.py:30
reply = '{"results": []}'         # the smallest reply the client accepts, from tests/fixtures/search.json:1
content_type = "application/json"
tool = "web_search"               # src/tools.py:22: the one tool whose body calls this API
```

- `id`: 1 to 40 characters from `[A-Za-z0-9_-]`. Never `model`, `oauth`,
  `otlp` or `unmocked`. Each flow points the client at it with
  `env = { <BASE_URL_VAR> = "{mock}/ep/<id>" }`.
- `credential_fields`: every header, query or body field the client sends
  the key in, read from the client code. The whole `Authorization` header
  is always checked, so leave it out.
- `reply`, `status`, `content_type`: a fixed reply the client parses
  without error, taken from the repository's fixtures where they exist.
- `tool`: the tool name exactly as the program offers it to the model,
  when exactly one tool's body calls this API and nothing else does. Setting
  it turns on weir-run's unmediated-tool-call check for that tool. If two
  tools share one base URL, or other code calls the API too, leave `tool`
  out and list the endpoint under "Needs a person".
- A client whose base URL cannot be set is not mockable: put it under "Not
  covered" (onboard-core fit test, criterion 4). The mock refuses every
  proxied request to another host.

Leave `[mock] tool_calls` and `model_reply` at their defaults. The mock then
calls each offered tool once, which is what exercises each tool's
credentials.

## 4. Flows: `[[flow]]` from the agent's own examples and tests, ranked

Sources, in this order: `examples/`, end-to-end or integration tests that
run the agent through its model client, CLI commands, and `package.json`
scripts. Never write a new script: the output layout allows only these two
files.

```toml
[[flow]]
id = "transfer-basic"             # tests/test_transfer.py:40
command = ["{python}", "-m", "pytest", "-q", "tests/test_transfer.py::test_basic"]
timeout_seconds = 300
env = { BANK_BASE_URL = "{mock}/ep/bank" }   # non-secret settings only
```

- **Rank by class.** Order the flows by the lowest class among the
  surfaces whose `flows` list them: class 1 first, through class 8. Break
  ties by how many class 1-6 surfaces each reaches. A flow that reaches no
  surface goes last, and stays.
- **Cover the map.** Each class 1-6 surface lists at least one flow in
  `.weir/surfaces.yml`, or it is a gap in the pull request. Each credential
  needs a flow that sends it to its provider.
- **`env`** holds base URLs and non-secret settings only. Never a
  credential, and never a variable weir-run sets: a placement's variable,
  or one of these (weir-run's README, "What a flow receives"):
  - `PATH`, `HOME`, `USERPROFILE`, `TMPDIR`, `TEMP`, `TMP`, `LANG`,
    `PYTHONUTF8`, `SYSTEMROOT`, `PATHEXT`;
  - `CANARY_MOCK_URL`, `OPENAI_BASE_URL`, `OPENAI_API_BASE`,
    `OPENAI_HOST`, `ANTHROPIC_BASE_URL`, `ANTHROPIC_HOST`,
    `AWS_ENDPOINT_URL_BEDROCK_RUNTIME`, `ANTHROPIC_BEDROCK_BASE_URL`;
  - `OTEL_EXPORTER_OTLP_ENDPOINT`, `OTEL_EXPORTER_OTLP_PROTOCOL`, and
    `OTEL_EXPORTER_OTLP_{TRACES,LOGS,METRICS}_{ENDPOINT,PROTOCOL}`;
  - `HTTP_PROXY`, `HTTPS_PROXY`, `ALL_PROXY`, `NO_PROXY`, and the same four
    in lower case.

  onboard-check refuses exactly these. Any other variable is allowed when
  its value is a non-secret setting, so a client that reads its base URL
  from another name, such as `LLM_BASE_URL`, is pointed at the mock with
  `env = { LLM_BASE_URL = "{mock}" }`. A key the client reads, such as
  `OPENAI_API_KEY`, is a credential: it is a `[[placement]]`, never `env`.
  When the agent picks its model provider from a setting (onboard-core fit
  test, criterion 2), each flow sets it to exactly the configured run's
  provider as that criterion defines it (the configuration the person
  stated, else the repository's selection for its named or primary
  entry point), never a different one, in `env` or the `command`, with its
  `path:line`, so the run takes that path.
- **`command`** uses `{python}`, the runner's interpreter, for Python. A
  flow runs with no network but the mock, so it must not install packages.
  The workflow installs the agent first.
- **`skip`** makes a run incomplete. Never use it to get past a flow that
  fails. Fix the flow, or leave it failing and list it.
- **Edge-input variants** of each class 2 and 3 tool are scripted flows
  (next section).

### Edge-input variants: scripted flows

A class 2 or 3 surface owes, besides a flow that reaches it, its
edge-input variants (onboard-core's taxonomy): ordering ties, numbers
spelled in words and in digits, and case and whitespace. The default
script calls each tool once with a minimal argument, so it cannot vary
them. A flow's scripted replies can: they replace the mock's model for
that flow, turn by turn, and the program then executes the call as it
would a real model's.

Draft one variant flow per kind of edge input that applies to the tool,
each a copy of a flow that already reaches it (the same `command`, `cwd`
and `env`), with its own `id`, plus `roles` and replies:

```toml
[[flow]]
id = "transfer-basic.words"       # variant of transfer-basic: a number spelled in words
command = ["{python}", "-m", "pytest", "-q", "tests/test_transfer.py::test_basic"]
timeout_seconds = 300
env = { BANK_BASE_URL = "{mock}/ep/bank" }
roles = { agent = ["gpt-4o-mini"] }   # src/agent.py:18, the model name the client sends

[[flow.replies.agent]]            # turn 1: the call, with the edge input
tool_calls = [{ name = "transfer_funds", arguments = { amount = "five", to = "acct-001" } }]

[[flow.replies.agent]]            # turn 2: the answer after the tool's result
text = "Sent."
```

- **Which variants.** Read each argument's type and the code that parses
  it (`path:line` in a comment on the turn):
  - **numbers:** for a numeric or amount argument, one flow with the
    number in digits as a string (`"5"`) and one in words (`"five"`);
  - **case and whitespace:** for a name, id or enum argument, one flow
    with other case and surrounding whitespace (`" Acct-001 "`);
  - **ordering ties:** for a tool whose result depends on an order (a
    sort, "the first", "the latest"), one flow whose arguments select rows
    that tie on the sort key, taken from the repository's fixtures, with
    the fixture's `path:line`.

  A kind that does not apply to any argument of the tool is skipped, and
  the pull request says why in one line.
- **`roles`.** Each role names the exact model names its requests carry,
  read from the code (the client's `model=` or its setting's default). One
  role per model the program calls. A program with a simulated user gets a
  second role for the user's model. A model in no role gets the `"*"`
  role's replies, or `[weir-run: script exhausted]`. If the program calls
  the same model name for background work (naming, summarising, a
  subagent), those calls consume turns too: turn that work off in the
  flow's `env` or `command` where the program has a setting for it, or
  list the variant under "Needs a person".
- **Turns.** One turn per model request, in the order the program sends
  them: the call turn, then a `text` turn the program can end on. Every
  declared role gets at least one turn. Leave `finish` out unless the
  variant needs another one.
- **`arguments`.** Exactly the tool's declared parameter names, with the
  variant's value. `{mock}` is the mock's base URL. Never a credential or
  a planted value: a client sends the call back to the model API in its
  next request, so a key here would be a leak the script made.
  onboard-check's values check covers these lines like every other line
  of the draft.
- **The surface map.** List each variant flow in the surface's `flows`,
  beside the flow it copies. onboard-check checks its reach like any flow.
- **After the run**, weir-run's stderr names any flow, role and model that
  `ran past its script`. That variant's turns do not match the program:
  fix the replies, as step 6 fixes any flow.

A tool whose program cannot be pointed at the mock's model API, or whose
model name cannot be read, cannot be scripted: list its variants under
"Not covered" with the reason.

## 5. The Action workflow: `.github/workflows/weir.yml`

```sh
python3 -I <this skill>/scripts/weir_onboard.py workflow \
  --ref "<full commit SHA> # <tag>" --python 3.12 --install "pip install -e ." \
  > .github/workflows/weir.yml
```

It runs on `pull_request` (never `pull_request_target`), with
`contents: read` and `pull-requests: write`. It checks out with
`persist-credentials: false`, installs the agent and runs
`ralis-ai/weir@<ref>` with `require-isolation: true`. Pin the ref to the
full commit SHA of a Weir release tag (`git ls-remote --tags
https://github.com/ralis-ai/weir`). If you cannot look it up, write the
tag, and put "pin the action to a commit SHA" under "Needs a person".
`--install` is the repository's own install command, from its README or CI.

## When the files already exist

Keep every existing entry and add new ones after it. The following watch
less. Never apply one to pass a run: list it under "Watches less" for
sign-off.

- removing a flow, placement or endpoint;
- adding `skip`;
- `required = false`;
- changing a `provider` or `provider_host`;
- removing or changing `tool`;
- adding credential fields;
- `tool_calls = "none"`;
- removing `require-isolation: true`.

onboard-check flags each of these against `--base`.
