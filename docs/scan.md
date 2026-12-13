# weir scan: the flow scan

`weir scan` reads the OpenTelemetry traces your agent already emits and
fails the build when sensitive data travels to a place it should never
reach, for example a bank account number from untrusted tool output that
ends up in an outgoing email. It rebuilds the session step by step from the
trace, follows the data, and prints the source, the destination and every
step in between.

```sh
weir gauge your-export.jsonl   # or: weir gauge --sample
weir scan your-export.jsonl
```

Most exports cannot support this yet, because content capture ships off by
default almost everywhere. `weir gauge` measures how much of your trace the
scan can actually see, and names the exact setting to switch on, read from
the instrumentation in your own trace. The scan also reports any provider
key pattern it finds sitting in a span or an OpenTelemetry log record,
with no flow needed: OpenAI, Anthropic, AWS, GitHub and Google API keys
(`AIza...`, and Gemini API keys that start with `AQ.`, which Google AI
Studio issues),
Google OAuth access tokens (`ya29.`), refresh tokens (`1//`, a digit,
then 39 to 511 characters of
`A-Z`, `a-z`, `0-9`, `_` or `-`) and client secrets (`GOCSPX-`), the token
in an `Authorization: Bearer` header (also URL-encoded, as in
`authorization=Bearer%20...` or a whole encoded header line, judged as
the decoded token, and as the
`authorization` entry of a header map recorded as one attribute), and a
field whose name says it holds a credential (`api_key=...`,
`"password": "..."`, `"api_key": ["..."]`), including inside JSON that is
itself escaped in a string. A JSON-quoted value runs to its closing quote,
spaces included, and an array value, nested or not, is judged by its first
string item of 8 or more characters, after up to three leading `null`,
`None`, number or shorter string items. A placeholder first item therefore hides a
real value after it (`["REDACTED", "..."]` is not found). Under the key
`token` alone the value counts only when it has both a letter and a digit of
its own (an escape sequence such as `\n` or `\u0041` counts as neither,
though in JSON the [decoded view](#json-escapes) reads `\u0041` as the
`A` it stands for), so
a logprobs `"token": "Certainly"` is not one, in any language. A key-name match has no shape to check, so it goes to
the review queue rather than failing the scan. It also reports a credential
held inside a URL: the password in a URL's userinfo
(`postgres://user:password@host`, read up to the `@`, so an unencoded `#` or
`?` is part of it, but a port followed directly by a query or fragment, as in
`http://localhost:3000?email=a@b.example` or `http://[::1]:3000?email=...`,
is not a password; a password that starts with 1 to 5 digits and then `#`
or `?`, as in `postgres://app:2024#rest@host`, reads the same as such a port
and is not reported either) and the credential query parameters of a signed
URL, `X-Amz-Security-Token` and `X-Amz-Signature` (AWS), `X-Goog-Signature`
(Google Cloud Storage) and `sig` (an Azure shared access signature). The Amz and Goog names count only as query parameters, after `?`
or `&`, and `sig` only beside an `sv=` or `se=` parameter of the same query,
so a bare `sig=` is not one. Each value is judged percent-decoded. A password
of 12 or more characters with 8 or more different characters fails the scan,
a shorter or less varied one goes to the review queue, and an empty or
placeholder password (`${DB_PASSWORD}`, `<password>`, `***`, `changeme`),
percent-encoded or not, is not reported. A signed-URL value fails the scan
when it has its credential's shape (64 hex characters for `X-Amz-Signature`,
64 to 1024 for `X-Goog-Signature`, 43 base64 characters and `=` for `sig`,
100 or more base64 characters for a session token) and goes to the review
queue when it does not. The hit is shown as the parameter name, or `password`, followed
on a hit that fails the scan by the value's last four characters, never by
the URL's user name or the rest of its query. In a span it reads the span
name and `traceState`, the attributes, each event's name and attributes,
each link's `traceState` and attributes, the status message, and around it
the resource's `schemaUrl`, attributes and `entityRefs` (each one's
`schemaUrl`, `type`, `idKeys` and `descriptionKeys`) and the scope's
`schemaUrl`, name, version and attributes. In a log record it reads the
`eventName`, the `severityText`, the attributes, the body (a string or a
structured value) and the same resource and scope data around it, and
names the finding by the log record's 0-based position in the input (`log
record 0`). Every attribute key is read as text too, at any depth of a
structured value, so a credential held only in a name or a key is found the
same as one in a value. A hit is reported at its own location: `name`,
`events[0].name`, `links[0].attributes.app.cred`, `scope.name`,
`eventName`, or for a key its attribute path marked `(key)`, as in
`attributes.app.cred (key)`. That is every free-form string field OTLP
defines for spans and log records. A field OTLP does not define is not
read: when it holds data the export is incomplete (see [Limits](#limits)).
An export may hold traces,
logs or both, in one file, with camelCase or snake_case (proto field name)
structural keys. Attribute values are read from both the camelCase OTLP/JSON
wrappers (`stringValue`, ...) and the snake_case spellings (`string_value`,
...) in spans and log records alike, a structured value (an array or
kvlist) at every depth, and a bytes value decoded and scanned when it is
UTF-8 text.

The flow scan reads each step's content attribute (`gen_ai.input.messages`,
`gen_ai.output.messages`, `gen_ai.tool.call.arguments` and
`gen_ai.tool.call.result`) as a JSON string, or as the OpenTelemetry GenAI
semantic conventions record it, as a structured value, read as the JSON it
records, or bytes holding UTF-8 text. A message part that records only its
`type`, any other member null or unset (its content redacted or kept
elsewhere), counts as content not recorded (`missing_content`), and
content in a shape the scan cannot read counts as `unparseable_content`
(see [contract](contract.md)): either way the step is left out of
verdict-eligible coverage, never read as clean.

Each check is a rule, and a rule is a short JSON file naming a source, a
destination and a match mode ([bundled
rules](../packages/weir/src/weir/rules_commons/bundled)). Rewording prompts
or adding a step does not change the result. When the trace evidence is too
weak to prove a flow, the finding stays in the report, marked as not proven
and saying why, instead of quietly disappearing.

`weir scan` exits 0 when nothing fails, 1 on a finding, 2 on unusable input
and 3, incomplete, when there is no finding but the export holds data the
scan did not read (see [Limits](#limits)).

Install `weir-scan`; the import and the command are both `weir`.

## JSON escapes

JSON lets a writer escape any character as `\uXXXX`, so a key can sit in an
exported string with some of its letters escaped. Where a string the key
scan reads holds an escape and is JSON (an object, an array or a string),
or holds a JSON object or array inside other text, the scan also reads that
JSON with its escapes undone. This is the decoded view `weir canary judge`
reads, by the same rule ([the decoded view](canary.md#the-decoded-view)):
one unescaping gives each string leaf and key of the JSON decoded, and a
JSON document held as a string inside it is decoded by the next.

- A key found this way is reported at the same span or log record and
  location as the string it sits in, exactly as if it had been written
  plainly there. A key found both as written and decoded is one finding:
  where an escape lies inside or right next to a match, the decoded
  reading decides; a match that no escape touches is decided as written.
- Every JSON escape is undone, not only `\uXXXX`: `\n`, `\t`, `\"`, `\\`
  and `\/` too. So JSON text that holds any escape can gain findings,
  triage findings included, that the text as written does not give, and
  `weir gauge` then shows them instead of `no credential-shaped values`.
  For text with no JSON escape every result is the same as without the
  view.
- Text that holds no complete JSON object, array or string, such as a
  `key=s...` line or JSON cut short before it closes, is read as
  written only.
- Text that still holds an escape is unescaped again, up to **16** times.
  A string escaped deeper than that is counted as a value not scanned
  (`1 value not scanned`), never as clean.
- The view adds no count: `strings` counts the strings as written.

## Which frameworks?

Any that can export OpenTelemetry spans to a file.

## Why you can trust it

- **It reads real traces, not only ones we wrote.** The suite pins a frozen
  capture that no weir code ever touched
  ([provenance](../fixtures/foreign/PROVENANCE.md)). Malformed input is
  reported under one of a fixed list of named cases; it never guesses
  ([contract](contract.md)).
- **Attacker text cannot fake a flow.** The flow scan fails the build only
  on links between steps that the instrumentation itself records. A flow
  that rests on a link inferred from matching text is reported, but never
  fails the build. Getting past that is a security bug
  ([SECURITY.md](../SECURITY.md)).
- **Claims about other people's software are sourced and dated**
  ([REMEDIATION_SOURCES.md](../REMEDIATION_SOURCES.md)).
- **Nothing Weir prints is a credential.** No rendered weir output (text,
  gauge, HTML, ledger) contains a credential-shaped value; that is a test
  over every fixture in the corpus. A span name, span id or attribute key
  that holds a value the scan found, eligible or in the review queue, or
  any 6 characters in a row of one, is printed as `[withheld]`. The name is
  checked as written, without undoing JSON escapes. Counts and exit codes
  are those of the names as found.
- **Nothing phoning home.** The analysis path opens no sockets, and the
  whole test suite runs with socket creation blocked
  ([tests/_harness/g3.py](../tests/_harness/g3.py)).

## Limits

- The flow scan needs content capture switched on in your instrumentation;
  `weir gauge` tells you whether it is.
- The key scan reads spans and log records only. Metrics, or anything else
  in the export, are not scanned, and the output says so
  (`data in 1 batch not scanned`) instead of reporting them clean. So are
  input lines that are not valid JSON, lines or top-level array members
  that decode to something other than an object, span or log-record data
  in a shape the scan cannot read, such as a span that fails to decode,
  bytes that are not UTF-8, or a value nested more than 64 levels deep or
  past the first 100,000 values of one attribute value
  (`1 value not scanned`), and so is
  a field OTLP does not define that holds anything but `null` or an empty
  string, list or object, at any level from the `resourceSpans` or
  `resourceLogs` element down to an attribute value, and a string escaped
  deeper than the [decoded view](#json-escapes) reads. That field is
  counted, never read: its name and value are not printed. Such an export
  never passes clean:
  unless a finding makes it exit 1, `weir scan` exits 3, its last line is
  `incomplete: the export holds data the scan did not read (see above)`,
  and the HTML report shows an incomplete notice in place of the green
  page. `weir gauge` prints the same not-scanned lines and still exits 0.
  A resource that is not an object, or whose attributes are not a list,
  counts as one value not scanned; the spans and log records under it are
  still read, and `weir gauge` and the HTML report name the resource
  ([contract](contract.md)).
  An export that holds only metrics is read the same way: it is OTLP input,
  not unusable input, so `weir scan` exits 3 and `weir gauge` says no flow
  trace was built and prints the not-scanned line.
