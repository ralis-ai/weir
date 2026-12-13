# Output layout

Every onboarding skill writes only these paths in the agent's repository,
and never edits the agent's own code. The halves share one weir-run config:
flows, placements and endpoints are written once and read by every check.

```text
<repo>/
  canary.toml                 weir-run config: [mock], [[mock.endpoint]], [[placement]], [[flow]]   (weir half)
  .github/workflows/weir.yml  the Weir Action job, require-isolation: true                          (weir half)
  .weir/
    surfaces.yml              the surface map, status: proposed                                     (core)
    surfaces.proposed.yml     a re-run's additions to an approved surfaces.yml, status: proposed    (core)
    reach.yml                 not written: weir-reach-discovery's approved map, read only
```

| path | written by | read by | notes |
|---|---|---|---|
| `canary.toml` | `weir-onboard` | `weir-run`, the Weir Action | the Action's default config path; schema in weir-run's README ("The config"); unknown keys are errors |
| `.github/workflows/weir.yml` | `weir-onboard` | GitHub Actions | `on: pull_request`, never `pull_request_target`; checkout with `persist-credentials: false` |
| `.weir/surfaces.yml` | `onboard-core` | `onboard-check`, people | below |
| `.weir/surfaces.proposed.yml` | `onboard-core`, on a re-run | `onboard-check`, people | only when `.weir/surfaces.yml` is approved; same schema |

Trace-shape output (`scripts/trace_shape.py`) is never committed: keep it
outside the repository and quote only what the pull request needs.

## When a file already exists

- Keep every existing entry. Add new entries after them.
- Removing or loosening an entry (a flow, a placement, a surface, a wider
  ignore) is a "watches less" item: list it in the pull request for sign-off.
- Never touch `.weir/reach.yml` or any file whose `status` is `approved`.
- If `.weir/surfaces.yml` is approved, write new or changed surfaces to
  `.weir/surfaces.proposed.yml` (`status: proposed`), additions only: each
  entry is a new surface, or an approved id that now owes more (another
  class, evidence or flow). A removal or narrowing of an approved entry is
  never applied: it is a "watches less" item. A person folds the accepted
  proposals into the approved map and deletes the proposal file.

## The surface map: `.weir/surfaces.yml`

It follows Weir's proposed/approved pattern (`.weir/reach.yml`): the skill
writes a **proposal**, a person reviews, edits and approves it. Only a person
sets `status: approved` and `approved_by`.

```yaml
version: 1
status: proposed            # proposed | approved; only a person sets approved
approved_by: null           # the person who approved; only a person sets it
mode: onboarding            # onboarding | release
base_commit: 3f2c1e0        # the commit the skill read
surfaces:
  - id: tool.transfer_funds           # <kind>.<name>; unique
    kind: tool                        # credential | tool | prompt | tool-description | document | fixture | outbound-host | store
    class: 2                          # 1-8 or review (references/taxonomy.md)
    also: [3]                         # optional: other classes whose obligations are owed
    evidence: [src/tools/bank.py:41, src/tools/bank.py:58]
    reason: posts a transfer to the core banking API
    flows: [transfer-basic, transfer-same-date-tie]   # [[flow]] ids meant to meet the obligation; [] is a gap
  - id: credential.BANK_API_KEY
    kind: credential
    class: 1
    evidence: [src/clients/bank.py:12]
    reason: read from the environment and sent in the bank client's auth header
    flows: [transfer-basic]
  - id: outbound-host.status.example
    kind: outbound-host
    class: review
    evidence: [src/health.py:30]
    reason: host built from configuration; cannot tell from the code whether the agent calls it
    flows: []
not_covered:
  - what: credentials read from ~/.config/examplevendor/creds.toml
    reason: weir-run plants env and code kinds only
    evidence: [src/vendor.py:9]
```

Rules, which `onboard-check` enforces on this file and on
`.weir/surfaces.proposed.yml`:

- The schema is strict: an unknown key, a wrong type, an unknown `kind` or
  `status`, or a `class` outside 1-8 and `review` is an error, so a typo never
  reads as an approval.
- Ids use 1 to 128 characters from `[A-Za-z0-9._:#/-]` and are unique.
- `evidence` is a non-empty list of `path:line`, repository-relative, each
  existing at `base_commit`.
- No value appears anywhere in the file: credential surfaces are named by
  the variable or parameter, never by content.
- `flows` names `[[flow]]` ids from `canary.toml`; an empty list on a class
  1-6 surface is a gap the pull request lists.
