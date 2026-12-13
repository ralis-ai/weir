# Pull-request procedure

The pull request is the only way the skill's drafts reach the repository.
People review it, the fixed check admits or refuses each draft, and a named
person merges. The skill never merges, approves or enables auto-merge.

## Steps

1. Branch from the base commit you read: `onboard/<mode>-<short sha>`, for
   example `onboard/onboarding-3f2c1e0`. Never commit to the default branch.
2. Commit in this order, one commit each, so reviewers can read them apart:
   1. `onboard: surface map` (`.weir/surfaces.yml`, or
      `.weir/surfaces.proposed.yml` when the map is already approved);
   2. each half's drafts, if it ran, one commit per half (the Weir half's
      is `onboard: weir drafts`).
3. Push the branch and open one pull request against the default branch,
   with the title `onboard: draft release-check inputs (<mode>)` and the body
   below. Open it ready for review, not as a draft.
4. Stop. Report the pull request URL to the person who asked, and repeat
   in your terminal summary each fit item that did not fully pass, as
   onboard-core's "The refusal" gives it. Do not wait for
   checks, answer review comments unasked, or push fixes unless asked.

The fixed check's exit codes and the report a pull request can quote are
in `onboard-check`'s README
([`../../onboard-check/README.md`](../../onboard-check/README.md) when the
packages sit side by side).

## Body template

Fill every section. Write "none" for an empty one; never drop a section.

```markdown
Drafted by the onboarding skill at <base sha>, mode <onboarding|release>.
It only drafts. A fixed check with no model admits or refuses each draft;
a named person on your team merges. Merging accepts these files, not a
baseline: the baseline is accepted separately, after calibration.

## Fit test
| # | criterion | result | evidence | smallest change to fit |
(one row per criterion, 1-5, each with its path:line evidence; the
smallest change to fit as onboard-core's "The refusal" gives it for a
criterion that did not fully pass, and "none" in that column only for one
that passed)

## Drafts
| file | what it drafts | evidence |
(one row per draft: each surface, placement, endpoint, flow and CI step,
with its path:line evidence)

## Surfaces by class
| class | surfaces | obligation | flows meant to meet it | gaps |
(one row per class 1-8, and one for review)

## Needs a person
- every `class: review` surface, with its evidence and why it is unclear

## Watches less (needs explicit sign-off)
- every removed or loosened flow, placement, surface or ignore, and why;
  for an approved surface, the change a person would make (the skill never
  applies it)

## Not covered
- what this pull request does not cover (list below)

## Next
1. The fixed check (`onboard-check`) admits or refuses each draft.
2. Reviewers correct any wrong class and sign off every "watches less" item.
3. A named person sets `status: approved` and `approved_by` in
   `.weir/surfaces.yml`, then merges. On a re-run against an approved map,
   the person instead folds the accepted entries of
   `.weir/surfaces.proposed.yml` into `.weir/surfaces.yml`, applies any
   signed-off "watches less" item, deletes the proposal file, then merges.
4. Calibration runs; a named person accepts the baseline.
```

## "Not covered": always list

- Values: the skill read names only, so a credential whose name is not in
  the code or a template is not here.
- What the flows do not run: a clean result speaks only for the flows that
  ran and the placements planted.
- The live model's own choices: the release check runs against a mock model.
- Code outside the repository: external services, plugins loaded at run
  time, code generated at build time.
- Files or languages the skill could not read, by path.
- Trace shapes, if none were supplied.
- In onboarding mode, any later change: re-run the skill, or its release
  mode, when the agent gains tools, documents or fixtures.
- Each "Mockable APIs" and "Credential kinds" item the fit test listed,
  with its `path:line` and the smallest change that would cover it.
- Out of scope: each model provider the agent ships that the configured
  run does not use (as fit test criterion 2 defines that run: the named or
  primary entry point, with the stated or repository-selected provider),
  with the `path:line` that defines it and any credential only it reads.
  The check does not run it.

## Wording

Say: it drafts; you review and merge; the verdict is a fixed rule with no
model in it. Do not say the skill finds every risk, makes the agent safe, or
works on its own; do not call the verdict model-verified.
