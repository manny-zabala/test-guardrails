# Findings log

Append-only. One entry per finding, newest at the bottom. Each says what was found, how we know, and its status: **open**, **done (proven)** or **done (not proven)**. Never write "proven" without a CI log behind it.

This repo is public for the trial. No real account IDs, bucket names or secrets here. It may become private if approved.

---

## F-001: Rename "override" to "exception" (2026-12-07)

**Status: done (proven in CI, 2026-12-07; see F-004).** Committed and pushed on branch `no-python`. Not yet merged to `main`.

What changed (see ADR 0001):
- `guardrails-overrides.yaml` -> `guardrails-exceptions.yaml`; top key `overrides:` -> `exceptions:`
- `policy/lib/overrides.rego` -> `policy/lib/exceptions.rego` (package `lib.exceptions`)
- `data/exceptions.json` -> `data/standing-exceptions.json` (key `standing_exceptions`)
- action input `overrides-file` -> `exceptions-file`
- messages `OVERRIDE USED/EXPIRED` -> `EXCEPTION USED/EXPIRED`
- README, skill and comments reworded to match
- In `test-resource` (branch `test-proofs-no-python`): 11 proof files renamed, workflows updated, and `p4/sneak-skip-list` now tries `standing_exceptions:` instead of `exceptions:`

Checked so far:
- No `override` is left in test-guardrails (`git grep -i overrid` is empty). Same in test-resource.
- `build_record.sh` passes `bash -n`.
- The rules were not run locally (no Conftest, Docker not running). The proof is the CI runs in F-004.

To prove it: push both repos, run `proofs-no-python.yml`, and read the logs for `EXCEPTION USED`, `EXCEPTION EXPIRED`, `is incomplete`, `unknown rule`, and that `p4/sneak-skip-list` still fails with "gives access to the whole bucket".

## F-002: `main` is behind `no-python`, and test-resource points at `main` (2026-12-07)

**Status: open.**

- `no-python` has 4 commits that `main` does not (no Python, `team:` wrapper, action folder renamed to `guardrails-check`, `exceptions_file_check.rego`). `main` still has `s3-policy-check/` with `build_record.py` and `extract_overrides.py`.
- Every workflow in `test-resource` uses `manny-zabala/test-guardrails/guardrails-check@main`, a folder that exists only on `no-python`. Until `no-python` reaches `main` those workflows cannot find the action.
- Branch `overrides` is already merged into `main`. Branch `no-python` is not.

Plan agreed with the engineer: finish and clean up on `no-python`, then merge once to `main`, so there are as few merges to `main` as possible. The rename (F-001) rides in the same merge. No push or merge has been done.

## F-003: Naming debts and decisions recorded in the glossary (2026-12-07)

**Status: done.** `GLOSSARY.md` created. Decisions: Check = one `.rego` file; Rule = `<group>_policies.<rule>`; "policy" alone is avoided, and "Bucket policy" means the AWS resource only. The `_policies` in group names stays because teams' exceptions point at rule names.

## R-001: The CI workflow is the ultimate test (2026-12-07, standing rule)

A change is OK only when the `test-resource` CI workflow passes on a PR that changes real resources and the log shows the expected message. The workflow is what runs the rules. Added to `CLAUDE.md` and the guardrail-policy-proof skill.

## F-004: Real-plan proof of the exception rename (2026-12-07)

**Status: done (proven in CI).** Real `terraform plan` (fake keys) in `test-resource`, workflow `CI`, calling `guardrails-check@no-python`. Each PR removes the `Loves:Department` tag from `aws_s3_bucket.a` only (the tag moved from `default_tags` to explicit tags on every other taggable resource). PRs #13-#18 have base `test-proofs-exceptions-rename`. Each result below was read from the job log, not from the check colour.

| PR | Case | Result | Log line that proves it |
|---|---|---|---|
| #13 | no exceptions file | fail (expected) | `No exceptions file ... Nothing is skipped.` then `aws_s3_bucket.a is missing required tags: Loves:Department (rule: tag_policies.required_tags)` |
| #14 | valid exception | pass (expected) | `Using exceptions from guardrails-exceptions.yaml`, `EXCEPTION USED: tag_policies.required_tags on aws_s3_bucket.a. Reason: ... Ticket: LSM-73843. Expires: 2027-03-01`, 0 failures |
| #15 | expired (2020-01-01) | fail (expected) | `EXCEPTION EXPIRED: ... ended on 2020-01-01 and no longer applies.` plus the missing-tag failure |
| #16 | no reason | fail (expected) | `guardrails-exceptions.yaml, entry 1 is incomplete. Every entry needs rule, resource, reason, ticket and expires` plus the missing-tag failure |
| #17 | wrong resource (`aws_s3_bucket.b`) | fail (expected) | missing-tag failure on `aws_s3_bucket.a`, no `EXCEPTION USED` |
| #18 | old file name `guardrails-overrides.yaml` | fail (expected) | `No exceptions file ... Nothing is skipped.` plus the missing-tag failure: the retired name is ignored |

Also proven: PR #12 ran the 37 hand-written proof cases (`proofs-no-python.yml`, incl. `p4/sneak-skip-list` with `standing_exceptions:`) against `@no-python`, all green.

Side notes:
- All 10 runs show 3 `NOT CHECKED` warnings for the bucket policies, as expected (they use the CloudFront ARN, unknown until deploy).
- A GitHub Actions incident (started 19:29 UTC) left runs stuck and caused `startup_failure` for about an hour. It was not caused by the PRs. Runs worked again once it was mitigated.
- The two older proof workflows (`proofs.yml`, `proofs-s3-bucket-policies.yml`) were deleted from the rename branch. `proofs-no-python.yml` covers their cases and now runs only on PRs into `main`.

## F-005: Merge to `main` and cleanup (2026-12-07)

**Status: done, except item 5.**
1. Done: `no-python` merged into `main` in test-guardrails (PR #3, `9d1ae18`). `main` has no Python files.
2. Done: test-resource PR #12 merged (`e468285`) after its workflows were pointed back at `guardrails-check@main`. Its CI ran green against `main` (20 pass, 1 skipped placeholder apply), and `CI` on `main` passed after the merge.
3. Done: PRs #13-#18 closed without merging.
4. Done: deleted branches `overrides` and `no-python` (test-guardrails), and `test-proofs-exceptions-rename` plus the six `test-real-*` branches (test-resource). Older test branches in test-resource were left alone.
5. Open: the folder names `p3/`, `p4/`, `proofs/` in test-resource are phase numbers, not meaningful names. Candidate rename, not decided.

Open follow-up for the next session: the workflows in test-resource now run only `ci.yml` (every PR) and `proofs-no-python.yml` (PRs into `main`). To test a rule change, branch from `main` in both repos, point the workflows at the test-guardrails branch (`@<branch>`), open a PR, and read the log.
