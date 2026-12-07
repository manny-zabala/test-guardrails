# Findings log

Append-only. One entry per finding, newest at the bottom. Each says what was found, how we know, and its status: **open**, **done (proven)** or **done (not proven)**. Never write "proven" without a CI log behind it.

This repo is public for the trial. No real account IDs, bucket names or secrets here. It may become private if approved.

---

## F-001: Rename "override" to "exception" (2026-12-07)

**Status: done (not proven).** Edited on branch `no-python`, not committed, not pushed.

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
- NOT checked: the rules themselves. Conftest is not installed on the laptop and Docker was not running, so nothing was compiled or run. The first CI run is the proof.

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

## F-004: Real-plan proof PRs for the exception rename (2026-12-07)

**Status: open (running).** F-001 is not proven until these are read.
PR #12 (fixture proofs, base `main`) and PRs #13-#18 (real plans, base `test-proofs-exceptions-rename`) in `test-resource`: missing tag (fail), valid exception (pass, `EXCEPTION USED`), expired (fail, `EXCEPTION EXPIRED`), no reason (fail, `is incomplete`), wrong resource (fail), old `guardrails-overrides.yaml` name (fail, ignored). Results: TODO.
