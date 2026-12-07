# 0001: A team's skip is an "Exception", ours is a "Standing exception". "Override" is retired.

Date: 2026-12-07. Status: accepted. Rename done in the working tree on branch `no-python`; not yet proven in CI (see `docs/findings.md`, F-001).

## Context

Two different things were both called "exception", and the team's one was also called "override":

- a team's skip of one rule on one resource (`guardrails-overrides.yaml`, with reason, ticket and expiry), and
- our own skip of a resource in every check (`data/exceptions.json`).

The code said "override", the comments and README said "exception", and a rule file named `exceptions_file_check.rego` checked the overrides file.

## Decision

- **Exception** = the team's skip of one rule on one resource. File: `guardrails-exceptions.yaml`, top key `exceptions:`. Messages: `EXCEPTION USED`, `EXCEPTION EXPIRED`. Action input: `exceptions-file`. Library: `policy/lib/exceptions.rego` (`data.lib.exceptions`).
- **Standing exception** = our own skip. File: `data/standing-exceptions.json`, key `standing_exceptions.skip_addresses`.
- "Override" is not used anywhere.
- `exceptions_file_check.rego` keeps its name: it now correctly describes what it checks.

## Why this is an ADR

- Hard to reverse: the file name, the key, the action input and the message text are what teams write and what other tooling reads (the record, proof tests). Changing them after teams adopt them breaks every team's pipeline.
- Surprising: "exception" and "standing exception" look alike but differ in who writes them, scope and expiry.
- Real alternative: keep "override" for the team's file and "exception" for ours. Rejected: the engineer's own reading of "exception" is the team's skip of a rule (for example a resource that has to skip a tag), and the README already described it that way to teams.

## Consequences

- Breaking change for anyone already using `guardrails-overrides.yaml` or `overrides-file`. Today only the trial repo `test-resource` does, and its proofs were updated in the same change. Do this before any real team adopts the step.
- A rename must reach `main` of both repos at once, or `test-resource` breaks (see F-002).
- The "team cannot reach our data" protection still holds: the team's file is wrapped under `team:`, so `standing_exceptions:` written in it lands under `data.team.standing_exceptions`, which no rule reads. The proof case `p4/sneak-skip-list` was changed to try exactly that.
