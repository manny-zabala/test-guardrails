# test-guardrails

Shared Terraform guardrails that other teams add as one pipeline step. A trial for Love's, built by the PEA engineer. Read `README.md` for what it does, `GLOSSARY.md` for the words, `docs/adr/` for why, and `docs/findings.md` for the current state and open items. Start with `docs/findings.md`.

## Rules for working here

- **This repo is public for now** and may become private. Never put real account IDs, real bucket names, secrets or internal URLs in any file. Ticket IDs are fine.
- Use the glossary words. Say **Exception** (team's skip) and **Standing exception** (ours). Never "override".
- Rule names (`<group>_policies.<rule>`) never change once teams use them.
- Do not push, merge, or open a PR without being asked. Prefer few merges to `main`: batch work on a branch, merge once.
- Python-free is a goal. The action needs only bash (and curl if Conftest is missing).
- **The CI workflow in `test-resource` is the ultimate test.** A change is only OK when the workflow passes on a PR that changes real resources (a real `terraform plan` with fake keys) and the log shows the expected message. Local checks (grep, `bash -n`, `terraform validate`) never replace it. The workflow calls `guardrails-check@<branch>`, so it tests the branch you changed.
- **Proof or it did not happen.** A claim is proven (CI log line) or "not proven". Conftest is not installed locally, so proof runs in GitHub Actions. Follow `.claude/skills/guardrail-policy-proof/SKILL.md` for any rule change.
- Every finding or decision from a session goes in `docs/findings.md` (dated, append-only). A hard-to-reverse, surprising decision with real alternatives also gets an ADR in `docs/adr/`.

## Where things live

| What | Where |
|---|---|
| Checks and rules | `policy/*.rego` (one file per check) |
| Shared helpers (exceptions) | `policy/lib/exceptions.rego` |
| Check on the team's exceptions file | `policy/exceptions_file_check.rego` |
| The pipeline step | `guardrails-check/action.yml`, `build_record.sh` |
| Our own approved skips | `data/standing-exceptions.json` |
| Test pipeline and proof cases (private, fake AWS keys) | sibling repo `test-resource`, branches `test-proofs-*` |
| Manager/architect documents (`solution.html`, `pitch.html`) | PEA repo, `projects/terraform-guardrails/` |

## Branches (as of 2026-12-07)

`main` is the only branch and has everything (no Python, exceptions rename, docs). Work on a short-lived branch and merge once. See F-005 in `docs/findings.md`.
