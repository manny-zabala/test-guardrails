# Glossary

Words used in this repo, and the one meaning each has. Terms only: no how-to, no status (see `CLAUDE.md` and `docs/findings.md`).

## Language

**Guardrails**
This whole repo: shared checks that other teams add to their Terraform pipeline.

**Check**
One `.rego` file in `policy/`. Every check always runs and must pass. Teams do not choose which checks apply.
_Avoid_: "policy" for this (see Bucket policy).

**Rule**
One named finding inside a check, written `<group>_policies.<rule>`, for example `tag_policies.required_tags`. The name is printed at the end of every failure message as `(rule: ...)`. Rule names never change once teams use them, because exceptions point at them. The `_policies` in the group name is frozen for the same reason.

**Finding**
One thing a rule reports about one resource. A finding fails the check unless an Exception covers it.

**Exception**
A team's skip of ONE rule on ONE resource. Written by the team in `guardrails-exceptions.yaml`. Needs `rule`, `resource`, `reason`, `ticket` and `expires`. It stops applying after the expiry date. Always printed as `EXCEPTION USED`, so it is never silent.
_Avoid_: "override" (retired, see ADR 0001).

**Standing exception**
A skip that we approve ourselves, in `data/standing-exceptions.json`. It skips a resource in every check, with no expiry. Needs Security's approval in the pull request.
_Avoid_: calling it just "exception".

**Exceptions file**
`guardrails-exceptions.yaml` at the root of a team's own repo. `policy/exceptions_file_check.rego` checks that the file itself is complete and uses known rule names.

**Not checked**
A finding that passes with a recorded `NOT CHECKED` warning because the value is unknown until apply (for example a policy that uses the ARN of a bucket not created yet). The next plan checks the real value.

**Record**
`guardrails-record.json`, written on the runner at the end of every run: `pass`, `fail` or `error`, plus the full Conftest result. `error` means Conftest gave no result at all.

**Proof**
A CI run that shows a claim is true, with the log line as evidence. A claim without one is "not proven". A green job alone is not proof: the message must be the expected one.

**Plan file**
The Terraform plan the team's pipeline already made. The guardrails step reads it. It never runs `terraform plan` and needs no AWS access.

**Bucket policy**
The AWS S3 resource only. Never use it to mean a Rule or a Check.

## Relationships

- A **Check** has one or more **Rules**.
- A **Rule** produces **Findings** on resources in the **Plan file**.
- An **Exception** (team) or a **Standing exception** (ours) can stop one Finding from failing.
- Every run writes one **Record**.
