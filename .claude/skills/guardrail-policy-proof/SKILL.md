---
name: guardrail-policy-proof
description: Add or change a Terraform guardrail rule (in the test-guardrails repo) the proven way. Find the gaps in the rule, close each gap one at a time, prove each with a CI run, and write down what to expect. Use every time we add, rename, or change a policy or rule in the guardrails, or when the engineer says "new policy", "new rule", "find the gaps", or "prove it".
---

Every guardrail rule goes through this loop before it counts as done. The goal: nothing is "believed to work". Each claim is either **proven** (a CI run or a local run that shows it) or written down as **not proven**, with what to expect.

Where things are:
- **This repo (test-guardrails):** the rules (`policy/`), the shared step (`guardrails-check/`), approved data (`data/`), and this skill. Rule changes are released by merging to `main`.
- **The test pipeline repo (test-resource, a sibling folder, private):** fake AWS keys, nothing is created in AWS. The proof workflows and fixtures live here, on branches named `test-proofs-<rule>`.
- **The engineer's PEA repo (a sibling folder):** the documents for managers and architects, in `projects/terraform-guardrails/` (`solution.html`, `pitch.html`, `README.md`). The documents in step 5 are there, not here.

This repo is public. Never put real account IDs, real bucket names, or secrets in a rule, a fixture, or a note.

## Ground rules

- **The CI workflow in `test-resource` is the ultimate test.** It runs the rules on a real plan (changed resources, fake keys) in a PR. A rule change is not done until that workflow passes with the expected message. Local runs and hand-written fixtures support it but do not replace it.
- **Proof or it did not happen.** Never say "should work". Say proven (with the run link or the log line) or not proven (and why).
- **Check the reason, not just the color.** A red or green CI job is not proof. Read the log and confirm the message is the one you expected. A job can fail for the wrong reason (a missing input file, an ignored file, a typo) and still match "expected: failure". Past example: plan files were in `.gitignore`, so every case failed for the wrong reason, and three "passes" were false. Always check `git ls-files` for the fixtures you meant to commit.
- **No Conftest on the laptop.** The download is blocked. Proof runs in GitHub Actions. Terraform is available locally, so Terraform's own behavior (what a plan shows) can be proven locally with fake keys or with `terraform_data`.
- **Ask before pushing, opening a PR, or touching GitHub.** Commit locally after each gap. Push only when the engineer says so. Never touch `main` of either repo.
- **Scope: close gaps in the rules we already have. Do not invent new rules.** If a gap would need a brand new rule (for example a new kind of setting nobody asked for), write it down as "out of scope, needs its own decision" in that rule's `does_not_cover` and move on. A new rule only comes from the engineer saying so. Scope is the same whether the skill runs on an old rule or on a rule that was just added.
- **Plain words, no jargon**, in anything a manager or architect will read.
- **Names never change** once teams use them. See "Naming" below.

## Naming

Rule name = `<group>_policies.<rule>`, for example `tag_policies.required_tags`, `s3_bucket_policies.whole_bucket_access`.

- The name is printed at the end of every failure message as `(rule: <name>)`.
- A team writes the exact full name in `guardrails-exceptions.yaml`. No wildcards. An unknown name fails the check.
- Add each rule name that can fail to `known_rules` in `policy/lib/exceptions.rego`. A rule that never fails (it only warns) is not an exception name.
- A rule never mentions a bucket name or a resource name. It looks at the shape.

## The loop

### 1. State the rule
One or two sentences: what bad thing does it stop, and what normal thing must it still allow? Write the rule as `<group>_policies.<rule>` in the right `policy/<group>_policies.rego` file. Fail through `violations` (so exceptions work) and `deny`. Use `finding(rule, resource, text)` so the message ends with `(rule: ...)`.

### 1b. Describe the rule in the rule file
Above every `violations`/`not_checked` rule in the `.rego` file, keep a `# METADATA` block (OPA's own format, so it compiles with the rule). It holds: `title`, `description`, and under `custom:` the fields `rule` (the full name), `stops`, `allows` (the normal case it must pass), `covers` (list) and `does_not_cover` (list). Rules for the reader:
- Write only what is true. A line under `covers` that ends in "(proven in CI)" must have a CI log behind it. A claim that is not yet proven says "NOT YET PROVEN". Never write "proven" ahead of the run.
- `does_not_cover` is the honest list of known holes. It is the source of the gap list in step 2. Closing a gap moves its line to `covers` with the proof.
- Quote every string value (a colon inside an unquoted value breaks the block and the rule will not compile).
- No real account IDs, real bucket names, or secrets. Teams' pipelines check out this repo, so anyone with read access sees these files.

### 2. List the gaps (before building more)
Start from the rule's `does_not_cover` list, then go through this checklist. Write each gap as a numbered line with a one-line question. Ask the engineer to confirm the order.

1. **Unknown at plan time.** What if the value the rule reads is "known after apply"? (Proven behavior: one unknown value hides the whole policy string. The agreed answer: pass with a recorded `NOT CHECKED` warning, and the next plan checks the real value.) Does the new rule read anything that can be unknown? Add a `not_checked` finding for it.
2. **Unchanged resources.** Does the rule also check resources that are not changing (`no-op`)? Old resources must be held to the rule. Deleted resources must be skipped.
3. **Other ways to write the same thing.** Other resource types, inline versus separate resources, `jsonencode` versus `aws_iam_policy_document` versus heredoc, modules, `count` and `for_each` (addresses like `aws_x.y["a"]`).
4. **The normal case that must still pass.** For example CloudFront reading a bucket. Is there a false-positive that will annoy teams?
5. **Exceptions.** Can a team add an exception for each failure with reason, ticket and expiry? Is the rule name in `known_rules`? Does an expired, incomplete, wrong-rule, or wrong-resource exception still fail?
6. **Message.** Does it name the resource, say what to fix, and end with `(rule: ...)`? Would a new team member understand it?
7. **Values.** Does it check that something is present, or that the value is valid? Say which, in the docs.
8. **Where it runs.** Does it work on the Data Engineering pipeline (many stacks, atmos, `.ci-planfiles`)? Mark as not proven unless tested.
9. **Records.** Does a use of the rule show up in the run record (`guardrails-record.json`)?

Drop items that do not apply, and say why in one line. Add gaps the checklist missed.

### 3. Close each gap, one at a time
For each gap, in order:

1. **Explain it in plain words** with a small example. If the answer depends on what Terraform does, **prove Terraform's behavior first** with a local plan (fake keys, or `terraform_data`), and show the plan output.
2. **Decide with the engineer.** Give a recommendation and the cost. Do not re-litigate settled decisions.
3. **Build it.** Edit the rule, `known_rules`, `build_record.sh` if the record changes. Do not add a new rule name unless the engineer asked for one (see Scope).
4. **Write the proof** (see "How to prove" below).
5. **Commit locally** in `test-guardrails` (and `test-resource` for fixtures), one commit per gap, message starts with "Gap N:".
6. Move to the next gap. Do not push yet unless asked.

### 4. How to prove
Use a **proof workflow** in `test-resource`, branch `test-proofs-<rule>`, with one folder per case: `proofs/<case>/plan-fixture.json` (hand-written plan, use the real plan JSON shape: `resource_changes[].change.actions/before/after/after_unknown`), and `proofs/<case>/guardrails-exceptions.yaml` if the case needs exceptions. Name the plan file `plan-fixture.json`, **not** `plan.json` (it is in `.gitignore`).

Each case has an `expect` of `success` or `failure`, plus `expect_text` (text that must appear in the run record) and, where it matters, `forbid_text` (text that must NOT appear). The workflow runs `manny-zabala/test-guardrails/guardrails-check@<branch>` with `continue-on-error: true` on the step, then asserts all three: the step outcome, that `expect_text` is in `$RUNNER_TEMP/guardrails-record.json`, and that the record's `outcome` is `pass` or `fail` and never `error`. This makes a job that fails for the wrong reason (a missing file) fail the proof. Copy the proof workflow from the `test-proofs-s3-bucket-policies` branch of test-resource as the template.

Every rule needs at least these cases:
- **bad** (must fail, message names the rule)
- **good** (must pass)
- **the normal exception case that must still pass**
- **unchanged (`no-op`) bad resource** (must fail)
- **deleted bad resource** (must pass)
- **unknown at plan time** (must pass with `NOT CHECKED`, if the rule reads anything that can be unknown)
- **exception valid / expired / incomplete / wrong resource / wrong rule name**

Then **read the logs**, not the colors:
```
gh run view <run-id> --log | grep -E 'FAIL|WARN|tests, |expected=|"outcome"'
```
Confirm for each case: the message text, the `(rule: ...)` ending, and `"outcome": "fail"` or `"pass"` (not `"error"`, which means Conftest never produced a result). Paste the key lines into the notes.

To get CI to run, the engineer must approve a push and a pull request. Ask once for the whole set. Use `gh pr checks <n>` (one PR at a time; it exits 8 while checks are pending). When waiting, use the Monitor tool with an until-loop that also waits for the checks to register, and never `sleep` in a chain.

### 5. Document what to expect
Update, in the same pass:

- The rule's `# METADATA` block: move each closed gap from `does_not_cover` to `covers`, with the proof.
- `test-guardrails/README.md`: the rule table (name, what it stops), known limits.
- `projects/terraform-guardrails/solution.html`, Process tab:
  - "What you should see": a row with the real message, copied from the proof log.
  - **Gotchas** box (the orange box at the top of the Process tab): add anything that will surprise a team. Be blunt, plain words.
- `projects/terraform-guardrails/README.md`: status, what is proven, what is not.

Do not write a message in the docs that you have not seen in a log. If you wrote it by hand to match the Rego, label it "not yet seen in CI" until a run shows it.

### 6. Close out
End with a table: gap, decision, proof (run link or log line), status (proven / not proven). Anything not proven goes in the README under "Not proven yet", with what to expect and how to prove it later. Offer to push and open the proof PR if that has not happened.

## What "proven" means here

| Claim | Proven by |
|---|---|
| What Terraform shows in a plan | A local `terraform plan` / `terraform show -json` output |
| The rule fails the bad case with the right message | CI log line with the message and `"outcome": "fail"` |
| The good case passes | CI log `0 failures` and `"outcome": "pass"` |
| An exception works or does not | CI log with `EXCEPTION USED` / `EXCEPTION EXPIRED` / `unknown rule` |
| It works on a real team pipeline | Only a run on that pipeline. Until then: not proven |

## Past results to reuse (do not re-derive)

- One unknown value inside a bucket policy makes the whole `policy` "known after apply", for `jsonencode` and `aws_iam_policy_document` alike. Even `aws_s3_bucket.x.arn` on a new bucket is unknown. (Proven locally.)
- Unchanged resources appear in the next plan as `no-op` with real values. (Proven locally with `terraform_data`, and in CI with a hand-written fixture.)
- A policy that cannot be read passes with `NOT CHECKED`, and a later plan that can read it fails it if it is bad. (Proven in CI, PR 7 and the proofs PR.)
- Plan-time checkers in general cannot see unknown values (Sentinel, OPA, Conftest). Post-apply checks are the other answer. A daily job over the run records is planned, not built.
