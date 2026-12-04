# test-guardrails

Shared checks that other repos add to their pipeline. This repo is a trial of the idea. Today it has two checks:

1. **S3 bucket policies** (`policy/s3_bucket_policies.rego`, rules `s3_bucket_policies.*`)
2. **Tags** (`policy/tag_policies.rego`, rules `tag_policies.*`)

**Every check always runs, and every check must pass.** Teams do not choose which ones apply. To add a check, add a new `.rego` file to `policy/`. It runs for every team that uses this repo.

## Rule names

Every rule is named `<group>_policies.<rule>`, and the name is printed at the end of each failure message as `(rule: ...)`. Teams copy that name into an exception. Names never change once teams use them. A new rule also goes in `known_rules` in `policy/lib/overrides.rego`.

| Rule name | What it stops |
|---|---|
| `s3_bucket_policies.unreadable_policy` | Never fails. A policy that cannot be read at plan time passes with a recorded "NOT CHECKED" warning, and is checked on the next plan |
| `s3_bucket_policies.whole_bucket_access` | Access to the whole bucket instead of a folder |
| `s3_bucket_policies.bucket_list_without_folder` | Listing the bucket with no folder limit |
| `s3_bucket_policies.open_to_everyone` | A public policy |
| `s3_bucket_policies.unapproved_account` | An outside account not on the approved list |
| `s3_bucket_policies.policy_change_actions` | Actions that let the holder rewrite the policy |
| `s3_bucket_policies.not_forms` | `NotPrincipal`, `NotAction`, `NotResource` |
| `tag_policies.unreadable_tags` | Never fails. Same as above, for tags |
| `tag_policies.required_tags` | A missing or empty required tag |

## How a team uses it

The team keeps its own pipeline. It adds **one step** after `terraform plan` and before `terraform apply`:

```yaml
- name: Check guardrails
  uses: manny-zabala/test-guardrails/s3-policy-check@main
  with:
    plan-file: tfplan
```

- The step reads the plan file the pipeline already made. It does not run `terraform plan`, needs no AWS access, and uploads nothing.
- If any rule breaks, the step fails, apply does not run, and the message says what to fix.
- It needs `terraform` on the runner (the pipeline already has it) to turn the plan into text. If the plan is already a `.json` file, it is used as is.
- Put the step wherever the plan file exists: right after plan, or just before apply if apply is a separate job.
- The step downloads the Conftest checker on every run. If the runner cannot do that, put Conftest in the CI image instead.

The action folder is still called `s3-policy-check` from when it had one check. Rename it before real use.

## Check 1: S3 bucket policies (no bucket names anywhere)

| # | Rule | Why |
|---|---|---|
| 1 | The policy must be readable at plan time | A policy built from values that exist only after deploy cannot be checked |
| 2 | Access must name a folder, never the whole bucket | A vendor must not reach other folders. Listing a bucket needs an `s3:prefix` limit |
| 3 | Nothing open to everyone | Unless limited by `aws:PrincipalOrgID` or `aws:SourceAccount` |
| 4 | Outside accounts must be on `data/approved_accounts.json` | Security approves each one |
| 5 | Nobody gets `s3:*`, `s3:Put*`, `PutBucketPolicy`, `DeleteBucketPolicy` or `PutBucketAcl` | They could rewrite the policy |
| 6 | No `NotPrincipal`, `NotAction`, `NotResource` | Too easy to get wrong |

One normal case is allowed on the whole bucket: CloudFront reading through Origin Access Control, tied to one distribution by `aws:SourceArn`.

## Check 2: Required tags

Every taggable AWS resource in the plan must have all six tags, each with a value. This includes resources that are not changing, so old resources are held to the rule too (a decision: strict now, and teams can set the tags once with a variable). Resources being deleted are skipped:

`Loves:Application`, `Loves:Department`, `Loves:CostCenter`, `Loves:Environment`, `Loves:FinancialOwner`, `Loves:TechnicalOwner`

- The list is the same one the Tag Enforcer uses.
- Tags added by the provider's `default_tags` count.
- The tags must be readable at plan time. If they are not, the check fails and says so.
- It checks that each tag is present and not empty. It does not check the values. This is a decision, not a gap: the Tag Enforcer does not check values either.

Example message: `aws_s3_bucket.this is missing required tags: Loves:Department (rule: tag_policies.required_tags)`

## Overrides (a team skips one rule on one resource, with a reason)

A team adds `guardrails-overrides.yaml` at the root of its own repo:

```yaml
overrides:
  - rule: tag_policies.required_tags  # the full rule name, from the end of the failure message
    resource: aws_s3_bucket.legacy    # the exact Terraform address
    reason: Old bucket, owner is leaving, deleting in January
    ticket: LSM-12345
    expires: 2027-03-01               # YYYY-MM-DD, the last day it applies
```

- The check skips that rule on that resource only. Everything else is still checked.
- Every entry needs `rule`, `resource`, `reason`, `ticket` and `expires`. A missing field or a bad date fails the check.
- `rule` must be the exact full name. No wildcards. An unknown name (a typo or an old name) fails the check.
- After the expiry date the entry stops applying and the rule blocks again. A warning says the override expired.
- The pipeline always prints `OVERRIDE USED: ...` with the reason, so an override is never silent.
- Only the `overrides` list is read from the file. It cannot change approved accounts or the exceptions list.

## The record of each run

Every run writes `guardrails-record.json` on the runner (repo, run, commit, who ran it, pass or fail, every override used with its reason). It is printed in the job log under "Guardrails record" and added to the job summary. Uploading it to a central bucket is not built yet.

## Exceptions we approve ourselves

Add the Terraform address to `data/exceptions.json`. It skips that resource in every check. Each entry needs Security's approval in the pull request.

## What the trial showed

Tested in the private repo `test-resource`, with fake AWS keys. Nothing was created in AWS.

- A good, tagged bucket with a good policy passes. The placeholder apply runs.
- Removing the `SourceArn` condition from the CloudFront statement fails the pull request.
- Removing one required tag fails the pull request with the message above.

## Known limits

- A policy or tags that depend on something not created yet are unreadable at plan time (even `aws_s3_bucket.x.arn` on a new bucket). They pass with a "NOT CHECKED" warning, which is printed and recorded, and the next plan checks the live values. A bad policy is live until then. Proven in CI: an unchanged bad policy is failed by the next plan (hand-written plan; the real AWS provider was not run).
- Bucket policies are read from the separate `aws_s3_bucket_policy` resource and from the inline `policy` on `aws_s3_bucket`. `for_each` items and modules work. Public ACLs and the public access block are not checked, on purpose (not part of this guardrail).
- A policy that is both inline and separate is reported once, under the separate resource. Built for how the AWS provider copies a live policy into the bucket. Only hand-written plans tested it; the real provider is not proven.
- An exception on a `for_each` item needs the quotes in the name, for example `resource: 'aws_s3_bucket_policy.each["one"]'`.
- A team could remove the step from its own pipeline. Requiring it across the GitHub organization closes this, and depends on Love's GitHub plan.
- Conftest was never run on a laptop. All testing was in GitHub Actions.

## How rules are released

There are no version numbers. Teams point at `@main`, and a rule change is released by merging it to `main`. Every team gets it the next time its pipeline runs, so teams have nothing to keep up with and we have no versions to track.

Because a change reaches everyone at once, a new rule is tested first in the trial repos. A new rule can make a pipeline fail that passed yesterday. The message says what to fix, and a team that needs more time can write an exception with a reason.
