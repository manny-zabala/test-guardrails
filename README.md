# test-guardrails

Shared checks that other repos add to their pipeline. This repo is a trial of the idea. Today it has one check: **S3 bucket policies**.

## How a team uses it

The team keeps its own pipeline. It adds **one step** after `terraform plan` and before `terraform apply`:

```yaml
- name: Check bucket policies
  uses: manny-zabala/test-guardrails/s3-policy-check@main
  with:
    plan-file: tfplan
```

- The step reads the plan file the pipeline already made. It does not run `terraform plan`, needs no AWS access, and uploads nothing.
- If a rule breaks, the step fails, apply does not run, and the message says what to fix.
- It needs `terraform` on the runner (the pipeline already has it) to turn the plan into text. If the plan is already a `.json` file, it is used as is.
- Put the step wherever the plan file exists: right after plan, or just before apply if apply is a separate job.

## The rules (no bucket names anywhere)

| # | Rule | Why |
|---|---|---|
| 1 | The policy must be readable at plan time | A policy built from values that exist only after deploy cannot be checked |
| 2 | Access must name a folder, never the whole bucket | A vendor must not reach other folders. Listing a bucket needs an `s3:prefix` limit |
| 3 | Nothing open to everyone | Unless limited by `aws:PrincipalOrgID` or `aws:SourceAccount` |
| 4 | Outside accounts must be on `data/approved_accounts.json` | Security approves each one |
| 5 | Nobody gets `s3:*`, `s3:Put*`, `PutBucketPolicy`, `DeleteBucketPolicy` or `PutBucketAcl` | They could rewrite the policy |
| 6 | No `NotPrincipal`, `NotAction`, `NotResource` | Too easy to get wrong |

One normal case is allowed on the whole bucket: CloudFront reading through Origin Access Control, tied to one distribution by `aws:SourceArn`.

## Required tags

Every taggable AWS resource that is created or updated must have all six tags, each with a value: `Loves:Application`, `Loves:Department`, `Loves:CostCenter`, `Loves:Environment`, `Loves:FinancialOwner`, `Loves:TechnicalOwner`. This is the same list the Tag Enforcer uses. Tags added by the provider's `default_tags` count. The check does not look at the values yet, only that each is present and not empty.

## Exceptions

Add the Terraform address to `data/exceptions.json`. Each entry needs Security's approval in the pull request.

## Versions

Teams point at `@main` in this trial. For real use, tag releases (`@v1`) so a rule change reaches teams only when they move to the new version.
