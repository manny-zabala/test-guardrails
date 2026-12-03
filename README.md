# test-guardrails

Shared checks that other repos call from their pipeline. This repo is a trial of the idea. Today it has one check: **S3 bucket policies**.

## How a repo uses it

```yaml
jobs:
  s3-policy-check:
    uses: manny-zabala/test-guardrails/.github/workflows/s3-policy-check.yml@main
    with:
      terraform-dir: terraform
```

The check runs `terraform plan` (nothing is deployed), then tests the plan against the rules. A broken rule fails the build and prints what to fix.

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

## Exceptions

Add the Terraform address to `data/exceptions.json`. Each entry needs Security's approval in the pull request.
