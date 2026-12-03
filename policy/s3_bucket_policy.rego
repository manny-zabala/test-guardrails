# S3 bucket policy guardrails.
#
# Checks every aws_s3_bucket_policy in a Terraform plan. The rules look at the SHAPE of the
# policy, never at a bucket name, so they work for any bucket.
#
# Run:  conftest test plan.json --policy policy --data data --namespace s3_bucket_policy
package s3_bucket_policy

import rego.v1

# ---------------------------------------------------------------- helpers

as_array(x) := x if is_array(x)

as_array(x) := [x] if not is_array(x)

# Every bucket policy in the plan, except buckets listed in data/exceptions.json.
bucket_policies contains p if {
	some rc in input.resource_changes
	rc.type == "aws_s3_bucket_policy"
	not skipped(rc.address)
	is_string(rc.change.after.policy)
	p := {"address": rc.address, "doc": json.unmarshal(rc.change.after.policy)}
}

skipped(address) if address in data.exceptions.skip_addresses

allow_statements(p) := [s |
	some s in as_array(p.doc.Statement)
	s.Effect == "Allow"
]

label(p, s) := sprintf("%s, statement %q", [p.address, object.get(s, "Sid", "(no Sid)")])

condition_keys(s) := {lower(k) |
	some _, kv in object.get(s, "Condition", {})
	some k, _ in kv
}

# CloudFront reading a bucket through Origin Access Control. This is the one normal case that
# needs the whole bucket, and it is tied to one distribution by aws:SourceArn.
cloudfront_read(s) if {
	as_array(s.Principal.Service) == ["cloudfront.amazonaws.com"]
	"aws:sourcearn" in condition_keys(s)
}

whole_bucket_objects(r) if r == "*"

whole_bucket_objects(r) if regex.match(`^arn:aws[a-z-]*:s3:::[^/]+/\*$`, r)

bucket_level(r) if regex.match(`^arn:aws[a-z-]*:s3:::[^/]+$`, r)

# ---------------------------------------------------------------- rules

# 1. The policy must be readable at plan time.
deny contains msg if {
	some rc in input.resource_changes
	rc.type == "aws_s3_bucket_policy"
	not skipped(rc.address)
	rc.change.after_unknown.policy == true
	msg := sprintf("%s: the policy is not known until after deploy, so it cannot be checked. Write the bucket name and folder paths as plain values.", [rc.address])
}

# 2. Access must name a folder, not the whole bucket.
deny contains msg if {
	some p in bucket_policies
	some s in allow_statements(p)
	not cloudfront_read(s)
	some r in as_array(s.Resource)
	whole_bucket_objects(r)
	msg := sprintf("%s gives access to the whole bucket (%s). Add a folder path, for example arn:aws:s3:::my-bucket/vendor-a/*", [label(p, s), r])
}

# 2b. Listing a bucket must be limited to a folder with an s3:prefix condition.
deny contains msg if {
	some p in bucket_policies
	some s in allow_statements(p)
	not cloudfront_read(s)
	some r in as_array(s.Resource)
	bucket_level(r)
	not "s3:prefix" in condition_keys(s)
	msg := sprintf("%s grants access on the bucket itself (%s) with no folder limit. Add a Condition on s3:prefix.", [label(p, s), r])
}

# 3. Nothing public.
deny contains msg if {
	some p in bucket_policies
	some s in allow_statements(p)
	public_principal(s)
	count(condition_keys(s) & {"aws:principalorgid", "aws:sourceaccount"}) == 0
	msg := sprintf("%s is open to everyone. Name the allowed principals, or limit it with aws:PrincipalOrgID.", [label(p, s)])
}

public_principal(s) if s.Principal == "*"

public_principal(s) if "*" in as_array(s.Principal.AWS)

# 4. Only approved outside accounts (data/approved_accounts.json).
deny contains msg if {
	some p in bucket_policies
	some s in allow_statements(p)
	some who in as_array(s.Principal.AWS)
	account := account_of(who)
	not account in data.approved_accounts
	msg := sprintf("%s gives access to account %s, which is not on the approved list.", [label(p, s), account])
}

account_of(who) := m[0][1] if {
	m := regex.find_all_string_submatch_n(`^arn:aws[a-z-]*:iam::([0-9]{12}):`, who, 1)
	count(m) == 1
}

account_of(who) := who if regex.match(`^[0-9]{12}$`, who)

# 5. Nobody may be given the power to change the policy itself.
policy_changing_actions := {"*", "s3:*", "s3:putbucketpolicy", "s3:deletebucketpolicy", "s3:putbucketacl", "s3:put*"}

deny contains msg if {
	some p in bucket_policies
	some s in allow_statements(p)
	some a in as_array(s.Action)
	lower(a) in policy_changing_actions
	msg := sprintf("%s allows %q, which lets the holder change the bucket policy or its access.", [label(p, s), a])
}

# 6. Not* forms are too easy to get wrong. Name things directly.
deny contains msg if {
	some p in bucket_policies
	some s in allow_statements(p)
	some k in ["NotPrincipal", "NotAction", "NotResource"]
	object.get(s, k, null) != null
	msg := sprintf("%s uses %s. Name the principals, actions and resources directly.", [label(p, s), k])
}
