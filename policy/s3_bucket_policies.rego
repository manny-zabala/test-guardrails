# S3 bucket policy guardrails (group: s3_bucket_policies).
#
# Checks every S3 bucket policy in a Terraform plan. The rules look at the SHAPE of the
# policy, never at a bucket name, so they work for any bucket.
#
# Each rule has a METADATA block above it that says what it stops, what normal case it must
# still allow, what it covers, and what it does NOT cover. Keep those blocks true. When a gap is
# closed, move its line from does_not_cover to covers and say how it was proven. These blocks
# are the list of gaps the guardrail-policy-proof skill works from.
#
# Every rule has a name of the form s3_bucket_policies.<rule>. The name is printed at the end
# of each failure message. A team can write an exception for one rule on one resource in
# guardrails-overrides.yaml (see policy/lib/overrides.rego). Rule names never change once
# teams use them, because their exception files point at them.
#
# Run:  conftest test plan.json --policy policy --data data --all-namespaces
package s3_bucket_policies

import rego.v1

import data.lib.overrides

# ---------------------------------------------------------------- helpers

as_array(x) := x if is_array(x)

as_array(x) := [x] if not is_array(x)

# Every bucket policy the plan lets us read, except resources listed in data/exceptions.json.
# Two places hold one:
#   1. the separate resource aws_s3_bucket_policy
#   2. the inline `policy` on aws_s3_bucket, unless a separate aws_s3_bucket_policy already
#      covers the same bucket (the provider also copies a live policy into the bucket's own
#      `policy` field, and we must not report the same policy twice under two names)
# A resource that is being deleted has no "after", so it is skipped.
bucket_policies contains p if {
	some rc in input.resource_changes
	rc.type == "aws_s3_bucket_policy"
	not skipped(rc.address)
	is_string(rc.change.after.policy)
	p := {"address": rc.address, "doc": json.unmarshal(rc.change.after.policy)}
}

bucket_policies contains p if {
	some rc in input.resource_changes
	rc.type == "aws_s3_bucket"
	not skipped(rc.address)
	is_string(rc.change.after.policy)
	json.is_valid(rc.change.after.policy)
	not has_separate_policy(rc.change.after.bucket)
	p := {"address": rc.address, "doc": json.unmarshal(rc.change.after.policy)}
}

has_separate_policy(bucket_name) if {
	some other in input.resource_changes
	other.type == "aws_s3_bucket_policy"
	other.change.after.bucket == bucket_name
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

# One finding. The rule name is printed at the end so a team can copy it into an exception.
finding(rule, resource, text) := {
	"rule": rule,
	"resource": resource,
	"msg": sprintf("%s (rule: %s)", [text, rule]),
}

# ---------------------------------------------------------------- findings

# METADATA
# title: A policy that cannot be read yet
# description: >-
#   A bucket policy that depends on something not created yet cannot be read at plan time.
#   This never fails. It passes with a recorded NOT CHECKED warning, and the next plan reads the
#   live policy and checks it with every rule.
# custom:
#   rule: s3_bucket_policies.unreadable_policy
#   stops: "Nothing. It only warns, and the next plan checks the policy."
#   covers:
#     - "aws_s3_bucket_policy whose policy is known only after deploy (proven in CI)"
#   does_not_cover:
#     - "An inline policy on aws_s3_bucket that is unknown. The provider marks that field unknown on every bucket, so it cannot be told from no policy. It is checked on the next plan (not proven with the real AWS provider)."
not_checked contains v if {
	some rc in input.resource_changes
	rc.type == "aws_s3_bucket_policy"
	not skipped(rc.address)
	rc.change.after_unknown.policy == true
	v := finding(
		"s3_bucket_policies.unreadable_policy",
		rc.address,
		sprintf("%s: the policy is not known until after deploy, so it was NOT checked this time. It is checked on the next plan.", [rc.address]),
	)
}

# METADATA
# title: Access to the whole bucket
# description: Access must name a folder, not the whole bucket.
# custom:
#   rule: s3_bucket_policies.whole_bucket_access
#   stops: "A vendor reaching other vendors' folders through a policy that names the whole bucket."
#   allows: "CloudFront reading through Origin Access Control, tied to one distribution by aws:SourceArn."
#   covers:
#     - "aws_s3_bucket_policy (proven in CI)"
#     - "Unchanged (no-op) policies, so old policies are held to the rule (proven in CI)"
#     - "Policies being deleted are skipped (proven in CI)"
#     - "for_each items and policies inside modules, reported with their full address (proven in CI)"
#     - "Inline policy on aws_s3_bucket, new, unchanged and deleted, and an exception on it (proven in CI with hand-written plans)"
#     - "A policy that is both inline and separate is reported once, under the separate resource (proven in CI with hand-written plans)"
#   not_proven:
#     - "That the real AWS provider copies a live policy into the bucket's own policy field. The once-only reporting above is built for that, but only hand-written plans were tested."
#   does_not_cover:
#     - "Policies written outside Terraform"
#     - "Access given through IAM policies or access points"
violations contains v if {
	some p in bucket_policies
	some s in allow_statements(p)
	not cloudfront_read(s)
	some r in as_array(s.Resource)
	whole_bucket_objects(r)
	v := finding(
		"s3_bucket_policies.whole_bucket_access",
		p.address,
		sprintf("%s gives access to the whole bucket (%s). Add a folder path, for example arn:aws:s3:::my-bucket/vendor-a/*", [label(p, s), r]),
	)
}

# METADATA
# title: Listing the bucket with no folder limit
# description: Listing a bucket must be limited to a folder with an s3:prefix condition.
# custom:
#   rule: s3_bucket_policies.bucket_list_without_folder
#   stops: "A vendor listing the names of other vendors' folders."
#   allows: "CloudFront reading through Origin Access Control."
#   covers:
#     - "Same places as whole_bucket_access"
#   does_not_cover:
#     - "A Condition on s3:prefix that is itself too wide, such as a bare star. Only its presence is checked."
violations contains v if {
	some p in bucket_policies
	some s in allow_statements(p)
	not cloudfront_read(s)
	some r in as_array(s.Resource)
	bucket_level(r)
	not "s3:prefix" in condition_keys(s)
	v := finding(
		"s3_bucket_policies.bucket_list_without_folder",
		p.address,
		sprintf("%s grants access on the bucket itself (%s) with no folder limit. Add a Condition on s3:prefix.", [label(p, s), r]),
	)
}

# METADATA
# title: Open to everyone
# description: Nothing may be public.
# custom:
#   rule: s3_bucket_policies.open_to_everyone
#   stops: "A policy that anyone on the internet can use."
#   allows: "A public principal limited by aws:PrincipalOrgID or aws:SourceAccount."
#   covers:
#     - "Same places as whole_bucket_access"
#   does_not_cover:
#     - "Public ACLs and the public access block. Those are separate settings and are not checked (decided out of scope)."
violations contains v if {
	some p in bucket_policies
	some s in allow_statements(p)
	public_principal(s)
	count(condition_keys(s) & {"aws:principalorgid", "aws:sourceaccount"}) == 0
	v := finding(
		"s3_bucket_policies.open_to_everyone",
		p.address,
		sprintf("%s is open to everyone. Name the allowed principals, or limit it with aws:PrincipalOrgID.", [label(p, s)]),
	)
}

public_principal(s) if s.Principal == "*"

public_principal(s) if "*" in as_array(s.Principal.AWS)

# METADATA
# title: An account that is not approved
# description: Only outside accounts on data/approved_accounts.json may get access.
# custom:
#   rule: s3_bucket_policies.unapproved_account
#   stops: "Giving a bucket to an account Security has not approved."
#   covers:
#     - "Same places as whole_bucket_access"
#     - "Principals written as an account ID or an IAM ARN"
#   does_not_cover:
#     - "Principals that are not accounts (services, federated users)"
violations contains v if {
	some p in bucket_policies
	some s in allow_statements(p)
	some who in as_array(s.Principal.AWS)
	account := account_of(who)
	not account in data.approved_accounts
	v := finding(
		"s3_bucket_policies.unapproved_account",
		p.address,
		sprintf("%s gives access to account %s, which is not on the approved list.", [label(p, s), account]),
	)
}

account_of(who) := m[0][1] if {
	m := regex.find_all_string_submatch_n(`^arn:aws[a-z-]*:iam::([0-9]{12}):`, who, 1)
	count(m) == 1
}

account_of(who) := who if regex.match(`^[0-9]{12}$`, who)

policy_changing_actions := {"*", "s3:*", "s3:putbucketpolicy", "s3:deletebucketpolicy", "s3:putbucketacl", "s3:put*"}

# METADATA
# title: Power to change the policy
# description: Nobody may be given the actions that rewrite the bucket policy or its access.
# custom:
#   rule: s3_bucket_policies.policy_change_actions
#   stops: "A vendor who could remove its own limits by rewriting the policy."
#   covers:
#     - "Same places as whole_bucket_access"
#   does_not_cover:
#     - "Other wide patterns such as s3:Put* variants beyond the list in the rule"
violations contains v if {
	some p in bucket_policies
	some s in allow_statements(p)
	some a in as_array(s.Action)
	lower(a) in policy_changing_actions
	v := finding(
		"s3_bucket_policies.policy_change_actions",
		p.address,
		sprintf("%s allows %q, which lets the holder change the bucket policy or its access.", [label(p, s), a]),
	)
}

# METADATA
# title: The "everything except" forms
# description: NotPrincipal, NotAction and NotResource are too easy to get wrong.
# custom:
#   rule: s3_bucket_policies.not_forms
#   stops: "A policy that grants everything except one item, and so grants far more than intended."
#   covers:
#     - "Same places as whole_bucket_access"
#   does_not_cover:
#     - "Deny statements that use these forms (they are allowed)"
violations contains v if {
	some p in bucket_policies
	some s in allow_statements(p)
	some k in ["NotPrincipal", "NotAction", "NotResource"]
	object.get(s, k, null) != null
	v := finding(
		"s3_bucket_policies.not_forms",
		p.address,
		sprintf("%s uses %s. Name the principals, actions and resources directly.", [label(p, s), k]),
	)
}

# ---------------------------------------------------------------- results

# A finding fails the check, unless an active exception covers that rule on that resource.
deny contains v.msg if {
	some v in violations
	count(overrides.matching(v.rule, v.resource)) == 0
}

# Something that could not be checked yet passes, but it is always printed and recorded.
warn contains msg if {
	some v in not_checked
	msg := overrides.not_checked_message(v)
}

# A finding that an exception covers does not fail, but it is always printed.
warn contains msg if {
	some v in violations
	some o in overrides.matching(v.rule, v.resource)
	msg := overrides.used_message(v, o)
}
