# S3 bucket policy guardrails (group: s3_bucket_policies).
#
# Checks every aws_s3_bucket_policy in a Terraform plan. The rules look at the SHAPE of the
# policy, never at a bucket name, so they work for any bucket.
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

# One finding. The rule name is printed at the end so a team can copy it into an exception.
finding(rule, resource, text) := {
	"rule": rule,
	"resource": resource,
	"msg": sprintf("%s (rule: %s)", [text, rule]),
}

# ---------------------------------------------------------------- findings

# s3_bucket_policies.unreadable_policy: a policy that depends on something not created yet
# cannot be read at plan time. It does NOT fail. It passes with a loud, recorded warning, and
# the next plan reads the live policy (every value is known by then) and checks it fully.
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

# s3_bucket_policies.whole_bucket_access: access must name a folder, not the whole bucket.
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

# s3_bucket_policies.bucket_list_without_folder: listing a bucket must be limited to a folder.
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

# s3_bucket_policies.open_to_everyone: nothing public.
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

# s3_bucket_policies.unapproved_account: only approved outside accounts (data/approved_accounts.json).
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

# s3_bucket_policies.policy_change_actions: nobody may be given the power to change the policy.
policy_changing_actions := {"*", "s3:*", "s3:putbucketpolicy", "s3:deletebucketpolicy", "s3:putbucketacl", "s3:put*"}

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

# s3_bucket_policies.not_forms: "everything except" forms are too easy to get wrong.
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
