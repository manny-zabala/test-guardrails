# S3 bucket policy guardrails (group: s3_bucket_policies).
#
# One rule: a bucket policy must not give blanket access to the whole bucket. Access must name a
# folder. Granting a bucket to another account, or to anyone else, is allowed. The rule looks at
# the SHAPE of the policy, never at a bucket name, so it works for any bucket.
#
# Each rule has a METADATA block above it that says what it stops, what normal case it must
# still allow, what it covers, and what it does NOT cover. Keep those blocks true. When a gap is
# closed, move its line from does_not_cover to covers and say how it was proven. These blocks
# are the list of gaps the guardrail-policy-proof skill works from.
#
# Every rule has a name of the form s3_bucket_policies.<rule>. The name is printed at the end
# of each failure message. A team can write an exception for one rule on one resource in
# guardrails-exceptions.yaml (see policy/lib/exceptions.rego). Rule names never change once
# teams use them, because their exception files point at them.
#
# Run:  conftest test plan.json --policy policy --data data --all-namespaces
package s3_bucket_policies

import rego.v1

import data.lib.exceptions

# ---------------------------------------------------------------- helpers

as_array(x) := x if is_array(x)

as_array(x) := [x] if not is_array(x)

# Every bucket policy the plan lets us read, except resources listed in data/standing-exceptions.json.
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

skipped(address) if address in data.standing_exceptions.skip_addresses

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
#   live policy and checks it with the rule.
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
#   stops: "A policy that gives blanket access to the entire bucket, so a vendor could reach other vendors' folders."
#   allows: "Access that names a folder. Granting a bucket to any account. CloudFront reading through Origin Access Control, tied to one distribution by aws:SourceArn."
#   covers:
#     - "aws_s3_bucket_policy (proven in CI)"
#     - "Unchanged (no-op) policies, so old policies are held to the rule (proven in CI)"
#     - "Policies being deleted are skipped (proven in CI)"
#     - "for_each items and policies inside modules, reported with their full address (proven in CI)"
#     - "Inline policy on aws_s3_bucket, new, unchanged and deleted, and an exception on it (proven in CI with hand-written plans)"
#     - "A policy that is both inline and separate is reported once, under the separate resource (proven in CI with hand-written plans)"
#   does_not_cover:
#     - "Policies written outside Terraform"
#     - "Access given through IAM policies or access points"
#     - "Everything else in a policy (who is granted access, listing, public access, change actions). DECIDED: not part of this guardrail."
#   not_proven:
#     - "That the real AWS provider copies a live policy into the bucket's own policy field. The once-only reporting above is built for that, but only hand-written plans were tested."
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

# ---------------------------------------------------------------- results

# A finding fails the check, unless an active exception covers that rule on that resource.
deny contains v.msg if {
	some v in violations
	count(exceptions.matching(v.rule, v.resource)) == 0
}

# Something that could not be checked yet passes, but it is always printed and recorded.
warn contains msg if {
	some v in not_checked
	msg := exceptions.not_checked_message(v)
}

# A finding that an exception covers does not fail, but it is always printed.
warn contains msg if {
	some v in violations
	some o in exceptions.matching(v.rule, v.resource)
	msg := exceptions.used_message(v, o)
}
