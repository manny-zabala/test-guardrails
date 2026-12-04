# Shared helpers for overrides. This file has no rules of its own, so it never fails a plan.
#
# A team writes overrides in guardrails-overrides.yaml in its own repo. The action reads
# that file and loads only its `overrides` list as data.overrides. Each entry:
#
#   - rule: tag_policies.required_tags    # the full rule name, printed at the end of the failure message
#     resource: aws_s3_bucket.legacy      # the exact Terraform address
#     reason: Old bucket, deleted in January
#     ticket: LSM-12345
#     expires: 2027-03-01                 # YYYY-MM-DD, the last day it applies
package lib.overrides

import rego.v1

# Read data.overrides by its exact path. Reading all of `data` would loop back through the rules.
default entries := []

entries := data.overrides if is_array(data.overrides)

# The line printed when something could not be read at plan time and so was not checked.
# It passes, and ends with the details as JSON so the record can read them.
not_checked_message(v) := sprintf(
	"NOT CHECKED: %s #record=%s",
	[v.msg, json.marshal({"rule": v.rule, "resource": v.resource})],
)

# Every rule name an exception may use (rules that can fail). Add a rule here when you add it
# to a policy file. The two "unreadable" rules never fail, so they need no exception.
# Names never change once teams use them.
known_rules := {
	"s3_bucket_policies.whole_bucket_access",
	"s3_bucket_policies.bucket_list_without_folder",
	"s3_bucket_policies.open_to_everyone",
	"s3_bucket_policies.unapproved_account",
	"s3_bucket_policies.policy_change_actions",
	"s3_bucket_policies.not_forms",
	"tag_policies.required_tags",
}

text_fields := ["rule", "resource", "reason", "ticket"]

text_ok(o, field) if {
	is_string(o[field])
	trim_space(o[field]) != ""
}

# Only the date part counts, so 2027-03-01 and 2027-03-01T00:00:00Z both work.
expiry_ns(o) := time.parse_ns("2006-01-02", substring(sprintf("%v", [o.expires]), 0, 10))

# An entry is valid when every text field has a value and the date can be read.
valid(o) if {
	is_object(o)
	every field in text_fields {
		text_ok(o, field)
	}
	_ := expiry_ns(o)
}

one_day_ns := 86400000000000

# Valid, and today is on or before the expiry date.
active(o) if {
	valid(o)
	expiry_ns(o) + one_day_ns > time.now_ns()
}

# Active overrides for one rule on one resource.
matching(rule, resource) := {o |
	some o in entries
	active(o)
	o.rule == rule
	o.resource == resource
}

# The line the pipeline prints. It ends with the details as JSON so the record can read them.
used_message(violation, o) := sprintf(
	"OVERRIDE USED: %s on %s. Reason: %s. Ticket: %s. Expires: %s. Would have failed with: %s #record=%s",
	[
		violation.rule, violation.resource, o.reason, o.ticket, substring(sprintf("%v", [o.expires]), 0, 10), violation.msg,
		json.marshal({
			"rule": violation.rule,
			"resource": violation.resource,
			"reason": o.reason,
			"ticket": o.ticket,
			"expires": substring(sprintf("%v", [o.expires]), 0, 10),
			"would_have_failed_with": violation.msg,
		}),
	],
)
