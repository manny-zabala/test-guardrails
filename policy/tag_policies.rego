# Tag guardrails (group: tag_policies).
#
# Every taggable AWS resource in a Terraform plan is checked, including ones that are not
# changing (no-op), so old resources are held to the same rule and a resource whose tags were
# unreadable the first time is checked on the next plan. Resources being deleted are skipped.
# The rules
# never mention a resource type or name. Later tag rules (allowed values, email format) go in
# this same group.
#
# tag_policies.required_tags: the six tags the Tag Enforcer requires must all be there, with a
# value. The list is the same as `required_tags` in loves_tag_enforcer.yml.
#
# Every rule has a name of the form tag_policies.<rule>. The name is printed at the end of each
# failure message. A team can write an exception for one rule on one resource in
# guardrails-exceptions.yaml (see policy/lib/exceptions.rego). Rule names never change once teams
# use them, because their exception files point at them.
#
# Run:  conftest test plan.json --policy policy --data data --all-namespaces
package tag_policies

import rego.v1

import data.lib.exceptions

required := [
	"Loves:Application",
	"Loves:Department",
	"Loves:CostCenter",
	"Loves:Environment",
	"Loves:FinancialOwner",
	"Loves:TechnicalOwner",
]

# Resources being created or updated that support tags, minus the ones listed in
# data/standing-exceptions.json. A resource supports tags if its plan has a tags_all value
# (the tags after provider default_tags are merged in).
changed_taggable contains rc if {
	some rc in input.resource_changes
	rc.mode == "managed"
	some action in rc.change.actions
	action in {"create", "update", "no-op"}
	startswith(rc.type, "aws_")
	not skipped(rc.address)
	supports_tags(rc)
}

skipped(address) if address in data.standing_exceptions.skip_addresses

supports_tags(rc) if "tags_all" in object.keys(object.get(rc.change, "after", {}))

supports_tags(rc) if object.get(rc.change, "after_unknown", {}).tags_all == true

# The tags the resource will really have: tags_all when known, otherwise nothing.
known_tags(rc) := rc.change.after.tags_all if is_object(rc.change.after.tags_all)

present(tags, key) if {
	is_string(tags[key])
	trim_space(tags[key]) != ""
}

# One finding. The rule name is printed at the end so a team can copy it into an exception.
finding(rule, resource, text) := {
	"rule": rule,
	"resource": resource,
	"msg": sprintf("%s (rule: %s)", [text, rule]),
}

# ---------------------------------------------------------------- findings

# METADATA
# title: Tags that cannot be read yet
# description: >-
#   Tags that depend on something not created yet cannot be read at plan time. This never
#   fails. It passes with a recorded NOT CHECKED warning, and the next plan checks the live tags.
# custom:
#   rule: tag_policies.unreadable_tags
#   stops: "Nothing. It only warns, and the next plan checks the tags."
#   covers:
#     - "Any taggable resource whose tags are unknown until deploy (hand-written plan only, not seen in CI)"
#   does_not_cover:
#     - "Nothing known"
not_checked contains v if {
	some rc in changed_taggable
	not known_tags(rc)
	v := finding(
		"tag_policies.unreadable_tags",
		rc.address,
		sprintf("%s: its tags are not known until after deploy, so they were NOT checked this time. They are checked on the next plan.", [rc.address]),
	)
}

# METADATA
# title: The six required tags
# description: Every taggable resource must have all six Tag Enforcer tags, each with a value.
# custom:
#   rule: tag_policies.required_tags
#   stops: "Resources with a missing or empty required tag."
#   allows: "Tags that come from the provider default_tags."
#   covers:
#     - "Resources being created or updated (proven in CI)"
#     - "Unchanged (no-op) resources, so old resources are held to the rule (proven in CI)"
#     - "Resources being deleted are skipped (proven in CI)"
#   does_not_cover:
#     - "The VALUE of a tag. Only that it is present and not empty. DECIDED, not a gap: allowed lists and email format are not checked, and the Tag Enforcer does not check values either."
#     - "Resources that have no tags_all field in the plan"
violations contains v if {
	some rc in changed_taggable
	tags := known_tags(rc)
	missing := [key | some key in required; not present(tags, key)]
	count(missing) > 0
	v := finding(
		"tag_policies.required_tags",
		rc.address,
		sprintf("%s is missing required tags: %s", [rc.address, concat(", ", missing)]),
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
