# Required tags guardrail.
#
# Every taggable AWS resource that a Terraform plan creates or updates must carry the six
# tags the Tag Enforcer requires. The list is the same as `required_tags` in
# loves_tag_enforcer.yml. The rules never mention a resource type or name.
#
# A team can override one finding on one resource with an entry in guardrails-overrides.yaml
# (see policy/lib/overrides.rego). The pipeline then prints OVERRIDE USED instead of failing.
#
# Run:  conftest test plan.json --policy policy --data data --all-namespaces
package required_tags

import rego.v1

import data.lib.overrides

rule_id := "required_tags"

required := [
	"Loves:Application",
	"Loves:Department",
	"Loves:CostCenter",
	"Loves:Environment",
	"Loves:FinancialOwner",
	"Loves:TechnicalOwner",
]

# Resources being created or updated that support tags, minus the ones listed in
# data/exceptions.json. A resource supports tags if its plan has a tags_all value
# (the tags after provider default_tags are merged in).
changed_taggable contains rc if {
	some rc in input.resource_changes
	some action in rc.change.actions
	action in {"create", "update"}
	startswith(rc.type, "aws_")
	not skipped(rc.address)
	supports_tags(rc)
}

skipped(address) if address in data.exceptions.skip_addresses

supports_tags(rc) if "tags_all" in object.keys(object.get(rc.change, "after", {}))

supports_tags(rc) if object.get(rc.change, "after_unknown", {}).tags_all == true

# The tags the resource will really have: tags_all when known, otherwise nothing.
known_tags(rc) := rc.change.after.tags_all if is_object(rc.change.after.tags_all)

present(tags, key) if {
	is_string(tags[key])
	trim_space(tags[key]) != ""
}

# ---------------------------------------------------------------- findings

# 1. The tags must be readable at plan time.
violations contains v if {
	some rc in changed_taggable
	not known_tags(rc)
	v := {
		"resource": rc.address,
		"msg": sprintf("%s: its tags are not known until after deploy, so they cannot be checked. Write the tag values as plain values.", [rc.address]),
	}
}

# 2. All six tags must be there, with a value.
violations contains v if {
	some rc in changed_taggable
	tags := known_tags(rc)
	missing := [key | some key in required; not present(tags, key)]
	count(missing) > 0
	v := {
		"resource": rc.address,
		"msg": sprintf("%s is missing required tags: %s", [rc.address, concat(", ", missing)]),
	}
}

# ---------------------------------------------------------------- results

# A finding fails the check, unless an active override covers that rule on that resource.
deny contains v.msg if {
	some v in violations
	count(overrides.matching(rule_id, v.resource)) == 0
}

# A finding that an override covers does not fail, but it is always printed.
warn contains msg if {
	some v in violations
	some o in overrides.matching(rule_id, v.resource)
	msg := overrides.used_message(rule_id, v, o)
}
