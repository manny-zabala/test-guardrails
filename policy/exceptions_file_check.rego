# Checks the team's exception file itself.
#
# An entry with a missing reason, ticket, rule, resource or a bad date fails the check, so
# nobody can slip in a bare "skip". An expired entry stops applying, and a warning says so.
package exceptions_file_check

import rego.v1

import data.lib.exceptions

deny contains msg if {
	some i, o in exceptions.entries
	not exceptions.valid(o)
	msg := sprintf("guardrails-exceptions.yaml, entry %d is incomplete. Every entry needs rule, resource, reason, ticket and expires (YYYY-MM-DD).", [i + 1])
}

deny contains msg if {
	some i, o in exceptions.entries
	exceptions.valid(o)
	not o.rule in exceptions.known_rules
	msg := sprintf("guardrails-exceptions.yaml, entry %d: unknown rule %q. Use the full name printed at the end of the failure message, for example tag_policies.required_tags.", [i + 1, o.rule])
}

warn contains msg if {
	some o in exceptions.entries
	exceptions.valid(o)
	not exceptions.active(o)
	msg := sprintf("EXCEPTION EXPIRED: %s on %s (ticket %s) ended on %s and no longer applies.", [o.rule, o.resource, o.ticket, substring(sprintf("%v", [o.expires]), 0, 10)])
}
