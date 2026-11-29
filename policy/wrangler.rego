# Policy as code (Open Policy Agent): rules every deployment of the EdgeSOC Worker must meet.
# Input: worker/wrangler.jsonc converted to JSON (see .github/workflows/security.yml).
package edgesoc.wrangler

import rego.v1

secret_like := `(?i)(api[_-]?key|secret|token|password|private[_-]?key|hmac)`

deny contains "DEV_AUTH_BYPASS must be \"false\" in wrangler.jsonc (dev bypass only belongs in .dev.vars)" if {
	input.vars.DEV_AUTH_BYPASS != "false"
}

deny contains sprintf("var %s looks like a secret; use `wrangler secret put` instead", [name]) if {
	some name, _ in input.vars
	regex.match(secret_like, name)
}

deny contains "observability (Workers Logs) must be enabled for the audit trail" if {
	not input.observability.enabled
}

deny contains "a rate-limiting binding is required on the public API" if {
	count(object.get(input, "ratelimits", [])) == 0
}

deny contains sprintf("DAILY_DEEP_ANALYSES=%v exceeds the cost ceiling of 50/day", [input.vars.DAILY_DEEP_ANALYSES]) if {
	to_number(input.vars.DAILY_DEEP_ANALYSES) > 50
}
