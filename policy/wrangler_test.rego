package edgesoc.wrangler_test

import data.edgesoc.wrangler
import rego.v1

good := {
	"observability": {"enabled": true},
	"ratelimits": [{"name": "API_RATE_LIMITER"}],
	"vars": {"DEV_AUTH_BYPASS": "false", "DAILY_DEEP_ANALYSES": "15", "ACCESS_AUD": "x"},
}

test_good_config_passes if {
	count(wrangler.deny) == 0 with input as good
}

test_dev_bypass_denied if {
	some msg in wrangler.deny with input as object.union(good, {"vars": {"DEV_AUTH_BYPASS": "true", "DAILY_DEEP_ANALYSES": "15"}})
	contains(msg, "DEV_AUTH_BYPASS")
}

test_secret_in_vars_denied if {
	some msg in wrangler.deny with input as object.union(good, {"vars": {"DEV_AUTH_BYPASS": "false", "DAILY_DEEP_ANALYSES": "15", "ANTHROPIC_API_KEY": "sk"}})
	contains(msg, "ANTHROPIC_API_KEY")
}

test_missing_rate_limit_denied if {
	some msg in wrangler.deny with input as object.remove(good, ["ratelimits"])
	contains(msg, "rate-limiting")
}

test_budget_ceiling_denied if {
	some msg in wrangler.deny with input as object.union(good, {"vars": {"DEV_AUTH_BYPASS": "false", "DAILY_DEEP_ANALYSES": "500"}})
	contains(msg, "cost ceiling")
}
