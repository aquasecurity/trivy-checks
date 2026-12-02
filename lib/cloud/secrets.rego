# METADATA
# custom:
#   library: true
package lib.cloud.secrets

import rego.v1

# scan looks for a secret in s with squealer and returns its type,
# such as "AWS Access Key Id". It is undefined when s has no secret.
# Squealer stops at the first matching rule, so it finds only one
# secret even when s has several.
scan(s) := _describe(found.description) if {
	found := squealer.scan_string(s)
	found.transgressionFound
}

# Some squealer rules have no description, and some start it with "Check for ".
_describe(description) := "Unknown secret type" if {
	description == ""
} else := trim_prefix(description, "Check for ")
