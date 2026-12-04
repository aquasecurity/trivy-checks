# METADATA
# title: "Duplicate aliases defined in different FROMs"
# description: "Different FROMs can't have the same alias defined."
# scope: package
# schemas:
# - input: schema["dockerfile"]
# related_resources:
# - https://docs.docker.com/develop/develop-images/multistage-build/
# custom:
#   id: DS-0012
#   long_id: docker-no-duplicate-alias
#   aliases:
#     - AVD-DS-0012
#     - DS012
#     - no-duplicate-alias
#     - docker-no-duplicate-alias
#   severity: CRITICAL
#   recommended_action: "Change aliases to make them different"
#   input:
#     selector:
#     - type: dockerfile
#   examples: checks/docker/same_alias_in_different_froms.yaml
package builtin.dockerfile.DS012

import rego.v1

import data.lib.docker

deny contains res if {
	some i, first in docker.from
	some j, later in docker.from
	i < j

	alias := docker.stage_alias(first)
	alias == docker.stage_alias(later)

	msg := sprintf("Duplicate aliases '%s' are found in different FROMs", [alias])
	res := result.new(msg, first)
}
