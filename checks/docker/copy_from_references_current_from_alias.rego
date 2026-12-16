# METADATA
# title: "COPY '--from' referring to the current image"
# description: "COPY '--from' should not mention the current FROM alias, since it is impossible to copy from itself."
# scope: package
# schemas:
# - input: schema["dockerfile"]
# related_resources:
# - https://docs.docker.com/develop/develop-images/multistage-build/
# custom:
#   id: DS-0006
#   long_id: docker-no-self-referencing-copy-from
#   aliases:
#     - AVD-DS-0006
#     - DS006
#     - no-self-referencing-copy-from
#     - docker-no-self-referencing-copy-from
#   severity: CRITICAL
#   recommended_action: "Change the '--from' so that it will not refer to itself"
#   input:
#     selector:
#     - type: dockerfile
#   examples: checks/docker/copy_from_references_current_from_alias.yaml
package builtin.dockerfile.DS006

import rego.v1

import data.lib.docker

deny contains res if {
	some stage, copies in docker.stage_copies

	some from in stage.Commands
	from.Cmd == "from"
	alias := docker.stage_alias(from)

	some copy in copies
	some flag in copy.Flags
	contains(flag, "--from=")
	parts := split(flag, "=")
	lower(parts[1]) == alias

	msg := sprintf("'COPY --from' should not mention current alias '%s' since it is impossible to copy from itself", [parts[1]])
	res := result.new(msg, copy)
}
