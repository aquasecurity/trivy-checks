# METADATA
# title: "':latest' tag used"
# description: "When using a 'FROM' statement you should use a specific tag to avoid uncontrolled behavior when the image is updated."
# scope: package
# schemas:
# - input: schema["dockerfile"]
# custom:
#   id: DS-0001
#   long_id: docker-use-specific-tags
#   aliases:
#     - AVD-DS-0001
#     - DS001
#     - use-specific-tags
#     - docker-use-specific-tags
#   severity: MEDIUM
#   recommended_action: "Add a tag to the image in the 'FROM' statement"
#   input:
#     selector:
#     - type: dockerfile
#   examples: checks/docker/latest_tag.yaml
package builtin.dockerfile.DS001

import rego.v1

import data.lib.docker
import data.lib.reference

# Stage names are case-insensitive: "FROM node AS Builder" can be used as "FROM builder".
resolve_alias(values) := lower(values[i + 1]) if "as" == lower(values[i])

all_aliases := [resolve_alias(from.Value) | some from in docker.from]

is_alias(img) if lower(img) in all_aliases

deny contains res if {
	some instruction in docker.from
	ref := reference.parse_from(instruction)

	# A digest pins the image, and the build ignores the tag.
	not "digest" in object.keys(ref)
	object.get(ref, "tag", "latest") == "latest"

	img := ref.name
	img != "scratch"
	img != ""
	not is_alias(img)

	msg := sprintf("Specify a tag in the 'FROM' statement for image '%s'", [img])
	res := result.new(msg, instruction)
}
