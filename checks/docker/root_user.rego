# METADATA
# title: "Image user should not be 'root'"
# description: "Running containers with 'root' user can lead to a container escape situation. It is a best practice to run containers as non-root users, which can be done by adding a 'USER' statement to the Dockerfile."
# scope: package
# schemas:
# - input: schema["dockerfile"]
# related_resources:
# - https://docs.docker.com/develop/develop-images/dockerfile_best-practices/
# custom:
#   id: DS-0002
#   long_id: docker-least-privilege-user
#   aliases:
#     - AVD-DS-0002
#     - DS002
#     - least-privilege-user
#     - docker-least-privilege-user
#   severity: HIGH
#   recommended_action: "Add 'USER <non root user name>' line to the Dockerfile"
#   input:
#     selector:
#     - type: dockerfile
#   examples: checks/docker/root_user.yaml
package builtin.dockerfile.DS002

import rego.v1

# The final stage is the image that gets built. A stage that starts
# FROM an earlier stage inherits its user, so walk back through the
# stages it is built from and use the nearest one with a USER command.
final_stage := count(input.Stages) - 1

stage_from(stage) := [lower(v) | some v in cmd.Value] if {
	some cmd in stage.Commands
	cmd.Cmd == "from"
}

stage_alias(stage) := stage_from(stage)[2] if stage_from(stage)[1] == "as"

stage_base(stage) := stage_from(stage)[0]

stage_users(stage) := [cmd | some cmd in stage.Commands; cmd.Cmd == "user"]

parent_stage[i] := {j |
	some j, earlier in input.Stages
	j < i
	stage_alias(earlier) == stage_base(stage)
} if {
	some i, stage in input.Stages
}

user_stage := max({i |
	some i in graph.reachable(parent_stage, {final_stage})
	count(stage_users(input.Stages[i])) > 0
})

final_users := stage_users(input.Stages[user_stage])

# get_user returns all the usernames from
# the USER commands that apply to the final stage.
get_user contains username if {
	user := final_users[_]
	username := user.Value[_]
}

# fail_user_count is true if there is no USER command.
fail_user_count if {
	count(get_user) < 1
}

# fail_last_user_root is true if the last USER command
# value is "root"
fail_last_user_root contains lastUser if {
	lastUser := final_users[count(final_users) - 1]
	regex.match("^root(:.+){0,1}$", lastUser.Value[0])
}

# fail_last_user_root is true if the last USER command
# value is uid 0. The runtime reads a numeric user with strconv.Atoi,
# so "00" and "+0" are uid 0 as well.
fail_last_user_root contains lastUser if {
	lastUser := final_users[count(final_users) - 1]
	regex.match(`^\+?0+(:.+){0,1}$`, lastUser.Value[0])
}

deny contains res if {
	fail_user_count
	msg := "Specify at least 1 USER command in Dockerfile with non-root user as argument"
	res := result.new(msg, {})
}

deny contains res if {
	cmd := fail_last_user_root[_]
	msg := "Last USER command in Dockerfile should not be 'root'"
	res := result.new(msg, cmd)
}
