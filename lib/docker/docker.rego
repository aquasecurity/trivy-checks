# METADATA
# custom:
#   library: true
#   input:
#     selector:
#     - type: dockerfile
package lib.docker

import rego.v1

from := instructions("from")

add := instructions("add")

run := instructions("run")

copy := instructions("copy")

entrypoint := instructions("entrypoint")

expose := instructions("expose")

user := instructions("user")

workdir := instructions("workdir")

healthcheck := instructions("healthcheck")

stage_copies := stage_instructions("copy")

stage_entrypoints := stage_instructions("entrypoint")

stage_run := stage_instructions("run")

stage_cmd := stage_instructions("cmd")

stage_healthcheck := stage_instructions("healthcheck")

stage_user := stage_instructions("user")

instructions(typ) := [inst |
	some stage in input.Stages
	some inst in stage.Commands
	inst.Cmd == typ
]

stage_instructions(typ) := {stage: instructions |
	some stage in input.Stages
	instructions := [inst |
		some inst in stage.Commands
		inst.Cmd == typ
	]
}

# stage_alias returns the stage name set by "FROM <image> AS <name>" in lower case,
# because Docker matches stage names case-insensitively.
stage_alias(instruction) := lower(instruction.Value[2]) if {
	count(instruction.Value) == 3
	lower(instruction.Value[1]) == "as"
}

# final_stage_chain is the set of indexes of the final stage and every stage
# it is built from through FROM <alias>. The image keeps the layers, ENV and
# history of all these stages.
final_stage_chain := graph.reachable(_parent_stage, {count(input.Stages) - 1})

_parent_stage[i] := {j |
	some j, earlier in input.Stages
	j < i
	stage_alias(_stage_from(earlier)) == _stage_base(stage)
} if {
	some i, stage in input.Stages
}

_stage_from(stage) := cmd if {
	some cmd in stage.Commands
	cmd.Cmd == "from"
}

_stage_base(stage) := lower(_stage_from(stage).Value[0])

split_cmd(s) := sh.parse_commands(s)

command_indexes(cmds, cmds_to_check, package_manager) := cmd_indexes if {
	cmd_indexes = [idx |
		cmd_parts := cmds[idx]
		some i, j
		i != j
		cmd_parts[i] == package_manager[_]
		cmd_parts[j] == cmds_to_check[_]
		i < j
	]
	count(cmd_indexes) != 0
}
