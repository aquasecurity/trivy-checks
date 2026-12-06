# METADATA
# title: "WORKDIR path not absolute"
# description: "For clarity and reliability, you should always use absolute paths for your WORKDIR."
# scope: package
# schemas:
# - input: schema["dockerfile"]
# related_resources:
# - https://docs.docker.com/develop/develop-images/dockerfile_best-practices/#workdir
# custom:
#   id: DS-0009
#   long_id: docker-user-absolute-workdir
#   aliases:
#     - AVD-DS-0009
#     - DS009
#     - user-absolute-workdir
#     - docker-user-absolute-workdir
#   severity: HIGH
#   recommended_action: "Use absolute paths for your WORKDIR"
#   input:
#     selector:
#     - type: dockerfile
#   examples: checks/docker/workdir_path_not_absolute.yaml
package builtin.dockerfile.DS009

import rego.v1

import data.lib.docker

get_work_dir contains output if {
	workdir := docker.workdir[_]
	arg := workdir.Value[0]

	not regex.match("^[\"']?((/[A-z0-9-_+]*)|([A-z0-9-_+]:\\\\.*)|(\\$[{}A-z0-9-_+].*))", arg)
	output := {
		"cmd": workdir,
		"arg": arg,
	}
}

deny contains res if {
	output := get_work_dir[_]
	msg := sprintf("WORKDIR path '%s' should be absolute", [output.arg])
	res := result.new(msg, output.cmd)
}
