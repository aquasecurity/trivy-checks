package lib.docker_test

import rego.v1

import data.lib.docker

test_stage_alias if {
	docker.stage_alias({"Cmd": "from", "Value": ["node:20", "as", "builder"]}) == "builder"
	docker.stage_alias({"Cmd": "from", "Value": ["node:20", "AS", "Builder"]}) == "builder"
	not docker.stage_alias({"Cmd": "from", "Value": ["node:20"]})
}
