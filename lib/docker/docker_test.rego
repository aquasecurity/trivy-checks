package lib.docker_test

import rego.v1

import data.lib.docker

test_stage_alias if {
	docker.stage_alias({"Cmd": "from", "Value": ["node:20", "as", "builder"]}) == "builder"
	docker.stage_alias({"Cmd": "from", "Value": ["node:20", "AS", "Builder"]}) == "builder"
	not docker.stage_alias({"Cmd": "from", "Value": ["node:20"]})
}

test_final_stage_chain_single_stage if {
	chain := docker.final_stage_chain with input as {"Stages": [stage(["alpine:3.22"])]}
	chain == {0}
}

test_final_stage_chain_follows_aliases if {
	inp := {"Stages": [
		{"Name": "", "Commands": [{"Cmd": "arg", "Value": ["VERSION=3.22"]}]},
		stage(["alpine:${VERSION}", "AS", "base"]),
		stage(["golang:1.22", "AS", "build"]),
		stage(["BASE", "as", "runtime"]),
		stage(["runtime"]),
	]}
	chain := docker.final_stage_chain with input as inp
	chain == {1, 3, 4}
}

test_final_stage_chain_ignores_later_alias if {
	inp := {"Stages": [
		stage(["base", "AS", "app"]),
		stage(["alpine:3.22", "AS", "base"]),
		stage(["app"]),
	]}
	chain := docker.final_stage_chain with input as inp
	chain == {0, 2}
}

stage(from) := {
	"Name": concat(" ", from),
	"Commands": [{"Cmd": "from", "Value": from}],
}
