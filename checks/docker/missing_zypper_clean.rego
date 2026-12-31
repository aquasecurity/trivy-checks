# METADATA
# title: "'zypper clean' missing"
# description: "The layer and image size should be reduced by deleting unneeded caches after running zypper."
# scope: package
# schemas:
# - input: schema["dockerfile"]
# related_resources:
# - https://docs.docker.com/develop/develop-images/dockerfile_best-practices/#run
# custom:
#   id: DS-0020
#   long_id: docker-purge-zipper-cache
#   aliases:
#     - AVD-DS-0020
#     - DS020
#     - purge-zipper-cache
#     - docker-purge-zipper-cache
#   severity: HIGH
#   recommended_action: "Add 'zypper clean' to Dockerfile"
#   input:
#     selector:
#     - type: dockerfile
#   examples: checks/docker/missing_zypper_clean.yaml
package builtin.dockerfile.DS020

import rego.v1

import data.lib.cmdutil
import data.lib.docker

deny contains res if {
	some run in docker.run
	arg := cmdutil.to_command_string(run.Value)
	commands := [args | some tokens in sh.parse_commands(arg); args := zypper_args(tokens)]
	some i, args in commands
	is_install(args)
	not cleaned_after(commands, i)
	msg := sprintf("'zypper clean' is missed: '%s'", [arg])
	res := result.new(msg, run)
}

# zypper_args returns the arguments after zypper, also when it is run with sudo
# or by its path (/usr/bin/zypper)
zypper_args(tokens) := array.slice(tokens, 1, count(tokens)) if {
	is_zypper(tokens[0])
}

zypper_args(tokens) := array.slice(tokens, 2, count(tokens)) if {
	tokens[0] == "sudo"
	is_zypper(tokens[1])
}

is_zypper(token) if token == "zypper"

is_zypper(token) if endswith(token, "/zypper")

install_commands := {
	"install", "in",
	"install-new-recommends", "inr",
	"remove", "rm",
	"source-install", "si",
	"patch",
}

clean_commands := {"clean", "cc"}

is_install(args) if positional(args)[0] in install_commands

cleaned_after(commands, i) if {
	some j, args in commands
	j > i
	positional(args)[0] in clean_commands
}

# global options that take their value as the next argument, as in --root /mnt
options_with_value := {
	"-c", "--config",
	"-R", "--root",
	"-D", "--reposd-dir",
	"-C", "--cache-dir",
	"--raw-cache-dir",
	"--solv-cache-dir",
	"--pkg-cache-dir",
	"--installroot",
}

is_option_value(args, i) if {
	i > 0
	args[i - 1] in options_with_value
}

positional(args) := [arg |
	some i, arg in args
	not startswith(arg, "-")
	not is_option_value(args, i)
]
