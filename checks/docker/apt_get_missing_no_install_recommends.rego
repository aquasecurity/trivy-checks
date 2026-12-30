# METADATA
# title: "'apt-get' missing '--no-install-recommends'"
# description: "'apt-get' install should use '--no-install-recommends' to minimize image size."
# scope: package
# related_resources:
# - https://docs.docker.com/develop/develop-images/dockerfile_best-practices/
# schemas:
# - input: schema["dockerfile"]
# custom:
#   id: DS-0029
#   long_id: docker-use-apt-no-install-recommends
#   aliases:
#     - AVD-DS-0029
#     - DS029
#     - use-apt-no-install-recommends
#     - docker-use-apt-no-install-recommends
#   severity: HIGH
#   recommended_action: "Add '--no-install-recommends' flag to 'apt-get'"
#   input:
#     selector:
#     - type: dockerfile
#   examples: checks/docker/apt_get_missing_no_install_recommends.yaml
package builtin.dockerfile.DS029

import rego.v1

import data.lib.cmdutil
import data.lib.docker

deny contains res if {
	some run in docker.run
	arg := cmdutil.to_command_string(run.Value)
	some tokens in sh.parse_commands(arg)
	args := apt_get_args(tokens)
	positional(args)[0] == "install"
	not skips_recommends(args)
	msg := sprintf("'--no-install-recommends' flag is missed: '%s'", [arg])
	res := result.new(msg, run)
}

# apt_get_args returns the arguments after apt-get, also when it is run with sudo
# or by its path (/usr/bin/apt-get)
apt_get_args(tokens) := array.slice(tokens, 1, count(tokens)) if {
	is_apt_get(tokens[0])
}

apt_get_args(tokens) := array.slice(tokens, 2, count(tokens)) if {
	tokens[0] == "sudo"
	is_apt_get(tokens[1])
}

is_apt_get(token) if token == "apt-get"

is_apt_get(token) if endswith(token, "/apt-get")

# options that take their value as the next argument, as in -o Dpkg::Options::=--force-confold
options_with_value := {"-o", "--option", "-c", "--config-file", "-t", "--target-release", "-a", "--host-architecture"}

is_option_value(args, i) if {
	i > 0
	args[i - 1] in options_with_value
}

positional(args) := [arg |
	some i, arg in args
	not startswith(arg, "-")
	not is_option_value(args, i)
]

skips_recommends(args) if {
	some i, arg in args
	not is_option_value(args, i)
	arg == "--no-install-recommends"
}

# a configuration option that turns off APT::Install-Recommends has the same effect
skips_recommends(args) if {
	some i, arg in args
	is_option_value(args, i)
	no_recommends_option(arg)
}

skips_recommends(args) if {
	some arg in args
	startswith(arg, "--option=")
	no_recommends_option(substring(arg, count("--option="), -1))
}

no_recommends_option(value) if regex.match(`(?i)^apt::install-recommends=(false|no|0|off)$`, value)
