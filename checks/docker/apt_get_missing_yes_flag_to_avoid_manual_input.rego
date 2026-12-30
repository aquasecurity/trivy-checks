# METADATA
# title: "'apt-get' missing '-y' to avoid manual input"
# description: "'apt-get' calls should use the flag '-y' to avoid manual user input."
# scope: package
# related_resources:
# - https://docs.docker.com/engine/reference/builder/#run
# schemas:
# - input: schema["dockerfile"]
# custom:
#   id: DS-0021
#   long_id: docker-use-apt-auto-confirm
#   aliases:
#     - AVD-DS-0021
#     - DS021
#     - use-apt-auto-confirm
#     - docker-use-apt-auto-confirm
#   severity: HIGH
#   recommended_action: "Add '-y' flag to 'apt-get'"
#   input:
#     selector:
#     - type: dockerfile
#   examples: checks/docker/apt_get_missing_yes_flag_to_avoid_manual_input.yaml
package builtin.dockerfile.DS021

import rego.v1

import data.lib.cmdutil
import data.lib.docker

deny contains res if {
	some run in docker.run
	arg := cmdutil.to_command_string(run.Value)
	some tokens in sh.parse_commands(arg)
	args := apt_get_args(tokens)
	positional(args)[0] == "install"
	not assumes_yes(args)
	msg := sprintf("'-y' flag is missed: '%s'", [arg])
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

assumes_yes(args) if {
	some i, arg in args
	not is_option_value(args, i)
	yes_flag(arg)
}

# a configuration option that sets APT::Get::Assume-Yes also answers yes
assumes_yes(args) if {
	some i, arg in args
	is_option_value(args, i)
	assume_yes_option(arg)
}

assumes_yes(args) if {
	some arg in args
	startswith(arg, "--option=")
	assume_yes_option(substring(arg, count("--option="), -1))
}

yes_flag(arg) if arg in {"--yes", "--assume-yes"}

# -y, also combined with other short flags, as in -qy or -fmy
yes_flag(arg) if regex.match(`^-[a-zA-Z]*y[a-zA-Z]*$`, arg)

assume_yes_option(value) if regex.match(`(?i)^apt::get::assume-yes=(true|yes|1|on)$`, value)
