# METADATA
# title: "'dnf clean all' missing"
# description: "Cached package data should be cleaned after installation to reduce image size."
# scope: package
# schemas:
# - input: schema["dockerfile"]
# related_resources:
# - https://docs.docker.com/develop/develop-images/dockerfile_best-practices/
# custom:
#   id: DS-0019
#   long_id: docker-purge-dnf-package-cache
#   aliases:
#     - AVD-DS-0019
#     - DS019
#     - purge-dnf-package-cache
#     - docker-purge-dnf-package-cache
#   severity: HIGH
#   recommended_action: "Add 'dnf clean all' to Dockerfile"
#   input:
#     selector:
#     - type: dockerfile
#   examples: checks/docker/missing_dnf_clean_all.yaml
package builtin.dockerfile.DS019

import rego.v1

import data.lib.cmdutil
import data.lib.docker

deny contains res if {
	some run in docker.run
	arg := cmdutil.to_command_string(run.Value)
	commands := [args | some tokens in sh.parse_commands(arg); args := dnf_args(tokens)]
	some i, args in commands
	is_install(args)
	not cleaned_after(commands, i)
	msg := sprintf("'dnf clean all' is missed: %s", [arg])
	res := result.new(msg, run)
}

# dnf_args returns the arguments after dnf, also when it is run with sudo
# or by its path (/usr/bin/dnf)
dnf_args(tokens) := array.slice(tokens, 1, count(tokens)) if {
	is_dnf(tokens[0])
}

dnf_args(tokens) := array.slice(tokens, 2, count(tokens)) if {
	tokens[0] == "sudo"
	is_dnf(tokens[1])
}

is_dnf(token) if token == "dnf"

is_dnf(token) if endswith(token, "/dnf")

install_commands := {"install", "in", "reinstall", "rei", "install-n", "install-na", "install-nevra"}

is_install(args) if positional(args)[0] in install_commands

is_clean_all(args) if {
	pos := positional(args)
	pos[0] == "clean"
	"all" in array.slice(pos, 1, count(pos))
}

cleaned_after(commands, i) if {
	some j, args in commands
	j > i
	is_clean_all(args)
}

# options that take their value as the next argument, as in --enablerepo epel
options_with_value := {
	"-c", "--config",
	"-d", "--debuglevel",
	"-e", "--errorlevel",
	"-R", "--randomwait",
	"-x", "--exclude",
	"--releasever",
	"--installroot",
	"--enablerepo",
	"--disablerepo",
	"--repo", "--repoid",
	"--setopt",
	"--forcearch",
	"--color",
	"--destdir", "--downloaddir",
	"--comment",
	"--rpmverbosity",
	"--repofrompath",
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
