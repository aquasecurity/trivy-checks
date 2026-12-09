# METADATA
# title: "'apk add' is missing '--no-cache'"
# description: "You should use 'apk add' with '--no-cache' to clean package cached data and reduce image size."
# scope: package
# schemas:
# - input: schema["dockerfile"]
# related_resources:
# - https://github.com/gliderlabs/docker-alpine/blob/master/docs/usage.md#disabling-cache
# custom:
#   id: DS-0025
#   long_id: docker-purge-apk-package-cache
#   aliases:
#     - AVD-DS-0025
#     - DS025
#     - purge-apk-package-cache
#     - docker-purge-apk-package-cache
#   severity: HIGH
#   recommended_action: "Add '--no-cache' to 'apk add' in Dockerfile"
#   input:
#     selector:
#     - type: dockerfile
#   examples: checks/docker/missing_apk_no_cache.yaml
package builtin.dockerfile.DS025

import rego.v1

import data.lib.cmdutil
import data.lib.docker

deny contains res if {
	some run in docker.run
	raw_cmd := cmdutil.to_command_string(run.Value)
	some tokens in cmdutil.commands(run)
	args := cmdutil.tool_args(tokens, "apk")
	i := command_index(args)
	args[i] == "add"
	not cmdutil.has_flag(args, "--no-cache")
	not variable_before(args, i)
	msg := sprintf("'--no-cache' is missed: %s", [raw_cmd])
	res := result.new(msg, run)
}

# apk takes the first word that is not an option and names an apk command as
# the command, so the option values before it need no list, as in
# "apk -X <repo> add curl". See deduce_applet in apk-tools 2.14 and
# parse_options in apk-tools 3.0:
# https://gitlab.alpinelinux.org/alpine/apk-tools/-/blob/v2.14.4/src/apk.c#L338
# https://gitlab.alpinelinux.org/alpine/apk-tools/-/blob/v3.0.11/src/apk.c#L553
command_index(args) := min({i | some i, arg in args; not startswith(arg, "-"); arg in apk_commands})

# A variable before the command can hold --no-cache, as in "apk $APK_OPTS add curl".
variable_before(args, i) if {
	some j, arg in args
	j < i
	cmdutil.is_variable(arg)
}

# The commands of apk-tools 2.14 and 3.0, one per src/app_*.c file:
# https://gitlab.alpinelinux.org/alpine/apk-tools/-/tree/v2.14.4/src
# https://gitlab.alpinelinux.org/alpine/apk-tools/-/tree/v3.0.11/src
apk_commands := {
	"add", "del", "fix", "update", "upgrade", "cache",
	"info", "list", "dot", "policy", "search", "query",
	"index", "fetch", "manifest", "verify", "extract",
	"mkndx", "mkpkg", "adbsign", "adbdump", "adbgen",
	"audit", "stats", "version", "convdb", "convndx",
}
