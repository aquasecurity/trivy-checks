# METADATA
# custom:
#   library: true
#   input:
#     selector:
#     - type: dockerfile
package lib.reference

import rego.v1

# parse_from returns the image reference of a FROM instruction as an object
# with the name, and with the tag and the digest if the reference has them.
# Global ARGs are substituted first, and a variable without a value becomes
# an empty string. It is undefined if the reference still has a variable
# after the substitution.
parse_from(from) := parse(ref) if {
	ref := _substitute_vars(from.Value[0])
	not contains(ref, "$")
}

# parse splits a reference such as registry:5000/repo/name:tag@sha256:hex
# into the name, the tag and the digest. The tag is read only from the part
# before "@".
parse(ref) := object.union(_parse_name_and_tag(substring(ref, 0, i)), {"digest": substring(ref, i + 1, -1)}) if {
	i := indexof(ref, "@")
	i >= 0
} else := _parse_name_and_tag(ref)

# The tag follows the last colon. A colon before a slash separates a registry port, not a tag.
_parse_name_and_tag(s) := {"name": m[1], "tag": m[2]} if {
	[m] := regex.find_all_string_submatch_n(`^(.*):([^:/]*)$`, s, 1)
} else := {"name": s}

# FROM can only use ARGs declared before the first FROM.
# see https://docs.docker.com/build/building/variables/#scoping
_global_args := _stage_args(input.Stages[0]) if {
	not _has_from(input.Stages[0])
} else := {}

_has_from(stage) if {
	some instruction in stage.Commands
	instruction.Cmd == "from"
}

_stage_args(stage) := {name: def_value |
	some instruction in stage.Commands
	instruction.Cmd == "arg"
	[name, def_value] = _parse_arg(instruction.Value[0])
}

_parse_arg(raw) := [name, trim(def_value, "\"")] if {
	[name, def_value] := regex.split(`\s*=\s*`, raw)
} else := [raw, ""]

_var_pattern := `\$\{[^}]+\}|\$[a-zA-Z_][a-zA-Z0-9_]*`

_substitute_vars(s) := strings.replace_n(patterns, s) if {
	patterns := {var_ref: value |
		some var_ref in regex.find_n(_var_pattern, s, -1)
		value := object.get(_global_args, _var_name(var_ref), "")
	}
}

_var_name(s) := substring(s, 2, count(s) - 3) if startswith(s, "${")

_var_name(s) := substring(s, 1, count(s) - 1) if not startswith(s, "${")
