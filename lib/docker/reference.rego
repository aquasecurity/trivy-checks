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
# after the substitution, such as one with a pattern modifier like ${VAR#word}.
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
_global_args := _arg_defaults(input.Stages[0]) if {
	not _has_from(input.Stages[0])
} else := {}

_has_from(stage) if {
	some instruction in stage.Commands
	instruction.Cmd == "from"
}

# _arg_defaults maps every ARG of the stage that has a default value to this
# value. An ARG without a default value is unset. If an ARG is declared more
# than once, the last default value wins, as in BuildKit.
_arg_defaults(stage) := {name: value |
	some i, [name, value] in args
	not _declared_later(args, i, name)
} if {
	args := [arg |
		some instruction in stage.Commands
		instruction.Cmd == "arg"
		some raw in instruction.Value
		arg := _parse_arg(raw)
	]
}

_declared_later(args, i, name) if {
	some j, [other, _] in args
	j > i
	other == name
}

_parse_arg(raw) := [substring(raw, 0, i), trim(substring(raw, i + 1, -1), "\"")] if {
	i := indexof(raw, "=")
	i >= 0
}

# Groups: 1 and 2 are the name and the modifier of ${VAR...}, 3 is the name of $VAR.
_var_pattern := `\$\{([a-zA-Z_][a-zA-Z0-9_]*)([^}]*)\}|\$([a-zA-Z_][a-zA-Z0-9_]*)`

# _substitute_vars replaces the variables with global ARGs. A variable with a
# modifier that is not supported stays in the string.
_substitute_vars(s) := concat("", [concat("", [part, _var_value(vars, i)]) |
	some i, part in regex.split(_var_pattern, s)
]) if {
	vars := regex.find_all_string_submatch_n(_var_pattern, s, -1)
}

_var_value(vars, i) := value if {
	value := _expand(vars[i])
} else := vars[i][0] if {
	i < count(vars)
} else := ""

_expand(var) := object.get(_global_args, var[3], "") if var[3] != ""

_expand(var) := object.get(_global_args, var[1], "") if {
	var[1] != ""
	var[2] == ""
}

# ${VAR:-word} and ${VAR-word} give the word if VAR has no value, and
# ${VAR:+word} and ${VAR+word} give the word if VAR has a value. Without the
# colon, an empty value counts as a value.
_expand(var) := value if {
	var[1] != ""
	[[_, op, word]] := regex.find_all_string_submatch_n(`^(:?[-+])(.*)$`, var[2], 1)
	value := _apply_modifier(var[1], op, word)
}

_apply_modifier(name, op, word) := _global_args[name] if {
	op in {":-", "-"}
	_has_value(name, op)
} else := word if {
	op in {":-", "-"}
} else := word if {
	_has_value(name, op)
} else := ""

_has_value(name, op) if {
	startswith(op, ":")
	_global_args[name] != ""
}

_has_value(name, op) if {
	not startswith(op, ":")
	name in object.keys(_global_args)
}
