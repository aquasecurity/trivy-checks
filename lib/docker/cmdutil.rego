# METADATA
# custom:
#   library: true
#   input:
#     selector:
#     - type: dockerfile
package lib.cmdutil

import rego.v1

# Deprecated: use tool_args, which also finds the tool by its path or after a
# wrapper, as in "sudo /sbin/apk add curl".
is_tool(tokens, tool) if tokens[0] == tool

# Deprecated: use operands, which skips option values, as in
# "apt-get -t bookworm-backports install curl", where this function takes the
# release as the command.
is_command(tokens, command) if {
	no_flags := [t | some t in tokens; not startswith(t, "-")]
	no_flags[1] == command
}

has_flag(tokens, flag) if {
	some token in tokens
	flag == token
}

to_command_string(value) := concat(" ", value)

# The simple commands that an instruction in the shell or exec form, such as
# RUN, CMD or ENTRYPOINT, runs, in order. Each command is an array of words
# as sh.parse_commands returns them, with quotes kept.
commands(instruction) := _argv_commands(instruction.Value) if {
	instruction.JSON
}

commands(instruction) := _script_commands(to_command_string(instruction.Value)) if {
	not instruction.JSON
}

# The commands of a shell script. A script passed to a shell with -c or in
# a heredoc on its stdin is parsed too, and its commands follow the shell
# command. Nested scripts are parsed two levels deep. A script that is not
# valid shell gives no commands.
_script_commands(script) := array.concat(
	_parse_expand_twice(script),
	[cmd | some body in _heredoc_scripts(script); some cmd in _parse_expand_once(body)],
)

# The commands of arguments that run without a shell. The arguments are one
# command, and a shell among them runs its -c script.
_argv_commands(argv) := array.concat(
	[argv],
	[cmd | i := _script_index(argv); some cmd in _script_commands(argv[i])],
)

# The commands of a script. Each command is followed by the commands of its
# own -c script, two levels deep or one. Rego has no recursion, so each level
# is a separate function.
_parse_expand_twice(script) := [c | some cmd in sh.parse_commands(script); some c in _expand_twice(cmd)]

_expand_twice(cmd) := array.concat([cmd], [c | some script in _scripts(cmd); some c in _parse_expand_once(script)])

_parse_expand_once(script) := [c | some cmd in sh.parse_commands(script); some c in _expand_once(cmd)]

_expand_once(cmd) := array.concat([cmd], [c | some script in _scripts(cmd); some c in sh.parse_commands(script)])

_scripts(cmd) := [_unquote(cmd[i]) | i := _script_index(cmd)]

_shells := {"sh", "bash", "dash", "ash", "zsh", "ksh", "mksh"}

# Commands that run the rest of their arguments as another command.
_wrappers := {"sudo", "env", "exec", "nohup", "nice", "timeout", "stdbuf", "xargs", "chroot", "gosu", "su-exec"}

_basename(path) := regex.replace(path, `^.*/`, "")

# The index of a program from names that the command runs. The program is
# the command itself or is run by a wrapper, as in "sudo /sbin/apk add curl".
# In other commands the name is an argument, as in "echo apk add curl" or
# "useradd -s /bin/bash -c comment user". After a wrapper, an assignment as in
# "env SHELL=/bin/bash sh" and the value of -s or --shell of another command
# as in "sudo useradd -s /bin/bash -c comment user" are arguments too.
_program_index(tokens, names) := 0 if {
	_basename(tokens[0]) in names
}

_program_index(tokens, names) := i if {
	not _basename(tokens[0]) in names
	_basename(tokens[0]) in _wrappers
	i := min({i |
		some i, token in tokens
		i > 0
		not startswith(token, "-")
		not contains(token, "=")
		not _shell_option_value(tokens, i)
		_basename(token) in names
	})
}

# The token is the value of -s or --shell of a command run by the wrapper, as
# in "sudo useradd -s /bin/bash". The -s of the wrapper itself takes no value,
# as in "sudo -s apk add curl".
_shell_option_value(tokens, i) if {
	tokens[i - 1] in {"-s", "--shell"}
	some k, token in tokens
	k > 0
	k < i - 1
	not startswith(token, "-")
}

_shell_index(tokens) := _program_index(tokens, _shells)

# Shell options whose value is the next argument. The shell takes the value
# of o or O also from a group of short options, as in "-euxo pipefail".
# Options of bash 5.2, https://www.gnu.org/software/bash/manual/bash.html#Invoking-Bash.
# Other shells in _shells take -o the same way.
_takes_value(token) if token in {"--rcfile", "--init-file"}

_takes_value(token) if regex.match(`^[-+][a-zA-Z]*[oO][a-zA-Z]*$`, token)

_shell_values(tokens, i) := {v | some j, token in tokens; j > i; _takes_value(token); v := j + 1}

_is_option(token) if startswith(token, "-")

_is_option(token) if startswith(token, "+")

# The index of the first operand after the shell options.
_shell_operand_index(tokens, i) := min({k |
	some k, token in tokens
	k > i
	not k in _shell_values(tokens, i)
	not _is_option(token)
})

_options_end(tokens, i) := _shell_operand_index(tokens, i)

_options_end(tokens, i) := count(tokens) if {
	not _shell_operand_index(tokens, i)
}

_has_shell_flag(tokens, i, flag) if {
	some j, token in tokens
	j > i
	j < _options_end(tokens, i)
	not j in _shell_values(tokens, i)
	regex.match(sprintf(`^-[a-zA-Z]*%s[a-zA-Z]*$`, [flag]), token)
}

# The index of the script in "sh -c script", with options such as -e or
# "-o pipefail" before it and short options combined as in "-ec".
_script_index(tokens) := k if {
	i := _shell_index(tokens)
	k := _shell_operand_index(tokens, i)
	_has_shell_flag(tokens, i, "c")
}

# A shell reads its script from stdin when it gets no script file or with -s.
_reads_stdin(tokens) if {
	i := _shell_index(tokens)
	not _has_shell_flag(tokens, i, "c")
	not _shell_operand_index(tokens, i)
}

_reads_stdin(tokens) if {
	i := _shell_index(tokens)
	not _has_shell_flag(tokens, i, "c")
	_has_shell_flag(tokens, i, "s")
}

_unquote(word) := inner if {
	some m in regex.find_all_string_submatch_n(`^'([^']*)'$`, word, 1)
	inner := m[1]
}

# In double quotes a backslash escapes only $, `, ", \ and a newline.
_unquote(word) := concat(`\`, [part |
	some raw in split(m[1], `\\`)
	part := strings.replace_n({`\$`: "$", "\\`": "`", `\"`: `"`, "\\\n": ""}, raw)
]) if {
	some m in regex.find_all_string_submatch_n(`(?s)^"((?:[^"\\]|\\.)*)"$`, word, 1)
}

_unquote(word) := word if {
	not regex.match(`^['"]`, word)
}

# The character before "<<" keeps a here-string "<<<" from matching.
_heredoc_pattern := `(^|[^<])<<(-?)\s*["']?([A-Za-z_][A-Za-z0-9_]*)["']?`

# The body of a heredoc that runs in a shell. Trivy gives such a RUN as the
# first line, the body and the delimiter.
_heredoc_scripts(value) := [script |
	lines := split(value, "\n")
	heredocs := regex.find_all_string_submatch_n(_heredoc_pattern, lines[0], -1)
	count(heredocs) == 1
	[_, _, strip, delimiter] := heredocs[0]
	end := min({k | some k, line in lines; k > 0; _heredoc_line(line, strip) == delimiter})
	body := [_heredoc_line(line, strip) | some k, line in lines; k > 0; k < end]
	_runs_in_shell(sh.parse_commands(regex.replace(lines[0], _heredoc_pattern, "${1} ")), body)
	script := concat("\n", body)
]

# The first line passes the heredoc to a shell, as in "bash -e <<EOF" or
# "<<EOF bash".
_runs_in_shell(head, _) if {
	count(head) == 1
	_reads_stdin(head[0])
}

# The heredoc is the whole instruction and runs as a file, as in "RUN <<EOF"
# with a body that starts with "#!/bin/sh" or "#!/usr/bin/env bash".
_runs_in_shell([], body) if {
	startswith(body[0], "#!")
	_shell_index(regex.split(`\s+`, trim_space(substring(body[0], 2, -1))))
}

_heredoc_line(line, "") := line

_heredoc_line(line, "-") := trim_left(line, "\t")

# The arguments after a tool in a command. The tool can be given by its path
# or run by a wrapper, as in "sudo /usr/bin/apk add curl".
tool_args(tokens, tool) := array.slice(tokens, i + 1, count(tokens)) if {
	i := _program_index(tokens, {tool})
}

# The arguments of a tool that are not options or option values, such as the
# subcommand and the packages in "apt-get -t bookworm-backports install curl".
# value_options are the options of the tool whose value is the next argument.
# A variable before the first operand is skipped, because it usually holds
# options, as in "apt-get $APT_OPTS install curl".
operands(args, value_options) := [args[i] |
	some i in _operand_indexes(args, value_options)
	i >= _first_operand(args, value_options)
]

# A variable stands before the first operand, so the options are not known.
# It can be an option or an option value, as in "-o $APT_OPT".
has_variable_options(args, value_options) if {
	some i, arg in args
	i < _first_operand(args, value_options)
	is_variable(arg)
}

# A word that is only a variable, as in $OPTS or "${OPTS}". The shell expands
# it to words that are not known.
is_variable(word) if regex.match(`^"?\$(\{[^}]*\}|[A-Za-z_][A-Za-z0-9_]*)"?$`, word)

_option_values(args, value_options) := {j | some i, arg in args; arg in value_options; j := i + 1}

_operand_indexes(args, value_options) := [i |
	some i, arg in args
	not i in _option_values(args, value_options)
	not startswith(arg, "-")
]

_first_operand(args, value_options) := min({i |
	some i in _operand_indexes(args, value_options)
	not is_variable(args[i])
})
