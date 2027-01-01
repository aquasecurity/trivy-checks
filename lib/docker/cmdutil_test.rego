package lib.cmdutil_test

import rego.v1

import data.lib.cmdutil

cmd := ["apk", "-q", "add", "--no-cache", "bash"]

test_is_tool if {
	cmdutil.is_tool(cmd, "apk")
	not cmdutil.is_tool(cmd, "apt")
}

test_is_command if {
	cmdutil.is_command(cmd, "add")
	not cmdutil.is_command(cmd, "apk")
	not cmdutil.is_command(cmd, "bash")
}

test_has_flag if {
	cmdutil.has_flag(cmd, "--no-cache")
	not cmdutil.has_flag(cmd, "--foo")
}

test_commands[name] if {
	some name, tc in {
		"shell form": {
			"instruction": {"Value": ["apt-get update && apt-get install -y curl"]},
			"expected": [["apt-get", "update"], ["apt-get", "install", "-y", "curl"]],
		},
		"sh -c in shell form": {
			"instruction": {"Value": [`sh -c "cd /app && make"`]},
			"expected": [["sh", "-c", `"cd /app && make"`], ["cd", "/app"], ["make"]],
		},
		"shell options before script": {
			"instruction": {"Value": [`sudo bash -o pipefail -ec 'curl -fsS x | sh'`]},
			"expected": [
				["sudo", "bash", "-o", "pipefail", "-ec", `'curl -fsS x | sh'`],
				["curl", "-fsS", "x"],
				["sh"],
			],
		},
		"escapes in double quotes": {
			"instruction": {"Value": [`sh -c "echo \"a b\" \$HOME \\x"`]},
			"expected": [
				["sh", "-c", `"echo \"a b\" \$HOME \\x"`],
				["echo", `"a b"`, "$HOME", `\x`],
			],
		},
		"third level is not parsed": {
			"instruction": {"Value": [`sh -c "bash -c 'sh -c \"cd /x\"'"`]},
			"expected": [
				["sh", "-c", `"bash -c 'sh -c \"cd /x\"'"`],
				["bash", "-c", `'sh -c "cd /x"'`],
				["sh", "-c", `"cd /x"`],
			],
		},
		"grouped o option before script": {
			"instruction": {"Value": [`bash -euxo pipefail -c "apt-get update"`]},
			"expected": [["bash", "-euxo", "pipefail", "-c", `"apt-get update"`], ["apt-get", "update"]],
		},
		"shell path as argument": {
			"instruction": {"Value": [`useradd -s /bin/bash -c "sudo user" builder`]},
			"expected": [["useradd", "-s", "/bin/bash", "-c", `"sudo user"`, "builder"]],
		},
		"shell path as argument after wrapper": {
			"instruction": {"Value": [`sudo useradd -m -s /bin/bash -c "Jenkins user" jenkins`]},
			"expected": [["sudo", "useradd", "-m", "-s", "/bin/bash", "-c", `"Jenkins user"`, "jenkins"]],
		},
		"exec form": {
			"instruction": {"JSON": true, "Value": ["echo", "a; sudo b"]},
			"expected": [["echo", "a; sudo b"]],
		},
		"exec form with shell": {
			"instruction": {"JSON": true, "Value": ["/bin/sh", "-c", "cd /app && make"]},
			"expected": [["/bin/sh", "-c", "cd /app && make"], ["cd", "/app"], ["make"]],
		},
		"exec form with grouped o option": {
			"instruction": {"JSON": true, "Value": ["/bin/bash", "-eo", "pipefail", "-c", "apk add curl"]},
			"expected": [["/bin/bash", "-eo", "pipefail", "-c", "apk add curl"], ["apk", "add", "curl"]],
		},
		"exec form with shell and heredoc": {
			"instruction": {"JSON": true, "Value": ["sh", "-c", "bash <<EOF\ncd /app\nEOF"]},
			"expected": [["sh", "-c", "bash <<EOF\ncd /app\nEOF"], ["bash"], ["cd", "/app"]],
		},
		"assignment before shell": {
			"instruction": {"Value": [`env SHELL=/bin/bash sh -c 'apk add curl'`]},
			"expected": [["env", "SHELL=/bin/bash", "sh", "-c", `'apk add curl'`], ["apk", "add", "curl"]],
		},
		"heredoc to shell": {
			"instruction": {"Value": ["bash -e <<EOF\napt-get install curl\nEOF"]},
			"expected": [["bash", "-e"], ["apt-get", "install", "curl"]],
		},
		"heredoc with tabs to shell": {
			"instruction": {"Value": ["<<-\"EOF\" bash\n\tcd /app\n\tEOF"]},
			"expected": [["bash"], ["cd", "/app"]],
		},
		"heredoc with shell shebang": {
			"instruction": {"Value": ["<<EOF\n#!/usr/bin/env bash\napk add curl\nEOF"]},
			"expected": [["apk", "add", "curl"]],
		},
		"heredoc with other shebang": {
			"instruction": {"Value": ["<<EOF\n#!/usr/bin/python3\nprint(1)\nEOF"]},
			"expected": [],
		},
		"heredoc to another command": {
			"instruction": {"Value": ["cat <<EOF >/run.sh\nsudo x\nEOF"]},
			"expected": [["cat"]],
		},
		"heredoc to shell with script file": {
			"instruction": {"Value": ["bash run.sh <<EOF\nsudo x\nEOF"]},
			"expected": [["bash", "run.sh"]],
		},
		"invalid shell": {
			"instruction": {"Value": ["echo `x"]},
			"expected": [],
		},
	}

	cmdutil.commands(tc.instruction) == tc.expected
}

test_operands[name] if {
	some name, tc in {
		"wrapped tool by path": {
			"tokens": ["sudo", "/sbin/apk", "-X", "https://repo", "add", "curl"],
			"tool": "apk",
			"value_options": {"-X"},
			"operands": ["add", "curl"],
			"has_variable_options": false,
		},
		"wrapper with its own -s": {
			"tokens": ["sudo", "-s", "apk", "add", "curl"],
			"tool": "apk",
			"value_options": set(),
			"operands": ["add", "curl"],
			"has_variable_options": false,
		},
		"variable before subcommand": {
			"tokens": ["apk", "$APK_OPTS", "add", "curl"],
			"tool": "apk",
			"value_options": set(),
			"operands": ["add", "curl"],
			"has_variable_options": true,
		},
		"variable option value": {
			"tokens": ["apt-get", "-o", "${APT_OPT}", "install", "curl"],
			"tool": "apt-get",
			"value_options": {"-o"},
			"operands": ["install", "curl"],
			"has_variable_options": true,
		},
		"variable after subcommand": {
			"tokens": ["apk", "add", "--no-cache", "$PKGS"],
			"tool": "apk",
			"value_options": set(),
			"operands": ["add", "$PKGS"],
			"has_variable_options": false,
		},
	}

	args := cmdutil.tool_args(tc.tokens, tc.tool)
	cmdutil.operands(args, tc.value_options) == tc.operands
	has_variable_options(args, tc.value_options) == tc.has_variable_options
}

test_tool_as_argument[name] if {
	some name, tokens in {
		"argument of another command": ["echo", "apk", "add", "curl"],
		"command in a container": ["docker", "run", "--rm", "alpine", "apk", "add", "curl"],
	}

	not cmdutil.tool_args(tokens, "apk")
}

default has_variable_options(_, _) := false

has_variable_options(args, value_options) if cmdutil.has_variable_options(args, value_options)
