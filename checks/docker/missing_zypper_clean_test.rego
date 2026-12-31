package builtin.dockerfile.DS020

import rego.v1

test_denied if {
	r := deny with input as {"Stages": [{"Name": "busybox:1.0", "Commands": [
		{
			"Cmd": "from",
			"Value": ["busybox:1.0"],
		},
		{
			"Cmd": "run",
			"Value": ["zypper install"],
		},
		{
			"Cmd": "healthcheck",
			"Value": [
				"CMD",
				"curl --fail http://localhost:3000 || exit 1",
			],
		},
	]}]}

	count(r) == 1
	r[_].msg == "'zypper clean' is missed: 'zypper install'"
}

test_patch_denied if {
	r := deny with input as {"Stages": [{"Name": "busybox:1.0", "Commands": [
		{
			"Cmd": "from",
			"Value": ["busybox:1.0"],
		},
		{
			"Cmd": "run",
			"Value": ["zypper patch bash"],
		},
		{
			"Cmd": "healthcheck",
			"Value": [
				"CMD",
				"curl --fail http://localhost:3000 || exit 1",
			],
		},
	]}]}

	count(r) == 1
	r[_].msg == "'zypper clean' is missed: 'zypper patch bash'"
}

test_wrong_order_of_commands_denied if {
	r := deny with input as {"Stages": [{"Name": "alpine:3.5", "Commands": [
		{
			"Cmd": "from",
			"Value": ["alpine:3.5"],
		},
		{
			"Cmd": "run",
			"Value": ["zypper cc && zypper remove bash"],
		},
	]}]}

	count(r) == 1
	r[_].msg == "'zypper clean' is missed: 'zypper cc && zypper remove bash'"
}

test_multiple_install_denied if {
	r := deny with input as {"Stages": [{"Name": "alpine:3.5", "Commands": [
		{
			"Cmd": "from",
			"Value": ["alpine:3.5"],
		},
		{
			"Cmd": "run",
			"Value": ["zypper install bash && zypper clean && zypper remove bash"],
		},
	]}]}

	count(r) == 1
	r[_].msg == "'zypper clean' is missed: 'zypper install bash && zypper clean && zypper remove bash'"
}

test_multiple_install_allowed if {
	r := deny with input as {"Stages": [{"Name": "alpine:3.5", "Commands": [
		{
			"Cmd": "from",
			"Value": ["alpine:3.5"],
		},
		{
			"Cmd": "run",
			"Value": ["zypper install bash && zypper clean && zypper remove bash&& zypper cc"],
		},
	]}]}

	count(r) == 0
}

test_basic_allowed if {
	r := deny with input as {"Stages": [{"Name": "alpine:3.5", "Commands": [
		{
			"Cmd": "from",
			"Value": ["alpine:3.5"],
		},
		{
			"Cmd": "run",
			"Value": ["zypper install bash && zypper clean"],
		},
		{
			"Cmd": "run",
			"Value": ["pip install --no-cache-dir -r /usr/src/app/requirements.txt"],
		},
		{
			"Cmd": "cmd",
			"Value": [
				"python",
				"/usr/src/app/app.py",
			],
		},
	]}]}

	count(r) == 0
}

run_input(cmd) := {"Stages": [{"Name": "opensuse/leap:15.6", "Commands": [
	{
		"Cmd": "from",
		"Value": ["opensuse/leap:15.6"],
	},
	{
		"Cmd": "run",
		"Value": [cmd],
	},
]}]}

test_options_before_install_denied if {
	every cmd in [
		"zypper -n in curl",
		"zypper --non-interactive --gpg-auto-import-keys in -y curl",
		"zypper --root /mnt in -y curl",
		"sudo zypper install -y curl",
		"/usr/bin/zypper install -y curl",
		"zypper install -y curl && zypper clean && zypper -n in wget",
	] {
		r := deny with input as run_input(cmd)
		count(r) == 1
	}
}

test_options_before_clean_and_other_commands_allowed if {
	every cmd in [
		"zypper -n install curl && zypper -n clean -a",
		"zypper -n in curl && zypper --non-interactive cc --all",
		"/usr/bin/zypper install -y curl && /usr/bin/zypper clean",
		"zypper info bash",
		"zypper removerepo oss",
		"zypper patches",
		"zypper -n refresh",
	] {
		r := deny with input as run_input(cmd)
		count(r) == 0
	}
}
