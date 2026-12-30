package builtin.dockerfile.DS021

import rego.v1

test_denied if {
	r := deny with input as {"Stages": [{"Name": "node:12", "Commands": [
		{
			"Cmd": "from",
			"Value": ["node:12"],
		},
		{
			"Cmd": "run",
			"Value": ["apt-get install python=2.7"],
		},
	]}]}

	count(r) == 1
	r[_].msg == "'-y' flag is missed: 'apt-get install python=2.7'"
}

test_json_array_denied if {
	r := deny with input as {"Stages": [{"Name": "node:12", "Commands": [
		{
			"Cmd": "from",
			"Value": ["node:12"],
		},
		{
			"Cmd": "run",
			"Value": [
				"apt-get",
				"install",
				"apt-utils",
			],
		},
	]}]}

	count(r) == 1
	r[_].msg == "'-y' flag is missed: 'apt-get install apt-utils'"
}

test_allowed if {
	r := deny with input as {"Stages": [{"Name": "node:12", "Commands": [
		{
			"Cmd": "from",
			"Value": ["node:12"],
		},
		{
			"Cmd": "run",
			"Value": ["apt-get -fmy install apt-utils"],
		},
	]}]}

	count(r) == 0
}

test_with_short_flags_behind_allowed if {
	r := deny with input as {"Stages": [{"Name": "node:12", "Commands": [
		{
			"Cmd": "from",
			"Value": ["node:12"],
		},
		{
			"Cmd": "run",
			"Value": ["apt-get install -fmy apt-utils"],
		},
	]}]}

	count(r) == 0
}

test_with_long_flags_behind_allowed if {
	r := deny with input as {"Stages": [{"Name": "node:12", "Commands": [
		{
			"Cmd": "from",
			"Value": ["node:12"],
		},
		{
			"Cmd": "run",
			"Value": ["apt-get install --assume-yes apt-utils"],
		},
	]}]}

	count(r) == 0
}

test_json_array_short_flag_allowed if {
	r := deny with input as {"Stages": [{"Name": "node:12", "Commands": [
		{
			"Cmd": "from",
			"Value": ["node:12"],
		},
		{
			"Cmd": "run",
			"Value": [
				"apt-get",
				"-fmy",
				"install",
				"apt-utils",
			],
		},
	]}]}

	count(r) == 0
}

test_json_array_long_flag_allowed if {
	r := deny with input as {"Stages": [{"Name": "node:12", "Commands": [
		{
			"Cmd": "from",
			"Value": ["node:12"],
		},
		{
			"Cmd": "run",
			"Value": [
				"apt-get",
				"--yes",
				"-q",
				"install",
				"apt-utils",
			],
		},
	]}]}

	count(r) == 0
}

test_chained_allowed if {
	r := deny with input as {"Stages": [{"Name": "node:12", "Commands": [
		{
			"Cmd": "from",
			"Value": ["node:12"],
		},
		{
			"Cmd": "run",
			"Value": ["apt-get update && apt-get -y install apt-utils"],
		},
	]}]}

	count(r) == 0
}

test_flags_after_pkgs_allowed if {
	r := deny with input as {"Stages": [{"Name": "debian:11-slim", "Commands": [
		{
			"Cmd": "from",
			"Value": ["debian:11-slim"],
		},
		{
			"Cmd": "run",
			"Value": ["apt-get update && apt-get install tzdata postgresql-10 -y && rm -rf /var/lib/apt/lists/*"],
		},
	]}]}
	count(r) == 0
}

run_input(cmd) := {"Stages": [{"Name": "debian:12", "Commands": [
	{
		"Cmd": "from",
		"Value": ["debian:12"],
	},
	{
		"Cmd": "run",
		"Value": [cmd],
	},
]}]}

# options with a value (-o key=value) before or after install are skipped,
# and every apt-get install in a command chain is checked
test_option_values_and_chains_denied if {
	every cmd in [
		"apt-get -o Acquire::Retries=3 install curl",
		"apt-get --option=Acquire::Retries=3 install curl",
		"apt-get install -o Dpkg::Options::=--force-confold curl",
		"apt-get update && apt-get install -y curl && apt-get install wget",
		"sudo apt-get install curl",
		"/usr/bin/apt-get install curl",
	] {
		r := deny with input as run_input(cmd)
		count(r) == 1
	}
}

test_yes_after_option_values_and_packages_allowed if {
	every cmd in [
		"apt-get -o Acquire::Retries=3 install -y curl",
		"apt-get install -o Dpkg::Options::=--force-confold -y curl",
		"apt-get install -t bookworm-backports -y curl",
		"apt-get install ${PACKAGES} -y",
		"apt-get -o APT::Get::Assume-Yes=true install curl",
		"apt-get --option=APT::Get::Assume-Yes=true install curl",
		"DEBIAN_FRONTEND=noninteractive apt-get install -qy curl",
		"apt-get update && apt-get upgrade",
	] {
		r := deny with input as run_input(cmd)
		count(r) == 0
	}
}
