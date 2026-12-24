package builtin.dockerfile.DS025

import rego.v1

test_basic_denied if {
	r := deny with input as {"Stages": [
		{"Name": "alpine:3.17", "Commands": [
			{
				"Cmd": "from",
				"Value": ["alpine:3.17"],
			},
			{
				"Cmd": "run",
				"Value": ["apk add python3"],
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
		]},
		{"Name": "alpine:3.15", "Commands": [
			{
				"Cmd": "from",
				"Value": ["alpine:3.4"],
			},
			{
				"Cmd": "run",
				"Value": [""],
			},
		]},
	]}

	count(r) == 1
	r[_].msg == "'--no-cache' is missed: apk add python3"
}

test_deny_run_is_array if {
	r := deny with input as {"Stages": [{"Name": "alpine:3.17", "Commands": [
		{
			"Cmd": "from",
			"Value": ["alpine:3.17"],
		},
		{
			"Cmd": "run",
			"Value": ["apk", "add", "python3"],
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

	count(r) == 1
	r[_].msg == "'--no-cache' is missed: apk add python3"
}

test_wrong_flag_name_denied if {
	r := deny with input as {"Stages": [{"Name": "alpine:3.5", "Commands": [
		{
			"Cmd": "from",
			"Value": ["alpine:3.5"],
		},
		{
			"Cmd": "run",
			"Value": ["apk add --no-cacher bash"],
		},
	]}]}

	count(r) == 1
	r[_].msg == "'--no-cache' is missed: apk add --no-cacher bash"
}

test_last_no_cache_allowed if {
	r := deny with input as {"Stages": [{"Name": "alpine:3.5", "Commands": [
		{
			"Cmd": "from",
			"Value": ["alpine:3.14"],
		},
		{
			"Cmd": "run",
			"Value": ["apk add bash --no-cache"],
		},
	]}]}

	count(r) == 0
}

test_basic_allowed if {
	r := deny with input as {"Stages": [{"Name": "alpine:3.17", "Commands": [
		{
			"Cmd": "from",
			"Value": ["alpine:3.17"],
		},
		{
			"Cmd": "run",
			"Value": ["apk add --no-cache python3"],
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

test_deny_no_cache_flag_with_other_command if {
	r := deny with input as {"Stages": [{"Name": "alpine:3.17", "Commands": [
		{
			"Cmd": "from",
			"Value": ["alpine:3.17"],
		},
		{
			"Cmd": "run",
			"Value": ["apk upgrade --no-cache && apk add python3"],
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

	count(r) == 1
	r[_].msg == "'--no-cache' is missed: apk upgrade --no-cache && apk add python3"
}

test_scripts_run_by_shell[name] if {
	some name, tc in {
		"sh -c denied": {
			"run": {"Value": [`sh -c "apk add curl"`]},
			"expected": 1,
		},
		"sh -c allowed": {
			"run": {"Value": [`sh -c "apk add --no-cache curl"`]},
			"expected": 0,
		},
		"exec form with shell denied": {
			"run": {"JSON": true, "Value": ["/bin/sh", "-c", "apk add curl"]},
			"expected": 1,
		},
		"exec form without shell allowed": {
			"run": {"JSON": true, "Value": ["echo", "run; apk add curl"]},
			"expected": 0,
		},
		"heredoc to shell denied": {
			"run": {"Value": ["sh <<EOF\napk add curl\nEOF"]},
			"expected": 1,
		},
	}

	r := deny with input as {"Stages": [{"Name": "alpine:3.17", "Commands": [object.union({"Cmd": "run"}, tc.run)]}]}
	count(r) == tc.expected
}

test_apk_arguments[name] if {
	some name, tc in {
		"repository before add denied": {"cmd": "apk -X https://dl-cdn.alpinelinux.org/alpine/edge/testing add curl", "expected": 1},
		"repository before add allowed": {"cmd": "apk -X https://dl-cdn.alpinelinux.org/alpine/edge/testing add --no-cache curl", "expected": 0},
		"wrapped denied": {"cmd": "sudo apk add curl", "expected": 1},
		"virtual package denied": {"cmd": "apk add --virtual .build-deps gcc", "expected": 1},
		"variable after add denied": {"cmd": "apk add $PKGS", "expected": 1},
		"variable before add allowed": {"cmd": "apk $APK_OPTS add curl", "expected": 0},
		"variable after option value allowed": {"cmd": "apk -X https://repo ${APK_OPTS} add curl", "expected": 0},
		"other subcommand allowed": {"cmd": "apk info curl", "expected": 0},
		"package named like a command allowed": {"cmd": "apk info add", "expected": 0},
		"apk-tools 3 option before add denied": {"cmd": "apk --repository-config /etc/apk/repo.conf add curl", "expected": 1},
		"grouped short options before add denied": {"cmd": "apk -qX https://repo add curl", "expected": 1},
	}

	r := deny with input as {"Stages": [{"Name": "alpine:3.20", "Commands": [{"Cmd": "run", "Value": [tc.cmd]}]}]}
	count(r) == tc.expected
}
