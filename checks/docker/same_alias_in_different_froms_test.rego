package builtin.dockerfile.DS012

import rego.v1

test_basic_denied if {
	r := deny with input as {"Stages": [
		{"Name": "baseImage as bi", "Commands": [
			{
				"Cmd": "from",
				"Value": ["baseImage"],
				"StartLine": 1,
			},
			{
				"Cmd": "run",
				"Value": ["Test"],
				"StartLine": 2,
			},
		]},
		{"Name": "debian:jesse2 as build", "Commands": [
			{
				"Cmd": "from",
				"Value": [
					"debian:jesse2",
					"as",
					"build",
				],
				"StartLine": 3,
			},
			{
				"Cmd": "run",
				"Value": ["stuff"],
				"StartLine": 4,
			},
		]},
		{"Name": "debian:jesse1 as build", "Commands": [
			{
				"Cmd": "from",
				"Value": [
					"debian:jesse1",
					"as",
					"build",
				],
				"StartLine": 5,
			},
			{
				"Cmd": "run",
				"Value": ["more_stuff"],
				"StartLine": 6,
			},
		]},
	]}

	count(r) == 1
	r[_].msg == "Duplicate aliases 'build' are found in different FROMs"
}

test_missed_alias_denied if {
	r := deny with input as {"Stages": [
		{"Name": "baseImage", "Commands": [
			{
				"Cmd": "from",
				"Value": ["baseImage"],
				"StartLine": 1,
			},
			{
				"Cmd": "run",
				"Value": ["Test"],
				"StartLine": 2,
			},
		]},
		{"Name": "debian:jesse2 as build", "Commands": [
			{
				"Cmd": "from",
				"Value": [
					"debian:jesse2",
					"as",
					"build",
				],
				"StartLine": 3,
			},
			{
				"Cmd": "run",
				"Value": ["stuff"],
				"StartLine": 4,
			},
		]},
		{"Name": "debian:jesse1 as build", "Commands": [
			{
				"Cmd": "from",
				"Value": [
					"debian:jesse1",
					"as",
					"build",
				],
				"StartLine": 5,
			},
			{
				"Cmd": "run",
				"Value": ["more_stuff"],
				"StartLine": 6,
			},
		]},
	]}

	count(r) == 1
	r[_].msg == "Duplicate aliases 'build' are found in different FROMs"
}

test_no_alias_allowed if {
	r := deny with input as {"Stages": [
		{"Name": "baseImage", "Commands": [
			{
				"Cmd": "from",
				"Value": ["baseImage"],
			},
			{
				"Cmd": "run",
				"Value": ["Test"],
			},
		]},
		{"Name": "debian:jesse2", "Commands": [
			{
				"Cmd": "from",
				"Value": [
					"debian:jesse2",
					"as",
					"build",
				],
			},
			{
				"Cmd": "run",
				"Value": ["stuff"],
			},
		]},
	]}

	count(r) == 0
}

test_extra_spaces_denied if {
	r := deny with input as {"Stages": [
		{"Name": "baseImage", "Commands": [
			{
				"Cmd": "from",
				"Value": ["baseImage"],
				"StartLine": 1,
			},
			{
				"Cmd": "run",
				"Value": ["Test"],
				"StartLine": 2,
			},
		]},
		{"Name": "debian:jesse2 as build", "Commands": [
			{
				"Cmd": "from",
				"Value": [
					"debian:jesse2",
					"as",
					"build",
				],
				"StartLine": 3,
			},
			{
				"Cmd": "run",
				"Value": ["stuff"],
				"StartLine": 4,
			},
		]},
		{"Name": "debian:jesse1 as    build", "Commands": [
			{
				"Cmd": "from",
				"Value": [
					"debian:jesse1",
					"as",
					"build",
				],
				"StartLine": 5,
			},
			{
				"Cmd": "run",
				"Value": ["more_stuff"],
				"StartLine": 6,
			},
		]},
	]}

	count(r) == 1
	r[_].msg == "Duplicate aliases 'build' are found in different FROMs"
}

test_basic_allowed if {
	r := deny with input as {"Stages": [
		{"Name": "baseImage", "Commands": [
			{
				"Cmd": "from",
				"Value": ["baseImage"],
			},
			{
				"Cmd": "run",
				"Value": ["Test"],
			},
		]},
		{"Name": "debian:jesse2 as build2", "Commands": [
			{
				"Cmd": "from",
				"Value": [
					"debian:jesse2",
					"as",
					"build",
				],
			},
			{
				"Cmd": "run",
				"Value": ["stuff"],
			},
		]},
		{"Name": "debian:jesse1 as build1", "Commands": [
			{
				"Cmd": "from",
				"Value": [
					"debian:jesse1",
					"as",
					"build",
				],
			},
			{
				"Cmd": "run",
				"Value": ["more_stuff"],
			},
		]},
	]}

	count(r) == 0
}

# The finding must be reported on the first FROM that uses the alias, not on a later one.
test_denied_alias_reported_on_first_from if {
	r := deny with input as {"Stages": [
		{"Name": "debian:jesse2 as build", "Commands": [{
			"Cmd": "from",
			"Value": ["debian:jesse2", "as", "build"],
			"StartLine": 3,
		}]},
		{"Name": "debian:jesse1 as build", "Commands": [{
			"Cmd": "from",
			"Value": ["debian:jesse1", "as", "build"],
			"StartLine": 5,
		}]},
	]}

	count(r) == 1
	r[_].startline == 3
}

test_same_from_lines_denied if {
	r := deny with input as {"Stages": [
		{"Name": "debian:jesse2 as build", "Commands": [{
			"Cmd": "from",
			"Value": ["debian:jesse2", "as", "build"],
			"StartLine": 1,
		}]},
		{"Name": "debian:jesse2 as build", "Commands": [{
			"Cmd": "from",
			"Value": ["debian:jesse2", "as", "build"],
			"StartLine": 3,
		}]},
	]}

	count(r) == 1
	r[_].msg == "Duplicate aliases 'build' are found in different FROMs"
}
