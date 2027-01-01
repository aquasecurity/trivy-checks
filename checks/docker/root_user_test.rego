package builtin.dockerfile.DS002

import rego.v1

test_not_root_allowed if {
	r := deny with input as {"Stages": [{
		"Name": "alpine:3.13",
		"Commands": [{
			"Cmd": "user",
			"Value": ["user1", "user2"],
			"StartLine": 1,
			"Stage": 1,
		}],
	}]}

	count(r) == 0
}

test_last_non_root_allowed if {
	r := deny with input as {"Stages": [{
		"Name": "alpine:3.13",
		"Commands": [
			{
				"Cmd": "user",
				"Value": ["root"],
				"StartLine": 1,
				"Stage": 1,
			},
			{
				"Cmd": "user",
				"Value": ["user1"],
				"StartLine": 2,
				"Stage": 1,
			},
		],
	}]}

	count(r) == 0
}

test_no_user_cmd_denied if {
	r := deny with input as {"Stages": [{
		"Name": "alpine:3.13",
		"Commands": [{
			"Cmd": "expose",
			"Value": ["22"],
			"StartLine": 1,
			"Stage": 1,
		}],
	}]}

	count(r) == 1
	startswith(r[_].msg, "Specify at least 1 USER command in Dockerfile")
}

test_last_root_denied if {
	r := deny with input as {"Stages": [{
		"Name": "alpine:3.13",
		"Commands": [
			{
				"Cmd": "run",
				"Value": ["apt-get update"],
				"StartLine": 1,
				"Stage": 1,
			},
			{
				"Cmd": "user",
				"Value": ["user1"],
				"StartLine": 2,
				"Stage": 1,
			},
			{
				"Cmd": "run",
				"Value": ["apt-get update"],
				"StartLine": 3,
				"Stage": 1,
			},
			{
				"Cmd": "user",
				"Value": ["root"],
				"StartLine": 4,
				"Stage": 1,
			},
			{
				"Cmd": "run",
				"Value": ["apt-get update"],
				"StartLine": 5,
				"Stage": 1,
			},
		],
	}]}

	count(r) > 0
	startswith(r[_].msg, "Last USER command in Dockerfile should not be 'root'")
}

test_last_root_case_2 if {
	r := deny with input as {"Stages": [{
		"Name": "alpine:3.13",
		"Commands": [
			{
				"Cmd": "user",
				"Value": ["user1"],
				"StartLine": 1,
				"Stage": 1,
			},
			{
				"Cmd": "user",
				"Value": ["root"],
				"StartLine": 2,
				"Stage": 1,
			},
		],
	}]}

	count(r) > 0
	startswith(r[_].msg, "Last USER command in Dockerfile should not be 'root'")
}

test_last_root_with_group_denied if {
	r := deny with input as {"Stages": [{
		"Name": "alpine:3.13",
		"Commands": [
			{
				"Cmd": "user",
				"Value": ["user1"],
				"StartLine": 1,
				"Stage": 1,
			},
			{
				"Cmd": "user",
				"Value": ["root:root"],
				"StartLine": 2,
				"Stage": 1,
			},
		],
	}]}

	count(r) > 0
	startswith(r[_].msg, "Last USER command in Dockerfile should not be 'root'")
}

test_last_root_as_uid_number_denied if {
	r := deny with input as {"Stages": [{
		"Name": "alpine:3.13",
		"Commands": [
			{
				"Cmd": "user",
				"Value": ["user1"],
				"StartLine": 1,
				"Stage": 1,
			},
			{
				"Cmd": "user",
				"Value": ["0"],
				"StartLine": 2,
				"Stage": 1,
			},
		],
	}]}

	count(r) > 0
	startswith(r[_].msg, "Last USER command in Dockerfile should not be 'root'")
}

test_last_root_as_uid_number_with_group_denied if {
	r := deny with input as {"Stages": [{
		"Name": "alpine:3.13",
		"Commands": [
			{
				"Cmd": "user",
				"Value": ["user1"],
				"StartLine": 1,
				"Stage": 1,
			},
			{
				"Cmd": "user",
				"Value": ["0:0"],
				"StartLine": 2,
				"Stage": 1,
			},
		],
	}]}

	count(r) > 0
	startswith(r[_].msg, "Last USER command in Dockerfile should not be 'root'")
}

test_empty_user_denied if {
	r := deny with input as {"Stages": [{
		"Name": "alpine:3.13",
		"Commands": [{
			"Cmd": "user",
			"Value": [],
			"StartLine": 1,
			"Stage": 1,
		}],
	}]}

	count(r) == 1
	startswith(r[_].msg, "Specify at least 1 USER command in Dockerfile")
}

test_multi_stage_build_allowed_if_last_stage_uses_non_root if {
	r := deny with input as {"Stages": [
		{
			"Name": "alpine:3.13",
			"Commands": [{
				"Cmd": "user",
				"Value": ["root"],
				"StartLine": 1,
				"Stage": 1,
			}],
		},
		{
			"Name": "alpine:3.14",
			"Commands": [{
				"Cmd": "user",
				"Value": ["user1"],
				"StartLine": 2,
				"Stage": 2,
			}],
		},
	]}

	count(r) == 0
}

test_multi_stage_build_denied_if_last_stage_does_not_specify_user if {
	r := deny with input as {"Stages": [
		{
			"Name": "alpine:3.13",
			"Commands": [{
				"Cmd": "user",
				"Value": ["user1"],
				"StartLine": 1,
				"Stage": 1,
			}],
		},
		{
			"Name": "alpine:3.14",
			"Commands": [{
				"Cmd": "copy",
				"Value": ["blah.zip"],
				"StartLine": 2,
				"Stage": 2,
			}],
		},
	]}

	count(r) == 1
	startswith(r[_].msg, "Specify at least 1 USER command in Dockerfile")
}

test_multi_stage_build_allowed_if_last_stage_inherits_non_root if {
	r := deny with input as {"Stages": [
		{
			"Name": "alpine:3.14 AS base",
			"Commands": [
				{
					"Cmd": "from",
					"Value": ["alpine:3.14", "AS", "base"],
					"StartLine": 1,
					"Stage": 0,
				},
				{
					"Cmd": "user",
					"Value": ["user1"],
					"StartLine": 2,
					"Stage": 0,
				},
			],
		},
		{
			"Name": "base AS app",
			"Commands": [{
				"Cmd": "from",
				"Value": ["base", "AS", "app"],
				"StartLine": 3,
				"Stage": 1,
			}],
		},
		{
			"Name": "app",
			"Commands": [
				{
					"Cmd": "from",
					"Value": ["app"],
					"StartLine": 4,
					"Stage": 2,
				},
				{
					"Cmd": "copy",
					"Value": ["app", "/app"],
					"StartLine": 5,
					"Stage": 2,
				},
			],
		},
	]}

	count(r) == 0
}

test_multi_stage_build_denied_if_last_stage_inherits_root if {
	r := deny with input as {"Stages": [
		{
			"Name": "alpine:3.14 AS Base",
			"Commands": [
				{
					"Cmd": "from",
					"Value": ["alpine:3.14", "AS", "Base"],
					"StartLine": 1,
					"Stage": 0,
				},
				{
					"Cmd": "user",
					"Value": ["root"],
					"StartLine": 2,
					"Stage": 0,
				},
			],
		},
		{
			"Name": "golang:1.22 AS build",
			"Commands": [
				{
					"Cmd": "from",
					"Value": ["golang:1.22", "AS", "build"],
					"StartLine": 3,
					"Stage": 1,
				},
				{
					"Cmd": "user",
					"Value": ["user1"],
					"StartLine": 4,
					"Stage": 1,
				},
			],
		},
		{
			"Name": "base",
			"Commands": [{
				"Cmd": "from",
				"Value": ["base"],
				"StartLine": 5,
				"Stage": 2,
			}],
		},
	]}

	count(r) == 1
	startswith(r[_].msg, "Last USER command in Dockerfile should not be 'root'")
}

test_multi_stage_build_with_global_arg_denied_if_last_stage_inherits_root if {
	r := deny with input as {"Stages": [
		{
			"Name": "",
			"Commands": [{
				"Cmd": "arg",
				"Value": ["ALPINE_VERSION=3.14"],
				"StartLine": 1,
				"Stage": 0,
			}],
		},
		{
			"Name": "alpine:${ALPINE_VERSION} AS base",
			"Commands": [
				{
					"Cmd": "from",
					"Value": ["alpine:${ALPINE_VERSION}", "AS", "base"],
					"StartLine": 2,
					"Stage": 0,
				},
				{
					"Cmd": "user",
					"Value": ["root"],
					"StartLine": 3,
					"Stage": 0,
				},
			],
		},
		{
			"Name": "golang:1.22 AS build",
			"Commands": [
				{
					"Cmd": "from",
					"Value": ["golang:1.22", "AS", "build"],
					"StartLine": 4,
					"Stage": 1,
				},
				{
					"Cmd": "user",
					"Value": ["user1"],
					"StartLine": 5,
					"Stage": 1,
				},
			],
		},
		{
			"Name": "base",
			"Commands": [{
				"Cmd": "from",
				"Value": ["base"],
				"StartLine": 6,
				"Stage": 2,
			}],
		},
	]}

	count(r) == 1
	startswith(r[_].msg, "Last USER command in Dockerfile should not be 'root'")
}

# the runtime reads a numeric user with strconv.Atoi, so these are uid 0 too
test_last_root_as_padded_uid_number_denied if {
	every user in ["00", "000:0", "+0"] {
		r := deny with input as {"Stages": [{
			"Name": "alpine:3.13",
			"Commands": [{
				"Cmd": "user",
				"Value": [user],
				"StartLine": 1,
				"Stage": 1,
			}],
		}]}
		count(r) > 0
		startswith(r[_].msg, "Last USER command in Dockerfile should not be 'root'")
	}
}

test_last_uid_starting_with_zero_allowed if {
	every user in ["01000", "0x", "10"] {
		r := deny with input as {"Stages": [{
			"Name": "alpine:3.13",
			"Commands": [{
				"Cmd": "user",
				"Value": [user],
				"StartLine": 1,
				"Stage": 1,
			}],
		}]}
		count(r) == 0
	}
}
