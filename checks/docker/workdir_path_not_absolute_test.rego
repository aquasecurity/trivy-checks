package builtin.dockerfile.DS009

import rego.v1

test_basic_denied if {
	r := deny with input as {"Stages": [{"Name": "alpine:3.5", "Commands": [
		{"Cmd": "from", "Value": ["alpine:3.5"]},
		{
			"Cmd": "run",
			"Value": ["apk add --update py2-pip"],
		},
		{
			"Cmd": "workdir",
			"Value": ["/path/to/workdir"],
		},
		{
			"Cmd": "workdir",
			"Value": ["workdir"],
		},
	]}]}

	count(r) == 1
	r[_].msg == "WORKDIR path 'workdir' should be absolute"
}

test_no_work_dir_allowed if {
	r := deny with input as {"Stages": [{"Name": "alpine:3.3", "Commands": [
		{
			"Cmd": "from",
			"Value": ["alpine:3.3"],
		},
		{
			"Cmd": "run",
			"Value": ["apk --no-cache add nginx"],
		},
	]}]}

	count(r) == 0
}

test_absolute_work_dir_allowed if {
	r := deny with input as {"Stages": [{"Name": "alpine:3.3", "Commands": [
		{
			"Cmd": "from",
			"Value": ["alpine:3.3"],
		},
		{
			"Cmd": "run",
			"Value": ["apk --no-cache add nginx"],
		},
		{
			"Cmd": "workdir",
			"Value": ["/path/to/workdir"],
		},
	]}]}

	count(r) == 0
}

test_absolute_work_dir_with_quotes_allowed if {
	r := deny with input as {"Stages": [{"Name": "alpine:3.3", "Commands": [
		{
			"Cmd": "from",
			"Value": ["alpine:3.3"],
		},
		{
			"Cmd": "run",
			"Value": ["apk --no-cache add nginx"],
		},
		{
			"Cmd": "workdir",
			"Value": ["\"/path/to/workdir\""],
		},
	]}]}

	count(r) == 0
}

test_relative_work_dir_with_variable_denied if {
	r := deny with input as {"Stages": [{"Name": "alpine:3.3", "Commands": [
		{
			"Cmd": "from",
			"Value": ["alpine:3.3"],
		},
		{
			"Cmd": "workdir",
			"Value": ["build/${VERSION}"],
		},
		{
			"Cmd": "workdir",
			"Value": ["src/$APP"],
		},
		{
			"Cmd": "workdir",
			"Value": ["\"src/$APP\""],
		},
	]}]}

	count(r) == 3
	r[_].msg == "WORKDIR path 'build/${VERSION}' should be absolute"
	r[_].msg == "WORKDIR path 'src/$APP' should be absolute"
	r[_].msg == "WORKDIR path '\"src/$APP\"' should be absolute"
}

test_relative_work_dir_with_windows_path_inside_denied if {
	r := deny with input as {"Stages": [{"Name": "alpine:3.3", "Commands": [
		{
			"Cmd": "from",
			"Value": ["alpine:3.3"],
		},
		{
			"Cmd": "workdir",
			"Value": ["build/C:\\app"],
		},
		{
			"Cmd": "workdir",
			"Value": ["build/C:/app"],
		},
	]}]}

	count(r) == 2
	r[_].msg == "WORKDIR path 'build/C:\\app' should be absolute"
	r[_].msg == "WORKDIR path 'build/C:/app' should be absolute"
}

test_work_dir_starting_with_variable_or_drive_allowed if {
	r := deny with input as {"Stages": [{"Name": "alpine:3.3", "Commands": [
		{
			"Cmd": "from",
			"Value": ["alpine:3.3"],
		},
		{
			"Cmd": "workdir",
			"Value": ["${APP_DIR}"],
		},
		{
			"Cmd": "workdir",
			"Value": ["$HOME/app"],
		},
		{
			"Cmd": "workdir",
			"Value": ["C:\\app"],
		},
		{
			"Cmd": "workdir",
			"Value": ["\"${APP_DIR}\""],
		},
		{
			"Cmd": "workdir",
			"Value": ["\"C:\\app\""],
		},
		{
			"Cmd": "workdir",
			"Value": ["C:/app"],
		},
	]}]}

	count(r) == 0
}

test_work_dir_with_non_letter_drive_denied if {
	r := deny with input as {"Stages": [{"Name": "alpine:3.3", "Commands": [
		{
			"Cmd": "from",
			"Value": ["alpine:3.3"],
		},
		{
			"Cmd": "workdir",
			"Value": ["_:\\app"],
		},
	]}]}

	count(r) == 1
	r[_].msg == "WORKDIR path '_:\\app' should be absolute"
}
