package builtin.dockerfile.DS019

import rego.v1

test_denied if {
	r := deny with input as {"Stages": [{"Name": "fedora:27", "Commands": [
		{
			"Cmd": "from",
			"Value": ["fedora:27"],
		},
		{
			"Cmd": "run",
			"Value": ["set -uex &&     dnf config-manager --add-repo https://download.docker.com/linux/fedora/docker-ce.repo &&     sed -i 's/\\$releasever/26/g' /etc/yum.repos.d/docker-ce.repo &&     dnf install -vy docker-ce"],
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
	r[_].msg == "'dnf clean all' is missed: set -uex &&     dnf config-manager --add-repo https://download.docker.com/linux/fedora/docker-ce.repo &&     sed -i 's/\\$releasever/26/g' /etc/yum.repos.d/docker-ce.repo &&     dnf install -vy docker-ce"
}

test_allowed if {
	r := deny with input as {"Stages": [{"Name": "fedora:27", "Commands": [
		{
			"Cmd": "from",
			"Value": ["fedora:27"],
		},
		{
			"Cmd": "run",
			"Value": ["set -uex &&     dnf config-manager --add-repo https://download.docker.com/linux/fedora/docker-ce.repo &&     sed -i 's/\\$releasever/26/g' /etc/yum.repos.d/docker-ce.repo &&     dnf install -vy docker-ce &&     dnf clean all"],
		},
		{
			"Cmd": "healthcheck",
			"Value": [
				"CMD",
				"curl --fail http://localhost:3000 || exit 1",
			],
		},
	]}]}

	count(r) == 0
}

test_wrong_order_of_commands_denied if {
	r := deny with input as {"Stages": [{"Name": "alpine:3.5", "Commands": [
		{
			"Cmd": "from",
			"Value": ["alpine:3.5"],
		},
		{
			"Cmd": "run",
			"Value": ["dnf clean all && dnf install -vy docker-ce"],
		},
	]}]}

	count(r) == 1
	r[_].msg == "'dnf clean all' is missed: dnf clean all && dnf install -vy docker-ce"
}

test_multiple_install_denied if {
	r := deny with input as {"Stages": [{"Name": "alpine:3.5", "Commands": [
		{
			"Cmd": "from",
			"Value": ["alpine:3.5"],
		},
		{
			"Cmd": "run",
			"Value": ["dnf install bash && dnf clean all && dnf install zsh"],
		},
	]}]}

	count(r) == 1
	r[_].msg == "'dnf clean all' is missed: dnf install bash && dnf clean all && dnf install zsh"
}

test_multiple_install_allowed if {
	r := deny with input as {"Stages": [{"Name": "alpine:3.5", "Commands": [
		{
			"Cmd": "from",
			"Value": ["alpine:3.5"],
		},
		{
			"Cmd": "run",
			"Value": ["dnf install bash && dnf clean all && dnf install zsh && dnf clean all"],
		},
	]}]}

	count(r) == 0
}

run_input(cmd) := {"Stages": [{"Name": "fedora:41", "Commands": [
	{
		"Cmd": "from",
		"Value": ["fedora:41"],
	},
	{
		"Cmd": "run",
		"Value": [cmd],
	},
]}]}

test_options_before_install_denied if {
	every cmd in [
		"dnf -y install curl",
		"dnf --enablerepo epel install -y htop",
		"dnf --setopt=install_weak_deps=False install -y curl",
		"sudo dnf install -y curl",
		"/usr/bin/dnf install -y curl",
		"dnf install -y curl && dnf clean all && dnf -y install wget",
	] {
		r := deny with input as run_input(cmd)
		count(r) == 1
	}
}

test_options_before_clean_and_other_commands_allowed if {
	every cmd in [
		"dnf install -y curl && dnf -y clean all",
		"dnf -y install curl && dnf clean all",
		"dnf --enablerepo epel install -y htop && dnf --enablerepo epel clean all",
		"/usr/bin/dnf install -y curl && /usr/bin/dnf clean all",
		"dnf info bash",
		"dnf -y update && dnf clean all",
		"microdnf install -y curl",
	] {
		r := deny with input as run_input(cmd)
		count(r) == 0
	}
}
