package builtin.dockerfile.DS004

import rego.v1

# Test EXPOSE with PORT 22
test_denied if {
	r := deny with input as {"Stages": [{
		"Name": "alpine:3.13",
		"Commands": [{
			"Cmd": "expose",
			"Value": ["22"],
		}],
	}]}

	count(r) > 0
	startswith(r[_].msg, "Port 22 should not be exposed in Dockerfile")
}

test_tcp_denied if {
	r := deny with input as {"Stages": [{
		"Name": "alpine:3.13",
		"Commands": [{
			"Cmd": "expose",
			"Value": ["22/tcp"],
		}],
	}]}

	count(r) > 0
	startswith(r[_].msg, "Port 22 should not be exposed in Dockerfile")
}

# Test EXPOSE without PORT 22
test_allowed if {
	r := deny with input as {"Stages": [{
		"Name": "alpine:3.13",
		"Commands": [{
			"Cmd": "expose",
			"Value": ["8080"],
		}],
	}]}

	count(r) == 0
}

# EXPOSE takes the same port forms as docker build: a range, any protocol in
# any case, leading zeros, and a host port before the container port
test_other_forms_of_port_22_denied if {
	every value in ["20-25", "1-65535", "22-22", "22/TCP", "22/Udp", "22/sctp", "0022", "2222:22", "127.0.0.1:2222:22/tcp", "20-30/tcp"] {
		r := deny with input as {"Stages": [{
			"Name": "alpine:3.13",
			"Commands": [{
				"Cmd": "expose",
				"Value": [value],
			}],
		}]}
		count(r) == 1
	}
}

test_ports_around_22_allowed if {
	every value in ["2222", "220", "122", "23-25", "1-21", "22000", "22:2222", "8022/tcp", "${SSH_PORT}"] {
		r := deny with input as {"Stages": [{
			"Name": "alpine:3.13",
			"Commands": [{
				"Cmd": "expose",
				"Value": [value],
			}],
		}]}
		count(r) == 0
	}
}
