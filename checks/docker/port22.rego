# METADATA
# title: "Port 22 exposed"
# description: "Exposing port 22 might allow users to SSH into the container."
# scope: package
# schemas:
# - input: schema["dockerfile"]
# custom:
#   id: DS-0004
#   long_id: docker-no-ssh-port
#   aliases:
#     - AVD-DS-0004
#     - DS004
#     - no-ssh-port
#     - docker-no-ssh-port
#   severity: MEDIUM
#   recommended_action: "Remove 'EXPOSE 22' statement from the Dockerfile"
#   input:
#     selector:
#     - type: dockerfile
#   examples: checks/docker/port22.yaml
package builtin.dockerfile.DS004

import rego.v1

import data.lib.docker

# fail_port_check is true if the Dockerfile contains an expose statement for port 22
fail_port_check contains expose if {
	expose := docker.expose[_]
	some value in expose.Value
	exposes_port_22(value)
}

# A value is read as docker build reads it: [[ip:]hostPort:]containerPort[/protocol],
# where containerPort is a port or a range such as 20-25 and the protocol is tcp,
# udp or sctp in any case. Only the container port is exposed.
exposes_port_22(value) if {
	parts := split(value, ":")
	container_port := split(parts[count(parts) - 1], "/")[0]
	bounds := split(container_port, "-")
	count(bounds) <= 2
	start := port_number(bounds[0])
	end := port_number(bounds[count(bounds) - 1])
	start <= 22
	22 <= end
}

# port_number reads a decimal port, also with leading zeros (0022)
port_number(s) := to_number(trim_left(s, "0")) if {
	regex.match(`^[0-9]*[1-9][0-9]*$`, s)
}

port_number(s) := 0 if {
	regex.match(`^0+$`, s)
}

deny contains res if {
	cmd := fail_port_check[_]
	msg := "Port 22 should not be exposed in Dockerfile"
	res := result.new(msg, cmd)
}
