# METADATA
# title: "hostPath volume mounted with docker.sock"
# description: "Mounting docker.sock from the host can give the container full root access to the host."
# scope: package
# schemas:
# - input: schema["kubernetes"]
# related_resources:
# - https://kubesec.io/basics/spec-volumes-hostpath-path-var-run-docker-sock/
# custom:
#   id: KSV-0006
#   long_id: kubernetes-no-docker-sock-mount
#   aliases:
#     - AVD-KSV-0006
#     - KSV006
#     - no-docker-sock-mount
#     - kubernetes-no-docker-sock-mount
#   severity: HIGH
#   recommended_action: "Do not specify /var/run/docker.sock or /run/docker.sock in 'spec.template.volumes.hostPath.path'."
#   input:
#     selector:
#     - type: kubernetes
#       subtypes:
#         - kind: pod
#         - kind: replicaset
#         - kind: replicationcontroller
#         - kind: deployment
#         - kind: deploymentconfig
#         - kind: statefulset
#         - kind: daemonset
#         - kind: cronjob
#         - kind: job
#   examples: checks/kubernetes/mounts_docker_socket.yaml
package builtin.kubernetes.KSV006

import rego.v1

import data.lib.kubernetes

name := input.metadata.name

# The Docker daemon socket is /var/run/docker.sock. On most Linux distributions
# /var/run is a symlink to /run, and Docker's own systemd unit listens on
# /run/docker.sock, so both paths lead to the same socket.
docker_socket_paths := {"/var/run/docker.sock", "/run/docker.sock"}

deny contains res if {
	some volume in kubernetes.volumes
	path := volume.hostPath.path
	path in docker_socket_paths
	msg := kubernetes.format(sprintf("%s '%s' should not specify '%s' in 'spec.template.volumes.hostPath.path'", [kubernetes.kind, kubernetes.name, path]))
	res := result.new(msg, input.spec)
}
