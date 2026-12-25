# METADATA
# title: "hostPath volume mounted with a container runtime socket"
# description: "Mounting the socket of a container runtime (Docker, containerd or CRI-O) from the host lets the container control other containers on the node and can give it full root access to the host."
# scope: package
# schemas:
# - input: schema["kubernetes"]
# related_resources:
# - https://kubesec.io/basics/spec-volumes-hostpath-path-var-run-docker-sock/
# custom:
#   id: KSV-0006
#   long_id: kubernetes-no-container-runtime-socket-mount
#   aliases:
#     - AVD-KSV-0006
#     - KSV006
#     - no-docker-sock-mount
#     - kubernetes-no-docker-sock-mount
#     - kubernetes-no-container-runtime-socket-mount
#   severity: HIGH
#   recommended_action: "Do not specify the socket of a container runtime, such as /var/run/docker.sock, /run/containerd/containerd.sock or /run/crio/crio.sock, in 'spec.template.volumes.hostPath.path'."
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

# Default sockets of Docker, containerd and CRI-O, and of the containerd that
# k3s and RKE2 run in their own directory. On most Linux distributions /var/run
# is a symlink to /run, so both paths lead to the same socket.
runtime_socket_paths := {
	"/run/docker.sock",
	"/var/run/docker.sock",
	"/run/containerd/containerd.sock",
	"/var/run/containerd/containerd.sock",
	"/run/crio/crio.sock",
	"/var/run/crio/crio.sock",
	"/run/k3s/containerd/containerd.sock",
	"/var/run/k3s/containerd/containerd.sock",
}

deny contains res if {
	some volume in kubernetes.volumes
	path := volume.hostPath.path
	path in runtime_socket_paths
	msg := kubernetes.format(sprintf("%s '%s' should not specify '%s' in 'spec.template.volumes.hostPath.path'", [kubernetes.kind, kubernetes.name, path]))
	res := result.new(msg, input.spec)
}
