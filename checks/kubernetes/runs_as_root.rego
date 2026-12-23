# METADATA
# title: "Runs as root user"
# description: "Force the running image to run as a non-root user to ensure least privileges."
# scope: package
# schemas:
# - input: schema["kubernetes"]
# related_resources:
# - https://kubernetes.io/docs/concepts/security/pod-security-standards/#restricted
# custom:
#   id: KSV-0012
#   long_id: kubernetes-no-root
#   aliases:
#     - AVD-KSV-0012
#     - KSV012
#     - no-root
#     - kubernetes-no-root
#   severity: MEDIUM
#   recommended_action: "Set 'containers[].securityContext.runAsNonRoot' to true."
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
#   examples: checks/kubernetes/runs_as_root.yaml
package builtin.kubernetes.KSV012

import rego.v1

import data.lib.kubernetes

# getNonRootContainers returns the names of all containers which have
# securityContext.runAsNonRoot set to true, on the container or inherited
# from the pod.
getNonRootContainers contains container if {
	allContainers := kubernetes.containers[_]
	allContainers.securityContext.runAsNonRoot == true
	container := allContainers.name
}

# getRootContainers returns the names of all containers which have
# securityContext.runAsNonRoot set to false or not set.
getRootContainers contains container if {
	container := kubernetes.containers[_]
	not getNonRootContainers[container.name]
}

deny contains res if {
	output := getRootContainers[_]
	msg := kubernetes.format(sprintf("Container '%s' of %s '%s' should set 'securityContext.runAsNonRoot' to true", [output.name, kubernetes.kind, kubernetes.name]))
	res := result.new(msg, output)
}
