# METADATA
# title: "CPU not limited"
# description: "Enforcing CPU limits prevents DoS via resource exhaustion."
# scope: package
# schemas:
# - input: schema["kubernetes"]
# related_resources:
# - https://cloud.google.com/blog/products/containers-kubernetes/kubernetes-best-practices-resource-requests-and-limits
# custom:
#   id: KSV-0011
#   long_id: kubernetes-limit-cpu
#   aliases:
#     - AVD-KSV-0011
#     - KSV011
#     - limit-cpu
#     - kubernetes-limit-cpu
#   severity: LOW
#   recommended_action: "Set a limit value under 'containers[].resources.limits.cpu', or 'spec.resources.limits.cpu' for the whole pod (Kubernetes 1.34 and later)."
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
package builtin.kubernetes.KSV011

import rego.v1

import data.lib.kubernetes
import data.lib.utils

default failLimitsCPU := false

# getLimitsCPUContainers returns all containers which have set resources.limits.cpu
getLimitsCPUContainers contains container if {
	container := kubernetes.containers[_]
	utils.has_key(container.resources.limits, "cpu")
}

# getNoLimitsCPUContainers returns all containers which have not set
# resources.limits.cpu. Ephemeral containers are skipped because they cannot set resources.
# No container is returned if spec.resources.limits.cpu is set for the whole pod.
getNoLimitsCPUContainers contains container if {
	not kubernetes.has_pod_level_resource("limits", "cpu")
	container := kubernetes.containers[_]
	not kubernetes.is_ephemeral_container(container)
	not getLimitsCPUContainers[container]
}

deny contains res if {
	output := getNoLimitsCPUContainers[_]
	msg := kubernetes.format(sprintf("Container '%s' of %s '%s' should set 'resources.limits.cpu'", [output.name, kubernetes.kind, kubernetes.name]))
	res := result.new(msg, output)
}
