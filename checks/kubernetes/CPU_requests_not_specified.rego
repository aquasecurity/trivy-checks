# METADATA
# title: "CPU requests not specified"
# description: "When containers have resource requests specified, the scheduler can make better decisions about which nodes to place pods on, and how to deal with resource contention."
# scope: package
# schemas:
# - input: schema["kubernetes"]
# related_resources:
# - https://cloud.google.com/blog/products/containers-kubernetes/kubernetes-best-practices-resource-requests-and-limits
# custom:
#   id: KSV-0015
#   long_id: kubernetes-no-unspecified-cpu-requests
#   aliases:
#     - AVD-KSV-0015
#     - KSV015
#     - no-unspecified-cpu-requests
#     - kubernetes-no-unspecified-cpu-requests
#   severity: LOW
#   recommended_action: "Set 'containers[].resources.requests.cpu', or 'spec.resources.requests.cpu' for the whole pod (Kubernetes 1.34 and later)."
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
package builtin.kubernetes.KSV015

import rego.v1

import data.lib.kubernetes
import data.lib.utils

default failRequestsCPU := false

# getRequestsCPUContainers returns all containers which have set resources.requests.cpu
getRequestsCPUContainers contains container if {
	container := kubernetes.containers[_]
	utils.has_key(container.resources.requests, "cpu")
}

# getNoRequestsCPUContainers returns all containers which have not set
# resources.requests.cpu. Ephemeral containers are skipped because they cannot set resources.
# No container is returned if spec.resources.requests.cpu is set for the whole pod.
getNoRequestsCPUContainers contains container if {
	not kubernetes.has_pod_level_resource("requests", "cpu")
	container := kubernetes.containers[_]
	not kubernetes.is_ephemeral_container(container)
	not getRequestsCPUContainers[container]
}

deny contains res if {
	output := getNoRequestsCPUContainers[_]
	msg := kubernetes.format(sprintf("Container '%s' of %s '%s' should set 'resources.requests.cpu'", [output.name, kubernetes.kind, kubernetes.name]))
	res := result.new(msg, output)
}
