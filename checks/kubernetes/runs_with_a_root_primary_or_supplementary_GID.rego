# METADATA
# title: "Runs with a root primary or supplementary GID"
# description: "According to pod security standard 'Non-root groups', containers should be forbidden from running with a root primary or supplementary GID."
# scope: package
# schemas:
# - input: schema["kubernetes"]
# related_resources:
# - https://kubesec.io/basics/containers-securitycontext-runasuser/
# custom:
#   id: KSV-0116
#   long_id: kubernetes-primary-supplementary-gid
#   aliases:
#     - AVD-KSV-0116
#     - KSV116
#     - primary-supplementary-gid
#     - kubernetes-primary-supplementary-gid
#   severity: LOW
#   recommended_actions: "Set 'containers[].securityContext.runAsGroup', 'spec.securityContext.supplementalGroups[*]' and 'spec.securityContext.fsGroup' to non-zero integers or leave them undefined."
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
package builtin.kubernetes.KSV116

import rego.v1

import data.lib.kubernetes

default failRootGroupId := false

# getContainersWithRootGroupId returns the containers that run with root
# group id, set on the container or inherited from the pod
getContainersWithRootGroupId contains container if {
	container := kubernetes.containers[_]
	container.securityContext.runAsGroup == 0
}

# failRootGroupId is true if root group id is set on pod
failRootGroupId if {
	pod := kubernetes.pods[_]
	gid := pod.spec.securityContext.supplementalGroups[_]
	gid == 0
}

# failRootGroupId is true if root group id is set on pod
failRootGroupId if {
	pod := kubernetes.pods[_]
	pod.spec.securityContext.fsGroup == 0
}

deny contains res if {
	failRootGroupId
	output := failRootGroupId
	msg := kubernetes.format(sprintf("%s %s in %s namespace should set spec.securityContext.supplementalGroups[*] and spec.securityContext.fsGroup to integer greater than 0", [lower(kubernetes.kind), kubernetes.name, kubernetes.namespace]))
	res := result.new(msg, output)
}

deny contains res if {
	container := getContainersWithRootGroupId[_]
	msg := kubernetes.format(sprintf("Container '%s' of %s '%s' should set 'securityContext.runAsGroup' to an integer greater than 0", [container.name, lower(kubernetes.kind), kubernetes.name]))
	res := result.new(msg, container)
}
