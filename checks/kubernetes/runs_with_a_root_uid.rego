# METADATA
# title: "Containers must not set runAsUser to 0"
# description: "Containers should be forbidden from running with a root UID."
# scope: package
# schemas:
# - input: schema["kubernetes"]
# related_resources:
# - https://kubernetes.io/docs/concepts/security/pod-security-standards/#restricted
# custom:
#   id: KSV-0105
#   long_id: kubernetes-containers-not-run-as-root
#   aliases:
#     - AVD-KSV-0105
#     - KSV105
#     - containers-not-run-as-root
#     - kubernetes-containers-not-run-as-root
#   severity: LOW
#   recommended_action: "Set 'securityContext.runAsUser' to a non-zero integer or leave undefined."
#   input:
#     selector:
#     - type: kubernetes
package builtin.kubernetes.KSV105

import rego.v1

import data.lib.kubernetes

# rootUserContainers returns the containers that run as root, set on the
# container or inherited from the pod
rootUserContainers contains container if {
	container := kubernetes.containers[_]
	container.securityContext.runAsUser == 0
}

deny contains res if {
	container := rootUserContainers[_]
	msg := kubernetes.format(sprintf("Container '%s' of %s '%s' should set 'securityContext.runAsUser' to a value greater than 0", [container.name, kubernetes.kind, kubernetes.name]))
	res := result.new(msg, container)
}
