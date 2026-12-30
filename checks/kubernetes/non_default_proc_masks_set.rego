# METADATA
# title: "Non-default /proc masks set"
# description: "According to pod security standard '/proc Mount Type', the default /proc masks are set up to reduce attack surface, and should be required."
# scope: package
# schemas:
# - input: schema["kubernetes"]
# related_resources:
# - https://kubernetes.io/docs/concepts/security/pod-security-standards/#baseline
# custom:
#   id: KSV-0027
#   long_id: kubernetes-no-custom-proc-mask
#   aliases:
#     - AVD-KSV-0027
#     - KSV027
#     - no-custom-proc-mask
#     - kubernetes-no-custom-proc-mask
#   severity: MEDIUM
#   recommended_action: "Do not set spec.containers[*].securityContext.procMount, spec.initContainers[*].securityContext.procMount and spec.ephemeralContainers[*].securityContext.procMount to a non-default value."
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
#   examples: checks/kubernetes/non_default_proc_masks_set.yaml
package builtin.kubernetes.KSV027

import rego.v1

import data.lib.kubernetes

default failProcMount := false

# failProcMountOpts is true if securityContext.procMount is set to a non-default value in any container
failProcMountOpts contains container if {
	container := kubernetes.containers[_]
	container.securityContext.procMount != "Default"
}

deny contains res if {
	output := failProcMountOpts[_]
	msg := kubernetes.format(sprintf("%s '%s' should not set 'spec.containers[*].securityContext.procMount', 'spec.initContainers[*].securityContext.procMount' or 'spec.ephemeralContainers[*].securityContext.procMount' to a non-default value", [kubernetes.kind, kubernetes.name]))
	res := result.new(msg, output)
}
