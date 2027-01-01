# METADATA
# title: "Do not allow attaching to shell on pods"
# description: "Check whether role permits attaching to shell on pods"
# scope: package
# schemas:
# - input: schema["kubernetes"]
# related_resources:
# - https://kubernetes.io/docs/concepts/security/rbac-good-practices/
# custom:
#   id: KSV-0054
#   long_id: kubernetes-no-attaching-shell-pods
#   aliases:
#     - AVD-KSV-0054
#     - KSV054
#     - no-attaching-shell-pods
#     - kubernetes-no-attaching-shell-pods
#   severity: HIGH
#   recommended_action: "Create a role which does not permit attaching to shell on pods"
#   input:
#     selector:
#     - type: kubernetes
package builtin.kubernetes.KSV054

import rego.v1

readKinds := ["Role", "ClusterRole"]

# pods and pods/attach are served by the core API group, which RBAC rules write as "".
podAPIGroups := ["", "*"]

# The two permissions may be granted by the same rule or by different rules in any order.
attach_shell_on_pod contains ruleA if {
	input.kind == readKinds[_]
	some ruleA in input.rules
	some ruleB in input.rules
	ruleA.apiGroups[_] == podAPIGroups[_]
	ruleA.resources[_] == "pods/attach"
	ruleA.verbs[_] == "create"
	ruleB.apiGroups[_] == podAPIGroups[_]
	ruleB.resources[_] == "pods"
	ruleB.verbs[_] == "get"
}

deny contains res if {
	badRule := attach_shell_on_pod[_]
	msg := "Role permits attaching to shell on pods"
	res := result.new(msg, badRule)
}
