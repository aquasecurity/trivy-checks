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

allowed_api_groups := {"", "*"}

allows(rule, resource, verbs) if {
	some group in rule.apiGroups
	group in allowed_api_groups
	some r in rule.resources
	r == resource
	some verb in rule.verbs
	verb in verbs
}

attach_shell_on_pod contains ruleA if {
	input.kind == readKinds[_]
	some ruleA in input.rules
	allows(ruleA, "pods/attach", {"create", "*"})
	some ruleB in input.rules
	allows(ruleB, "pods", {"get", "*"})
}

deny contains res if {
	badRule := attach_shell_on_pod[_]
	msg := "Role permits attaching to shell on pods"
	res := result.new(msg, badRule)
}
