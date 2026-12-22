# METADATA
# title: "Do not allow role binding creation and association with privileged role/clusterrole"
# description: "Check whether role permits creating role bindings and associating to privileged role/clusterrole"
# scope: package
# schemas:
# - input: schema["kubernetes"]
# related_resources:
# - https://kubernetes.io/docs/concepts/security/rbac-good-practices/
# custom:
#   id: KSV-0051
#   long_id: kubernetes-do-not-allow-role-binding-associate-privileged-role
#   aliases:
#     - AVD-KSV-0051
#     - KSV051
#     - do-not-allow-role-binding-associate-privileged-role
#     - kubernetes-do-not-allow-role-binding-associate-privileged-role
#   severity: HIGH
#   recommended_action: "Create a role which does not permit creation of role bindings and associating with privileged cluster role"
#   input:
#     selector:
#     - type: kubernetes
package builtin.kubernetes.KSV051

import rego.v1

readKinds := ["Role", "ClusterRole"]

# resources of the same name in other API groups (e.g. CRDs) are not RBAC resources
rbacAPIGroups := ["rbac.authorization.k8s.io", "*"]

readroles := ["clusterroles", "roles"]

allowing_create_role_binding_and_associate_cluster_role contains createRule if {
	input.kind == readKinds[_]

	# both permissions can be granted by one rule or by two rules in any order
	some createRule in input.rules
	some bindRule in input.rules

	createRule.apiGroups[_] == rbacAPIGroups[_]
	createRule.resources[_] == "rolebindings"
	createRule.verbs[_] == "create"

	bindRule.apiGroups[_] == rbacAPIGroups[_]
	bindRule.resources[_] == readroles[_]
	bindRule.verbs[_] == "bind"
	applies_to_all_names(bindRule)
}

# Wildcards are not supported in resourceNames, a rule applies to all objects
# only if resourceNames is not set or empty.
applies_to_all_names(rule) if object.get(rule, "resourceNames", []) in [[], null]

deny contains res if {
	badRule := allowing_create_role_binding_and_associate_cluster_role[_]
	msg := "Role permits creation of role binding and association with privileged role"
	res := result.new(msg, badRule)
}
