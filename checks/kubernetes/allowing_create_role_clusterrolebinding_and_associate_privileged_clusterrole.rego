# METADATA
# title: "Do not allow role to create ClusterRoleBindings and association with privileged role"
# description: "Check whether role permits creating role ClusterRoleBindings and association with privileged cluster role"
# scope: package
# schemas:
# - input: schema["kubernetes"]
# related_resources:
# - https://kubernetes.io/docs/concepts/security/rbac-good-practices/
# custom:
#   id: KSV-0052
#   long_id: kubernetes-allow-role-clusterrolebindings-associate-privileged-cluster-role
#   aliases:
#     - AVD-KSV-0052
#     - KSV052
#     - allow-role-clusterrolebindings-associate-privileged-cluster-role
#     - kubernetes-allow-role-clusterrolebindings-associate-privileged-cluster-role
#   severity: HIGH
#   recommended_action: "Create a role which does not permit to create role clusterrolebindings and associate to privileged cluster role"
#   input:
#     selector:
#     - type: kubernetes
package builtin.kubernetes.KSV052

import rego.v1

readKinds := ["Role", "ClusterRole"]

# resources of the same name in other API groups (e.g. CRDs) are not RBAC resources
rbacAPIGroups := ["rbac.authorization.k8s.io", "*"]

allowing_create_clusterrolebindings_binding_and_associate_cluster_role contains createRule if {
	input.kind == readKinds[_]

	# both permissions can be granted by one rule or by two rules in any order
	some createRule in input.rules
	some bindRule in input.rules

	createRule.apiGroups[_] == rbacAPIGroups[_]
	createRule.resources[_] == "clusterrolebindings"
	createRule.verbs[_] == "create"

	# the name of a new object is not known during authorization,
	# so a rule with resourceNames does not allow `create`
	applies_to_all_names(createRule)

	bindRule.apiGroups[_] == rbacAPIGroups[_]
	bindRule.verbs[_] == "bind"
	binds_privileged_role(bindRule)
}

binds_privileged_role(rule) if {
	rule.resources[_] == "clusterroles"
	applies_to_all_names(rule)
}

# cluster-admin is a default ClusterRole that allows every action on every resource,
# so permission to bind only this role is enough to become a cluster admin.
binds_privileged_role(rule) if {
	rule.resources[_] == "clusterroles"
	rule.resourceNames[_] == "cluster-admin"
}

# Wildcards are not supported in resourceNames, a rule applies to all objects
# only if resourceNames is not set or empty.
applies_to_all_names(rule) if object.get(rule, "resourceNames", []) in [[], null]

deny contains res if {
	badRule := allowing_create_clusterrolebindings_binding_and_associate_cluster_role[_]
	msg := "Role permits creation of role binding and association with privileged role"
	res := result.new(msg, badRule)
}
