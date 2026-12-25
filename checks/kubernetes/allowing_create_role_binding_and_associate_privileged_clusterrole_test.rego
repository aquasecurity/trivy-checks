package builtin.kubernetes.KSV051

import rego.v1

test_allowing_create_role_binding_and_associate_clusterrole if {
	r := deny with input as {
		"apiVersion": "rbac.authorization.k8s.io/v1",
		"kind": "Role",
		"metadata": {
			"namespace": "default",
			"name": "pod-reader",
		},
		"rules": [
			{
				"apiGroups": ["rbac.authorization.k8s.io"],
				"resources": ["rolebindings"],
				"verbs": ["create"],
			},
			{
				"apiGroups": ["rbac.authorization.k8s.io"],
				"resources": ["clusterroles"],
				"verbs": ["bind"],
			},
		],
	}

	count(r) == 1
}

test_allowing_create_role_binding_and_associate_clusterrole_resource_not_role_binding if {
	r := deny with input as {
		"apiVersion": "rbac.authorization.k8s.io/v1",
		"kind": "Role",
		"metadata": {
			"namespace": "default",
			"name": "pod-reader",
		},
		"rules": [
			{
				"apiGroups": ["rbac.authorization.k8s.io"],
				"resources": ["rolebindings1"],
				"verbs": ["create"],
			},
			{
				"apiGroups": ["rbac.authorization.k8s.io"],
				"resources": ["clusterroles"],
				"verbs": ["bind"],
			},
		],
	}

	count(r) == 0
}

test_allowing_create_role_binding_and_associate_clusterrole_verb_not_create if {
	r := deny with input as {
		"apiVersion": "rbac.authorization.k8s.io/v1",
		"kind": "Role",
		"metadata": {
			"namespace": "default",
			"name": "pod-reader",
		},
		"rules": [
			{
				"apiGroups": ["rbac.authorization.k8s.io"],
				"resources": ["rolebindings"],
				"verbs": ["create1"],
			},
			{
				"apiGroups": ["rbac.authorization.k8s.io"],
				"resources": ["clusterroles"],
				"verbs": ["bind"],
			},
		],
	}

	count(r) == 0
}

test_allowing_create_role_binding_and_associate_clusterrole_resource_not_role if {
	r := deny with input as {
		"apiVersion": "rbac.authorization.k8s.io/v1",
		"kind": "Role",
		"metadata": {
			"namespace": "default",
			"name": "pod-reader",
		},
		"rules": [
			{
				"apiGroups": ["rbac.authorization.k8s.io"],
				"resources": ["rolebindings"],
				"verbs": ["create1"],
			},
			{
				"apiGroups": ["rbac.authorization.k8s.io"],
				"resources": ["roles1"],
				"verbs": ["bind"],
			},
		],
	}

	count(r) == 0
}

test_allowing_create_role_binding_and_associate_clusterrole_verb_not_bind if {
	r := deny with input as {
		"apiVersion": "rbac.authorization.k8s.io/v1",
		"kind": "Role",
		"metadata": {
			"namespace": "default",
			"name": "pod-reader",
		},
		"rules": [
			{
				"apiGroups": ["rbac.authorization.k8s.io"],
				"resources": ["rolebindings"],
				"verbs": ["create1"],
			},
			{
				"apiGroups": ["rbac.authorization.k8s.io"],
				"resources": ["clusterroles"],
				"verbs": ["bind1"],
			},
		],
	}

	count(r) == 0
}

test_allowing_create_role_binding_and_associate_clusterrole_resourceNames_not_any if {
	r := deny with input as {
		"apiVersion": "rbac.authorization.k8s.io/v1",
		"kind": "Role",
		"metadata": {
			"namespace": "default",
			"name": "pod-reader",
		},
		"rules": [
			{
				"apiGroups": ["rbac.authorization.k8s.io"],
				"resources": ["rolebindings"],
				"verbs": ["create1"],
			},
			{
				"apiGroups": ["rbac.authorization.k8s.io"],
				"resources": ["clusterroles"],
				"verbs": ["bind1"],
				"resourceNames": ["aa"],
			},
		],
	}

	count(r) == 0
}

test_allowing_create_role_binding_and_associate_role if {
	r := deny with input as {
		"apiVersion": "rbac.authorization.k8s.io/v1",
		"kind": "Role",
		"metadata": {
			"namespace": "default",
			"name": "pod-reader",
		},
		"rules": [
			{
				"apiGroups": ["rbac.authorization.k8s.io"],
				"resources": ["rolebindings"],
				"verbs": ["create"],
			},
			{
				"apiGroups": ["rbac.authorization.k8s.io"],
				"resources": ["roles"],
				"verbs": ["bind"],
			},
		],
	}

	count(r) > 0
}

test_allowing_create_role_binding_and_associate_role_resource_not_role_binding if {
	r := deny with input as {
		"apiVersion": "rbac.authorization.k8s.io/v1",
		"kind": "Role",
		"metadata": {
			"namespace": "default",
			"name": "pod-reader",
		},
		"rules": [
			{
				"apiGroups": ["rbac.authorization.k8s.io"],
				"resources": ["rolebindings1"],
				"verbs": ["create"],
			},
			{
				"apiGroups": ["rbac.authorization.k8s.io"],
				"resources": ["roles"],
				"verbs": ["bind"],
			},
		],
	}

	count(r) == 0
}

test_allowing_create_role_binding_and_associate_role_verb_not_create if {
	r := deny with input as {
		"apiVersion": "rbac.authorization.k8s.io/v1",
		"kind": "Role",
		"metadata": {
			"namespace": "default",
			"name": "pod-reader",
		},
		"rules": [
			{
				"apiGroups": ["rbac.authorization.k8s.io"],
				"resources": ["rolebindings"],
				"verbs": ["create1"],
			},
			{
				"apiGroups": ["rbac.authorization.k8s.io"],
				"resources": ["roles"],
				"verbs": ["bind"],
			},
		],
	}

	count(r) == 0
}

test_allowing_create_role_binding_and_associate_role_resource_not_role if {
	r := deny with input as {
		"apiVersion": "rbac.authorization.k8s.io/v1",
		"kind": "Role",
		"metadata": {
			"namespace": "default",
			"name": "pod-reader",
		},
		"rules": [
			{
				"apiGroups": ["rbac.authorization.k8s.io"],
				"resources": ["rolebindings"],
				"verbs": ["create1"],
			},
			{
				"apiGroups": ["rbac.authorization.k8s.io"],
				"resources": ["roles1"],
				"verbs": ["bind"],
			},
		],
	}

	count(r) == 0
}

test_allowing_create_role_binding_and_associate_role_verb_not_bind if {
	r := deny with input as {
		"apiVersion": "rbac.authorization.k8s.io/v1",
		"kind": "Role",
		"metadata": {
			"namespace": "default",
			"name": "pod-reader",
		},
		"rules": [
			{
				"apiGroups": ["rbac.authorization.k8s.io"],
				"resources": ["rolebindings"],
				"verbs": ["create1"],
			},
			{
				"apiGroups": ["rbac.authorization.k8s.io"],
				"resources": ["roles"],
				"verbs": ["bind1"],
			},
		],
	}

	count(r) == 0
}

test_allowing_create_role_binding_and_associate_role_resourceNames_not_any if {
	r := deny with input as {
		"apiVersion": "rbac.authorization.k8s.io/v1",
		"kind": "Role",
		"metadata": {
			"namespace": "default",
			"name": "pod-reader",
		},
		"rules": [
			{
				"apiGroups": ["rbac.authorization.k8s.io"],
				"resources": ["rolebindings"],
				"verbs": ["create1"],
			},
			{
				"apiGroups": ["rbac.authorization.k8s.io"],
				"resources": ["roles"],
				"verbs": ["bind1"],
				"resourceNames": ["aa"],
			},
		],
	}

	count(r) == 0
}

test_allowing_create_role_binding_and_associate_clusterrole_bind_rule_first if {
	r := deny with input as {
		"apiVersion": "rbac.authorization.k8s.io/v1",
		"kind": "ClusterRole",
		"metadata": {"name": "binding-creator"},
		"rules": [
			{
				"apiGroups": ["rbac.authorization.k8s.io"],
				"resources": ["clusterroles"],
				"verbs": ["bind"],
			},
			{
				"apiGroups": ["rbac.authorization.k8s.io"],
				"resources": ["rolebindings"],
				"verbs": ["create"],
			},
		],
	}

	count(r) == 1
}

test_allowing_create_role_binding_and_associate_clusterrole_one_rule if {
	r := deny with input as {
		"apiVersion": "rbac.authorization.k8s.io/v1",
		"kind": "ClusterRole",
		"metadata": {"name": "binding-creator"},
		"rules": [{
			"apiGroups": ["rbac.authorization.k8s.io"],
			"resources": ["rolebindings", "clusterroles"],
			"verbs": ["create", "bind"],
		}],
	}

	count(r) == 1
}

test_allowing_create_role_binding_and_associate_clusterrole_any_api_group if {
	r := deny with input as {
		"apiVersion": "rbac.authorization.k8s.io/v1",
		"kind": "ClusterRole",
		"metadata": {"name": "binding-creator"},
		"rules": [
			{
				"apiGroups": ["*"],
				"resources": ["rolebindings"],
				"verbs": ["create"],
			},
			{
				"apiGroups": ["*"],
				"resources": ["clusterroles"],
				"verbs": ["bind"],
			},
		],
	}

	count(r) == 1
}

test_allowing_create_role_binding_and_associate_clusterrole_empty_resource_names if {
	r := deny with input as {
		"apiVersion": "rbac.authorization.k8s.io/v1",
		"kind": "ClusterRole",
		"metadata": {"name": "binding-creator"},
		"rules": [
			{
				"apiGroups": ["rbac.authorization.k8s.io"],
				"resources": ["rolebindings"],
				"verbs": ["create"],
			},
			{
				"apiGroups": ["rbac.authorization.k8s.io"],
				"resources": ["clusterroles"],
				"verbs": ["bind"],
				"resourceNames": [],
			},
		],
	}

	count(r) == 1
}

test_allowing_create_role_binding_and_associate_clusterrole_specific_resource_name if {
	r := deny with input as {
		"apiVersion": "rbac.authorization.k8s.io/v1",
		"kind": "ClusterRole",
		"metadata": {"name": "binding-creator"},
		"rules": [
			{
				"apiGroups": ["rbac.authorization.k8s.io"],
				"resources": ["rolebindings"],
				"verbs": ["create"],
			},
			{
				"apiGroups": ["rbac.authorization.k8s.io"],
				"resources": ["clusterroles"],
				"verbs": ["bind"],
				"resourceNames": ["view"],
			},
		],
	}

	count(r) == 0
}

test_allowing_create_role_binding_and_associate_clusterrole_wildcard_is_not_a_resource_name if {
	r := deny with input as {
		"apiVersion": "rbac.authorization.k8s.io/v1",
		"kind": "ClusterRole",
		"metadata": {"name": "binding-creator"},
		"rules": [
			{
				"apiGroups": ["rbac.authorization.k8s.io"],
				"resources": ["rolebindings"],
				"verbs": ["create"],
			},
			{
				"apiGroups": ["rbac.authorization.k8s.io"],
				"resources": ["clusterroles"],
				"verbs": ["bind"],
				"resourceNames": ["*"],
			},
		],
	}

	count(r) == 0
}

test_allowing_create_role_binding_and_associate_clusterrole_create_rule_other_api_group if {
	r := deny with input as {
		"apiVersion": "rbac.authorization.k8s.io/v1",
		"kind": "ClusterRole",
		"metadata": {"name": "binding-creator"},
		"rules": [
			{
				"apiGroups": ["example.com"],
				"resources": ["rolebindings"],
				"verbs": ["create"],
			},
			{
				"apiGroups": ["rbac.authorization.k8s.io"],
				"resources": ["clusterroles"],
				"verbs": ["bind"],
			},
		],
	}

	count(r) == 0
}

test_allowing_create_role_binding_and_associate_clusterrole_bind_rule_other_api_group if {
	r := deny with input as {
		"apiVersion": "rbac.authorization.k8s.io/v1",
		"kind": "ClusterRole",
		"metadata": {"name": "binding-creator"},
		"rules": [
			{
				"apiGroups": ["rbac.authorization.k8s.io"],
				"resources": ["rolebindings"],
				"verbs": ["create"],
			},
			{
				"apiGroups": ["example.com"],
				"resources": ["clusterroles"],
				"verbs": ["bind"],
			},
		],
	}

	count(r) == 0
}

test_allowing_create_role_binding_and_associate_cluster_admin if {
	r := deny with input as {
		"apiVersion": "rbac.authorization.k8s.io/v1",
		"kind": "ClusterRole",
		"metadata": {"name": "binding-creator"},
		"rules": [
			{
				"apiGroups": ["rbac.authorization.k8s.io"],
				"resources": ["rolebindings"],
				"verbs": ["create"],
			},
			{
				"apiGroups": ["rbac.authorization.k8s.io"],
				"resources": ["clusterroles"],
				"verbs": ["bind"],
				"resourceNames": ["cluster-admin"],
			},
		],
	}

	count(r) == 1
}

test_allowing_create_role_binding_and_associate_cluster_admin_among_other_names if {
	r := deny with input as {
		"apiVersion": "rbac.authorization.k8s.io/v1",
		"kind": "ClusterRole",
		"metadata": {"name": "binding-creator"},
		"rules": [
			{
				"apiGroups": ["rbac.authorization.k8s.io"],
				"resources": ["rolebindings"],
				"verbs": ["create"],
			},
			{
				"apiGroups": ["rbac.authorization.k8s.io"],
				"resources": ["clusterroles"],
				"verbs": ["bind"],
				"resourceNames": ["view", "cluster-admin"],
			},
		],
	}

	count(r) == 1
}

test_allowing_create_role_binding_and_associate_role_named_cluster_admin if {
	r := deny with input as {
		"apiVersion": "rbac.authorization.k8s.io/v1",
		"kind": "ClusterRole",
		"metadata": {"name": "binding-creator"},
		"rules": [
			{
				"apiGroups": ["rbac.authorization.k8s.io"],
				"resources": ["rolebindings"],
				"verbs": ["create"],
			},
			{
				"apiGroups": ["rbac.authorization.k8s.io"],
				"resources": ["roles"],
				"verbs": ["bind"],
				"resourceNames": ["cluster-admin"],
			},
		],
	}

	count(r) == 0
}

test_allowing_create_role_binding_and_associate_cluster_admin_create_rule_with_resource_names if {
	r := deny with input as {
		"apiVersion": "rbac.authorization.k8s.io/v1",
		"kind": "ClusterRole",
		"metadata": {"name": "binding-creator"},
		"rules": [{
			"apiGroups": ["rbac.authorization.k8s.io"],
			"resources": ["rolebindings", "clusterrolebindings", "clusterroles"],
			"verbs": ["create", "bind"],
			"resourceNames": ["cluster-admin"],
		}],
	}

	count(r) == 0
}
