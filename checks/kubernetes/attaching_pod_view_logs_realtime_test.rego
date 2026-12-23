package builtin.kubernetes.KSV054

import rego.v1

test_getting_shell_on_pods if {
	r := deny with input as {
		"apiVersion": "rbac.authorization.k8s.io/v1",
		"kind": "Role",
		"metadata": {
			"namespace": "default",
			"name": "pod-reader",
		},
		"rules": [
			{
				"apiGroups": ["*"],
				"resources": ["pods/attach"],
				"verbs": ["create"],
			},
			{
				"apiGroups": ["*"],
				"resources": ["pods"],
				"verbs": ["get"],
			},
		],
	}

	count(r) == 1
}

test_getting_shell_on_pods_no_pod_exec if {
	r := deny with input as {
		"apiVersion": "rbac.authorization.k8s.io/v1",
		"kind": "Role",
		"metadata": {
			"namespace": "default",
			"name": "pod-reader",
		},
		"rules": [
			{
				"apiGroups": ["*"],
				"resources": ["pods/attach1"],
				"verbs": ["create"],
			},
			{
				"apiGroups": ["*"],
				"resources": ["pods"],
				"verbs": ["get"],
			},
		],
	}

	count(r) == 0
}

test_getting_shell_on_pods_no_verb_create if {
	r := deny with input as {
		"apiVersion": "rbac.authorization.k8s.io/v1",
		"kind": "Role",
		"metadata": {
			"namespace": "default",
			"name": "pod-reader",
		},
		"rules": [
			{
				"apiGroups": ["*"],
				"resources": ["pods/attach"],
				"verbs": ["create1"],
			},
			{
				"apiGroups": ["*"],
				"resources": ["pods"],
				"verbs": ["get"],
			},
		],
	}

	count(r) == 0
}

test_getting_shell_on_pods_no_resource_pod if {
	r := deny with input as {
		"apiVersion": "rbac.authorization.k8s.io/v1",
		"kind": "Role",
		"metadata": {
			"namespace": "default",
			"name": "pod-reader",
		},
		"rules": [
			{
				"apiGroups": ["*"],
				"resources": ["pods/attach"],
				"verbs": ["create1"],
			},
			{
				"apiGroups": ["*"],
				"resources": ["pods1"],
				"verbs": ["get"],
			},
		],
	}

	count(r) == 0
}

test_getting_shell_on_pods_no_verb_get if {
	r := deny with input as {
		"apiVersion": "rbac.authorization.k8s.io/v1",
		"kind": "Role",
		"metadata": {
			"namespace": "default",
			"name": "pod-reader",
		},
		"rules": [
			{
				"apiGroups": ["*"],
				"resources": ["pods/attach"],
				"verbs": ["create1"],
			},
			{
				"apiGroups": ["*"],
				"resources": ["pods"],
				"verbs": ["get1"],
			},
		],
	}

	count(r) == 0
}

test_getting_shell_on_pods_core_api_group if {
	r := deny with input as {
		"apiVersion": "rbac.authorization.k8s.io/v1",
		"kind": "Role",
		"metadata": {
			"namespace": "default",
			"name": "attacher",
		},
		"rules": [
			{
				"apiGroups": [""],
				"resources": ["pods/attach"],
				"verbs": ["create"],
			},
			{
				"apiGroups": [""],
				"resources": ["pods"],
				"verbs": ["get"],
			},
		],
	}

	count(r) == 1
}

test_getting_shell_on_pods_core_api_group_reversed_rules if {
	r := deny with input as {
		"apiVersion": "rbac.authorization.k8s.io/v1",
		"kind": "Role",
		"metadata": {
			"namespace": "default",
			"name": "attacher",
		},
		"rules": [
			{
				"apiGroups": [""],
				"resources": ["pods"],
				"verbs": ["get"],
			},
			{
				"apiGroups": [""],
				"resources": ["pods/attach"],
				"verbs": ["create"],
			},
		],
	}

	count(r) == 1
}

test_getting_shell_on_pods_core_api_group_one_rule if {
	r := deny with input as {
		"apiVersion": "rbac.authorization.k8s.io/v1",
		"kind": "ClusterRole",
		"metadata": {
			"name": "attacher",
		},
		"rules": [{
			"apiGroups": [""],
			"resources": ["pods", "pods/attach"],
			"verbs": ["get", "create"],
		}],
	}

	count(r) == 1
}

test_getting_shell_on_pods_core_api_group_wildcard_verbs if {
	r := deny with input as {
		"apiVersion": "rbac.authorization.k8s.io/v1",
		"kind": "ClusterRole",
		"metadata": {
			"name": "attacher",
		},
		"rules": [
			{
				"apiGroups": [""],
				"resources": ["pods/attach"],
				"verbs": ["*"],
			},
			{
				"apiGroups": [""],
				"resources": ["pods"],
				"verbs": ["*"],
			},
		],
	}

	count(r) == 1
}

test_getting_shell_on_pods_other_api_group if {
	r := deny with input as {
		"apiVersion": "rbac.authorization.k8s.io/v1",
		"kind": "Role",
		"metadata": {
			"namespace": "default",
			"name": "attacher",
		},
		"rules": [{
			"apiGroups": ["apps"],
			"resources": ["pods", "pods/attach"],
			"verbs": ["get", "create"],
		}],
	}

	count(r) == 0
}
