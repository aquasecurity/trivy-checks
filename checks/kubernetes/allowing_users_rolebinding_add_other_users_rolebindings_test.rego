package builtin.kubernetes.KSV055

import rego.v1

test_allowing_users_rolebinding_add_other_users_their_rolebindings if {
	r := deny with input as {
		"apiVersion": "rbac.authorization.k8s.io/v1",
		"kind": "Role",
		"metadata": {
			"namespace": "default",
			"name": "pod-reader",
		},
		"rules": [{
			"apiGroups": ["*"],
			"resources": ["rolebindings"],
			"verbs": ["get", "patch"],
		}],
	}

	count(r) > 0
}

test_allowing_users_rolebinding_add_other_users_their_rolebindings_no_resource_rolebinding if {
	r := deny with input as {
		"apiVersion": "rbac.authorization.k8s.io/v1",
		"kind": "Role",
		"metadata": {
			"namespace": "default",
			"name": "pod-reader",
		},
		"rules": [{
			"apiGroups": ["*"],
			"resources": ["rolebindings1"],
			"verbs": ["get", "patch"],
		}],
	}

	count(r) == 0
}

test_allowing_users_rolebinding_add_other_users_their_rolebindings_only_patch if {
	r := deny with input as {
		"apiVersion": "rbac.authorization.k8s.io/v1",
		"kind": "Role",
		"metadata": {
			"namespace": "default",
			"name": "pod-reader",
		},
		"rules": [{
			"apiGroups": ["*"],
			"resources": ["rolebindings"],
			"verbs": ["patch"],
		}],
	}

	count(r) == 1
}

test_allowing_users_rolebinding_add_other_users_their_rolebindings_only_update if {
	r := deny with input as {
		"apiVersion": "rbac.authorization.k8s.io/v1",
		"kind": "Role",
		"metadata": {
			"namespace": "default",
			"name": "rolebinding-editor",
		},
		"rules": [{
			"apiGroups": ["*"],
			"resources": ["rolebindings"],
			"verbs": ["update"],
		}],
	}

	count(r) == 1
}

test_allowing_users_rolebinding_add_other_users_their_rolebindings_patch_and_update if {
	r := deny with input as {
		"apiVersion": "rbac.authorization.k8s.io/v1",
		"kind": "Role",
		"metadata": {
			"namespace": "default",
			"name": "rolebinding-editor",
		},
		"rules": [{
			"apiGroups": ["*"],
			"resources": ["rolebindings"],
			"verbs": ["patch", "update"],
		}],
	}

	count(r) == 1
}

test_allowing_users_rolebinding_add_other_users_their_rolebindings_read_only if {
	r := deny with input as {
		"apiVersion": "rbac.authorization.k8s.io/v1",
		"kind": "Role",
		"metadata": {
			"namespace": "default",
			"name": "rolebinding-editor",
		},
		"rules": [{
			"apiGroups": ["*"],
			"resources": ["rolebindings"],
			"verbs": ["get", "list", "watch"],
		}],
	}

	count(r) == 0
}

test_allowing_users_rolebinding_add_other_users_their_rolebindings_no_verb_patch if {
	r := deny with input as {
		"apiVersion": "rbac.authorization.k8s.io/v1",
		"kind": "Role",
		"metadata": {
			"namespace": "default",
			"name": "pod-reader",
		},
		"rules": [{
			"apiGroups": ["*"],
			"resources": ["rolebindings"],
			"verbs": ["get", "patch1"],
		}],
	}

	count(r) == 0
}

test_allowing_users_rolebinding_add_other_users_their_rolebindings_rbac_api_group if {
	r := deny with input as {
		"apiVersion": "rbac.authorization.k8s.io/v1",
		"kind": "ClusterRole",
		"metadata": {"name": "rolebinding-editor"},
		"rules": [{
			"apiGroups": ["rbac.authorization.k8s.io"],
			"resources": ["rolebindings"],
			"verbs": ["get", "patch"],
		}],
	}

	count(r) == 1
}

test_allowing_users_rolebinding_add_other_users_their_rolebindings_other_api_group if {
	r := deny with input as {
		"apiVersion": "rbac.authorization.k8s.io/v1",
		"kind": "ClusterRole",
		"metadata": {"name": "rolebinding-editor"},
		"rules": [{
			"apiGroups": ["example.com"],
			"resources": ["rolebindings"],
			"verbs": ["get", "patch"],
		}],
	}

	count(r) == 0
}

test_allowing_users_rolebinding_add_other_users_their_rolebindings_core_api_group if {
	r := deny with input as {
		"apiVersion": "rbac.authorization.k8s.io/v1",
		"kind": "ClusterRole",
		"metadata": {"name": "rolebinding-editor"},
		"rules": [{
			"apiGroups": [""],
			"resources": ["rolebindings"],
			"verbs": ["get", "patch"],
		}],
	}

	count(r) == 0
}
