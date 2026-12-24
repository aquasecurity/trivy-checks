package builtin.kubernetes.KSV116

import rego.v1

test_failRootGroupId if {
	r := deny with input as {
		"apiVersion": "v1",
		"kind": "Pod",
		"metadata": {"name": "hello-gid"},
		"spec": {"securityContext": {
			"runAsGroup": 0,
			"supplementalGroups": [0],
			"fsGroup": 0,
		}},
	}

	count(r) > 0
}

test_failRootGroupId_failed if {
	r := deny with input as {
		"apiVersion": "v1",
		"kind": "Pod",
		"metadata": {"name": "hello-gid"},
		"spec": {"securityContext": {
			"runAsGroup": 1001, # Non-zero value
			"supplementalGroups": [1002], # Non-zero value
			"fsGroup": 1003, # Non-zero value
		}},
	}

	count(r) = 0
}

test_failRootGroupId_irrelevant if {
	r := deny with input as {
		"apiVersion": "v1",
		"kind": "ClusterRole",
		"metadata": {"name": "hello"},
	}

	count(r) = 0
}

test_container_root_group_id_denied if {
	r := deny with input as {
		"apiVersion": "v1",
		"kind": "Pod",
		"metadata": {"name": "hello-gid"},
		"spec": {"containers": [{
			"name": "hello",
			"image": "busybox",
			"securityContext": {"runAsGroup": 0},
		}]},
	}

	count(r) == 1
}

test_init_container_root_group_id_denied if {
	r := deny with input as {
		"apiVersion": "v1",
		"kind": "Pod",
		"metadata": {"name": "hello-gid"},
		"spec": {
			"initContainers": [{
				"name": "init",
				"image": "busybox",
				"securityContext": {"runAsGroup": 0},
			}],
			"containers": [{
				"name": "hello",
				"image": "busybox",
				"securityContext": {"runAsGroup": 1001},
			}],
		},
	}

	count(r) == 1
}

test_container_non_root_group_id_allowed if {
	r := deny with input as {
		"apiVersion": "v1",
		"kind": "Pod",
		"metadata": {"name": "hello-gid"},
		"spec": {"containers": [{
			"name": "hello",
			"image": "busybox",
			"securityContext": {"runAsGroup": 1001},
		}]},
	}

	count(r) == 0
}

test_pod_root_group_id_inherited_by_container_denied if {
	r := deny with input as {
		"apiVersion": "v1",
		"kind": "Pod",
		"metadata": {"name": "hello-gid"},
		"spec": {
			"securityContext": {"runAsGroup": 0},
			"containers": [{"name": "hello", "image": "busybox"}],
		},
	}

	count(r) == 1
}

test_container_overrides_pod_root_group_id_allowed if {
	r := deny with input as {
		"apiVersion": "v1",
		"kind": "Pod",
		"metadata": {"name": "hello-gid"},
		"spec": {
			"securityContext": {"runAsGroup": 0},
			"containers": [{
				"name": "hello",
				"image": "busybox",
				"securityContext": {"runAsGroup": 1001},
			}],
		},
	}

	count(r) == 0
}
