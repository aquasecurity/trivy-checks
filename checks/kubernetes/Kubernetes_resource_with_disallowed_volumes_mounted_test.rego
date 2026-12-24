package builtin.kubernetes.KSV121

import rego.v1

# Test case for a Pod with no disallowed volumes
test_pod_with_allowed_volumes if {
	r := deny with input as {
		"apiVersion": "v1",
		"kind": "Pod",
		"metadata": {"name": "allowed-pod"},
		"spec": {
			"containers": [{
				"command": ["sh", "-c", "echo 'Hello' && sleep 1h"],
				"image": "busybox",
				"name": "hello",
			}],
			"volumes": [{
				"name": "volume-b",
				"hostPath": {"path": "/data"}, # An allowed volume
			}],
		},
	}

	# Assert that the result should be allowed (no denial)
	count(r) == 0
}

# Test case for multiple containers in a Pod, some with disallowed volumes
test_pod_with_disallowed_volumes_multiple_containers if {
	r := deny with input as {
		"apiVersion": "v1",
		"kind": "Pod",
		"metadata": {"name": "multi-container-pod"},
		"spec": {
			"containers": [
				{
					"command": ["sh", "-c", "echo 'Hello' && sleep 1h"],
					"image": "busybox",
					"name": "container-a",
				},
				{
					"command": ["sh", "-c", "echo 'World' && sleep 1h"],
					"image": "nginx",
					"name": "container-b",
				},
			],
			"volumes": [
				{
					"name": "volume-c",
					"hostPath": {"path": "/etc"}, # A disallowed volume
				},
				{
					"name": "volume-d",
					"hostPath": {"path": "/data"}, # An allowed volume
				},
			],
		},
	}

	# Assert that the result should be denied due to the disallowed volume
	count(r) == 1
}

# Test case for a Pod without any volumes
test_pod_without_volumes if {
	r := deny with input as {
		"apiVersion": "v1",
		"kind": "Pod",
		"metadata": {"name": "no-volume-pod"},
		"spec": {"containers": [{
			"command": ["sh", "-c", "echo 'Hello' && sleep 1h"],
			"image": "busybox",
			"name": "hello",
		}]},
	}

	# Assert that the result should be allowed (no denial)
	count(r) == 0
}

# These directories contain the socket of the container runtime
test_pod_with_container_runtime_directories if {
	paths := {
		"/run",
		"/run/containerd",
		"/run/crio",
		"/run/k3s",
		"/run/k3s/containerd",
		"/var/run",
		"/var/run/containerd",
		"/var/run/crio",
		"/var/run/k3s",
		"/var/run/k3s/containerd",
	}

	every path in paths {
		r := deny with input as {
			"apiVersion": "v1",
			"kind": "Pod",
			"metadata": {"name": "runtime-directory"},
			"spec": {
				"containers": [{
					"image": "busybox",
					"name": "agent",
					"volumeMounts": [{
						"name": "host",
						"mountPath": "/host",
						"readOnly": true,
					}],
				}],
				"volumes": [{
					"name": "host",
					"hostPath": {"path": path},
				}],
			},
		}
		count(r) == 1
	}
}
