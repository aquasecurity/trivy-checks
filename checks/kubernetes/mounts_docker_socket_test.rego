package builtin.kubernetes.KSV006

import rego.v1

test_docker_socket_not_mounted_allowed if {
	r := deny with input as {
		"apiVersion": "v1",
		"kind": "Pod",
		"metadata": {"name": "hello-docker-socket"},
		"spec": {"containers": [{
			"command": [
				"sh",
				"-c",
				"echo 'Hello' && sleep 1h",
			],
			"image": "busybox",
			"name": "hello",
		}]},
	}

	count(r) == 0
}

test_docker_socket_mounted_denied if {
	r := deny with input as {
		"apiVersion": "v1",
		"kind": "Pod",
		"metadata": {"name": "hello-docker-socket"},
		"spec": {
			"containers": [{
				"command": [
					"sh",
					"-c",
					"echo 'Hello' && sleep 1h",
				],
				"image": "busybox",
				"name": "hello",
			}],
			"volumes": [{
				"name": "test-volume",
				"hostPath": {
					"path": "/var/run/docker.sock",
					"type": "Directory",
				},
			}],
		},
	}

	count(r) == 1
	r[_].msg == "Pod 'hello-docker-socket' should not specify '/var/run/docker.sock' in 'spec.template.volumes.hostPath.path'"
}

# /var/run is a symlink to /run on most Linux distributions,
# so /run/docker.sock is the same socket.
test_docker_socket_mounted_from_run_denied if {
	r := deny with input as {
		"apiVersion": "apps/v1",
		"kind": "DaemonSet",
		"metadata": {"name": "hello-docker-socket"},
		"spec": {
			"selector": {"matchLabels": {"app": "hello"}},
			"template": {
				"metadata": {"labels": {"app": "hello"}},
				"spec": {
					"containers": [{
						"image": "busybox",
						"name": "hello",
					}],
					"volumes": [{
						"name": "test-volume",
						"hostPath": {
							"path": "/run/docker.sock",
							"type": "Socket",
						},
					}],
				},
			},
		},
	}

	count(r) == 1
	r[_].msg == "DaemonSet 'hello-docker-socket' should not specify '/run/docker.sock' in 'spec.template.volumes.hostPath.path'"
}

test_other_host_path_mounted_allowed if {
	r := deny with input as {
		"apiVersion": "v1",
		"kind": "Pod",
		"metadata": {"name": "hello-docker-socket"},
		"spec": {
			"containers": [{
				"image": "busybox",
				"name": "hello",
			}],
			"volumes": [{
				"name": "test-volume",
				"hostPath": {
					"path": "/var/log/pods",
					"type": "Directory",
				},
			}],
		},
	}

	count(r) == 0
}

pod_with_host_path(path) := {
	"apiVersion": "v1",
	"kind": "Pod",
	"metadata": {"name": "node-agent"},
	"spec": {
		"containers": [{
			"image": "busybox",
			"name": "agent",
		}],
		"volumes": [{
			"name": "host",
			"hostPath": {"path": path},
		}],
	},
}

test_container_runtime_sockets_mounted_denied if {
	every path in [
		"/run/containerd/containerd.sock",
		"/var/run/containerd/containerd.sock",
		"/run/crio/crio.sock",
		"/var/run/crio/crio.sock",
		"/run/k3s/containerd/containerd.sock",
		"/var/run/k3s/containerd/containerd.sock",
	] {
		r := deny with input as pod_with_host_path(path)
		count(r) == 1
		r[_].msg == sprintf("Pod 'node-agent' should not specify '%s' in 'spec.template.volumes.hostPath.path'", [path])
	}
}

test_other_paths_of_container_runtimes_allowed if {
	every path in ["/run/containerd/io.containerd.grpc.v1.cri", "/var/log/crio"] {
		r := deny with input as pod_with_host_path(path)
		count(r) == 0
	}
}
