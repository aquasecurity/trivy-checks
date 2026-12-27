package builtin.kubernetes.KSV011

import rego.v1

import data.lib.test

test_CPU_not_limited_denied if {
	r := deny with input as {
		"apiVersion": "v1",
		"kind": "Pod",
		"metadata": {"name": "hello-cpu-limit"},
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

	count(r) == 1
	r[_].msg == "Container 'hello' of Pod 'hello-cpu-limit' should set 'resources.limits.cpu'"
}

test_CPU_limited_allowed if {
	r := deny with input as {
		"apiVersion": "v1",
		"kind": "Pod",
		"metadata": {"name": "hello-cpu-limit"},
		"spec": {"containers": [{
			"command": [
				"sh",
				"-c",
				"echo 'Hello' && sleep 1h",
			],
			"image": "busybox",
			"name": "hello",
			"resources": {"limits": {"cpu": "500m"}},
		}]},
	}

	count(r) == 0
}

test_CPU_not_limited_ephemeral_container_skipped if {
	r := deny with input as {
		"apiVersion": "v1",
		"kind": "Pod",
		"metadata": {"name": "hello-cpu-limit"},
		"spec": {
			"containers": [{
				"image": "busybox",
				"name": "hello",
			}],
			"ephemeralContainers": [{
				"image": "busybox",
				"name": "debugger",
			}],
		},
	}

	test.assert_equal_message("Container 'hello' of Pod 'hello-cpu-limit' should set 'resources.limits.cpu'", r)
}

test_CPU_not_limited_pod_level_allowed if {
	spec := {
		"resources": {"limits": {"cpu": "500m"}},
		"containers": [{
			"image": "busybox",
			"name": "hello",
		}],
		"initContainers": [{
			"image": "busybox",
			"name": "init",
		}],
	}

	every obj in [
		{"apiVersion": "v1", "kind": "Pod", "metadata": {"name": "hello"}, "spec": spec},
		{"apiVersion": "apps/v1", "kind": "Deployment", "metadata": {"name": "hello"}, "spec": {"template": {"spec": spec}}},
		{"apiVersion": "batch/v1", "kind": "CronJob", "metadata": {"name": "hello"}, "spec": {"jobTemplate": {"spec": {"template": {"spec": spec}}}}},
	] {
		test.assert_empty(deny) with input as obj
	}
}

test_CPU_not_limited_other_pod_level_value_denied if {
	r := deny with input as {
		"apiVersion": "v1",
		"kind": "Pod",
		"metadata": {"name": "hello"},
		"spec": {
			"resources": {"limits": {"memory": "128Mi"}, "requests": {"cpu": "500m"}},
			"containers": [{
				"image": "busybox",
				"name": "hello",
			}],
		},
	}

	test.assert_equal_message("Container 'hello' of Pod 'hello' should set 'resources.limits.cpu'", r)
}
