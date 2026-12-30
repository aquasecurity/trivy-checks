package builtin.kubernetes.KSV017

import rego.v1

import data.lib.test

test_privileged_is_true_denied if {
	r := deny with input as {
		"apiVersion": "v1",
		"kind": "Pod",
		"metadata": {"name": "hello-privileged"},
		"spec": {"containers": [{
			"command": [
				"sh",
				"-c",
				"echo 'Hello' && sleep 1h",
			],
			"image": "busybox",
			"name": "hello",
			"securityContext": {"privileged": true},
		}]},
	}

	count(r) == 1
	r[_].msg == "Container 'hello' of Pod 'hello-privileged' should set 'securityContext.privileged' to false"
}

test_privileged_is_undefined_allowed if {
	r := deny with input as {
		"apiVersion": "v1",
		"kind": "Pod",
		"metadata": {"name": "hello-privileged"},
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

test_privileged_is_false_allowed if {
	r := deny with input as {
		"apiVersion": "v1",
		"kind": "Pod",
		"metadata": {"name": "hello-privileged"},
		"spec": {"containers": [{
			"command": [
				"sh",
				"-c",
				"echo 'Hello' && sleep 1h",
			],
			"image": "busybox",
			"name": "hello",
			"securityContext": {"privileged": false},
		}]},
	}

	count(r) == 0
}

test_privileged_is_true_in_ephemeral_container_denied if {
	r := deny with input as {
		"apiVersion": "v1",
		"kind": "Pod",
		"metadata": {"name": "hello-privileged"},
		"spec": {
			"containers": [{
				"image": "busybox",
				"name": "hello",
			}],
			"ephemeralContainers": [{
				"image": "busybox",
				"name": "debugger",
				"securityContext": {"privileged": true},
			}],
		},
	}

	test.assert_equal_message("Container 'debugger' of Pod 'hello-privileged' should set 'securityContext.privileged' to false", r)
}

test_privileged_generate_name_job_denied if {
	r := deny with input as {
		"apiVersion": "batch/v1",
		"kind": "Job",
		"metadata": {"generateName": "demo-"},
		"spec": {"template": {"spec": {
			"containers": [{
				"name": "app",
				"image": "nginx:1.27",
				"securityContext": {"privileged": true},
			}],
			"restartPolicy": "Never",
		}}},
	}

	test.assert_equal_message("Container 'app' of Job 'demo-' should set 'securityContext.privileged' to false", r)
}
