package builtin.kubernetes.KSV105

import rego.v1

import data.lib.test

test_run_as_group_not_defined_allowed if {
	r := deny with input as {
		"apiVersion": "v1",
		"kind": "Pod",
		"metadata": {"name": "hello-run-as-group"},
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

test_run_as_user_set_to_zero_for_pod_denied if {
	r := deny with input as {
		"apiVersion": "v1",
		"kind": "Pod",
		"metadata": {"name": "hello-run-as-group"},
		"spec": {
			"securityContext": {"runAsUser": 0},
			"containers": [{
				"command": [
					"sh",
					"-c",
					"echo 'Hello' && sleep 1h",
				],
				"image": "busybox",
				"name": "hello",
			}],
		},
	}

	count(r) == 1
	r[_].msg == "securityContext.runAsUser should be set to a value greater than 0"
}

test_run_as_user_set_to_non_zero_for_pod_allowed if {
	r := deny with input as {
		"apiVersion": "v1",
		"kind": "Pod",
		"metadata": {"name": "hello-run-as-group"},
		"spec": {
			"securityContext": {"runAsUser": 1337},
			"containers": [{
				"command": [
					"sh",
					"-c",
					"echo 'Hello' && sleep 1h",
				],
				"image": "busybox",
				"name": "hello",
			}],
		},
	}

	count(r) == 0
}

test_run_as_user_set_to_zero_for_ephemeral_container_denied if {
	r := deny with input as {
		"apiVersion": "v1",
		"kind": "Pod",
		"metadata": {"name": "hello-run-as-group"},
		"spec": {
			"securityContext": {"runAsUser": 1337},
			"containers": [{
				"image": "busybox",
				"name": "hello",
			}],
			"ephemeralContainers": [{
				"image": "busybox",
				"name": "debugger",
				"securityContext": {"runAsUser": 0},
			}],
		},
	}

	test.assert_equal_message("securityContext.runAsUser should be set to a value greater than 0", r)
}

test_run_as_user_zero_for_pod_overridden_by_container_allowed if {
	r := deny with input as {
		"apiVersion": "v1",
		"kind": "Pod",
		"metadata": {"name": "hello-run-as-user"},
		"spec": {
			"securityContext": {"runAsUser": 0},
			"containers": [{
				"image": "busybox",
				"name": "hello",
				"securityContext": {"runAsUser": 1000},
			}],
		},
	}

	count(r) == 0
}

test_run_as_user_zero_for_pod_inherited_by_one_container_denied if {
	r := deny with input as {
		"apiVersion": "v1",
		"kind": "Pod",
		"metadata": {"name": "hello-run-as-user"},
		"spec": {
			"securityContext": {"runAsUser": 0},
			"initContainers": [{
				"image": "busybox",
				"name": "init",
				"securityContext": {"runAsUser": 1000},
			}],
			"containers": [
				{
					"image": "busybox",
					"name": "overridden",
					"securityContext": {"runAsUser": 1000},
				},
				{
					"image": "busybox",
					"name": "inherited",
				},
			],
		},
	}

	count(r) == 1
	r[_].msg == "securityContext.runAsUser should be set to a value greater than 0"
}
