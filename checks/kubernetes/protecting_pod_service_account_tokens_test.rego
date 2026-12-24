package builtin.kubernetes.KSV036_test

import rego.v1

import data.builtin.kubernetes.KSV036 as check
import data.lib.test

test_deny[name] if {
	some name, tc in {
		"pod with automountServiceAccountToken true": {
			"input": build_input("Pod", {
				"automountServiceAccountToken": true,
				"containers": [{
					"name": "nginx",
					"image": "nginx",
					"volumeMounts": [{
						"name": "serviceaccount-vm",
						"mountPath": "/var/run/secrets/kubernetes.io/serviceaccount",
					}],
				}],
			}),
			"expected": "Container of Pod 'test' should set 'spec.automountServiceAccountToken' to false",
		},
		"pod without automountServiceAccountToken with mount at token path": {
			"input": build_input("Pod", {"containers": [{
				"name": "nginx",
				"image": "nginx",
				"volumeMounts": [{
					"name": "serviceaccount-vm",
					"mountPath": "/var/run/secrets/kubernetes.io/serviceaccount",
				}],
			}]}),
			"expected": "Container of Pod 'test' should set 'spec.automountServiceAccountToken' to false",
		},
		"pod without automountServiceAccountToken without mount at token path": {
			"input": build_input("Pod", {"containers": [{
				"name": "nginx",
				"image": "nginx",
				"volumeMounts": [{"name": "serviceaccount-vm"}],
			}]}),
			"expected": "Container of Pod 'test' should set 'spec.automountServiceAccountToken' to false",
		},
		"pod with automountServiceAccountToken false": {"input": build_input("Pod", {
			"automountServiceAccountToken": false,
			"containers": [{
				"name": "nginx",
				"image": "nginx",
				"volumeMounts": [{
					"name": "serviceaccount-vm",
					"mountPath": "/var/run/secrets/kubernetes.io/serviceaccount",
				}],
			}],
		})},
		"deployment with automountServiceAccountToken false and mount at token path": {"input": build_input("Deployment", {
			"automountServiceAccountToken": false,
			"containers": [{
				"name": "nginx",
				"image": "nginx",
				"volumeMounts": [{
					"name": "api-access",
					"mountPath": "/var/run/secrets/kubernetes.io/serviceaccount",
				}],
			}],
		})},
		"deployment with automountServiceAccountToken true": {
			"input": build_input("Deployment", {
				"automountServiceAccountToken": true,
				"containers": [{
					"name": "nginx",
					"image": "nginx",
					"volumeMounts": [{
						"name": "api-access",
						"mountPath": "/var/run/other-token",
					}],
				}],
			}),
			"expected": "Container of Deployment 'test' should set 'spec.automountServiceAccountToken' to false",
		},
		"cronjob with automountServiceAccountToken true": {
			"input": build_input("CronJob", {
				"automountServiceAccountToken": true,
				"containers": [{
					"name": "nginx",
					"image": "nginx",
				}],
			}),
			"expected": "Container of CronJob 'test' should set 'spec.automountServiceAccountToken' to false",
		},
	}

	res := check.deny with input as tc.input
	assert_result(res, tc)
}

assert_result(res, tc) if {
	not tc.expected
	test.assert_empty(res)
}

assert_result(res, tc) if {
	test.assert_equal_message(tc.expected, res)
}

build_input("Pod", pod_spec) := {
	"apiVersion": "v1",
	"kind": "Pod",
	"metadata": {"name": "test"},
	"spec": pod_spec,
}

build_input("Deployment", pod_spec) := {
	"apiVersion": "apps/v1",
	"kind": "Deployment",
	"metadata": {"name": "test"},
	"spec": {"template": {"spec": pod_spec}},
}

build_input("CronJob", pod_spec) := {
	"apiVersion": "batch/v1",
	"kind": "CronJob",
	"metadata": {"name": "test"},
	"spec": {"jobTemplate": {"spec": {"template": {"spec": pod_spec}}}},
}
