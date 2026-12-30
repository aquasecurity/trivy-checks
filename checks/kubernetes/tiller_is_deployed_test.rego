package builtin.kubernetes.KSV102

import rego.v1

test_tiller_deployed_by_image if {
	res := deny with input as {
		"apiVersion": "apps/v1",
		"kind": "Deployment",
		"metadata": {"name": "mongo-deployment"},
		"spec": {"template": {"spec": {
			"containers": [{
				"name": "carts-db",
				"image": "tiller",
				"securityContext": {
					"runAsNonRoot": true,
					"allowPrivilegeEscalation": true,
				},
			}],
			"initContainers": [{
				"name": "init-svc",
				"image": "busybox:1.28",
				"securityContext": {"allowPrivilegeEscalation": false},
			}],
		}}},
	}

	count(res) != 0
}

test_tiller_deployed_by_metadata_name if {
	res := deny with input as {
		"apiVersion": "apps/v1beta2",
		"kind": "Deployment",
		"metadata": {"name": "app-run-tiller-middle"},
		"spec": {"template": {"spec": {
			"containers": [{
				"name": "carts-db",
				"image": "mongo",
				"securityContext": {
					"runAsNonRoot": true,
					"allowPrivilegeEscalation": true,
				},
			}],
			"initContainers": [{
				"name": "init-svc",
				"image": "busybox:1.28",
				"securityContext": {"allowPrivilegeEscalation": false},
			}],
		}}},
	}

	count(res) != 0
}

test_tiller_deployed_by_spec_metadata_name if {
	res := deny with input as {
		"apiVersion": "apps/v1beta2",
		"kind": "Deployment",
		"metadata": {"name": "Onga"},
		"spec": {"template": {
			"spec": {
				"containers": [{
					"name": "carts-db",
					"image": "mongo",
					"securityContext": {
						"runAsNonRoot": true,
						"allowPrivilegeEscalation": true,
					},
				}],
				"initContainers": [{
					"name": "init-svc",
					"image": "busybox:1.28",
					"securityContext": {"allowPrivilegeEscalation": false},
				}],
			},
			"metadata": {
				"name": "tiller",
				"labels": {
					"app": "example",
					"tier": "backend",
				},
			},
		}},
	}

	count(res) != 0
}

test_tiller_deployed_by_using_helm_app if {
	res := deny with input as {
		"apiVersion": "apps/v1beta2",
		"kind": "Deployment",
		"metadata": {"name": "Onga"},
		"spec": {"template": {
			"spec": {
				"containers": [{
					"name": "carts-db",
					"image": "mongo",
					"securityContext": {
						"runAsNonRoot": true,
						"allowPrivilegeEscalation": true,
					},
				}],
				"initContainers": [{
					"name": "init-svc",
					"image": "busybox:1.28",
					"securityContext": {"allowPrivilegeEscalation": false},
				}],
			},
			"metadata": {
				"name": "Onag",
				"labels": {
					"app": "helm",
					"tier": "backend",
				},
			},
		}},
	}

	count(res) != 0
}

test_tiller_is_not_deployed if {
	res := deny with input as {
		"apiVersion": "apps/v1beta2",
		"kind": "Deployment",
		"metadata": {"name": "Onga"},
		"spec": {"template": {
			"spec": {
				"containers": [{
					"name": "carts-db",
					"image": "mongo",
					"securityContext": {
						"runAsNonRoot": true,
						"allowPrivilegeEscalation": true,
					},
				}],
				"initContainers": [{
					"name": "init-svc",
					"image": "busybox:1.28",
					"securityContext": {"allowPrivilegeEscalation": false},
				}],
			},
			"metadata": {
				"name": "None",
				"labels": {
					"app": "example",
					"tier": "backend",
				},
			},
		}},
	}

	count(res) == 0
}

test_tiller_deployed_by_generate_name if {
	res := deny with input as {
		"apiVersion": "batch/v1",
		"kind": "Job",
		"metadata": {"generateName": "tiller-"},
		"spec": {"template": {"spec": {
			"containers": [{
				"name": "app",
				"image": "nginx:1.27",
			}],
			"restartPolicy": "Never",
		}}},
	}

	count(res) != 0
}

test_tiller_generate_name_ignored_when_name_set if {
	res := deny with input as {
		"apiVersion": "batch/v1",
		"kind": "Job",
		"metadata": {"name": "demo", "generateName": "tiller-"},
		"spec": {"template": {"spec": {
			"containers": [{
				"name": "app",
				"image": "nginx:1.27",
			}],
			"restartPolicy": "Never",
		}}},
	}

	count(res) == 0
}

test_tiller_empty_name_falls_back_to_generate_name if {
	res := deny with input as {
		"apiVersion": "batch/v1",
		"kind": "Job",
		"metadata": {"name": "", "generateName": "tiller-"},
		"spec": {"template": {"spec": {
			"containers": [{
				"name": "app",
				"image": "nginx:1.27",
			}],
			"restartPolicy": "Never",
		}}},
	}

	count(res) != 0
}

test_tiller_null_name_falls_back_to_generate_name if {
	res := deny with input as {
		"apiVersion": "batch/v1",
		"kind": "Job",
		"metadata": {"name": null, "generateName": "tiller-"},
		"spec": {"template": {"spec": {
			"containers": [{
				"name": "app",
				"image": "nginx:1.27",
			}],
			"restartPolicy": "Never",
		}}},
	}

	count(res) != 0
}

test_tiller_image_reported_when_metadata_name_missing if {
	res := deny with input as {
		"apiVersion": "batch/v1",
		"kind": "Job",
		"metadata": {},
		"spec": {"template": {"spec": {
			"containers": [{
				"name": "carts-db",
				"image": "tiller",
			}],
			"restartPolicy": "Never",
		}}},
	}

	count(res) == 1
	{r.msg | some r in res} == {
		"container 'carts-db' of job '' in 'default' namespace shouldn't have tiller deployed",
	}
}

test_tiller_pod_deployed_by_generate_name if {
	res := deny with input as {
		"apiVersion": "v1",
		"kind": "Pod",
		"metadata": {"generateName": "tiller-"},
		"spec": {"containers": [{
			"name": "app",
			"image": "nginx:1.27",
		}]},
	}

	count(res) == 2
	{r.msg | some r in res} == {
		"container 'app' of pod 'tiller-' in 'default' namespace shouldn't have tiller deployed",
		"container 'tiller-' of pod 'tiller-' in 'default' namespace shouldn't have tiller deployed",
	}
}
