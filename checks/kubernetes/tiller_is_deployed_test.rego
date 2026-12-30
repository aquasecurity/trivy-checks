package builtin.kubernetes.KSV102

import rego.v1

import data.lib.test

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

test_tiller_deployed_by_app_label_of_unnamed_pod_template if {
	res := deny with input as deployment("my-deploy", {"app": "helm"})

	test.assert_equal_message("deployment 'my-deploy' in 'default' namespace shouldn't have tiller deployed", res)
}

test_tiller_deployed_by_name_label_of_unnamed_pod_template if {
	res := deny with input as deployment("my-deploy", {"name": "tiller"})

	test.assert_equal_message("deployment 'my-deploy' in 'default' namespace shouldn't have tiller deployed", res)
}

test_tiller_reported_once_when_resource_and_pod_template_match if {
	res := deny with input as deployment("tiller-deploy", {"app": "helm"})

	test.assert_equal_message("container 'app' of deployment 'tiller-deploy' in 'default' namespace shouldn't have tiller deployed", res)
}

deployment(name, template_labels) := {
	"apiVersion": "apps/v1",
	"kind": "Deployment",
	"metadata": {"name": name},
	"spec": {"template": {
		"metadata": {"labels": template_labels},
		"spec": {"containers": [{
			"name": "app",
			"image": "nginx:1.27",
		}]},
	}},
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
