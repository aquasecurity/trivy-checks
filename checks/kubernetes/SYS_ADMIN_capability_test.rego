package builtin.kubernetes.KSV005

import rego.v1

test_cap_without_sys_admin_allowed if {
	r := deny with input as {
		"apiVersion": "v1",
		"kind": "Pod",
		"metadata": {"name": "hello-sys-admin-capabilities"},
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

test_cap_add_sys_admin_denied if {
	r := deny with input as {
		"apiVersion": "v1",
		"kind": "Pod",
		"metadata": {"name": "hello-sys-admin-capabilities"},
		"spec": {"containers": [{
			"command": [
				"sh",
				"-c",
				"echo 'Hello' && sleep 1h",
			],
			"image": "busybox",
			"name": "hello",
			"securityContext": {"capabilities": {"add": ["SYS_ADMIN"]}},
		}]},
	}

	count(r) == 1
	r[_].msg == "Container 'hello' of Pod 'hello-sys-admin-capabilities' should not include 'SYS_ADMIN' in 'securityContext.capabilities.add'"
}

# containerd and CRI-O upper-case the capability names, CRI-O also accepts a
# "CAP_" prefix, and "ALL" adds every capability
test_cap_add_sys_admin_other_forms_denied if {
	every add in ["sys_admin", "CAP_SYS_ADMIN", "ALL"] {
		r := deny with input as {
			"apiVersion": "v1",
			"kind": "Pod",
			"metadata": {"name": "hello-sys-admin-capabilities"},
			"spec": {"containers": [{
				"image": "busybox",
				"name": "hello",
				"securityContext": {"capabilities": {"add": [add]}},
			}]},
		}
		count(r) == 1
	}
}

test_cap_add_other_capability_allowed if {
	r := deny with input as {
		"apiVersion": "v1",
		"kind": "Pod",
		"metadata": {"name": "hello-capabilities"},
		"spec": {"containers": [{
			"image": "busybox",
			"name": "hello",
			"securityContext": {"capabilities": {"add": ["CHOWN", "cap_net_bind_service"]}},
		}]},
	}
	count(r) == 0
}
