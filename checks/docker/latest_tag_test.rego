package builtin.dockerfile.DS001

import rego.v1

test_allowed if {
	r := deny with input as {"Stages": [{"Name": "openjdk:8u292-oracle", "Commands": [{
		"Cmd": "from",
		"Value": ["openjdk:8u292-oracle"],
	}]}]}

	count(r) == 0
}

# Test FROM image with latest tag
test_latest_tag_denied if {
	r := deny with input as {"Stages": [{"Name": "openjdk", "Commands": [{
		"Cmd": "from",
		"Value": ["openjdk:latest"],
	}]}]}

	count(r) == 1
	r[_].msg == "Specify a tag in the 'FROM' statement for image 'openjdk'"
}

# Test FROM image with registry addr like "test.registry.com:3000"
test_no_tag_with_registry_port_denied if {
	r := deny with input as {"Stages": [{"Name": "openjdk", "Commands": [{
		"Cmd": "from",
		"Value": ["test.registry.com:3000/openjdk"],
	}]}]}

	count(r) == 1
	r[_].msg == "Specify a tag in the 'FROM' statement for image 'test.registry.com:3000/openjdk'"
}

# Test FROM image with latest tag and registry addr like "test.registry.com:3000"
test_latest_tag_with_registry_port_denied if {
	r := deny with input as {"Stages": [{"Name": "openjdk", "Commands": [{
		"Cmd": "from",
		"Value": ["test.registry.com:3000/openjdk:latest"],
	}]}]}

	count(r) == 1
	r[_].msg == "Specify a tag in the 'FROM' statement for image 'test.registry.com:3000/openjdk'"
}

# Test FROM image with no tag
test_no_tag_denied if {
	r := deny with input as {"Stages": [{"Name": "openjdk", "Commands": [{
		"Cmd": "from",
		"Value": ["openjdk"],
	}]}]}

	count(r) == 1
	r[_].msg == "Specify a tag in the 'FROM' statement for image 'openjdk'"
}

# Test FROM with scratch
test_scratch_allowed if {
	r := deny with input as {"Stages": [{"Name": "scratch", "Commands": [{
		"Cmd": "from",
		"Value": ["scratch"],
	}]}]}

	count(r) == 0
}

test_with_variables_allowed if {
	r := deny with input as {"Stages": [
		{"Name": "", "Commands": [{
			"Cmd": "arg",
			"Value": ["IMAGE=alpine:3.12"],
		}]},
		{"Name": "alpine:3.5", "Commands": [{
			"Cmd": "from",
			"Value": ["alpine:3.5"],
		}]},
		{"Name": "image", "Commands": [
			{
				"Cmd": "from",
				"Value": ["$IMAGE"],
			},
			{
				"Cmd": "cmd",
				"Value": [
					"python",
					"/usr/src/app/app.py",
				],
			},
		]},
	]}

	count(r) == 0
}

test_with_variables_denied if {
	r := deny with input as {"Stages": [
		{"Name": "", "Commands": [{
			"Cmd": "arg",
			"Value": ["IMAGE=all-in-one"],
		}]},
		{"Name": "alpine:3.5", "Commands": [{
			"Cmd": "from",
			"Value": ["alpine:3.5"],
		}]},
		{"Name": "image", "Commands": [
			{
				"Cmd": "from",
				"Value": ["$IMAGE"],
			},
			{
				"Cmd": "cmd",
				"Value": [
					"python",
					"/usr/src/app/app.py",
				],
			},
		]},
	]}

	count(r) == 1
	r[_].msg == "Specify a tag in the 'FROM' statement for image 'all-in-one'"
}

test_multi_stage_allowed if {
	r := deny with input as {"Stages": [
		{"Name": "golang:1.15 as builder", "Commands": [
			{
				"Cmd": "from",
				"Value": ["golang:1.15", "as", "builder"],
			},
			{
				"Cmd": "run",
				"Value": ["apt-get update"],
			},
		]},
		{"Name": "alpine:3.13", "Commands": [{
			"Cmd": "from",
			"Value": ["alpine:3.13"],
		}]},
	]}

	count(r) == 0
}

test_multi_stage_base_alias_allowed if {
	r := deny with input as {"Stages": [
		{"Name": "node:14.18.1-bullseye as dependencies", "Commands": [
			{
				"Cmd": "from",
				"Value": ["node:14.18.1-bullseye", "as", "dependencies"],
			},
			{
				"Cmd": "run",
				"Value": ["apt-get update"],
			},
		]},
		{"Name": "build", "Commands": [{
			"Cmd": "from",
			"Value": ["dependencies", "as", "build"],
		}]},
	]}

	count(r) == 0
}

test_multi_stage_base_alias_with_different_case_allowed if {
	r := deny with input as {"Stages": [
		{"Name": "node:14.18.1-bullseye AS Dependencies", "Commands": [
			{
				"Cmd": "from",
				"Value": ["node:14.18.1-bullseye", "AS", "Dependencies"],
			},
			{
				"Cmd": "run",
				"Value": ["apt-get update"],
			},
		]},
		{"Name": "dependencies", "Commands": [{
			"Cmd": "from",
			"Value": ["dependencies"],
		}]},
	]}

	count(r) == 0
}

test_multi_stage_alias_used_with_different_case_allowed if {
	r := deny with input as {"Stages": [
		{"Name": "node:14.18.1-bullseye AS builder", "Commands": [
			{
				"Cmd": "from",
				"Value": ["node:14.18.1-bullseye", "AS", "builder"],
			},
			{
				"Cmd": "run",
				"Value": ["apt-get update"],
			},
		]},
		{"Name": "Builder", "Commands": [{
			"Cmd": "from",
			"Value": ["Builder"],
		}]},
	]}

	count(r) == 0
}

test_multi_stage_denied if {
	r := deny with input as {"Stages": [
		{"Name": "node:14.18.1-bullseye as dependencies", "Commands": [
			{
				"Cmd": "from",
				"Value": ["node:14.18.1-bullseye", "as", "dependencies"],
			},
			{
				"Cmd": "run",
				"Value": ["apt-get update"],
			},
		]},
		{"Name": "alpine:latest", "Commands": [{
			"Cmd": "from",
			"Value": ["alpine:latest"],
		}]},
	]}

	count(r) == 1
	r[_].msg == "Specify a tag in the 'FROM' statement for image 'alpine'"
}

test_multi_stage_no_tag_denied if {
	r := deny with input as {"Stages": [
		{"Name": "node:14.18.1-bullseye as dependencies", "Commands": [
			{
				"Cmd": "from",
				"Value": ["node:14.18.1-bullseye", "as", "dependencies"],
			},
			{
				"Cmd": "run",
				"Value": ["apt-get update"],
			},
		]},
		{"Name": "alpine:latest", "Commands": [{
			"Cmd": "from",
			"Value": ["alpine"],
		}]},
	]}

	count(r) == 1
	r[_].msg == "Specify a tag in the 'FROM' statement for image 'alpine'"
}

test_deny_latest_tag_ref_to_global_arg_with_default_value if {
	r := deny with input as {"Stages": [
		{"Name": "", "Commands": [{
			"Cmd": "arg",
			"Value": ["TAG=\"latest\""],
		}]},
		{"Name": "foo:${TAG}", "Commands": [{
			"Cmd": "from",
			"Value": ["foo:${TAG}"],
		}]},
	]}

	count(r) == 1
	r[_].msg == "Specify a tag in the 'FROM' statement for image 'foo'"
}

test_allow_tag_ref_to_global_arg_without_default_value if {
	r := deny with input as {"Stages": [
		{"Name": "", "Commands": [{
			"Cmd": "arg",
			"Value": ["TAG"],
		}]},
		{"Name": "foo:${TAG}", "Commands": [{
			"Cmd": "from",
			"Value": ["foo:${TAG}"],
		}]},
	]}

	count(r) == 0
}

test_allow_from_with_only_arg_without_default_value if {
	r := deny with input as {"Stages": [
		{"Name": "", "Commands": [{
			"Cmd": "arg",
			"Value": ["BASE_IMAGE"],
		}]},
		{"Name": "$BASE_IMAGE", "Commands": [{
			"Cmd": "from",
			"Value": ["$BASE_IMAGE"],
		}]},
	]}

	count(r) == 0
}

test_deny_image_ref_to_global_arg_without_default_value if {
	r := deny with input as {"Stages": [
		{"Name": "", "Commands": [{
			"Cmd": "arg",
			"Value": ["REGISTRY"],
		}]},
		{"Name": "${REGISTRY}/ubuntu", "Commands": [{
			"Cmd": "from",
			"Value": ["${REGISTRY}/ubuntu"],
		}]},
	]}

	count(r) == 1
	r[_].msg == "Specify a tag in the 'FROM' statement for image '/ubuntu'"
}

test_allow_stage_arg_does_not_affect_from if {
	r := deny with input as {"Stages": [
		{"Name": "", "Commands": [{
			"Cmd": "arg",
			"Value": ["TAG=test"],
		}]},
		{"Name": "foo:${TAG}", "Commands": [
			{
				"Cmd": "from",
				"Value": ["foo:${TAG}"],
			},
			{
				"Cmd": "arg",
				"Value": ["TAG=latest"],
			},
		]},
		{"Name": "bar:${TAG}", "Commands": [{
			"Cmd": "from",
			"Value": ["bar:${TAG}"],
		}]},
	]}

	count(r) == 0
}

test_allow_alias_ref_to_global_arg if {
	r := deny with input as {"Stages": [
		{"Name": "", "Commands": [{
			"Cmd": "arg",
			"Value": ["OS=rocky10"],
		}]},
		{"Name": "rockylinux:10.2-minimal AS os-rocky10", "Commands": [{
			"Cmd": "from",
			"Value": ["rockylinux:10.2-minimal", "AS", "os-rocky10"],
		}]},
		{"Name": "os-${OS} AS final", "Commands": [
			{
				"Cmd": "from",
				"Value": ["os-${OS}", "AS", "final"],
			},
			{
				"Cmd": "arg",
				"Value": ["OS"],
			},
		]},
	]}

	count(r) == 0
}

test_deny_first_stage_arg_is_not_global if {
	r := deny with input as {"Stages": [
		{"Name": "alpine:3.20", "Commands": [
			{
				"Cmd": "from",
				"Value": ["alpine:3.20"],
			},
			{
				"Cmd": "arg",
				"Value": ["SUFFIX=:3.20"],
			},
		]},
		{"Name": "alpine${SUFFIX}", "Commands": [{
			"Cmd": "from",
			"Value": ["alpine${SUFFIX}"],
		}]},
	]}

	count(r) == 1
	r[_].msg == "Specify a tag in the 'FROM' statement for image 'alpine'"
}

test_deny_image_ref_to_multiple_args_but_tag_latest if {
	r := deny with input as {"Stages": [
		{"Name": "", "Commands": [
			{
				"Cmd": "arg",
				"Value": ["REPO=repo"],
			},
			{
				"Cmd": "arg",
				"Value": ["IMAGE=image"],
			},
		]},
		{"Name": "$REPO/$IMAGE:latest", "Commands": [{
			"Cmd": "from",
			"Value": ["$REPO/$IMAGE:latest"],
		}]},
	]}

	count(r) == 1
	r[_].msg == "Specify a tag in the 'FROM' statement for image 'repo/image'"
}

test_deny_empty_tag_arg if {
	r := deny with input as {"Stages": [
		{"Name": "", "Commands": [{
			"Cmd": "arg",
			"Value": ["TAG"],
		}]},
		{"Name": "alpine$TAG", "Commands": [{
			"Cmd": "from",
			"Value": ["alpine$TAG"],
		}]},
	]}

	count(r) == 1
	r[_].msg == "Specify a tag in the 'FROM' statement for image 'alpine'"
}

test_deny_missing_tag_arg if {
	r := deny with input as {"Stages": [{"Name": "alpine$TAG", "Commands": [{
		"Cmd": "from",
		"Value": ["alpine$TAG"],
	}]}]}

	count(r) == 1
	r[_].msg == "Specify a tag in the 'FROM' statement for image 'alpine'"
}

digest := "sha256:4bcff63911fcb4448bd4fdacec207030997caf25e9bea4045fa6c8c44de311d1"

test_allow_digest if {
	every ref in [
		sprintf("alpine@%s", [digest]),
		sprintf("alpine:latest@%s", [digest]),
		sprintf("alpine:3.22@%s", [digest]),
		sprintf("localhost:5000/alpine@%s", [digest]),
	] {
		r := deny with input as {"Stages": [{"Name": ref, "Commands": [{
			"Cmd": "from",
			"Value": [ref],
		}]}]}
		count(r) == 0
	}
}

test_allow_digest_arg_with_default_value if {
	r := deny with input as {"Stages": [
		{"Name": "", "Commands": [{
			"Cmd": "arg",
			"Value": [sprintf("DIGEST=%s", [digest])],
		}]},
		{"Name": "alpine@${DIGEST}", "Commands": [{
			"Cmd": "from",
			"Value": ["alpine@${DIGEST}"],
		}]},
	]}

	count(r) == 0
}

test_allow_digest_arg_without_default_value if {
	r := deny with input as {"Stages": [
		{"Name": "", "Commands": [{
			"Cmd": "arg",
			"Value": ["DIGEST"],
		}]},
		{"Name": "alpine@${DIGEST}", "Commands": [{
			"Cmd": "from",
			"Value": ["alpine@${DIGEST}"],
		}]},
	]}

	count(r) == 0
}

test_deny_default_image_in_modifier if {
	r := deny with input as {"Stages": [
		{"Name": "", "Commands": [{
			"Cmd": "arg",
			"Value": ["IMAGE"],
		}]},
		{"Name": "${IMAGE:-alpine}", "Commands": [{
			"Cmd": "from",
			"Value": ["${IMAGE:-alpine}"],
		}]},
	]}

	count(r) == 1
	r[_].msg == "Specify a tag in the 'FROM' statement for image 'alpine'"
}

test_allow_arg_value_over_modifier_default if {
	r := deny with input as {"Stages": [
		{"Name": "", "Commands": [{
			"Cmd": "arg",
			"Value": ["IMAGE=alpine:3.22"],
		}]},
		{"Name": "${IMAGE:-alpine}", "Commands": [{
			"Cmd": "from",
			"Value": ["${IMAGE:-alpine}"],
		}]},
	]}

	count(r) == 0
}

test_allow_pattern_modifier if {
	r := deny with input as {"Stages": [
		{"Name": "", "Commands": [{
			"Cmd": "arg",
			"Value": ["IMAGE=alpine"],
		}]},
		{"Name": "${IMAGE%%:*}", "Commands": [{
			"Cmd": "from",
			"Value": ["${IMAGE%%:*}"],
		}]},
	]}

	count(r) == 0
}
