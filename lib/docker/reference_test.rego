package lib.reference_test

import rego.v1

import data.lib.reference

digest := "sha256:4bcff63911fcb4448bd4fdacec207030997caf25e9bea4045fa6c8c44de311d1"

test_parse if {
	reference.parse("alpine") == {"name": "alpine"}
	reference.parse("alpine:3.22") == {"name": "alpine", "tag": "3.22"}
	reference.parse("alpine:") == {"name": "alpine", "tag": ""}
	reference.parse(":3.22") == {"name": "", "tag": "3.22"}
	reference.parse("docker.io/library/alpine:latest") == {"name": "docker.io/library/alpine", "tag": "latest"}
	reference.parse("localhost:5000/alpine") == {"name": "localhost:5000/alpine"}
	reference.parse("localhost:5000/alpine:3.22") == {"name": "localhost:5000/alpine", "tag": "3.22"}
}

test_parse_digest if {
	reference.parse(sprintf("alpine@%s", [digest])) == {"name": "alpine", "digest": digest}
	reference.parse(sprintf("alpine:3.22@%s", [digest])) == {"name": "alpine", "tag": "3.22", "digest": digest}
	reference.parse(sprintf("localhost:5000/alpine@%s", [digest])) == {"name": "localhost:5000/alpine", "digest": digest}
	reference.parse("alpine@") == {"name": "alpine", "digest": ""}
}

test_parse_from_substitutes_global_args if {
	inp := {"Stages": [
		{"Name": "", "Commands": [
			{"Cmd": "arg", "Value": ["REGISTRY=localhost:5000"]},
			{"Cmd": "arg", "Value": ["TAG=\"3.22\""]},
			{"Cmd": "arg", "Value": ["DIGEST"]},
		]},
		stage("$REGISTRY/alpine:${TAG}@${DIGEST}"),
	]}
	ref := reference.parse_from(inp.Stages[1].Commands[0]) with input as inp
	ref == {"name": "localhost:5000/alpine", "tag": "3.22", "digest": ""}
}

test_parse_from_ignores_stage_args if {
	inp := {"Stages": [
		{"Name": "alpine:3.22", "Commands": [
			{"Cmd": "from", "Value": ["alpine:3.22"]},
			{"Cmd": "arg", "Value": ["TAG=3.22"]},
		]},
		stage("alpine:${TAG}"),
	]}
	ref := reference.parse_from(inp.Stages[1].Commands[0]) with input as inp
	ref == {"name": "alpine", "tag": ""}
}

test_parse_from_unresolved if {
	inp := {"Stages": [
		{"Name": "", "Commands": [{"Cmd": "arg", "Value": ["IMAGE=alpine:${TAG}"]}]},
		stage("${IMAGE}"),
	]}
	not reference.parse_from(inp.Stages[1].Commands[0]) with input as inp
}

test_parse_from_modifiers if {
	cases := [
		[[], "${IMAGE:-alpine}", {"name": "alpine"}],
		[[["IMAGE"]], "${IMAGE-alpine}", {"name": "alpine"}],
		[[["IMAGE="]], "${IMAGE:-alpine}", {"name": "alpine"}],
		[[["IMAGE="]], "${IMAGE-alpine}:3.22", {"name": "", "tag": "3.22"}],
		[[["IMAGE=debian:12"]], "${IMAGE:-alpine}", {"name": "debian", "tag": "12"}],
		[[["TAG=1"]], "alpine${TAG:+:3.22}", {"name": "alpine", "tag": "3.22"}],
		[[["TAG="]], "alpine${TAG:+:3.22}", {"name": "alpine"}],
		[[["TAG="]], "alpine${TAG+:3.22}", {"name": "alpine", "tag": "3.22"}],
		[[["TAG"]], "alpine${TAG+:3.22}", {"name": "alpine"}],
	]
	every c in cases {
		parse_from_with_args(c[0], c[1]) == c[2]
	}
}

test_parse_from_unsupported_modifiers if {
	every ref in [
		"${IMAGE#*/}",
		"${IMAGE%%:*}",
		"${IMAGE/debian/alpine}",
		"${IMAGE:?not set}",
	] {
		not parse_from_with_args([["IMAGE=debian:12"]], ref)
	}
	not parse_from_with_args([], "${IMAGE:-$DEFAULT_IMAGE}")
}

test_parse_from_args if {
	cases := [
		[[["IMAGE=debian"], ["IMAGE=alpine"]], "${IMAGE}", {"name": "alpine"}],
		[[["IMAGE=alpine"], ["IMAGE"]], "${IMAGE}", {"name": "alpine"}],
		[[["REPO=library", "IMAGE=alpine"]], "$REPO/$IMAGE", {"name": "library/alpine"}],
		[[["A=library", "AB=alpine"]], "$A/$AB", {"name": "library/alpine"}],
		[[["TAG=a=b"]], "alpine:$TAG", {"name": "alpine", "tag": "a=b"}],
	]
	every c in cases {
		parse_from_with_args(c[0], c[1]) == c[2]
	}
}

# parse_from_with_args parses ref after global ARG instructions with the given values.
parse_from_with_args(args, ref) := parsed if {
	inp := {"Stages": [
		{"Name": "", "Commands": [{"Cmd": "arg", "Value": v} | some v in args]},
		stage(ref),
	]}
	parsed := reference.parse_from(inp.Stages[1].Commands[0]) with input as inp
}

stage(ref) := {"Name": ref, "Commands": [{"Cmd": "from", "Value": [ref]}]}
