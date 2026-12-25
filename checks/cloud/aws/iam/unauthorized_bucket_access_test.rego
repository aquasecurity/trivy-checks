package builtin.aws.iam.aws0346_test

import data.builtin.aws.iam.aws0346 as check

import rego.v1

test_deny_policy_with_s3_get_and_put_wildcards if {
	policies := [{
		"name": {"value": "policy_with_literal_get_and_put"},
		"document": {"value": json.marshal({
			"Version": "2012-10-17",
			"Statement": [{
				"Effect": "Allow",
				"Action": ["s3:get*", "s3:put*"],
				"Resource": ["*"],
			}],
		})},
	}]

	r := check.deny with input as {"aws": {"iam": {"policies": policies}}}
	count(r) == 1
}

test_deny_role_policy_with_s3_get_and_put_wildcards_resource_list if {
	roles := [{
		"name": {"value": "role_with_get_and_put"},
		"policies": [{"document": {"value": json.marshal({
			"Version": "2012-10-17",
			"Statement": [{
				"Effect": "Allow",
				"Action": ["s3:Get*", "s3:Put*"],
				"Resource": ["*"],
			}],
		})}}],
	}]

	r := check.deny with input as {"aws": {"iam": {"roles": roles}}}
	count(r) == 1
}

test_deny_group_policy_with_s3_get_and_put_wildcards if {
	groups := [{
		"name": {"value": "group_with_get_and_put"},
		"policies": [{"document": {"value": json.marshal({
			"Version": "2012-10-17",
			"Statement": [{
				"Effect": "Allow",
				"Action": ["s3:Get*", "s3:Put*"],
				"Resource": ["*"],
			}],
		})}}],
	}]

	r := check.deny with input as {"aws": {"iam": {"groups": groups}}}
	count(r) == 1
}

test_deny_user_policy_with_s3_get_and_put_wildcards if {
	users := [{
		"name": {"value": "user_with_get_and_put"},
		"policies": [{"document": {"value": json.marshal({
			"Version": "2012-10-17",
			"Statement": [{
				"Effect": "Allow",
				"Action": ["s3:Get*", "s3:Put*"],
				"Resource": ["*"],
			}],
		})}}],
	}]

	r := check.deny with input as {"aws": {"iam": {"users": users}}}
	count(r) == 1
}

test_deny_attached_policy_reported_once if {
	policy := {
		"name": {"value": "attached_policy"},
		"document": {"value": json.marshal({
			"Version": "2012-10-17",
			"Statement": [{
				"Effect": "Allow",
				"Action": ["s3:Get*", "s3:Put*"],
				"Resource": ["*"],
			}],
		})},
	}

	r := check.deny with input as {"aws": {"iam": {
		"policies": [policy],
		"roles": [{"policies": [policy]}],
		"groups": [{"policies": [policy]}],
		"users": [{"policies": [policy]}],
	}}}
	count(r) == 1
}

test_allow_s3_get_and_put_wildcards_limited_resource_list if {
	policies := [{
		"name": {"value": "policy_with_get_and_put_limited_resource"},
		"document": {"value": json.marshal({
			"Version": "2012-10-17",
			"Statement": [{
				"Effect": "Allow",
				"Action": ["s3:Get*", "s3:Put*"],
				"Resource": ["arn:aws:s3:::specificbucket", "arn:aws:s3:::specificbucket/*"],
			}],
		})},
	}]

	r := check.deny with input as {"aws": {"iam": {"policies": policies}}}
	count(r) == 0
}

test_allow_policy_with_denied_actions_on_s3_wildcards if {
	policies := [{
		"name": {"value": "policy_with_literal_get_and_put"},
		"document": {"value": json.marshal({
			"Version": "2012-10-17",
			"Statement": [{
				"Effect": "Deny",
				"Action": ["s3:get*", "s3:put*"],
				"Resource": ["*"],
			}],
		})},
	}]

	r := check.deny with input as {"aws": {"iam": {"policies": policies}}}
	count(r) == 0
}

test_allow_s3_only_get if {
	policies := [{
		"name": {"value": "policy_with_only_get"},
		"document": {"value": json.marshal({
			"Version": "2012-10-17",
			"Statement": [{
				"Effect": "Allow",
				"Action": ["s3:get*"],
				"Resource": ["*"],
			}],
		})},
	}]

	r := check.deny with input as {"aws": {"iam": {"policies": policies}}}
	count(r) == 0
}

test_allow_s3_get_and_put_limited_resource if {
	policies := [{
		"name": {"value": "policy_with_get_and_put_limited_resource"},
		"document": {"value": json.marshal({
			"Version": "2012-10-17",
			"Statement": [{
				"Effect": "Allow",
				"Action": ["s3:GetObject", "s3:PutObject"],
				"Resource": ["arn:aws:s3:::specificbucket/*"],
			}],
		})},
	}]

	r := check.deny with input as {"aws": {"iam": {"policies": policies}}}
	count(r) == 0
}
