package builtin.aws.ec2.aws0029_test

import rego.v1

import data.builtin.aws.ec2.aws0029 as check
import data.lib.test

test_deny_instance_with_sensitive_info if {
	inp := {"aws": {"ec2": {"instances": [{"userdata": {"value": `
export AWS_ACCESS_KEY_ID=AKIAIOSFODNN7EXAMPLE
export AWS_SECRET_ACCESS_KEY=wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY
export AWS_DEFAULT_REGION=us-west-2
`}}]}}}

	test.assert_equal_message("Sensitive data found in instance user data: AWS Access Key Id", check.deny) with input as inp
}

test_allow_instance_without_sensitive_info if {
	inp := {"aws": {"ec2": {"instances": [{"userdata": {"value": "export GREETING=hello"}}]}}}

	res := check.deny with input as inp
	count(res) == 0
}
