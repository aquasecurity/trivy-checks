package builtin.aws.ecs.aws0036_test

import rego.v1

import data.builtin.aws.ecs.aws0036 as check
import data.lib.test

test_deny_definiton_with_plaintext_sensitive_information if {
	inp := {"aws": {"ecs": {"taskdefinitions": [{"containerdefinitions": [{"environment": [
		{
			"name": {"value": "ENVIRONMENT"},
			"value": {"value": "development"},
		},
		{
			"name": {"value": "DATABASE_PASSWORD"},
			"value": {"value": "password123"},
		},
	]}]}]}}}

	test.assert_count(check.deny, 1) with input as inp
}

test_allow_task_without_sensitive_information if {
	inp := {"aws": {"ecs": {"taskdefinitions": [{"containerdefinitions": [{"environment": [{
		"name": {"value": "ENVIRONMENT"},
		"value": {"value": "development"},
	}]}]}]}}}

	test.assert_empty(check.deny) with input as inp
}

test_deny_sensitive_env_name_message if {
	inp := {"aws": {"ecs": {"taskdefinitions": [{"containerdefinitions": [{"environment": [{
		"name": {"value": "DATABASE_PASSWORD"},
		"value": {"value": "development"},
	}]}]}]}}}

	test.assert_equal_message(`Environment variable "DATABASE_PASSWORD" has a sensitive name`, check.deny) with input as inp
}

test_deny_secret_in_env_value_message if {
	inp := {"aws": {"ecs": {"taskdefinitions": [{"containerdefinitions": [{"environment": [{
		"name": {"value": "APP_CONFIG"},
		"value": {"value": "AIPA8YOHGIS58IBFDU3E"},
	}]}]}]}}}

	test.assert_equal_message(`Environment variable "APP_CONFIG" contains a potential secret (AWS Access Key Id)`, check.deny) with input as inp
}

test_deny_secret_in_env_value_message_without_prefix if {
	inp := {"aws": {"ecs": {"taskdefinitions": [{"containerdefinitions": [{"environment": [{
		"name": {"value": "APP_CONFIG"},
		"value": {"value": "password=hunter22"},
	}]}]}]}}}

	test.assert_equal_message(`Environment variable "APP_CONFIG" contains a potential secret (Password literal text)`, check.deny) with input as inp
}
