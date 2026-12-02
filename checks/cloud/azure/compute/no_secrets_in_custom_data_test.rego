package builtin.azure.compute.azure0037_test

import rego.v1

import data.builtin.azure.compute.azure0037 as check
import data.lib.test

test_deny_secrets_in_custom_data if {
	inp := {"azure": {"compute": {"linuxvirtualmachines": [{"virtualmachine": {"customdata": {"value": `export DATABASE_PASSWORD=\"SomeSortOfPassword\"`}}}]}}}

	test.assert_equal_message("Virtual machine includes secret(s) in custom data: Password literal text", check.deny) with input as inp
}

test_allow_no_secrets_in_custom_data if {
	inp := {"azure": {"compute": {"linuxvirtualmachines": [{"virtualmachine": {"customdata": {"value": `export GREETING="Hello there"`}}}]}}}

	res := check.deny with input as inp
	count(res) == 0
}
