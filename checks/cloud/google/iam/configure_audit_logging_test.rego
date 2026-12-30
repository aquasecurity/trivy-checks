package builtin.google.iam.google0079_test

import rego.v1

import data.builtin.google.iam.google0079 as check

test_deny_project_without_audit_config if {
	inp := {"google": {"iam": {"projects": [{"auditconfigs": []}]}}}
	res := check.deny with input as inp
	count(res) == 1
}

test_deny_audit_config_wrong_service_scope if {
	inp := {"google": {"iam": {"projects": [{"auditconfigs": [{"service": {"value": "cloudresourcemanager.googleapis.com"}, "auditlogconfigs": [
		{"logtype": {"value": "ADMIN_READ"}},
		{"logtype": {"value": "DATA_READ"}},
		{"logtype": {"value": "DATA_WRITE"}},
	]}]}]}}}

	res := check.deny with input as inp
	count(res) == 1
}

test_deny_audit_config_missing_log_types if {
	inp := {"google": {"iam": {"projects": [{"auditconfigs": [{"service": {"value": "allServices"}, "auditlogconfigs": [{"logtype": {"value": "ADMIN_READ"}}]}]}]}}}

	res := check.deny with input as inp
	count(res) == 1
}

test_allow_proper_audit_config if {
	inp := {"google": {"iam": {"projects": [{"auditconfigs": [{"service": {"value": "allServices"}, "auditlogconfigs": [
		{"logtype": {"value": "ADMIN_READ"}},
		{"logtype": {"value": "DATA_READ"}},
		{"logtype": {"value": "DATA_WRITE"}},
	]}]}]}}}

	res := check.deny with input as inp
	res == set()
}

test_allow_standalone_audit_config_all_services if {
	inp := {"google": {"iam": {"projects": [{
		"__defsec_metadata": {"managed": false},
		"auditconfigs": [{
			"__defsec_metadata": {"managed": true},
			"service": {"value": "allServices"},
			"auditlogconfigs": [
				{"logtype": {"value": "ADMIN_READ"}},
				{"logtype": {"value": "DATA_READ"}},
				{"logtype": {"value": "DATA_WRITE"}},
			],
		}],
	}]}}}

	res := check.deny with input as inp
	res == set()
}

test_allow_service_override_alongside_all_services_in_same_project if {
	inp := {"google": {"iam": {"projects": [{
		"__defsec_metadata": {"managed": true},
		"auditconfigs": [
			{
				"__defsec_metadata": {"managed": true},
				"service": {"value": "allServices"},
				"auditlogconfigs": [
					{"logtype": {"value": "ADMIN_READ"}},
					{"logtype": {"value": "DATA_READ"}},
					{"logtype": {"value": "DATA_WRITE"}},
				],
			},
			{
				"__defsec_metadata": {"managed": true},
				"service": {"value": "storage.googleapis.com"},
				"auditlogconfigs": [{"logtype": {"value": "DATA_READ"}}],
			},
		],
	}]}}}

	res := check.deny with input as inp
	res == set()
}

test_deny_incomplete_all_services_with_service_override_in_same_project if {
	inp := {"google": {"iam": {"projects": [{
		"__defsec_metadata": {"managed": true},
		"auditconfigs": [
			{
				"__defsec_metadata": {"managed": true},
				"service": {"value": "allServices"},
				"auditlogconfigs": [
					{"logtype": {"value": "ADMIN_READ"}},
					{"logtype": {"value": "DATA_READ"}},
				],
			},
			{
				"__defsec_metadata": {"managed": true},
				"service": {"value": "storage.googleapis.com"},
				"auditlogconfigs": [{"logtype": {"value": "DATA_WRITE"}}],
			},
		],
	}]}}}

	res := check.deny with input as inp
	count(res) == 1
}

test_deny_override_when_all_services_is_unmanaged if {
	inp := {"google": {"iam": {"projects": [{
		"__defsec_metadata": {"managed": true},
		"auditconfigs": [
			{
				"__defsec_metadata": {"managed": false},
				"service": {"value": "allServices"},
				"auditlogconfigs": [
					{"logtype": {"value": "ADMIN_READ"}},
					{"logtype": {"value": "DATA_READ"}},
					{"logtype": {"value": "DATA_WRITE"}},
				],
			},
			{
				"__defsec_metadata": {"managed": true},
				"service": {"value": "storage.googleapis.com"},
				"auditlogconfigs": [{"logtype": {"value": "DATA_READ"}}],
			},
		],
	}]}}}

	res := check.deny with input as inp
	count(res) == 2
}

test_deny_incomplete_standalone_override_on_separate_unmanaged_project if {
	inp := {"google": {"iam": {"projects": [
		{
			"__defsec_metadata": {"managed": false},
			"auditconfigs": [{
				"__defsec_metadata": {"managed": true},
				"service": {"value": "allServices"},
				"auditlogconfigs": [
					{"logtype": {"value": "ADMIN_READ"}},
					{"logtype": {"value": "DATA_READ"}},
					{"logtype": {"value": "DATA_WRITE"}},
				],
			}],
		},
		{
			"__defsec_metadata": {"managed": false},
			"auditconfigs": [{
				"__defsec_metadata": {"managed": true},
				"service": {"value": "storage.googleapis.com"},
				"auditlogconfigs": [{"logtype": {"value": "DATA_READ"}}],
			}],
		},
	]}}}

	res := check.deny with input as inp
	count(res) == 1
}

test_skip_unmanaged_audit_config if {
	inp := {"google": {"iam": {"projects": [{
		"__defsec_metadata": {"managed": false},
		"auditconfigs": [{
			"__defsec_metadata": {"managed": false},
			"service": {"value": "storage.googleapis.com"},
			"auditlogconfigs": [{"logtype": {"value": "ADMIN_READ"}}],
		}],
	}]}}}

	res := check.deny with input as inp
	res == set()
}
