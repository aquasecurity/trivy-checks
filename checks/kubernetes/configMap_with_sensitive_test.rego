package builtin.kubernetes.KSV01010

import rego.v1

import data.lib.test

test_configMap_with_sensitive_denied if {
	r := deny with input as {
		"apiVersion": "v1",
		"kind": "ConfigMap",
		"metadata": {"name": "cm-with-sensitive"},
		"data": {
			"color.good": "blue",
			"color.bad": "yellow",
			"username": "test",
		},
	}

	test.assert_equal_message(
		"ConfigMap 'cm-with-sensitive' in 'default' namespace stores sensitive contents in key(s) or value(s) '{\"username\"}'",
		r,
	)
}

test_configMap_with_sensitive_allowed if {
	r := deny with input as {
		"apiVersion": "v1",
		"kind": "ConfigMap",
		"metadata": {"name": "cm-with-sensitive"},
		"data": {
			"color.good": "blue",
			"color.bad": "yellow",
		},
	}

	count(r) == 0
}

test_configMap_with_host_port_allowed if {
	r := deny with input as {
		"apiVersion": "v1",
		"kind": "ConfigMap",
		"metadata": {"name": "cm-endpoints"},
		"data": {
			"redis": "redis:6379",
			"listen": "0.0.0.0:8080",
		},
	}

	count(r) == 0
}

test_configMap_with_email_in_first_line_reports_key if {
	r := deny with input as {
		"apiVersion": "v1",
		"kind": "ConfigMap",
		"metadata": {"name": "cm-email"},
		"data": {
			"app.properties": "owner: alice@example.com",
		},
	}

	test.assert_equal_message(
		"ConfigMap 'cm-email' in 'default' namespace stores sensitive contents in key(s) or value(s) '{\"app.properties\", \"owner\"}'",
		r,
	)
}

test_configMap_with_email_on_later_line_reports_key if {
	r := deny with input as {
		"apiVersion": "v1",
		"kind": "ConfigMap",
		"metadata": {"name": "cm-email-multi"},
		"data": {
			"app.properties": "a\nb\nalice@example.com",
		},
	}

	test.assert_equal_message(
		"ConfigMap 'cm-email-multi' in 'default' namespace stores sensitive contents in key(s) or value(s) '{\"app.properties\"}'",
		r,
	)
}

test_configMap_with_iban_in_value_reports_key if {
	r := deny with input as {
		"apiVersion": "v1",
		"kind": "ConfigMap",
		"metadata": {"name": "cm-iban"},
		"data": {
			"bank.properties": "account: GB29 NWBK 6016 1331 9268 19",
		},
	}

	test.assert_equal_message(
		"ConfigMap 'cm-iban' in 'default' namespace stores sensitive contents in key(s) or value(s) '{\"bank.properties\"}'",
		r,
	)
}

test_configMap_with_base64_cert_does_not_match_iban if {
	r := deny with input as {
		"apiVersion": "v1",
		"kind": "ConfigMap",
		"metadata": {"name": "cm-ca-bundle"},
		"data": {
			"ca.crt": "MIIDabSC34MCN32EZLxyz",
		},
	}

	count(r) == 0
}
