package builtin.kubernetes.KSV01010

import rego.v1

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

	count(r) == 1
	r[_].msg == "ConfigMap 'cm-with-sensitive' in 'default' namespace stores sensitive contents in key(s) or value(s) '{\"username\"}'"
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

test_configMap_with_email_in_first_line_reports_key if {
	r := deny with input as {
		"apiVersion": "v1",
		"kind": "ConfigMap",
		"metadata": {"name": "cm-email"},
		"data": {
			"app.properties": "owner: alice@example.com",
		},
	}

	count(r) == 1
	"app.properties" in ConfigMapWithSensitive with input as {
		"apiVersion": "v1",
		"kind": "ConfigMap",
		"metadata": {"name": "cm-email"},
		"data": {
			"app.properties": "owner: alice@example.com",
		},
	}
}

test_configMap_with_email_on_later_line_reports_key if {
	inp := {
		"apiVersion": "v1",
		"kind": "ConfigMap",
		"metadata": {"name": "cm-email-multi"},
		"data": {
			"app.properties": "a: 1\nb: 2\nowner: alice@example.com",
		},
	}
	r := deny with input as inp

	count(r) == 1
	"app.properties" in ConfigMapWithSensitive with input as inp
}

test_configMap_with_iban_in_first_line_reports_key if {
	inp := {
		"apiVersion": "v1",
		"kind": "ConfigMap",
		"metadata": {"name": "cm-iban"},
		"data": {
			"bank.properties": "account: DE89 3704 0044 0532 0130 00",
		},
	}
	r := deny with input as inp

	count(r) == 1
	"bank.properties" in ConfigMapWithSensitive with input as inp
}
