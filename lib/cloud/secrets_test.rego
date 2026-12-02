package lib.cloud.secrets_test

import rego.v1

import data.lib.cloud.secrets

test_scan_trims_prefix if {
	secrets.scan("AKIAIOSFODNN7EXAMPLE") == "AWS Access Key Id"
}

test_scan_without_prefix if {
	secrets.scan("password=hunter22") == "Password literal text"
}

test_scan_without_description if {
	secrets.scan("xoxb-1234567890") == "Unknown secret type"
}

test_scan_undefined_without_secret if {
	not secrets.scan("export GREETING=hello")
}
