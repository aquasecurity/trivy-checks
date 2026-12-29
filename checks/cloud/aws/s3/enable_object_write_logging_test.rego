package builtin.aws.s3.aws0171_test

import rego.v1

import data.builtin.aws.s3.aws0171 as check

test_deny_bucket_without_cloudtrail_logging if {
	inp := {"aws": {"s3": {"buckets": [{"name": {"value": "test-bucket"}}]}}}

	res := check.deny with input as inp
	count(res) == 1
}

test_deny_bucket_with_readonly_cloudtrail_logging if {
	inp := build_input("ReadOnly", "AWS::S3::Object", "arn:aws:s3")
	res := check.deny with input as inp
	count(res) == 1
}

test_allow_s3_bucket_with_writeonly_cloudtrail_logging if {
	inp := build_input("WriteOnly", "AWS::S3::Object", "arn:aws:s3")
	res := check.deny with input as inp
	count(res) == 0
}

test_allow_bucket_with_all_cloudtrail_logging if {
	inp := build_input("All", "AWS::S3::Object", "arn:aws:s3")
	res := check.deny with input as inp
	count(res) == 0
}

test_allow_all_cloudtrail_logging_for_this_bucket if {
	inp := build_input("All", "AWS::S3::Object", "arn:aws:s3:::test-bucket/")
	res := check.deny with input as inp
	count(res) == 0
}

test_deny_all_cloudtrail_logging_for_other_bucket if {
	inp := build_input("All", "AWS::S3::Object", "arn:aws:s3:::test-other-bucket/")
	res := check.deny with input as inp
	count(res) == 1
}

test_deny_allall_cloudtrail_logging_for_this_bucket_but_arn_missing_slash if {
	inp := build_input("All", "AWS::S3::Object", "arn:aws:s3::test-bucket")
	res := check.deny with input as inp
	count(res) == 1
}

test_allow_all_buckets_arn_with_trailing_colons if {
	inp := build_input("WriteOnly", "AWS::S3::Object", "arn:aws:s3:::")
	res := check.deny with input as inp
	count(res) == 0
}

test_deny_when_trail_is_not_logging if {
	inp := build_input_with_logging("All", "AWS::S3::Object", "arn:aws:s3", false)
	res := check.deny with input as inp
	count(res) == 1
}

test_allow_when_one_trail_disabled_and_another_enabled_matches if {
	inp := {"aws": {
		"s3": {"buckets": [{"name": {"value": "test-bucket"}}]},
		"cloudtrail": {"trails": [
			build_trail("disabled-trail", false, "All", "AWS::S3::Object", "arn:aws:s3:::test-bucket/"),
			build_trail("enabled-trail", true, "WriteOnly", "AWS::S3::Object", "arn:aws:s3:::"),
		]},
	}}
	res := check.deny with input as inp
	count(res) == 0
}

test_deny_when_matching_trail_disabled_and_enabled_trail_does_not_match if {
	inp := {"aws": {
		"s3": {"buckets": [{"name": {"value": "test-bucket"}}]},
		"cloudtrail": {"trails": [
			build_trail("disabled-trail", false, "All", "AWS::S3::Object", "arn:aws:s3:::test-bucket/"),
			build_trail("enabled-trail", true, "ReadOnly", "AWS::S3::Object", "arn:aws:s3:::test-bucket/"),
		]},
	}}
	res := check.deny with input as inp
	count(res) == 1
}

build_input(readwritetype, datasource_type, arn) := build_input_with_logging(readwritetype, datasource_type, arn, true)

build_input_with_logging(readwritetype, datasource_type, arn, islogging) := {"aws": {
	"s3": {"buckets": [{"name": {"value": "test-bucket"}}]},
	"cloudtrail": {"trails": [build_trail("test-trail", islogging, readwritetype, datasource_type, arn)]},
}}

build_trail(name, islogging, readwritetype, datasource_type, arn) := {
	"name": {"value": name},
	"islogging": {"value": islogging},
	"eventselectors": [{
		"readwritetype": {"value": readwritetype},
		"dataresources": [{
			"type": {"value": datasource_type},
			"values": [{"value": arn}],
		}],
	}],
}
