package builtin.aws.cloudwatch.aws0148_test

import rego.v1

import data.builtin.aws.cloudwatch.aws0148 as check
import data.lib.test

# Filter pattern from Security Hub control CloudWatch.3 (CIS AWS Foundations Benchmark)
aws_doc_filter_pattern := `{ ($.eventName = "ConsoleLogin") && ($.additionalEventData.MFAUsed != "Yes") && ($.userIdentity.type = "IAMUser") && ($.responseElements.ConsoleLogin = "Success") }`

test_allow_aws_documented_filter if {
	inp := build_input([metric_filter(aws_doc_filter_pattern)], [alarm])

	test.assert_empty(check.deny) with input as inp
}

test_allow_legacy_filter if {
	inp := build_input([metric_filter(sprintf("{%s}", [check.legacy_filter_pattern]))], [alarm])

	test.assert_empty(check.deny) with input as inp
}

test_deny_filter_does_not_exist if {
	inp := build_input([], [alarm])

	test.assert_equal_message("Cloudtrail has no non-MFA login log filter", check.deny) with input as inp
}

test_deny_alarm_does_not_exist if {
	inp := build_input([metric_filter(aws_doc_filter_pattern)], [])

	test.assert_equal_message("Cloudtrail has no non-MFA login alarm", check.deny) with input as inp
}

test_deny_filter_without_mfa_condition if {
	inp := build_input(
		[metric_filter(`{ ($.eventName = "ConsoleLogin") && ($.userIdentity.type = "IAMUser") && ($.responseElements.ConsoleLogin = "Success") }`)],
		[alarm],
	)

	test.assert_equal_message("Cloudtrail has no non-MFA login log filter", check.deny) with input as inp
}

test_deny_unrelated_filter if {
	inp := build_input([metric_filter(`{($.eventName=ConsoleLogin) && ($.errorMessage="Failed authentication")}`)], [alarm])

	test.assert_equal_message("Cloudtrail has no non-MFA login log filter", check.deny) with input as inp
}

test_allow_two_matching_filters_one_with_alarm if {
	filters := [
		other_metric_filter(sprintf("{%s}", [check.legacy_filter_pattern])),
		metric_filter(aws_doc_filter_pattern),
	]
	inp := build_input(filters, [alarm])

	test.assert_empty(check.deny) with input as inp
}

test_deny_two_matching_filters_without_alarm if {
	filters := [
		other_metric_filter(sprintf("{%s}", [check.legacy_filter_pattern])),
		metric_filter(aws_doc_filter_pattern),
	]
	inp := build_input(filters, [])

	test.assert_equal_message("Cloudtrail has no non-MFA login alarm", check.deny) with input as inp
}

build_input(metric_filters, alarms) := {"aws": {
	"cloudtrail": {"trails": [multiregion_trail]},
	"cloudwatch": {
		"loggroups": [{
			"arn": {"value": log_group_arn},
			"metricfilters": metric_filters,
		}],
		"alarms": alarms,
	},
}}

metric_filter(pattern) := {
	"filterpattern": {"value": pattern},
	"filtername": {"value": "ConsoleSigninWithoutMFA"},
}

other_metric_filter(pattern) := {
	"filterpattern": {"value": pattern},
	"filtername": {"value": "OtherFilter"},
}

multiregion_trail := {
	"ismultiregion": {"value": true},
	"islogging": {"value": true},
	"cloudwatchlogsloggrouparn": {"value": log_group_arn},
}

alarm := {
	"alarmname": {"value": "ConsoleSigninWithoutMFA"},
	"metricname": {"value": "ConsoleSigninWithoutMFA"},
	"metrics": [{"id": {"value": "ConsoleSigninWithoutMFA"}}],
}

log_group_arn := "arn:aws:cloudwatch:us-east-1:123456789012:log-group:cloudtrail-logging"
