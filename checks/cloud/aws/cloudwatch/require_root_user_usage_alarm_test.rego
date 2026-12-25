package builtin.aws.cloudwatch.aws0149_test

import rego.v1

import data.builtin.aws.cloudwatch.aws0149 as check
import data.lib.test

# Filter pattern from Security Hub control CloudWatch.1 (CIS AWS Foundations Benchmark)
aws_doc_filter_pattern := `{$.userIdentity.type="Root" && $.userIdentity.invokedBy NOT EXISTS && $.eventType !="AwsServiceEvent"}`

test_allow_aws_documented_filter if {
	inp := build_input([metric_filter(aws_doc_filter_pattern)], [alarm])

	test.assert_empty(check.deny) with input as inp
}

test_allow_multiline_filter if {
	inp := build_input(
		[metric_filter(`{ $.userIdentity.type = "Root" &&
  $.userIdentity.invokedBy NOT EXISTS &&
  $.eventType != "AwsServiceEvent" }`)],
		[alarm],
	)

	test.assert_empty(check.deny) with input as inp
}

test_deny_filter_does_not_exist if {
	inp := build_input([], [alarm])

	test.assert_equal_message("Cloudtrail has no root user usage log filter", check.deny) with input as inp
}

test_deny_alarm_does_not_exist if {
	inp := build_input([metric_filter(aws_doc_filter_pattern)], [])

	test.assert_equal_message("Cloudtrail has no root user usage alarm", check.deny) with input as inp
}

test_deny_filter_with_invalid_event_type_selector if {
	inp := build_input(
		[metric_filter(`{$.userIdentity.type="Root" && $.userIdentity.invokedBy NOT EXISTS && &.eventType !="AwsServiceEvent"}`)],
		[alarm],
	)

	test.assert_equal_message("Cloudtrail has no root user usage log filter", check.deny) with input as inp
}

test_deny_unrelated_filter if {
	inp := build_input([metric_filter(`{($.eventName=ConsoleLogin) && ($.errorMessage="Failed authentication")}`)], [alarm])

	test.assert_equal_message("Cloudtrail has no root user usage log filter", check.deny) with input as inp
}

test_allow_two_matching_filters_one_with_alarm if {
	filters := [
		other_metric_filter(aws_doc_filter_pattern),
		metric_filter(aws_doc_filter_pattern),
	]
	inp := build_input(filters, [alarm])

	test.assert_empty(check.deny) with input as inp
}

test_deny_two_matching_filters_without_alarm if {
	filters := [
		other_metric_filter(aws_doc_filter_pattern),
		metric_filter(aws_doc_filter_pattern),
	]
	inp := build_input(filters, [])

	test.assert_equal_message("Cloudtrail has no root user usage alarm", check.deny) with input as inp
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
	"filtername": {"value": "RootAccountUsage"},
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
	"alarmname": {"value": "RootAccountUsage"},
	"metricname": {"value": "RootAccountUsage"},
	"metrics": [{"id": {"value": "RootAccountUsage"}}],
}

log_group_arn := "arn:aws:cloudwatch:us-east-1:123456789012:log-group:cloudtrail-logging"
