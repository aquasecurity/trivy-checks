# METADATA
# custom:
#   library: true
#   input:
#     selector:
#     - type: cloud
package lib.aws.trails

import rego.v1

multiregion_log_trails := [
trail |
	some trail in input.aws.cloudtrail.trails
	trail.ismultiregion.value
	trail.islogging.value
]

trails_without_filter(patterns) := trails if {
	trails := [
	trail |
		some trail in multiregion_log_trails
		loggroup := _has_loggroup_for_trail(trail)
		count(_matching_log_filters(loggroup, patterns)) == 0
	]
}

trails_without_alarm_for_filter(patterns) := trails if {
	trails := [
	trail |
		some trail in multiregion_log_trails
		loggroup := _has_loggroup_for_trail(trail)
		filters := _matching_log_filters(loggroup, patterns)
		count(filters) > 0
		not _has_alarm_for_any_filter(filters)
	]
}

_has_alarm_for_any_filter(filters) if {
	some filter in filters
	some alarm in input.aws.cloudwatch.alarms
	alarm.metricname.value == filter.filtername.value
}

_has_loggroup_for_trail(trail) := loggroup if {
	some loggroup in input.aws.cloudwatch.loggroups
	loggroup.arn.value == trail.cloudwatchlogsloggrouparn.value
}

# A log group can have several filters matching the patterns, so return all of them.
_matching_log_filters(loggroup, patterns) := {filter |
	some filter in loggroup.metricfilters
	some pattern in _as_array(patterns)
	contains(_cleanup_pattern(filter.filterpattern.value), _cleanup_pattern(pattern))
}

_as_array(patterns) := patterns if is_array(patterns)

_as_array(patterns) := [patterns] if not is_array(patterns)

_cleanup_pattern(pattern) := regex.replace(pattern, "[\n\t\r ]+", "")
