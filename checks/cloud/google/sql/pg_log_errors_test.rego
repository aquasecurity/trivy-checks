package builtin.google.sql.google0018_test

import rego.v1

import data.builtin.google.sql.google0018 as check

test_deny_minimum_log_level_is_not_error if {
	inp := build_input({
		"databaseversion": {"value": "POSTGRES_12"},
		"settings": {"flags": {"logminmessages": {"value": "PANIC"}}},
	})

	res := check.deny with input as inp
	count(res) == 1
}

test_allow_minimum_log_level_is_error if {
	inp := build_input({
		"databaseversion": {"value": "POSTGRES_12"},
		"settings": {"flags": {"logminmessages": {"value": "ERROR"}}},
	})

	res := check.deny with input as inp
	res == set()
}

test_deny_minimum_log_level_above_error_in_any_case if {
	every level in {"log", "fatal", "panic", "LOG", "FATAL", "PANIC", "Panic"} {
		inp := build_input({
			"databaseversion": {"value": "POSTGRES_12"},
			"settings": {"flags": {"logminmessages": {"value": level}}},
		})

		res := check.deny with input as inp
		count(res) == 1
	}
}

test_allow_minimum_log_level_is_error_or_below_in_any_case if {
	every level in {"error", "warning", "notice", "info", "debug1", "debug5", "ERROR", "WARNING", "Warning"} {
		inp := build_input({
			"databaseversion": {"value": "POSTGRES_12"},
			"settings": {"flags": {"logminmessages": {"value": level}}},
		})

		res := check.deny with input as inp
		res == set()
	}
}

test_allow_minimum_log_level_is_not_set if {
	inp := build_input({
		"databaseversion": {"value": "POSTGRES_12"},
		"settings": {"flags": {"logminmessages": {"value": ""}}},
	})

	res := check.deny with input as inp
	res == set()
}

test_allow_minimum_log_level_is_not_error_for_non_postgres if {
	inp := build_input({
		"databaseversion": {"value": "MYSQL_5_7"},
		"settings": {"flags": {"logminmessages": {"value": "PANIC"}}},
	})

	res := check.deny with input as inp
	res == set()
}

build_input(instance) := {"google": {"sql": {"instances": [instance]}}}
