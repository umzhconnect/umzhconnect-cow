# =============================================================================
# system_authz_test.rego — unit tests for opa/policies/system.rego, OPA's own
# API authorization (package system.authz): which API calls OPA serves.
# =============================================================================
package system.authz_test

import rego.v1

_req(method, path, params) := {"method": method, "path": split(trim_prefix(path, "/"), "/"), "params": params}

_allowed(method, path, params) if data.system.authz.allow with input as _req(method, path, params)

test_decision_endpoints_allowed if {
	_allowed("POST", "/v1/data/umzh/authz/gateway/decision", {})
	_allowed("POST", "/v1/data/umzh/authz/allow", {})
	_allowed("POST", "/v1/data/umzh/authz/gateway/decision", {"pretty": ["true"]})
}

test_decision_without_params_field_allowed if {
	data.system.authz.allow with input as {"method": "POST", "path": ["v1", "data", "umzh", "authz", "gateway", "decision"]}
}

test_health_allowed if {
	_allowed("GET", "/health", {})
	_allowed("GET", "/health", {"bundles": [""]})
}

# explain/instrument return a trace with the values bound during evaluation,
# FHIR_BACKEND_AUTHORIZATION among them.
test_trace_params_denied if {
	every name in ["explain", "instrument", "provenance", "metrics", "strict-builtin-errors"] {
		not _allowed("POST", "/v1/data/umzh/authz/gateway/decision", {name: ["full"]})
		not _allowed("POST", "/v1/data/umzh/authz/allow", {name: ["full"]})
	}
}

test_decision_other_methods_denied if {
	every method in ["GET", "PUT", "PATCH", "DELETE"] {
		not _allowed(method, "/v1/data/umzh/authz/gateway/decision", {})
	}
}

test_other_documents_denied if {
	every path in [
		"/v1/data",
		"/v1/data/umzh",
		"/v1/data/umzh/authz",
		"/v1/data/umzh/authz/gateway",
		"/v1/data/umzh/authz/gateway/allow",
		"/v1/data/umzh/authz/gateway/_policy_input",
		"/v1/data/umzh/authz/fhir_base",
		"/v1/data/config",
		"/v1/data/system/authz/allow",
		"/v1/data/umzh/authz/gateway/decision/",
	] {
		not _allowed("POST", path, {})
		not _allowed("GET", path, {})
	}
}

test_management_apis_denied if {
	every call in [
		["POST", "/v1/query"],
		["GET", "/v1/query"],
		["POST", "/v1/compile"],
		["GET", "/v1/policies"],
		["PUT", "/v1/policies/x"],
		["DELETE", "/v1/policies/main.rego"],
		["PUT", "/v1/data/config"],
		["PATCH", "/v1/data/config"],
		["GET", "/v1/config"],
		["GET", "/v1/status"],
		["GET", "/metrics"],
		["POST", "/"],
		["GET", "/"],
	] {
		not _allowed(call[0], call[1], {})
	}
}
