# =============================================================================
# UMZH Connect - OPA's own API authorization
# =============================================================================
# OPA consults this policy for every call to its REST API when it runs with
# --authorization=basic (compose and k8s both pass it).  Without the flag it is
# inert.  It is an allow-list: everything not named here gets a 401.
#
# Why: OPA's API can do much more than answer decisions.  With it open, anyone who
# reaches OPA could
#   * add ?explain=full to a decision and read the trace, which shows the values
#     OPA bound while evaluating: the FHIR data it fetched, and
#     FHIR_BACKEND_AUTHORIZATION;
#   * evaluate any Rego through /v1/query or /v1/compile, opa.runtime().env too;
#   * replace the policies or the data document (PUT /v1/policies, /v1/data).
#
# The ingress already publishes only /v1/data/umzh/authz/gateway, but that is
# edge scoping, and it passes query parameters and every method through.  This
# policy holds wherever OPA is reached from, in-cluster callers included.
#
# input (OPA's, not ours): method, path as a list of segments, params as
# {name: [values]}, headers, and the identity (unset: no --authentication).
# =============================================================================

package system.authz

import rego.v1

default allow := false

# The decision entrypoints, POST only.
#   umzh/authz/gateway/decision — the PEP adapter: APISIX, MuleSoft (via the
#                                 ingress).
#   umzh/authz/allow            — the core policy, for in-cluster dev exploration
#                                 (requests/OPA/).  The ingress doesn't publish it.
decision_paths := {
	["v1", "data", "umzh", "authz", "gateway", "decision"],
	["v1", "data", "umzh", "authz", "allow"],
}

# The query parameters a decision call may carry.  Not explain or instrument
# (traces), nor provenance, metrics or strict-builtin-errors: no consumer needs
# them, and a new one is easier to add than to find a leak through.
decision_params := {"pretty"}

allow if {
	input.method == "POST"
	input.path in decision_paths
	every name, _ in object.get(input, "params", {}) {
		name in decision_params
	}
}

# Liveness/readiness probes and the test harness's wait-for-services.
allow if {
	input.method == "GET"
	input.path == ["health"]
}
