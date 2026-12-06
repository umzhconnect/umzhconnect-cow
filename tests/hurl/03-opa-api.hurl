# =============================================================================
# 03-opa-api — the running OPA enforces policies/system.rego. It only applies
# with --authorization=basic, which compose and k8s set separately; the unit
# tests check the policy, not that the flag is on.
# =============================================================================

# A plain decision call is allowed (denied here: no bearer token).
POST {{opa_url}}/v1/data/umzh/authz/gateway/decision
{"input": {"request": {"method": "GET", "path": "/fhir/metadata", "query_string": "", "headers": {}}}}
HTTP 200
[Asserts]
jsonpath "$.result.allow" == false

# Its trace would show what OPA bound while evaluating, fetched FHIR data included.
POST {{opa_url}}/v1/data/umzh/authz/gateway/decision?explain=full
{"input": {"request": {"method": "GET", "path": "/fhir/metadata", "query_string": "", "headers": {}}}}
HTTP 401

# Ad-hoc Rego.
POST {{opa_url}}/v1/query
{"query": "x := opa.runtime().env"}
HTTP 401

# Replacing the policy.
PUT {{opa_url}}/v1/policies/allow-all
Content-Type: text/plain
```
package umzh.authz
allow := true
```
HTTP 401

# Replacing the data document, e.g. fhir_base.
PUT {{opa_url}}/v1/data/config
{"fhir_base": "http://attacker.example/fhir"}
HTTP 401
