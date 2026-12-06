package umzh.authz.gateway

import rego.v1

# ---------------------------------------------------------------------------
# Gateway / PEP request adapter. The SAME entrypoint serves every API gateway acting
# as Policy Enforcement Point (PEP) in front of this node, whether it calls OPA
# in-cluster or through its ingress. Each POSTs the request it is proxying as
# `input.request`:
# {
#   "input": {
#     "request": {
#       "method":  "GET",
#       "path":    "/fhir/ServiceRequest",     # no query string
#       # The raw query string, undecoded, exactly as forwarded to the FHIR server;
#       # "" if there is none.  OPA parses it itself.
#       "query_string": "_id=ReferralOrthopedicSurgery&_include=ServiceRequest:subject&_include=ServiceRequest:requester&_include:iterate=PractitionerRole:practitioner&_include:iterate=DiagnosticReport:result",
#       "headers": {"authorization": "Bearer ..."},  # header name case-insensitive
#       "body":    "{\"resourceType\": \"Task\"}"     # POST/PUT: the raw body as a string,
#                                                    # or the same JSON as an object
#     }
#   }
# }
#
# This package only maps the request into main.rego's input. What the request
# targets, and the FHIR server OPA reads from, are main.rego's to work out.
#
# Naming: the ingress publishes this package, so only its entrypoint, `decision`, is
# public.  Everything else is `_`-prefixed.
#
# Responsibilities: OPA authorizes.  The API gateway in front of it (APISIX,
# MuleSoft, Kong, ...) authenticates the token, enforces the IG's allowlists,
# refuses malformed requests and limits a Task search to the caller.
# opa/README.md, "What each layer checks", lists exactly what the gateway must do
# and what OPA denies itself.  _claims below does NOT verify the token's
# signature (see BACKLOG.md).
# ---------------------------------------------------------------------------

# ---------------------------------------------------------------------------
# Entrypoints
# ---------------------------------------------------------------------------

# What every API gateway queries: {"allow": true}, or {"allow": false,
# "status_code": 412} for a missing or stale If-Match, else 403.  An allowed
# Task search also carries {"headers": {"x-umzh-requester": <the caller's
# organization_reference>}}: the gateway sets that as requester= on the query
# it forwards, replacing any requester the client sent.
decision := object.union({"allow": true}, _obligations) if {
	_token_present
	data.umzh.authz.allow with input as _policy_input
} else := {"allow": false, "status_code": 412} if {
	_token_present
	data.umzh.authz.task_version_mismatch with input as _policy_input
} else := {"allow": false, "status_code": 403}

default _obligations := {}

_obligations := {"headers": {"x-umzh-requester": filter}} if {
	filter := data.umzh.authz.requester_filter with input as _policy_input
}

# ---------------------------------------------------------------------------
# The token
# ---------------------------------------------------------------------------

# A header value, looked up CASE-INSENSITIVELY: gateways differ in how they case
# header names ("authorization" or "Authorization").
_header(name) := v if {
	some k, v in input.request.headers
	lower(k) == name
}

# Decode (NOT verify — see the responsibilities above) the JWT from the bearer.
_decoded := payload if {
	startswith(_header("authorization"), "Bearer ")
	[_, payload, _] := io.jwt.decode(substring(_header("authorization"), 7, -1))
}

# No bearer token, or one that doesn't decode, is denied: every request needs one,
# /fhir/metadata included.
_token_present if is_object(_decoded)

default _claims := {}

_claims := _decoded

# The token's contexts. Entries of other types are ignored.
_contexts := [entry.identifier |
	some entry in object.get(_claims, "authorization_details", [])
	entry.type == "http://fhir.ch/ig/ch-umzh-connect/context"
]

# A token names exactly one context.  None or several ⇒ "", which main.rego denies
# for every context-gated request.
default _context := ""

_context := _contexts[0] if count(_contexts) == 1

# ---------------------------------------------------------------------------
# The request
# ---------------------------------------------------------------------------

# The query, parsed here from the raw string: {name: [values]}, so a repeated
# parameter keeps all its values.  Missing, not a string, or malformed (bad
# percent-encoding, `;` as a separator) ⇒ null: main.rego then denies a GET
# search, which depends on it, rather than read it as "no parameters".
default _query := null

_query := urlquery.decode_object(input.request.query_string) if is_string(input.request.query_string)

# The body of a write, in either form: the raw string the gateway forwards to the
# FHIR server, or that same JSON as an object.  The gateway has already refused
# anything but valid application/fhir+json.  Absent, or a string that isn't JSON
# ⇒ {} ⇒ the write rules deny.
default _body := {}

_body := input.request.body if is_object(input.request.body)

_body := json.unmarshal(input.request.body) if is_string(input.request.body)

default _if_match := ""

_if_match := _header("if-match")

# ---------------------------------------------------------------------------
# main.rego's input
# ---------------------------------------------------------------------------
# Always built, whatever is missing: a missing method or path becomes "", which no
# rule in main.rego permits.  Denials are main.rego's explicit decisions, never an
# input that came out undefined.
_policy_input := {
	"method":          object.get(input.request, "method", ""),
	"path":            object.get(input.request, "path", ""),
	"query":           _query,
	"body":            _body,
	"header_if_match": _if_match,

	# From the token.
	"organization_reference": object.get(object.get(object.get(_claims, "extensions", {}), "umzhconnect", {}), "organization_reference", ""),
	"scope":                  object.get(_claims, "scope", ""),
	"context":                _context,
}
