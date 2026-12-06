# opa — consent / context policy

| Here (party-local) | What |
|---|---|
| `policies/` | The rego **policies** — party-local hard copies (`gateway.rego`, `main.rego`, and `system.rego`, which gates OPA's own API). Bind-mounted into the `opa` container at `/policies` (compose) / generated into the `opa-policies` ConfigMap (k8s). |
| `opa-config.json` | The party's OPA **data document** — just `fhir_base` (the clinical-orders proxy). Static; mounted at `/config/opa-config.json`. **Compose only** — k8s uses its own `opa-config` ConfigMap (different HAPI address). |
| `opa.yaml`, `ns.yaml`, `kustomization.yaml` | k8s Deployment + Service + `opa-config` ConfigMap, the `opa` **namespace**, and the kustomize entrypoint. |
| `ingress.yaml` | Ingress exposing **only the gateway adapter decision entrypoint** (`/v1/data/umzh/authz/gateway`) so an external consumer (e.g. MuleSoft) can query decisions. |

`policies/` holds only what the `umzh/authz/gateway` entrypoint needs:
`gateway.rego` (the generic gateway/PEP request adapter — serves the APISIX
gateway AND external consumers like MuleSoft) and `main.rego` (the consent /
context rules it delegates to), plus `system.rego`, which decides what OPA's
REST API serves at all. There is no OPA-side param allowlist: the
gateway enforces param/`_include` allowlists at the edge via
`umzh-capability-guard` instead.

**Authorization is SMART-scope + context-centric.** Every rule in `main.rego`
carries its own scope (`system/<Type>.<action>`) and identity condition
(`organization_reference` match / consent / context graph). There is no
coarse realm-role gate — `gateway.rego` delegates straight to `main.rego`. The one
rule without a scope is `GET /fhir/metadata` (the CapabilityStatement), which
still needs a bearer token, like every request through the adapter.

## How a request flows

```
API gateway (PEP) ── POST input.request {method, path, query_string, headers, body} ──▶ umzh/authz/gateway (gateway.rego)
  gateway.rego: decode the (already-authenticated) bearer and parse the raw query
               string into a flat input, then evaluate data.umzh.authz.allow
               ──▶ main.rego: work out what the path and _id target, apply the rules
                   (fetching from its own fhir_base) ──▶ allow = true/false
```

> **Trust boundary:** `gateway.rego` decodes but does **not** verify the JWT
> signature — the API gateway authenticates the token first. OPA-side signature
> verification is a tracked improvement — see `../BACKLOG.md`.

### What each layer checks

The API gateway in front of OPA (such as APISIX, MuleSoft or Kong) validates the
request's shape, and OPA relies on that. It must do these, because OPA doesn't:

| The API gateway must | Why | This repo's APISIX |
|---|---|---|
| Authenticate the bearer token (signature, issuer, expiry) | OPA only decodes the claims | `openid-connect` |
| Refuse an `If-None-Exist` header | The IG's `conditionalCreate` is false, and HAPI would answer with the match, whoever owns it | `umzh-capability-guard` → `400` |
| Allow only the IG's operations, query parameters, `_include` / `_include:iterate` values and headers, per route | Everything else is refused at the edge; for example, any write but `POST /fhir/Task` or `PUT /fhir/Task/{id}` (HAPI ignores `If-Match` on a conditional `PUT /Task?_id={id}`). On MuleSoft, declaring the headers in the OAS isn't enough unless strict header validation is on: check that undeclared headers are rejected | Routes → `404`; `umzh-capability-guard` → `400` |
| Refuse a resource id outside `^[A-Za-z0-9.-]{1,64}$`, in the path or in `_id`, and a repeated `_id` | OPA builds its fetch URL from the id. Anything else can mean one resource to OPA's fetch and another to HAPI's search: `good#/QuestionnaireResponse/victim` is `good` to OPA | `_id`: `umzh-capability-guard` → `400`. Path: routes → `404` |
| On `GET /fhir/Task`, set `requester=` to the decision's `headers["x-umzh-requester"]` on the query it forwards to the FHIR server, replacing any the client sent; refuse the search if the decision has none | Rule 1a only decides whether the search may run; this filter limits it to the caller's own Tasks. Without it, the search returns every Task | the `opa` plugin's `send_headers_upstream`, then `umzh-task-requester-inject` |
| Refuse a write body that isn't `application/fhir+json` in UTF-8; if it sends OPA a parsed object rather than the raw string, also one with duplicate keys | OPA reads the body as UTF-8, and the FHIR server could decode another charset differently. Given the raw string, OPA and HAPI both keep the last value of a repeated key (`fulfiller.hurl` pins that); given a parsed object, the gateway's parser decides which value OPA sees | `umzh-capability-guard` on the write routes sends the raw string: wrong `Content-Type` or charset → `415`, over 1 MB → `400`. A body OPA can't read is denied (`403`) |
| Forward to OPA exactly what it forwards to the FHIR server: the raw query string (`""` if none), `If-Match` and the body, as the raw string or as the same JSON object | OPA reads `_id` and the `_include` values from the query string, and its decision only holds for what it was sent. The requester filter is the one addition, made after OPA's decision | `umzh-capability-guard` sets `input.request.query_string`, and `body` as the raw string |

OPA checks none of these except the id syntax, which it checks again as defense in
depth. It denies what it can't interpret instead of guessing:
- **No bearer token**, or one that doesn't decode, on every request, `/fhir/metadata` included.
- **A path deeper than `/fhir/<type>/<id>`**, such as a `/_history/<n>`: OPA can't name what it targets.
- **An id outside `^[A-Za-z0-9.-]{1,64}$`**, in the path or in `_id`: OPA puts it into its fetch URL.
- **A GET search (`GET /fhir/<type>`) whose query string it can't use:** missing, not a string, malformed (bad percent-encoding, `;` as a separator), or naming `_id` more than once. It parses the query string itself, with `urlquery.decode_object`, so a repeated parameter keeps every value. A read names its resource in the path, and a write's query decides nothing, so they don't need one.

`main.rego` rules 1b/1d/4/4b call `http.send` back to the FHIR server
(`fhir_base`) to read the live Task / Consent / ServiceRequest that the decision
depends on. `main.rego` reads `fhir_base` from OPA's own data document (see below),
never from the input, so whoever calls it can't choose the server. With no `fhir_base` configured, it allows
nothing.

## Rules (`main.rego`)

`default allow := false` — every request is denied unless a rule below matches.

Every rule also needs this: `_include` and `_include:iterate` only on a search by
`_id`. Without one, the search could match any number of resources, and the include
would pull in what each of them references. A read by id may not include either.

| Rule | Matches | Requires |
|---|---|---|
| **1a** | `GET /fhir/Task` (search) | `system/Task.s` **and** non-empty `organization_reference` (the decision's `x-umzh-requester`, which the gateway sets as `?requester=`, scopes *what* is returned; this fails closed if the org ref is absent). No `_include`: it needs `_id` |
| **1b** | `GET /fhir/Task/{id}`, `GET /fhir/Task?_id={id}` | `system/Task.r`, or `.s` for the search, **and** the fetched `Task.requester` == caller's `organization_reference`. A context-gated `_include` also needs the context `Task/{id}` |
| **1c** | `POST /fhir/Task` (create) | `system/Task.c` **and** the body's `Task.requester` == caller **and** no `Task.output` or `businessStatus` |
| **1d** | `PUT /fhir/Task/{id}` | `system/Task.u` **and** the fetched `Task.requester` == caller **and** `If-Match` names its current version (else `412`) **and** the body differs only by a cancel while `requested`/`accepted`, or an answer while `awaiting-information` (`input` added, `businessStatus` removed). `meta`, `text` and `lastModified` are not compared |
| **3** | `GET /fhir/Questionnaire/{id}`, `GET /fhir/Questionnaire` | `system/Questionnaire.r`, or `.s` for the search |
| **4** | `GET` of any type except Task | `system/<Type>.r`, or `.s` for a search, **and** an active, non-expired **Consent** (actor == caller) for a **ServiceRequest** context **and** that SR is `active` **and** the resource is in its graph. A QuestionnaireResponse is also in the graph if its `basedOn` is the SR's relative reference |
| **4b** | `GET` of any type except Task | `system/<Type>.r`, or `.s` for a search, **and** a **Task** context whose fetched `Task.requester` == caller **and** the resource is in that Task's `output` graph |
| **5** | `GET /fhir/metadata` | no scope: any authenticated caller may read the CapabilityStatement. Other methods on this path are denied |

Rule numbers are kept stable so tests, requests and docs keep their names: rules 2
and 6 were removed in #7.

**What the context graphs contain.** Rule 4's ServiceRequest graph is the
ServiceRequest itself plus what its `subject`, `requester`, `reasonReference`,
`supportingInfo` and `insurance` reference. `performer` is left out: it's the
receiving organization. A QuestionnaireResponse whose `basedOn` is the
ServiceRequest also belongs, the one back-reference the IG admits. Rule 4b's Task
graph is the Task plus what its `output[].valueReference` references. `Task.input`
is left out: the Placer fills it, so it mustn't decide what the Placer can read.

Consent and ServiceRequest are re-read live on every request (not cached), so
revocation, expiry and a ServiceRequest leaving `active` take effect immediately.
A token carries its context in the `authorization_details` claim: none or several
denies every context-gated request. The comment at the top of `main.rego` shows the
input `gateway.rego` hands it.

## OPA's FHIR server (`fhir_base`)

OPA reads through the clinical-orders proxy, like the gateway:
`http://clinical-orders-fhir:8080/fhir` in compose, the `clinical-orders-fhir`
Service in k8s. The proxy's `PROXY_*` settings (backend, partition, TLS and
`PROXY_BACKEND_AUTHORIZATION`) so cover OPA's reads too: to point OPA at another FHIR
server, or give it a credential, configure the proxy. OPA holds no secret. OPA's
fetches carry no `Authorization` of their own, so a backend that needs credentials
needs `PROXY_BACKEND_AUTHORIZATION` set; the proxy's pass-through mode, which forwards
the caller's own header, gives OPA nothing to forward.

## OPA's API authorization (`system.rego`)

OPA runs with `--authorization=basic` (compose and k8s), so it checks every call to
its REST API against `policies/system.rego` (package `system.authz`). That policy
is an allow-list, and everything else gets a `401`:

| Allowed | For |
|---|---|
| `POST /v1/data/umzh/authz/gateway/decision` | the PEPs: APISIX, MuleSoft through the ingress |
| `POST /v1/data/umzh/authz/allow` | the core policy, for in-cluster dev exploration (`requests/OPA/`); the ingress doesn't publish it |
| `GET /health` | probes and `tests/scripts/wait-for-services.sh` |

A decision call may carry `?pretty` and no other query parameter. That refuses
`?explain` and `?instrument`, whose traces would show the FHIR data OPA fetched.
Everything else is refused too: `/v1/query` and `/v1/compile` (any Rego, including an
`http.send` to the FHIR server), `/v1/policies` and data writes (replacing the policy), other
documents and other methods. This holds for in-cluster callers too, which the
ingress's path scoping doesn't cover.

It authorizes **calls, not callers**: there's no `--authentication`, so OPA still
answers a decision for anyone who reaches it. Restricting the callers is the
platform's job (see [External access](#external-access-eg-mulesoft--ingressyaml)).
To open another endpoint, add it to `system.rego` and its tests
(`tests/opa/system_authz_test.rego`).

**Still open:** OPA decision logging, if enabled with `nd_builtin_cache`, records
`http.send` responses: the FHIR data OPA fetched. Leave that off.

## Kubernetes

OPA runs in its own **`opa`** namespace, self-contained:

```bash
kubectl apply -k opa/          # preview: kubectl kustomize opa/
```

Produces: `Namespace opa`, `Deployment opa` + `Service opa` (reached by the gateway
at `opa.opa.svc.cluster.local:8181` — set that as `OPA_URL` in the
`apisix-gateway-config` ConfigMap), the generated `opa-policies` ConfigMap (the
shared `policies/*.rego`, mounted at `/policies`), and the `opa-config` ConfigMap.

`fhir_base` in the k8s `opa-config` points cross-namespace at the clinical-orders
proxy (`clinical-orders-fhir.clinical-orders.svc.cluster.local:8080/fhir`). This is
why `fhir_base` is a k8s-specific ConfigMap (the address differs from compose) while
the *policies* stay shared.

### External access (e.g. MuleSoft) — `ingress.yaml`

An external consumer queries OPA for decisions through the ingress at
`https://opa.dev.umzhc.io.usz.ch`, using the **gateway adapter** entrypoint —
exactly like the APISIX gateway does internally, just over the ingress. It
forwards the request it is proxying + the client's bearer; it passes **no**
`fhir_base` and no scope/org (OPA decodes those from the token, and reads
`fhir_base` from its own config). See `requests/OPA-external/` and
`requests/README.md` for the full contract.

```
POST https://opa.dev.umzhc.io.usz.ch/v1/data/umzh/authz/gateway/decision
  { "input": { "request": { "method": "...", "path": "/fhir/...", "query_string": "...",
                            "headers": { "authorization": "Bearer <token>" } } } }
  # → { "result": { "allow": true } }
  # or { "result": { "allow": false, "status_code": 403 | 412 } }
```

⚠️ **The ingress deliberately publishes only `/v1/data/umzh/authz/gateway`** — not
the core `/v1/data/umzh/authz/allow` (which trusts the token claims in its input, so a caller
could claim any organization, scope or context → bypass), and not OPA's data/policy management (`/v1/policies`, `/v1/data`
PUT/PATCH, `/v1/compile`, `/v1/query`). Behind it, [`system.rego`](#opas-api-authorization-systemrego)
refuses every call but a POST decision without `?explain`, whatever path or
parameters the ingress lets through. Neither is **authentication**: OPA still
trusts whoever reaches it (and does not verify the JWT signature — see the trust
boundary above / `../BACKLOG.md`). In front of it you must also authenticate the
platform (mTLS / a gateway credential at the WAF), and/or enable OPA's
`--authentication` (with an identity check in `system.rego`) if anything but the
trusted platform could reach the Service. Keep the base HAPI off the public
internet (NetworkPolicy).

## Tests

Hermetic unit tests — no stack, no auth, no HAPI: the `http.send` calls are mocked
with `with http.send as <fn>`, so the whole suite runs offline.

```bash
tests/scripts/opa-test.sh              # uses local `opa`, else the opa image
tests/scripts/opa-test.sh --coverage   # + coverage report
```

The runner (`tests/scripts/opa-test.sh`) invokes `opa test opa/policies tests/opa`.
Two test files under `tests/opa/`:

| File | Package | Covers |
|---|---|---|
| `main_test.rego` | `umzh.authz_test` | every rule and its branches (scope present/absent, org match/mismatch, consent active/expired/missing, resource in/out of graph); how the resource type, id and read/search come from `path` and `_id`, and the denial of deeper paths and unusable query parameters; plus the backend configuration (`fhir_base`, and the backend-auth header attached when set, absent when unset, and held by no rule) |
| `adapter_test.rego` | `umzh.authz.gateway_test` | `gateway.rego`'s mapping of the request into `main.rego`'s flat input: the raw `query_string` into `query` (`null` when it doesn't parse), the token's claims and one context, `If-Match`; the explicit denial without a bearer token; and decisions through the real `main.rego` |

**How the mocking works.** `main_test.rego` defines an input builder `req_in(method,
type, id, scope, org, ctx)` that produces the exact input shape `main.rego`
expects, and a set of `http.send` mocks that branch on the request URL
(`contains(req.url, "/Task/")`, `"/Consent?data="`, `"/ServiceRequest/"`) to return
canned Task / Consent / ServiceRequest bodies. A test wires them together, e.g.:

```rego
test_1b_read_allowed_requester_match if {
    data.umzh.authz.allow with input as req_in("GET", "Task", "t1", "system/Task.r", org_a, [])
        with http.send as mock_task_a
}
```

`tests/opa/data.json` stands in for `opa-config.json`, so every test has a
`fhir_base`.
