# tests

Three layers, following the testing pyramid:

- **OPA policy unit tests** (`tests/opa/`, run with `opa test`) — exhaustive,
  hermetic coverage of every authorization rule. No stack, no auth, no HAPI.
- **Proxy backend-auth e2e** (`tests/scripts/backend-auth-test.sh`) — hermetic
  nginx + echo upstream, asserting the clinical-orders proxy injects the configured
  `PROXY_BACKEND_AUTHORIZATION` toward the backend when set and passes the caller's
  header through when empty. No full stack.
- **Integration tests** ([Hurl](https://hurl.dev), `tests/hurl/`) — thin
  end-to-end checks through the real gateway → OPA → HAPI, with a throwaway mock
  auth issuer (or a real auth server). Proves the wiring.

---

## OPA policy unit tests (rule coverage)

`tests/opa/main_test.rego` covers rules 1a–5 and every branch (scope present/
absent, org match/mismatch, consent active/expired/missing, resource in/out of
graph); `tests/opa/adapter_test.rego` covers the gateway/PEP path/query parsing in
`gateway.rego`. Rules that call `http.send` (Task/Consent/ServiceRequest fetches)
mock it with `with http.send as <fn>`, so the suite is fully self-contained.

```bash
tests/scripts/opa-test.sh              # uses local `opa`, else the opa image
tests/scripts/opa-test.sh --coverage   # coverage report
```

This is where pure-policy cases live (e.g. consent-actor mismatch, expired
consent) — they don't need the gateway, so they're not duplicated in Hurl.

---

## Proxy backend-auth e2e (clinical-orders)

```bash
tests/scripts/backend-auth-test.sh     # needs docker + curl
```

Stands up a throwaway echo upstream (the mock-auth catch-all, which reflects
request headers) and runs the **real** clinical-orders proxy template
(`clinical-orders/clinical-orders-proxy.conf.template`) in two nginx containers.
It then asserts what the proxy forwards **upstream** to the backend:

- `PROXY_BACKEND_AUTHORIZATION` **set** → that value is injected as the upstream
  `Authorization`, overwriting the caller's bearer (so the token never reaches the
  backend);
- `PROXY_BACKEND_AUTHORIZATION` **empty** → the interceptor no-ops and the caller's
  `Authorization` passes through untouched.

This covers the clinical-orders proxy only (the registry proxy has no backend-auth
injection). Hermetic — no DB, no auth server, no HAPI, no APISIX.

---

## Integration tests (Hurl)

```bash
keys/gen-keys.sh l2
docker compose -f docker-compose.yml -f docker-compose.test.yml up -d --build
tests/scripts/run-tests.sh
```

The overlay adds `mock-auth` and points the gateway's `AUTH_DISCOVERY_URL` at it.
Without an auth source the runner executes only the unauthenticated files and
skips the role scenarios.

| File | Auth | Checks |
|------|------|--------|
| `01-health.hurl` | none | gateway `/healthz` + `/jwks.json`, custodian, OPA |
| `02-auth-negative.hurl` | none | gateway rejects missing / malformed / tampered bearer → `401` |
| `03-opa-api.hurl` | none | the running OPA enforces `system.rego`: a decision call → `200`; `?explain`, `/v1/query`, a policy upload and a data write → `401` |
| `placer.hurl` | token | **this node as placer** — no-bearer `401`; authorized `ServiceRequest` search + `_include` / allowlisted `_include:iterate` (requester `PractitionerRole` → `Practitioner`), read-by-id of the SR and a referenced `Patient` (OPA Rule 4); negatives: no `_id` → 400, non-allowlisted `_include:iterate` (incl. a value allowlisted only for plain `_include`) → 400, `_include:recurse` → 400, `_id` outside FHIR id syntax, or with a trailing newline → 400 (404 in the path), not-in-graph → 403 |
| `fulfiller.hurl` | token | **this node as fulfiller** — no-bearer `401`; Task create (1c), list/read (1a/1b) with another placer's Task left out of the list even when the client sends `requester=` or `x-umzh-requester` naming it, and denied by `_id`, cancel and answer by PUT (1d), Questionnaire search (3); negatives: stale `If-Match` → 412, `If-None-Exist` → 400, a write body that isn't `application/fhir+json` in UTF-8 → 415 or that OPA can't read → 403, a repeated key keeps the last value as in HAPI (ours last → 201, someone else's last → 403), Task search `_include` without `_id` → 403, unknown id → 403, PATCH or a write on another path → 404 |

### Auth source — mock or real

Token acquisition is pluggable (`tests/scripts/get-token.sh`); the **runner**
mints each scenario's token and passes it to Hurl, so the Hurl files never change.

- **`TOKEN_SOURCE=mock`** (default) — mint from the throwaway issuer with the
  *exact* claims a scenario needs. The gateway only needs discovery + JWKS to
  verify a signature (it runs `bearer_only` — no token endpoint), so `mock-auth`
  is a ~100-line Flask service serving discovery + JWKS + a claims-flexible
  `/token`. This tests exactly what the node does (validation + policy) and mocks
  away issuance, including the `private_key_jwt` exchange.
  **Never run `mock-auth` outside tests** — it signs any claims you ask for.
- **`TOKEN_SOURCE=real`** — run the base stack (no overlay) and:
  ```bash
  TOKEN_SOURCE=real \
    CALLER_ORG=<client-org> OUR_ORG=<client-org> tests/scripts/run-tests.sh
  ```
  Tokens come from the real L2 flow (custodian `/token` signs + exchanges), with
  the context supplied as RFC 9396 `authorization_details`. Note `scope` and
  `organization_reference` are then fixed by the **registered client**, so
  `CALLER_ORG` must equal that client's org (and the seeded Consent actor). Purely
  synthetic denials (wrong org, etc.) stay in the OPA unit tests.

### Seeding (test data lifecycle)

In production `clinical-orders` ships empty (the mCSD registry is its own
deployment). `placer.hurl` needs a `ServiceRequest` + `Patient` + `Consent` (plus the SR's requester
`PractitionerRole` → `Practitioner` for the `_include:iterate` check), so
`run-tests.sh` seeds them via
the **internal `clinical-orders` proxy** (`:9091`, no auth) before the run and
removes them afterward (an `EXIT` trap). `fulfiller.hurl` creates its own Tasks
(tagged `identifier=urn:umzhc:test|e2e`); the teardown sweeps them. See
`tests/seed/` and `tests/scripts/seed.sh`.

### Configuration (env)

| Var | Default | Meaning |
|-----|---------|---------|
| `TOKEN_SOURCE` | `mock` | `mock` (issuer) or `real` (L2 flow) |
| `GATEWAY_URL` | `http://localhost:9081` | external gateway |
| `PROXY_URL` | `http://localhost:9091` | internal clinical-orders proxy (seeding, the fulfiller's own Task writes) |
| `CUSTODIAN_URL` | `http://localhost:9087` | key custodian |
| `OPA_URL` | `http://localhost:9181` | OPA |
| `MOCK_AUTH_URL` | `http://localhost:9099` | mock issuer `/token` |
| `CALLER_ORG` | `…/Organization/HospitalA` | placer: reading org = Consent actor |
| `OUR_ORG` | `…/Organization/HospitalB` | fulfiller: Task requester |
| `SR_ID` / `PAT_ID` | `sr-e2e` / `pat-e2e` | seeded fixture ids |
