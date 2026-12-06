#!/bin/sh
# =============================================================================
# opa-test.sh — check the OPA policies with `opa check --strict` (unused
# variables, imports and the like, which `opa test` accepts), then run the unit
# tests. Hermetic: no stack, no auth, no HAPI (http.send is mocked in the tests).
# Uses the opa binary if present, else the openpolicyagent/opa image.
#
#   tests/scripts/opa-test.sh                 # verbose
#   tests/scripts/opa-test.sh --coverage      # + coverage report
# =============================================================================
set -eu
ROOT="$(cd "$(dirname "$0")/../.." && pwd)"

if command -v opa > /dev/null 2>&1; then
    opa check --strict "${ROOT}/opa/policies" "${ROOT}/tests/opa"
    exec opa test "${ROOT}/opa/policies" "${ROOT}/tests/opa" -v "$@"
else
    docker run --rm -v "${ROOT}:/w:ro" -w /w --entrypoint /opa \
        openpolicyagent/opa:1.22.4 check --strict opa/policies tests/opa
    exec docker run --rm -v "${ROOT}:/w:ro" -w /w --entrypoint /opa \
        openpolicyagent/opa:1.22.4 test opa/policies tests/opa -v "$@"
fi
