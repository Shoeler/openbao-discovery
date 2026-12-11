#!/usr/bin/env bash
# Fills the running lab with fake test data by running bin/bao-seed.
#
# bao-seed is the only program in this repository that writes to OpenBao.
# It refuses to run against anything but a loopback address; this script
# always points it at the lab on http://127.0.0.1:${LAB_PORT}.
#
# The script is idempotent: running it again creates only what is missing.
# Run it again whenever tokens and leases have expired, or after the OpenBao
# pods restarted (the namespace with its own seal is unsealed again).
#
# Usage:
#   lab/seed.sh                 # normally through "make lab-seed"
#   lab/seed.sh -h              # extra arguments are passed on to bao-seed

set -euo pipefail

# shellcheck source=lab/lib.sh
. "$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)/lib.sh"

step "Checking the lab"
require_cmd kubectl "Install it from https://kubernetes.io/docs/tasks/tools/ (macOS: 'brew install kubectl')."
require_cmd curl    "Install it with your operating system's package manager."
resolve_lab_port

[ -s "${STATE_DIR}/root-token" ] \
  || die "No root token found in ${STATE_DIR}. Create the lab first with 'lab/up.sh' (or 'make lab-up')."
curl -fsS --max-time 5 "${LAB_ADDR}/v1/sys/health" >/dev/null 2>&1 \
  || die "OpenBao does not answer on ${LAB_ADDR}. Run 'lab/up.sh' to start or unseal the lab, then try again."
ok "OpenBao answers on ${LAB_ADDR}."

SEED_BIN="${REPO_DIR}/bin/bao-seed"
if [ ! -x "${SEED_BIN}" ]; then
  require_cmd go "Install Go 1.24 or later from https://go.dev/dl/, or build the binary elsewhere and place it at ${SEED_BIN}."
  info "Building ${SEED_BIN}."
  (cd "${REPO_DIR}" && go build -o "${SEED_BIN}" ./cmd/bao-seed)
fi

# A short-lived token of the "default" service account lets the seeder log
# in once through the Kubernetes auth method, which creates a live token and
# an entity alias for that method. The token is kept in a temporary file
# that is removed when this script exits.
umask 077
jwt_file="$(mktemp "${TMPDIR:-/tmp}/bao-lab-k8s-jwt.XXXXXX")"
trap 'rm -f "${jwt_file}"' EXIT
jwt_args=()
if kubectl create token default --namespace default --duration 1h > "${jwt_file}" 2>/dev/null && [ -s "${jwt_file}" ]; then
  jwt_args=(-kubernetes-jwt-file "${jwt_file}")
else
  warn "Could not obtain a Kubernetes service account token; the login through the Kubernetes auth method is skipped."
fi

# bao-seed prints its own [STEP], [OK], [SKIP] and [FAIL] lines.
cd "${REPO_DIR}"
"${SEED_BIN}" \
  -addr "${LAB_ADDR}" \
  -token-file "${STATE_DIR}/root-token" \
  -state-dir "${STATE_DIR}" \
  ${jwt_args[@]+"${jwt_args[@]}"} \
  "$@"
