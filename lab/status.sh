#!/usr/bin/env bash
# Shows the state of the bao-discovery test lab. This script only reads; it
# never changes anything.
#
# Every line carries a text label ([OK], [WARN], [FAIL], [INFO]); the state
# is never conveyed by color alone.
#
# Usage:
#   lab/status.sh
#
# Exit status: 0 when the lab is up and the API answers, 1 otherwise.

set -euo pipefail

# shellcheck source=lab/lib.sh
. "$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)/lib.sh"

require_cmd kind    "Install it from https://kind.sigs.k8s.io/docs/user/quick-start/#installation."
require_cmd kubectl "Install it from https://kubernetes.io/docs/tasks/tools/."
require_cmd jq      "Install it from https://jqlang.github.io/jq/download/."
require_cmd curl    "Install it with your operating system's package manager."
detect_container_runtime
resolve_lab_port

step "kind cluster"
if ! cluster_exists; then
  fail "The cluster '${CLUSTER_NAME}' does not exist. Create it with 'lab/up.sh' (or 'make lab-up')."
  exit 1
fi
ok "The cluster '${CLUSTER_NAME}' exists (container runtime: ${CONTAINER_RUNTIME})."
if ! kubectl get --raw /readyz >/dev/null 2>&1; then
  fail "The Kubernetes API does not answer. If the machine or the container runtime was restarted, run 'lab/up.sh' to start the lab again."
  exit 1
fi
ok "The Kubernetes API answers."

step "Pods"
kubectl get pods --namespace "${BAO_NAMESPACE}" -o wide 2>/dev/null | sed 's/^/       /' || true
kubectl get pods --namespace "${POSTGRES_NAMESPACE}" 2>/dev/null | sed 's/^/       /' || true

step "OpenBao seal status per pod"
i=0
sealed_pods=0
while [ "${i}" -lt "${BAO_REPLICAS}" ]; do
  pod="${BAO_RELEASE}-${i}"
  sealed="$(bao_status_field "${pod}" '.sealed | tostring')"
  case "${sealed}" in
    false) ok "${pod}: unsealed" ;;
    true)  warn "${pod}: SEALED"; sealed_pods=$((sealed_pods + 1)) ;;
    *)     fail "${pod}: no answer"; sealed_pods=$((sealed_pods + 1)) ;;
  esac
  i=$((i + 1))
done
if [ "${sealed_pods}" -gt 0 ]; then
  info "Run 'lab/up.sh' to unseal the pods with the keys in ${STATE_DIR}/init.json."
fi

step "Raft peers"
if [ -s "${STATE_DIR}/root-token" ]; then
  kubectl -n "${BAO_NAMESPACE}" exec "${BAO_RELEASE}-0" -- env "BAO_TOKEN=$(cat "${STATE_DIR}/root-token")" \
    bao operator raft list-peers 2>/dev/null | sed 's/^/       /' \
    || warn "The Raft peer list could not be read (is ${BAO_RELEASE}-0 sealed?)."
else
  warn "No root token in ${STATE_DIR}; the Raft peer list cannot be read."
fi

step "API on ${LAB_ADDR}"
if health="$(curl -fsS --max-time 5 "${LAB_ADDR}/v1/sys/health" 2>/dev/null)"; then
  ok "OpenBao $(printf '%s' "${health}" | jq -r '.version') answers: initialized=$(printf '%s' "${health}" | jq -r '.initialized'), sealed=$(printf '%s' "${health}" | jq -r '.sealed'), standby=$(printf '%s' "${health}" | jq -r '.standby')."
else
  fail "OpenBao does not answer on ${LAB_ADDR}."
  exit 1
fi

step "Seed data"
if [ -s "${STATE_DIR}/root-token" ]; then
  token="$(cat "${STATE_DIR}/root-token")"
  # A failing pipeline in a command substitution would end the script
  # without a word under "set -e", so the failure is caught and explained.
  if ! mounts="$(curl -fsS --max-time 5 -H "X-Vault-Token: ${token}" "${LAB_ADDR}/v1/sys/mounts" 2>/dev/null | jq '.data | length' 2>/dev/null)" \
     || [ -z "${mounts}" ]; then
    fail "The mount table could not be read from ${LAB_ADDR} with the root token in ${STATE_DIR}/root-token. The token may be stale (was the lab rebuilt?), or the active node may be sealed. Run 'make lab-up' to repair the lab."
    exit 1
  fi
  namespaces="$(curl -fsS --max-time 5 -H "X-Vault-Token: ${token}" "${LAB_ADDR}/v1/sys/namespaces?list=true" 2>/dev/null | jq '.data.keys | length' 2>/dev/null || echo 0)"
  # A freshly initialized cluster has only its built-in mounts (cubbyhole,
  # identity, sys); anything clearly above that means the seeder has run.
  if [ "${mounts}" -gt 6 ]; then
    ok "The lab is seeded: ${mounts} secrets engine mounts and ${namespaces} top-level namespaces in the root namespace."
  else
    info "The lab is not seeded yet (${mounts} secrets engine mounts). Run 'make lab-seed'."
  fi
fi
if [ -s "${STATE_DIR}/discovery-token" ]; then
  ok "A token for bao-discovery is stored in ${STATE_DIR}/discovery-token."
else
  info "No discovery token yet; 'make lab-seed' creates it."
fi
