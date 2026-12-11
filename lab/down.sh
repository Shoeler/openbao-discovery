#!/usr/bin/env bash
# Deletes the bao-discovery test lab: the kind cluster "bao-discovery-lab"
# (and with it OpenBao, PostgreSQL and all seeded data) and the local state in
# lab/.state/ (unseal keys, tokens, kubeconfig).
#
# Discovery reports in lab/output/ are kept; remove them with "make clean".
#
# The script is idempotent and only ever touches the cluster named
# "bao-discovery-lab". Other kind clusters and containers are left alone.
#
# Usage:
#   lab/down.sh

set -euo pipefail

# shellcheck source=lab/lib.sh
. "$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)/lib.sh"

step "Checking prerequisites"
require_cmd kind "Install it from https://kind.sigs.k8s.io/docs/user/quick-start/#installation (macOS: 'brew install kind')."
detect_container_runtime
ok "Container runtime: ${CONTAINER_RUNTIME}."

step "Deleting kind cluster '${CLUSTER_NAME}'"
if cluster_exists; then
  # The kubeconfig may already be gone; kind only needs it to remove its
  # own entry, so point it at a scratch file in that case.
  mkdir -p "${STATE_DIR}"
  kind delete cluster --name "${CLUSTER_NAME}" --kubeconfig "${KUBECONFIG}"
  ok "Cluster deleted."
else
  skip "No cluster named '${CLUSTER_NAME}' exists."
fi

step "Removing local lab state"
if [ -d "${STATE_DIR}" ]; then
  rm -rf "${STATE_DIR}"
  ok "Removed ${STATE_DIR} (unseal keys, tokens, kubeconfig)."
else
  skip "${STATE_DIR} does not exist."
fi

printf '\n%s\n' "The lab is gone. Run 'lab/up.sh' (or 'make lab-up') to create a fresh one."
