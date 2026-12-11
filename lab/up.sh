#!/usr/bin/env bash
# Creates (or repairs) the bao-discovery test lab.
#
# What this script does, in order:
#   1. Checks that the required tools and a container runtime are available.
#   2. Creates the kind cluster "bao-discovery-lab" with the OpenBao API
#      published on http://127.0.0.1:${LAB_PORT:-8200}.
#   3. Deploys a small PostgreSQL instance (target of the database secrets
#      engine).
#   4. Installs OpenBao with the official Helm chart: HA mode, integrated Raft
#      storage, three replicas.
#   5. Initializes OpenBao, unseals all three pods and joins them into one
#      Raft cluster.
#   6. Waits until the API answers on the host port.
#
# The script is idempotent. Running it again on a healthy lab changes nothing;
# running it after the pods restarted (for example after a reboot) unseals
# them again with the keys kept in lab/.state/.
#
# Usage:
#   lab/up.sh                 # API on http://127.0.0.1:8200
#   LAB_PORT=8300 lab/up.sh   # use another host port if 8200 is taken
#
# The unseal keys and the root token are stored in lab/.state/ with mode 0600.
# They protect nothing but fake lab data; never reuse this pattern for a real
# cluster.

set -euo pipefail

# shellcheck source=lab/lib.sh
. "$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)/lib.sh"

# Files created below must not be readable by other users.
umask 077

# ---------------------------------------------------------------------------
step "Checking prerequisites"
# ---------------------------------------------------------------------------
# Go is not needed to create the lab, but the next steps of "make demo" (the
# seeder and the discovery tool) are built with it. Checking it here makes a
# missing or outdated Go fail in the first seconds instead of after the
# cluster has been built.
require_cmd go      "Install Go ${MIN_GO_VERSION} or newer from https://go.dev/dl/ (macOS: 'brew install go')."
require_go_version
require_cmd kind    "Install it from https://kind.sigs.k8s.io/docs/user/quick-start/#installation (macOS: 'brew install kind')."
require_cmd kubectl "Install it from https://kubernetes.io/docs/tasks/tools/ (macOS: 'brew install kubectl')."
require_cmd helm    "Install it from https://helm.sh/docs/intro/install/ (macOS: 'brew install helm')."
require_cmd jq      "Install it from https://jqlang.github.io/jq/download/ (macOS: 'brew install jq')."
require_cmd curl    "Install it with your operating system's package manager."
detect_container_runtime
ok "Tools found: go, kind, kubectl, helm, jq, curl."
ok "Container runtime: ${CONTAINER_RUNTIME}."
check_runtime_resources

requested_port="${LAB_PORT:-}"
resolve_lab_port
mkdir -p "${STATE_DIR}"
chmod 700 "${STATE_DIR}"

# ---------------------------------------------------------------------------
step "Creating kind cluster '${CLUSTER_NAME}'"
# ---------------------------------------------------------------------------
if cluster_exists; then
  # The host port is fixed when the node container is created. Refuse to
  # continue silently when the caller now asks for a different one.
  if [ -f "${STATE_DIR}/lab-port" ] && [ -n "${requested_port}" ] \
     && [ "${requested_port}" != "$(cat "${STATE_DIR}/lab-port")" ]; then
    die "The lab already exists and publishes the API on port $(cat "${STATE_DIR}/lab-port"), but LAB_PORT=${requested_port} was requested. Run 'lab/down.sh' first to recreate the lab on a different port."
  fi
  skip "The cluster already exists; it is reused."

  # After a reboot or a restart of the podman machine or Docker, the kind
  # node container is stopped. Starting it again brings the cluster back.
  node="${CLUSTER_NAME}-control-plane"
  if [ "$("${CONTAINER_RUNTIME}" inspect -f '{{.State.Running}}' "${node}" 2>/dev/null || echo unknown)" = "false" ]; then
    info "The node container '${node}' is stopped; starting it."
    "${CONTAINER_RUNTIME}" start "${node}" >/dev/null
  fi
  # Regenerate the kubeconfig in case lab/.state/ was removed by hand.
  if ! export_output="$(kind export kubeconfig --name "${CLUSTER_NAME}" --kubeconfig "${KUBECONFIG}" 2>&1)"; then
    die "The kubeconfig of the existing cluster could not be written to ${KUBECONFIG}: ${export_output:-kind gave no reason}. Check that the container runtime is running, or run 'lab/down.sh' and then 'lab/up.sh' to rebuild the lab."
  fi
  # The host port was fixed when the node container was created. Take it
  # from the container rather than from lab/.state/, which may have been
  # removed by hand; otherwise the default port would be recorded for a lab
  # that listens somewhere else.
  if actual_port="$(node_host_port "${node}")" && [ -n "${actual_port}" ]; then
    if [ -n "${requested_port}" ] && [ "${requested_port}" != "${actual_port}" ]; then
      die "The lab already exists and publishes the API on port ${actual_port}, but LAB_PORT=${requested_port} was requested. Run 'lab/down.sh' first to recreate the lab on a different port."
    fi
    if [ "${LAB_PORT}" != "${actual_port}" ]; then
      info "The existing lab publishes the API on port ${actual_port}; using that port."
    fi
    LAB_PORT="${actual_port}"
    LAB_ADDR="http://127.0.0.1:${LAB_PORT}"
  else
    warn "The host port of the node container '${node}' could not be read from the container runtime; assuming port ${LAB_PORT}."
  fi
else
  if port_in_use "${LAB_PORT}"; then
    die "Host port ${LAB_PORT} is already in use on 127.0.0.1. Choose another port, for example: LAB_PORT=8300 lab/up.sh (or 'make lab-up LAB_PORT=8300')."
  fi
  info "Node image: ${KIND_NODE_IMAGE}"
  info "The first run downloads the node image and can take a few minutes."
  sed -e "s|__LAB_PORT__|${LAB_PORT}|g" -e "s|__KIND_NODE_IMAGE__|${KIND_NODE_IMAGE}|g" \
      "${LAB_DIR}/kind-config.yaml.tmpl" \
    | kind create cluster --name "${CLUSTER_NAME}" --kubeconfig "${KUBECONFIG}" --wait 120s --config -
  ok "Cluster created."
fi
printf '%s\n' "${LAB_PORT}" > "${STATE_DIR}/lab-port"

wait_until 180 "the Kubernetes API to answer" kubectl get --raw /readyz
wait_until 180 "the Kubernetes node to become Ready" \
  kubectl wait --for=condition=Ready node --all --timeout=5s
ok "Kubernetes is ready (kubeconfig: ${KUBECONFIG})."

# ---------------------------------------------------------------------------
step "Deploying PostgreSQL (namespace '${POSTGRES_NAMESPACE}')"
# ---------------------------------------------------------------------------
sed -e "s|__POSTGRES_IMAGE__|${POSTGRES_IMAGE}|g" "${LAB_DIR}/postgres.yaml" | kubectl apply -f - >/dev/null
info "Image: ${POSTGRES_IMAGE}"
kubectl -n "${POSTGRES_NAMESPACE}" rollout status deployment/postgres --timeout=300s >/dev/null
ok "PostgreSQL is ready at postgres.${POSTGRES_NAMESPACE}.svc.cluster.local:5432."

# ---------------------------------------------------------------------------
step "Installing OpenBao ${OPENBAO_IMAGE_TAG} (Helm chart ${OPENBAO_CHART_VERSION}, HA with Raft, ${BAO_REPLICAS} replicas)"
# ---------------------------------------------------------------------------
# "helm upgrade --install" with --repo needs no "helm repo add" and therefore
# leaves the user's Helm repository list untouched.
helm upgrade --install "${BAO_RELEASE}" openbao \
  --repo "${OPENBAO_HELM_REPO}" \
  --version "${OPENBAO_CHART_VERSION}" \
  --namespace "${BAO_NAMESPACE}" --create-namespace \
  --values "${LAB_DIR}/openbao-values.yaml" \
  --set-string "server.image.tag=${OPENBAO_IMAGE_TAG}" \
  >/dev/null
ok "Helm release '${BAO_RELEASE}' is installed in namespace '${BAO_NAMESPACE}'."

# The pods cannot become Ready before they are unsealed, so wait for the
# containers to run rather than for readiness.
pod_running() {
  [ "$(kubectl -n "${BAO_NAMESPACE}" get pod "$1" -o jsonpath='{.status.containerStatuses[0].state.running.startedAt}' 2>/dev/null)" != "" ]
}
# pod_answers POD: succeeds once the OpenBao process in the pod serves its API.
pod_answers() {
  [ -n "$(bao_status_field "$1" '.initialized | tostring')" ]
}
# pod_unsealed POD: succeeds when the pod reports that it is unsealed.
pod_unsealed() {
  [ "$(bao_status_field "$1" '.sealed | tostring')" = "false" ]
}
i=0
while [ "${i}" -lt "${BAO_REPLICAS}" ]; do
  wait_until 300 "pod ${BAO_RELEASE}-${i} to start (image pull included)" pod_running "${BAO_RELEASE}-${i}"
  wait_until 60 "OpenBao in pod ${BAO_RELEASE}-${i} to answer" pod_answers "${BAO_RELEASE}-${i}"
  i=$((i + 1))
done
ok "All ${BAO_REPLICAS} OpenBao pods are running."

# ---------------------------------------------------------------------------
step "Initializing OpenBao"
# ---------------------------------------------------------------------------
leader_pod="${BAO_RELEASE}-0"
init_file="${STATE_DIR}/init.json"

if [ "$(bao_status_field "${leader_pod}" '.initialized | tostring')" = "true" ]; then
  if [ ! -s "${init_file}" ]; then
    die "OpenBao is already initialized, but ${init_file} is missing, so the unseal keys are lost. Run 'lab/down.sh' and then 'lab/up.sh' to rebuild the lab."
  fi
  skip "OpenBao is already initialized; the existing keys in ${init_file} are used."
else
  # Three key shares with a threshold of two: small enough for a lab, but
  # still a real Shamir split like a production cluster would have.
  bao_exec "${leader_pod}" operator init -format=json -key-shares=3 -key-threshold=2 > "${init_file}.tmp"
  mv "${init_file}.tmp" "${init_file}"
  chmod 600 "${init_file}"
  ok "Initialized. Unseal keys and root token saved to ${init_file} (mode 0600)."
fi

jq -r '.root_token' "${init_file}" > "${STATE_DIR}/root-token"
chmod 600 "${STATE_DIR}/root-token"
ROOT_TOKEN="$(cat "${STATE_DIR}/root-token")"

# ---------------------------------------------------------------------------
step "Unsealing the pods and forming the Raft cluster"
# ---------------------------------------------------------------------------
# unseal_pod POD
# Submits unseal keys until the pod reports that it is unsealed. For a pod
# that has just joined the Raft cluster the unseal completes asynchronously,
# hence the wait at the end.
unseal_pod() {
  local pod="$1" key
  if pod_unsealed "${pod}"; then
    skip "${pod} is already unsealed."
    return 0
  fi
  for key in $(jq -r '.unseal_keys_b64[0:2][]' "${init_file}"); do
    bao_exec "${pod}" operator unseal "${key}" >/dev/null
  done
  wait_until 90 "${pod} to report unsealed" pod_unsealed "${pod}"
  ok "${pod} is unsealed."
}

# The first pod holds the initialized storage and becomes the Raft leader.
unseal_pod "${leader_pod}"
wait_until 90 "${leader_pod} to become the active node" \
  kubectl -n "${BAO_NAMESPACE}" exec "${leader_pod}" -- env "BAO_TOKEN=${ROOT_TOKEN}" bao operator raft list-peers

# The remaining pods start empty. Each one joins the leader over the
# cluster-internal headless service and is then unsealed with the same keys.
i=1
while [ "${i}" -lt "${BAO_REPLICAS}" ]; do
  pod="${BAO_RELEASE}-${i}"
  if [ "$(bao_status_field "${pod}" '.initialized | tostring')" = "true" ]; then
    skip "${pod} has already joined the Raft cluster."
  else
    bao_exec "${pod}" operator raft join "http://${leader_pod}.${BAO_RELEASE}-internal:8200" >/dev/null
    ok "${pod} joined the Raft cluster."
  fi
  unseal_pod "${pod}"
  i=$((i + 1))
done

# raft_voters prints the number of Raft peers that are full voters.
raft_voters() {
  kubectl -n "${BAO_NAMESPACE}" exec "${leader_pod}" -- env "BAO_TOKEN=${ROOT_TOKEN}" \
    bao operator raft list-peers -format=json 2>/dev/null \
    | jq '[.data.config.servers[] | select(.voter == true)] | length' 2>/dev/null || echo 0
}
all_voters() { [ "$(raft_voters)" -eq "${BAO_REPLICAS}" ]; }
wait_until 120 "all ${BAO_REPLICAS} Raft peers to become voters" all_voters
ok "Raft cluster has ${BAO_REPLICAS} voting members."

# ---------------------------------------------------------------------------
step "Waiting for the API on ${LAB_ADDR}"
# ---------------------------------------------------------------------------
# /v1/sys/health returns HTTP 200 only from an initialized, unsealed, active
# node, which is exactly what the "openbao-active" service should route to.
wait_until 120 "OpenBao to answer on ${LAB_ADDR}" curl -fsS --max-time 3 "${LAB_ADDR}/v1/sys/health"
ok "OpenBao answers on ${LAB_ADDR}."

cat <<SUMMARY

The lab is up.

  OpenBao API      ${LAB_ADDR}   (version ${OPENBAO_IMAGE_TAG}, 3-node Raft cluster)
  Root token       ${STATE_DIR}/root-token
  Unseal keys      ${init_file}
  Kubeconfig       ${KUBECONFIG}

Next steps:
  make lab-seed       Fill the cluster with fake test data.
  make lab-discover   Run bao-discovery against the lab.
  make lab-down       Delete the lab when you are done.
SUMMARY
