#!/usr/bin/env bash
# Shared helpers for the bao-discovery test lab scripts.
#
# This file is sourced by up.sh, down.sh, status.sh and seed.sh; it is not
# meant to be executed directly. It deliberately sticks to features available
# in bash 3.2, the version that ships with macOS.

# ---------------------------------------------------------------------------
# Locations and names
# ---------------------------------------------------------------------------

LAB_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_DIR="$(cd "${LAB_DIR}/.." && pwd)"

# Everything the lab generates at run time (unseal keys, tokens, kubeconfig)
# is written here. The directory is listed in .gitignore.
STATE_DIR="${LAB_DIR}/.state"

CLUSTER_NAME="bao-discovery-lab"
BAO_NAMESPACE="openbao"
BAO_RELEASE="openbao"
BAO_REPLICAS=3
POSTGRES_NAMESPACE="lab-postgres"
DEFAULT_LAB_PORT=8200

# shellcheck source=lab/versions.env
. "${LAB_DIR}/versions.env"

# The lab keeps its own kubeconfig so that it never changes the current
# context in the user's ~/.kube/config. kind, kubectl and helm all honor the
# KUBECONFIG environment variable.
export KUBECONFIG="${STATE_DIR}/kubeconfig"

# ---------------------------------------------------------------------------
# Output helpers
# ---------------------------------------------------------------------------
# Every message starts with a text label such as [OK] or [FAIL]. Color is
# only an optional extra on top of the label, so the output stays readable
# without color vision, in log files, and when NO_COLOR is set
# (https://no-color.org).

if [ -t 1 ] && [ -z "${NO_COLOR:-}" ] && [ "${TERM:-dumb}" != "dumb" ]; then
  _c_bold=$'\033[1m'; _c_reset=$'\033[0m'
  _c_blue=$'\033[34m'; _c_yellow=$'\033[33m'; _c_red=$'\033[31m'; _c_green=$'\033[32m'
else
  _c_bold=""; _c_reset=""; _c_blue=""; _c_yellow=""; _c_red=""; _c_green=""
fi

step() { printf '\n%s[STEP]%s %s%s%s\n' "${_c_blue}" "${_c_reset}" "${_c_bold}" "$*" "${_c_reset}"; }
info() { printf '%s\n' "[INFO] $*"; }
ok()   { printf '%s[OK]%s   %s\n' "${_c_green}" "${_c_reset}" "$*"; }
skip() { printf '%s\n' "[SKIP] $*"; }
warn() { printf '%s[WARN]%s %s\n' "${_c_yellow}" "${_c_reset}" "$*" >&2; }
fail() { printf '%s[FAIL]%s %s\n' "${_c_red}" "${_c_reset}" "$*" >&2; }
die()  { fail "$*"; exit 1; }

# ---------------------------------------------------------------------------
# Prerequisites
# ---------------------------------------------------------------------------

# require_cmd NAME HINT
# Stops the script with an actionable message when a required tool is missing.
require_cmd() {
  if ! command -v "$1" >/dev/null 2>&1; then
    die "Required tool '$1' was not found in PATH. $2"
  fi
}

# detect_container_runtime
# Decides which container runtime kind should use and exports
# KIND_EXPERIMENTAL_PROVIDER accordingly. Sets CONTAINER_RUNTIME to "docker"
# or "podman".
#
# Rules, in order:
#   1. An explicit KIND_EXPERIMENTAL_PROVIDER set by the caller always wins.
#   2. Docker is used when a real docker binary exists and its daemon answers.
#      A shell alias named "docker" is invisible to this script, and a
#      "docker" wrapper that is really podman is recognized by its version
#      string and treated as podman.
#   3. Otherwise podman is used when it answers.
detect_container_runtime() {
  if [ -n "${KIND_EXPERIMENTAL_PROVIDER:-}" ]; then
    CONTAINER_RUNTIME="${KIND_EXPERIMENTAL_PROVIDER}"
    command -v "${CONTAINER_RUNTIME}" >/dev/null 2>&1 \
      || die "KIND_EXPERIMENTAL_PROVIDER is set to '${CONTAINER_RUNTIME}', but that command was not found in PATH."
    export KIND_EXPERIMENTAL_PROVIDER
    return 0
  fi

  if command -v docker >/dev/null 2>&1 \
     && ! docker --version 2>/dev/null | grep -qi podman \
     && docker info >/dev/null 2>&1; then
    CONTAINER_RUNTIME="docker"
    return 0
  fi

  if command -v podman >/dev/null 2>&1; then
    if podman info >/dev/null 2>&1; then
      CONTAINER_RUNTIME="podman"
      export KIND_EXPERIMENTAL_PROVIDER=podman
      return 0
    fi
    die "podman is installed but not responding. On macOS and Windows, start the virtual machine with 'podman machine start' and try again."
  fi

  die "No working container runtime found. Install and start Docker (https://docs.docker.com/get-docker/) or podman (https://podman.io), then try again."
}

# ---------------------------------------------------------------------------
# Host port handling
# ---------------------------------------------------------------------------

# resolve_lab_port
# Sets LAB_PORT. Precedence: the LAB_PORT environment variable, then the port
# recorded when the cluster was created, then the default (8200).
resolve_lab_port() {
  local recorded=""
  if [ -f "${STATE_DIR}/lab-port" ]; then
    recorded="$(cat "${STATE_DIR}/lab-port")"
  fi
  LAB_PORT="${LAB_PORT:-${recorded:-${DEFAULT_LAB_PORT}}}"
  case "${LAB_PORT}" in
    ''|*[!0-9]*) die "LAB_PORT must be a TCP port number, got '${LAB_PORT}'." ;;
  esac
  if [ "${LAB_PORT}" -lt 1024 ] || [ "${LAB_PORT}" -gt 65535 ]; then
    die "LAB_PORT must be between 1024 and 65535, got '${LAB_PORT}'."
  fi
  LAB_ADDR="http://127.0.0.1:${LAB_PORT}"
}

# port_in_use PORT
# Returns success when something already accepts connections on
# 127.0.0.1:PORT. Uses bash's built-in /dev/tcp so no extra tool is needed.
port_in_use() {
  (exec 3<>"/dev/tcp/127.0.0.1/$1") >/dev/null 2>&1
}

# ---------------------------------------------------------------------------
# Cluster helpers
# ---------------------------------------------------------------------------

# cluster_exists
# Returns success when the kind cluster of this lab exists (running or not).
cluster_exists() {
  kind get clusters 2>/dev/null | grep -qx "${CLUSTER_NAME}"
}

# bao_exec POD ARGS...
# Runs the "bao" CLI inside one OpenBao pod. Used for the operations that
# must target a specific pod (init, unseal, raft join) rather than whichever
# pod a service happens to select.
bao_exec() {
  local pod="$1"; shift
  kubectl -n "${BAO_NAMESPACE}" exec "${pod}" -- bao "$@"
}

# bao_status_field POD JQ_FILTER
# Prints one field of "bao status" for a pod, or nothing when the pod does not
# answer. "bao status" exits with code 2 while sealed, which is expected here.
bao_status_field() {
  local pod="$1" filter="$2"
  (bao_exec "${pod}" status -format=json 2>/dev/null || true) | jq -r "${filter} // empty" 2>/dev/null || true
}

# wait_until TIMEOUT_SECONDS DESCRIPTION COMMAND...
# Re-runs COMMAND every two seconds until it succeeds or the timeout expires.
wait_until() {
  local timeout="$1" description="$2"; shift 2
  local waited=0
  until "$@" >/dev/null 2>&1; do
    if [ "${waited}" -ge "${timeout}" ]; then
      fail "Timed out after ${timeout} seconds waiting for: ${description}"
      return 1
    fi
    sleep 2
    waited=$((waited + 2))
  done
}
