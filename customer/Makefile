# Makefile for the bao-discovery customer bundle.
#
# Run `make` or `make help` to list the targets.
#
# Everything here is read-only with respect to your OpenBao cluster. The only
# targets that contact the cluster are `policy` and `run`; both send HTTP GET
# requests only.

SHELL := /usr/bin/env bash
.DEFAULT_GOAL := help

BINARY  := bao-discovery
PKG     := ./cmd/bao-discovery
BIN_DIR := bin
VERSION := $(shell cat VERSION 2>/dev/null || echo dev)

# The version is stamped into the binary so the report records which build
# produced it. -trimpath removes local file system paths from the binary.
LDFLAGS := -X main.version=$(VERSION)
GOBUILD := go build -trimpath -ldflags "$(LDFLAGS)"

# Where `make run` writes the report, and `make policy` its request log.
# When empty, the tool creates a new directory per run:
# ./bao-discovery-output/<UTC timestamp>/ for `make run` and
# ./bao-discovery-output/<UTC timestamp>-policy/ for `make policy`.
# Override: make run OUTPUT_DIR=/some/path
OUTPUT_DIR ?=

# Extra flags for `make run`, for example:
#   make run ARGS="-redact-names -rate-limit 5"
ARGS ?=

# The run and policy targets check that a token is available before they
# start. The token may come from the environment or from a file named with
# ARGS="-token-file <file>"; this is "yes" in the second case.
TOKEN_FILE_GIVEN := $(if $(findstring -token-file,$(ARGS)),yes)

# Platforms produced by `make build-all`, for running the tool on a host
# other than the one it was built on (for example a Linux jump host).
PLATFORMS := linux/amd64 linux/arm64 darwin/amd64 darwin/arm64 windows/amd64

.PHONY: help
help: ## Show this help
	@echo "bao-discovery $(VERSION) - read-only OpenBao discovery"
	@echo
	@echo "Targets:"
	@grep -E '^[a-zA-Z_-]+:.*## ' $(MAKEFILE_LIST) | \
		awk 'BEGIN {FS = ":.*## "} {printf "  %-14s %s\n", $$1, $$2}'
	@echo
	@echo "Typical use:"
	@echo "  make verify        confirm the files match what was sent"
	@echo "  make test          run the unit tests (no cluster needed)"
	@echo "  make build         build bin/$(BINARY)"
	@echo "  export BAO_ADDR=https://openbao.example.com:8200"
	@echo "  export BAO_TOKEN=<administrator's token>"
	@echo "  make policy > bao-discovery-generated.hcl   generate the read-only policy"
	@echo "  export BAO_TOKEN=<token created from that generated policy>"
	@echo "  make run           run discovery, write the report"
	@echo
	@echo "Where output goes:"
	@echo "  make run     ./bao-discovery-output/<UTC timestamp>/         report.md, report.json, requests.log"
	@echo "  make policy  ./bao-discovery-output/<UTC timestamp>-policy/  requests.log of the three reads per namespace"
	@echo "  Choose another directory with OUTPUT_DIR=/some/path (both targets)."
	@echo
	@echo "Exit codes: make itself exits with 2 when the tool fails and prints the"
	@echo "tool's own code as 'Error <code>'. Run $(BIN_DIR)/$(BINARY) directly to get the code."

.PHONY: verify
verify: ## Check every file against MANIFEST.sha256 and look for files that are not in it
	@if command -v sha256sum >/dev/null 2>&1; then \
		sha256sum -c --quiet MANIFEST.sha256; \
	else \
		shasum -a 256 -c --quiet MANIFEST.sha256; \
	fi
	@# A file that is not in the manifest was not sent with the bundle, and
	@# an added Go file would be compiled into the tool. The only files
	@# allowed besides the manifest's are the ones this Makefile and the
	@# README create: MANIFEST.sha256 itself, bin/ (build output),
	@# bao-discovery-output/ (reports), policy files (*.hcl) in the top
	@# directory, and .DS_Store files written by the macOS Finder.
	@present="$$(find . -type f ! -path './bin/*' ! -path './bao-discovery-output/*' ! -name .DS_Store | LC_ALL=C sort)"; \
	allowed="$$( { sed 's/^[0-9a-f]*  //' MANIFEST.sha256; echo ./MANIFEST.sha256; find . -maxdepth 1 -type f -name '*.hcl'; } | LC_ALL=C sort -u)"; \
	extra="$$(comm -23 <(printf '%s\n' "$$present") <(printf '%s\n' "$$allowed"))"; \
	if [ -n "$$extra" ]; then \
		echo "[FAIL] These files are not listed in MANIFEST.sha256 (they were not part of the bundle as sent):"; \
		echo "$$extra"; \
		echo "Take them out of this directory, or ask for the bundle again. Allowed without a manifest entry: bin/, bao-discovery-output/, *.hcl in the top directory."; \
		exit 1; \
	fi
	@echo "[OK] All files match MANIFEST.sha256 and no other files are present"

.PHONY: test
test: ## Run unit tests (offline, uses in-process fake servers)
	go test ./...

.PHONY: vet
vet: ## Run go vet and check formatting
	go vet ./...
	@unformatted="$$(gofmt -l .)"; \
	if [ -n "$$unformatted" ]; then \
		echo "[FAIL] gofmt reports unformatted files:"; echo "$$unformatted"; exit 1; \
	fi
	@echo "[OK] vet and formatting clean"

.PHONY: build
build: ## Build bin/bao-discovery for this machine
	@# Everything this target prints goes to standard error, so that the
	@# targets that depend on it (policy, static-policy, paths) can be
	@# redirected to a file that then contains only the tool's own output.
	@mkdir -p $(BIN_DIR)
	@echo '$(GOBUILD) -o $(BIN_DIR)/$(BINARY) $(PKG)' >&2
	@$(GOBUILD) -o $(BIN_DIR)/$(BINARY) $(PKG) >&2
	@echo "[OK] Built $(BIN_DIR)/$(BINARY)" >&2

.PHONY: build-all
build-all: ## Cross-compile for Linux, macOS, and Windows into bin/
	@mkdir -p $(BIN_DIR)
	@for platform in $(PLATFORMS); do \
		os=$${platform%/*}; arch=$${platform#*/}; \
		out="$(BIN_DIR)/$(BINARY)-$$os-$$arch"; \
		[ "$$os" = "windows" ] && out="$$out.exe"; \
		CGO_ENABLED=0 GOOS=$$os GOARCH=$$arch $(GOBUILD) -o "$$out" $(PKG) || exit 1; \
		echo "[OK] Built $$out"; \
	done

.PHONY: run
run: build ## Run discovery (needs BAO_ADDR and BAO_TOKEN in the environment)
	@if [ -z "$${BAO_ADDR:-$${VAULT_ADDR:-}}" ]; then \
		echo "[FAIL] BAO_ADDR is not set. Example: export BAO_ADDR=https://openbao.example.com:8200"; exit 1; \
	fi
	@if [ -z "$(TOKEN_FILE_GIVEN)$${BAO_TOKEN:-$${VAULT_TOKEN:-}}" ]; then \
		echo "[FAIL] BAO_TOKEN is not set (and ARGS has no -token-file). Use a token that has only the policy generated by 'make policy'."; exit 1; \
	fi
	$(BIN_DIR)/$(BINARY) $(if $(OUTPUT_DIR),-output-dir "$(OUTPUT_DIR)") $(ARGS)

.PHONY: policy
policy: build ## Generate the read-only policy from the cluster's mount tables (needs BAO_ADDR and an administrator's BAO_TOKEN)
	@if [ -z "$${BAO_ADDR:-$${VAULT_ADDR:-}}" ]; then \
		echo "[FAIL] BAO_ADDR is not set. Example: export BAO_ADDR=https://openbao.example.com:8200" >&2; exit 1; \
	fi
	@if [ -z "$(TOKEN_FILE_GIVEN)$${BAO_TOKEN:-$${VAULT_TOKEN:-}}" ]; then \
		echo "[FAIL] BAO_TOKEN is not set (and ARGS has no -token-file). Use a token that may read sys/namespaces, sys/mounts and sys/auth in every namespace." >&2; exit 1; \
	fi
	@$(BIN_DIR)/$(BINARY) -generate-policy $(if $(OUTPUT_DIR),-output-dir "$(OUTPUT_DIR)") $(ARGS)

.PHONY: static-policy
static-policy: build ## Print the static part of the policy (no cluster contact, no mount rules)
	@$(BIN_DIR)/$(BINARY) -print-policy

.PHONY: paths
paths: build ## Print every API path the tool can request (no cluster contact)
	@$(BIN_DIR)/$(BINARY) -list-paths

.PHONY: clean
clean: ## Remove build output (reports are kept)
	rm -rf $(BIN_DIR)
