# Makefile for bao-discovery.
#
# Run "make help" for the list of targets.
#
# The lab targets wrap the scripts in lab/. They need kind, kubectl, helm,
# jq, curl and either Docker or podman; see docs/LAB.md.

SHELL := /usr/bin/env bash
.SHELLFLAGS := -euo pipefail -c
.DEFAULT_GOAL := help

BIN_DIR        := bin
DISCOVERY_BIN  := $(BIN_DIR)/bao-discovery
SEED_BIN       := $(BIN_DIR)/bao-seed
GO_DIRS        := cmd internal policies

# The version stamped into bin/bao-discovery: VERSION when given, otherwise
# a git description of the working tree, otherwise "dev". A plain "go build"
# without this Makefile also yields "dev".
BUILD_VERSION  := $(or $(VERSION),$(shell git describe --tags --always --dirty 2>/dev/null),dev)

LAB_STATE_DIR  := lab/.state
LAB_OUTPUT_DIR := lab/output

# Host port on which the lab publishes the OpenBao API. An explicit value
# ("make lab-up LAB_PORT=8300") wins; otherwise the port recorded when the
# lab was created is used, and 8200 when there is no lab yet.
LAB_PORT ?= $(shell cat $(LAB_STATE_DIR)/lab-port 2>/dev/null || echo 8200)
export LAB_PORT

.PHONY: help build build-discovery build-seed test vet fmt fmt-check lint \
        lab-up lab-seed lab-discover lab-status lab-down demo \
        customer-bundle clean

help: ## Show this help.
	@echo "Usage: make <target> [LAB_PORT=8200]"
	@echo
	@echo "Targets:"
	@awk 'BEGIN {FS = ":.*## "} /^[a-zA-Z0-9_-]+:.*## / {printf "  %-16s %s\n", $$1, $$2}' $(MAKEFILE_LIST)

##@ Build and checks

build: build-discovery build-seed ## Build both binaries (bao-discovery and bao-seed) into bin/.

build-discovery: ## Build bin/bao-discovery, the read-only discovery tool.
	go build -ldflags "-X main.version=$(BUILD_VERSION)" -o $(DISCOVERY_BIN) ./cmd/bao-discovery

build-seed: ## Build bin/bao-seed, the lab data seeder (the only tool that writes).
	go build -o $(SEED_BIN) ./cmd/bao-seed

test: ## Run all unit tests.
	go test ./...

vet: ## Run go vet on all packages.
	go vet ./...

fmt: ## Format all Go code with gofmt.
	gofmt -w $(GO_DIRS)

fmt-check: ## Fail if any Go file is not formatted with gofmt.
	@unformatted="$$(gofmt -l $(GO_DIRS))"; \
	if [ -n "$$unformatted" ]; then \
		echo "[FAIL] These files are not formatted with gofmt (run 'make fmt'):"; \
		echo "$$unformatted"; \
		exit 1; \
	fi; \
	echo "[OK]   All Go files are formatted."

lint: vet fmt-check ## Run the static checks (go vet and the gofmt check).

##@ Test lab (see docs/LAB.md)

lab-up: ## Create the lab: kind cluster, 3-node OpenBao Raft cluster, PostgreSQL.
	lab/up.sh

lab-seed: build-seed ## Fill the lab with fake test data (safe to repeat).
	lab/seed.sh

lab-discover: build-discovery ## Run bao-discovery against the lab; reports go to lab/output/.
	@if [ ! -s $(LAB_STATE_DIR)/discovery-token ]; then \
		echo "[FAIL] $(LAB_STATE_DIR)/discovery-token does not exist. Run 'make lab-up' and 'make lab-seed' first."; \
		exit 1; \
	fi
	@# bao-discovery refuses an output directory that other users can access.
	@# The directory belongs to the lab, so it is created and kept private here.
	@mkdir -p $(LAB_OUTPUT_DIR) && chmod 700 $(LAB_OUTPUT_DIR)
	@echo "[INFO] Running bao-discovery against http://127.0.0.1:$(LAB_PORT); output directory: $(LAB_OUTPUT_DIR)"
	@BAO_ADDR="http://127.0.0.1:$(LAB_PORT)" \
	 BAO_TOKEN="$$(cat $(LAB_STATE_DIR)/discovery-token)" \
	 $(DISCOVERY_BIN) -output-dir $(LAB_OUTPUT_DIR)

lab-status: ## Show the state of the lab (read-only).
	lab/status.sh

lab-down: ## Delete the lab cluster and its local state (keys and tokens).
	lab/down.sh

demo: ## End to end: lab-up, lab-seed, lab-discover.
	$(MAKE) lab-up
	$(MAKE) lab-seed
	$(MAKE) lab-discover

##@ Customer deliverable (see docs/CUSTOMER_BUNDLE.md)

# VERSION is optional: "make customer-bundle VERSION=1.0.0". Without it the
# version comes from "git describe".
customer-bundle: ## Build dist/bao-discovery-<version>.tar.gz: discovery tool only, no lab, no seeder.
	$(if $(VERSION),VERSION="$(VERSION)") scripts/package-customer.sh

##@ Housekeeping

clean: ## Remove build output, customer bundles and discovery reports (the lab itself is kept).
	rm -rf $(BIN_DIR) $(LAB_OUTPUT_DIR) bao-discovery-output dist
