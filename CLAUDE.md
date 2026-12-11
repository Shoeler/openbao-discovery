# CLAUDE.md

This file provides guidance to Claude Code (claude.ai/code) when working with code in this repository.

## What this is

`bao-discovery` is a read-only Go CLI that inventories an OpenBao cluster to plan a migration to HashiCorp Vault Enterprise. A customer runs it against production, so the code is a customer deliverable: they read it and audit it. The repository also holds a kind-based lab that seeds a fake OpenBao cluster and runs discovery against it.

## Commands

```sh
make build              # bin/bao-discovery and bin/bao-seed
make test               # all unit tests; no cluster needed
make lint               # go vet + gofmt check (no golangci-lint)
go test ./internal/discovery/ -run TestName      # single test

make demo               # lab-up, lab-seed, lab-discover end to end
make lab-up             # kind cluster + 3-pod OpenBao Raft + PostgreSQL on 127.0.0.1:8200
make lab-seed           # write fake data, create least-privilege discovery token
make lab-discover       # run discovery with that token; output in lab/output/
make lab-status / lab-down
make customer-bundle VERSION=x.y.z   # dist/bao-discovery-x.y.z.tar.gz
```

`LAB_PORT=8300` on any lab target if 8200 is taken. The lab uses its own kubeconfig, `lab/.state/kubeconfig`; for manual `kubectl`/`kind` use, export `KUBECONFIG=lab/.state/kubeconfig` and, on podman, `KIND_EXPERIMENTAL_PROVIDER=podman`. Version pins (kind node, chart, OpenBao, PostgreSQL) are in `lab/versions.env`.

## Invariants that must not be broken

These are promises made to the customer in `customer/README.md` and `docs/WHAT_IS_COLLECTED.md`. Tests enforce most of them.

- **Standard library only.** `go.mod` has no `require` lines. Do not add dependencies, in the discovery tool or the seeder.
- **The discovery client is read-only.** `internal/bao` exposes only `Get`, `GetWithQuery`, and `List`, all HTTP GET. Never add a write method. `TestSourceContainsNoWriteVerbs` scans the source for other verbs.
- **Never request secret values.** No KV `data/`, `creds/`, `export/`, AppRole `role-id`/`secret-id`, `identity/oidc/client/<name>`, `totp/keys/<name>`, and so on. The full list is under "What is never read" in `docs/WHAT_IS_COLLECTED.md`.
- **Every path is catalogued.** `internal/discovery/endpoints.go` is the single source of truth for the API paths the tool may call. To call a new path: add it to the catalogue and regenerate the doc table with `UPDATE_DOCS=1 go test ./internal/discovery/ -run TestDocumentationMatchesCatalog`. `TestRunOnlySendsCataloguedGetRequests` fails on any uncatalogued request. A new per-mount path needs no policy change: the generated policy is derived from the catalogue (`MountRules` in `policy_generate.go`). A new `sys/` or `identity/` path needs a stanza in `policies/bao-discovery.hcl`.
- **No wildcard for a mount name in any policy.** `policies/bao-discovery.hcl` holds only `sys/`, `identity/` and `auth/token/lookup-self` rules; a rule such as `+/config/+` would match KV secrets. Per-mount rules are generated with the literal mount path and by mount type. `TestGeneratedPolicyNeverGrantsSecretPaths`, `TestStaticPolicyGrantsNothingInMounts` and `TestPolicyIsReadOnly` (which also holds the reviewed lists of `*` globs and `sudo` grants) enforce this. Prefer `+` over `*`; a rule ending in `/+` must also carry `list` when its parent is listed.
- **Redirects are never followed.** The token must not travel to another host. `TestRedirectsAreNeverFollowed` proves it with two servers.
- **Everything stored passes through `Sanitize`** (`internal/discovery/redact.go`), and the finished report passes through `ScrubReport` (`scrub.go`), which applies `RedactString` to every string by reflection. Connection strings are kept only when provably free of credentials (`ConnectionValue`); do not replace that allow-list approach with pattern scrubbing. Redaction is a safety net; not requesting the path is the primary protection.
- **`-redact-names` covers `requests.log` and coverage reasons too.** Requests go through `scope` helpers, which pass a display path to the client (`bao.WithLogPath`); `scope.fail` must be given the display path (`scope.shown`), never a raw path.
- **The token is never printed, logged, or written.** There is deliberately no flag that takes the token.
- **Failures degrade, never abort.** 403/404/unsupported paths become `NOT COLLECTED: <reason>` coverage entries. Only connection or token failures are fatal.
- **Only `bao-seed` writes**, and it refuses non-loopback addresses unless `-i-know-this-is-not-production` is passed. The discovery tool must never import `internal/seed`; the packaging script fails if it does.
- **No status by color alone.** All output uses text labels (`[BLOCKER]`, `[WARN]`, `[INFO]`, `OK`, `PARTIAL`, `NOT COLLECTED`, `[OK]`, `[FAIL]`, `[SKIP]`). No ANSI codes in the discovery tool.
- **Findings are factually conservative.** `internal/discovery/findings.go` and `vaultknown.go` make claims about OpenBao and Vault Enterprise in front of a customer. State only what was verified; phrase the rest as "verify". OpenBao behavior was checked against 2.7.3; Vault Enterprise claims were not tested against a Vault cluster.

## Architecture

Flow of a discovery run: `cmd/bao-discovery/main.go` parses flags and environment into a `bao.Client` and `discovery.Options`, then calls `discovery.Run`. `Run` (`collector.go`) collects cluster-wide data once, discovers namespaces recursively, and runs the per-namespace collectors (mounts, auth, policies, identity, leases) for each. A namespace that is locked, tainted, or answers HTTP 503 is not probed path by path: it gets one `namespace` coverage entry and `Namespace.Unavailable`. Mount collectors dispatch on mount type (`auth.go`, `secrets.go`, `secrets_kv.go`, `secrets_pki.go`); unknown types are recorded generically. The result is one `Report` struct (`model.go`), which `findings.go` analyzes into findings and a summary. `internal/report` renders it as `report.json`, `report.md`, and a console summary. The client writes `requests.log` as it goes.

Some settings (audit devices, quotas, CORS, UI headers, plugin catalogue) live under `cluster` in the report, not per namespace, because OpenBao serves them only in the root namespace.

The policy has two parts. `policies/bao-discovery.hcl` is the static part and is embedded by `policies/policies.go` (`-print-policy` prints it). The comment markers `BEGIN PER-NAMESPACE SECTION` / `END PER-NAMESPACE SECTION` delimit the `sys/` and `identity/` rules that `policies.Generate` repeats per namespace. `-generate-policy` (`CollectLayout` in `layout.go`, `GeneratePolicy` in `policy_generate.go`) reads only `sys/namespaces`, `sys/mounts` and `sys/auth` and appends exact rules for every real mount. The seeder creates the lab's discovery token from the same generated policy (`internal/seed/discovery_policy.go`). `PolicyPathMatches` implements the policy path syntax for the tests.

The seeder (`internal/seed`) has its own small read-write client, separate from `internal/bao` on purpose. It is idempotent and has one file per area. Audit devices are declared in `lab/openbao-values.yaml`, because OpenBao 2.7 rejects creating them through the API.

## Two deliverables, two Makefiles

- The repository `Makefile` and `README.md` cover the full suite.
- `customer/README.md` and `customer/Makefile` become `README.md` and `Makefile` in the customer bundle. Links in `customer/README.md` are relative to the bundle root.
- `scripts/package-customer.sh` selects packages with `go list -deps ./cmd/bao-discovery`, rejects third-party imports and lab paths, checks Markdown links, and vets, tests, and builds the staged bundle in isolation. See `docs/CUSTOMER_BUNDLE.md`.

When a `bao-discovery` flag changes, update `customer/README.md` and `README.md`.

## Writing style for files in this repository

Code comments, documentation, and tool output are read by customers: use complete, plain professional English, with package doc comments and comments that explain why.

## Lab facts worth knowing

- The lab namespace `tenant-frozen` is API-locked on purpose and always shows as one `NOT COLLECTED` coverage entry (no request is sent to it). `tenant-sealed` has its own Shamir seal.
- On OpenBao 2.7.3 a mount path cannot be a prefix of another mount or of a namespace, and the other way round, but a mount path may contain `+` or `*`; the policy generator skips and reports such mounts.
- `make lab-discover` takes about 25 seconds (about 490 requests at the default 20 requests per second).
- The tool was verified against OpenBao 2.0.3, 2.1.1, 2.2.2, 2.3.2, 2.4.4, 2.5.5, 2.6.6 and 2.7.3 dev servers. Version-dependent behaviour is decided from the reported server version (`parseServerVersion` in `vaultknown.go`), never by probing: `detailed-metadata` does not exist before 2.3 and can crash the request handler of 2.2, namespaces start with 2.3, external keys with 2.7. A 404 that carries `warnings` is not an empty list (`APIError.IsAbsent`).
- Every cap, skipped area, failed request and unreached namespace must produce a coverage entry (`scope.limit`, `markNotCollected`); findings and tables read the status through `coverageIndex` and say "at least N" or `NOT COLLECTED`, never a bare zero. Report schema is 1.3 (`docs/REPORT_FORMAT.md` lists the differences).
- Output files are created through `internal/privatefile` (no symbolic links, mode 0600), proxies from the environment are used only with `-use-env-proxy`, and all text that reaches the console, the log or the report passes through `bao.CleanText`.
- LDAP auth and LDAP secrets are not in the OpenBao 2.7.3 plugin catalogue, so those collectors are untested against a live server.
- `lab/.state/` holds unseal keys and tokens for the lab (gitignored).
