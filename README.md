# openbao-discovery

Read-only discovery of an OpenBao cluster, to plan a migration to HashiCorp
Vault Enterprise.

This repository contains two things:

1. **`bao-discovery`**, a Go command-line tool that takes a read-only inventory
   of an OpenBao cluster and writes a report. This is what a customer runs.
2. **A test lab** that creates a three-node OpenBao cluster in
   [kind](https://kind.sigs.k8s.io/), fills it with fake data, and runs
   `bao-discovery` against it. This is how we test the tool and how anyone can
   see a complete sample report without touching a real cluster.

A customer receives only the first part, packaged by `make customer-bundle`.
See [Sending the tool to a customer](#sending-the-tool-to-a-customer).

## What the discovery tool does

`bao-discovery` connects to the OpenBao HTTP API with a token you provide and
records what is configured: cluster topology, storage and seal type,
namespaces, secrets engines, auth methods, policies, identity, PKI, transit
keys, database connections, leases, quotas, and audit devices. From that
inventory it derives migration findings, each labeled `BLOCKER`, `WARN`, or
`INFO`.

It is built to be run against production by a cautious operator:

- **Read-only by construction.** The API client has no write method. Every
  request is an HTTP GET.
- **No secret values.** KV values, dynamic credentials, key material, and
  AppRole secret IDs are never requested. Sensitive-looking fields in
  configuration responses are redacted as a second line of defense.
- **Auditable.** Every request is written to `requests.log`. `-list-paths`
  prints every path the tool can request without contacting anything.
- **The token stays where you send it.** Redirects are never followed, so
  the token only goes to the address you gave. Point the tool at the active
  node or at a load balancer.
- **Least privilege.** `bao-discovery -generate-policy` reads the mount
  tables and prints a read-only policy with exact rules for every existing
  mount. [policies/bao-discovery.hcl](policies/bao-discovery.hcl) is its
  static part (cluster, `sys/` and `identity/` paths); it contains no
  wildcard that could reach into a mount.
- **Gentle.** One request at a time, 20 requests per second by default, with
  caps on every list and walk.
- **No dependencies.** Go standard library only.
- **Accessible output.** Severity and status are text labels. Nothing depends
  on color.

## Quick start: see it work in the lab

Prerequisites: Go 1.24 or newer, kind, kubectl, Helm, jq, curl, and Docker or
podman. [docs/LAB.md](docs/LAB.md) lists versions.

```sh
make demo
```

This runs three steps, which you can also run one at a time:

| Step | Command | What it does |
|---|---|---|
| 1 | `make lab-up` | Creates the kind cluster `bao-discovery-lab`, installs OpenBao (HA, integrated Raft storage, 3 pods) and PostgreSQL, initializes and unseals OpenBao, and publishes the API on `http://127.0.0.1:8200`. |
| 2 | `make lab-seed` | Builds `bin/bao-seed` and writes several hundred fake objects: namespaces, KV, transit, PKI, database, SSH, TOTP, auth methods, policies, identity, quotas. It then generates the discovery policy from the lab's mount tables, in the same way as `bao-discovery -generate-policy`, and creates a token that has only that policy. |
| 3 | `make lab-discover` | Builds `bin/bao-discovery` and runs it with that least-privilege token. The report is written to `lab/output/`. |

Then read `lab/output/report.md`. Remove everything with `make lab-down`.

If port 8200 is taken, use `make demo LAB_PORT=8300`.

## Running against a real cluster

```sh
make build-discovery

export BAO_ADDR=https://openbao.example.com:8200

# 1. With an administrator's token: generate the read-only policy from the
#    real mount tables. This sends GET requests to sys/namespaces, sys/mounts
#    and sys/auth in every namespace, and nothing else.
export BAO_TOKEN=<an administrator's token>
bin/bao-discovery -generate-policy > bao-discovery-generated.hcl

# 2. Review the policy, write it, and create a short-lived token from it.
bao policy write bao-discovery bao-discovery-generated.hcl
bao token create -policy=bao-discovery -no-default-policy -ttl=4h -orphan

# 3. Run the discovery with that token.
export BAO_TOKEN=<the token from the previous command>
bin/bao-discovery
```

The output goes to `./bao-discovery-output/<UTC timestamp>/`:

| File | Purpose |
|---|---|
| `report.md` | Human-readable summary: findings, inventory tables, coverage. |
| `report.json` | The complete structured result. |
| `requests.log` | One line per HTTP request the tool sent. It contains the request paths, and therefore names of secrets, roles and users (never values); with `-redact-names` those names are hashed as in the report. |

The generated policy covers namespaces and mounts with multi-segment paths
without further work. A run with only the static policy
(`bin/bao-discovery -print-policy`) also succeeds, but reports the contents
of every mount as `NOT COLLECTED`, and child namespaces as `NOT COLLECTED`
altogether. The tool was tested against OpenBao 2.0 to 2.7 (see
[docs/WHAT_IS_COLLECTED.md](docs/WHAT_IS_COLLECTED.md)); on other versions
it prints a `[WARN]`. Generate the policy again when mounts or
namespaces have been added. The step-by-step guide, written for the customer,
is [customer/README.md](customer/README.md). `bin/bao-discovery -h` lists
every flag.

## Sending the tool to a customer

```sh
make customer-bundle VERSION=1.0.0
```

This writes `dist/bao-discovery-1.0.0.tar.gz` and a checksum file. The bundle
contains the discovery tool's source, its tests, the policy, the customer
documentation, and a small Makefile. It does not contain the lab or the
seeder, so nothing in it can write to a cluster. The script verifies that the
bundle vets, tests, and builds on its own before it creates the archive.

[docs/CUSTOMER_BUNDLE.md](docs/CUSTOMER_BUNDLE.md) describes what goes in, the
checks that are applied, and the hand-over steps.

## Make targets

Run `make help` for the full list.

| Target | Purpose |
|---|---|
| `build` | Build `bin/bao-discovery` and `bin/bao-seed`. |
| `test` | Run all unit tests. They need no cluster. |
| `lint` | `go vet` and a `gofmt` check. |
| `lab-up`, `lab-seed`, `lab-discover` | The three lab steps. |
| `lab-status`, `lab-down` | Inspect or delete the lab. |
| `demo` | `lab-up`, `lab-seed`, `lab-discover` in sequence. |
| `customer-bundle` | Build the archive that is sent to a customer. |
| `clean` | Remove build output, bundles, and reports. The lab is kept. |

## Repository layout

| Path | Contents |
|---|---|
| `cmd/bao-discovery/` | Entry point of the discovery tool. |
| `internal/bao/` | Read-only API client. |
| `internal/discovery/` | Collectors, redaction, the API path catalogue, migration findings. |
| `internal/report/` | JSON, Markdown, and console rendering. |
| `policies/` | Static part of the least-privilege policy for the discovery token. The per-mount rules are generated (`internal/discovery/policy_generate.go`). |
| `customer/` | README and Makefile that ship in the customer bundle. |
| `scripts/package-customer.sh` | Builds the customer bundle. |
| `cmd/bao-seed/`, `internal/seed/` | Lab data seeder. The only code that writes; it refuses non-loopback addresses. |
| `lab/` | kind configuration, Helm values, and lab scripts. |
| `docs/` | Detailed documentation, listed below. |

## Documentation

| Document | Audience | Contents |
|---|---|---|
| [customer/README.md](customer/README.md) | Customer | How to verify, build, and run the tool, and what to share. Becomes `README.md` in the bundle, so its links are relative to the bundle root. |
| [docs/WHAT_IS_COLLECTED.md](docs/WHAT_IS_COLLECTED.md) | Customer | Every API path the tool calls and why, what is never read, redaction rules. |
| [docs/REPORT_FORMAT.md](docs/REPORT_FORMAT.md) | Customer, migration team | The report files and every section of `report.json`. |
| [docs/LAB.md](docs/LAB.md) | Us | The lab in detail, the seeded data, troubleshooting. |
| [docs/CUSTOMER_BUNDLE.md](docs/CUSTOMER_BUNDLE.md) | Us | How the customer bundle is built and handed over. |

## A note on the migration findings

The findings are prompts for a migration conversation, not a verdict. Claims
about OpenBao behavior were checked against OpenBao 2.7.3. Claims about what
Vault Enterprise supports are worded as "verify" where they were not tested
against a Vault Enterprise cluster. Confirm them against the target Vault
version before you rely on them.

## License

Apache License 2.0. See [LICENSE](LICENSE).
