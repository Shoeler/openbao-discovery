# Building and handing over the customer bundle

This document is for the team that sends `bao-discovery` to a customer. The
customer does not receive this file.

## Why there is a separate bundle

The repository holds the discovery tool and a test lab. The lab includes
`bao-seed`, a program that writes several hundred objects into an OpenBao
cluster. A customer who is asked to run a read-only tool against production
should not also receive a program that writes, nor scripts and documentation
that are irrelevant to them. The bundle contains only what the customer needs
to read, verify, build, and run the discovery tool.

## Build it

```sh
make customer-bundle VERSION=1.0.0
```

`VERSION` is optional. Without it, the version comes from `git describe`
(a tag, or a commit hash). Use an explicit version, or tag the commit, for
anything you send out, so that a report can be traced back to the exact
source: the version is stamped into the binary and written into every report.

Output, under `dist/` (ignored by git):

| Path | Purpose |
|---|---|
| `bao-discovery-<version>/` | The staged bundle. Look through it before sending. |
| `bao-discovery-<version>.tar.gz` | The archive to send. Its entries are recorded as owned by uid 0 and gid 0 with no user or group name, so the account that built it is not disclosed. |
| `bao-discovery-<version>.tar.gz.sha256` | Checksum of the archive. Send it through a second channel if you can. |

## What goes in

| In the bundle | Source in this repository |
|---|---|
| `cmd/bao-discovery/`, `internal/bao/`, `internal/discovery/`, `internal/privatefile/`, `internal/report/`, `policies/` | The Go packages that `./cmd/bao-discovery` depends on, including their tests. |
| `go.mod` | `go.mod` |
| `README.md` | `customer/README.md` |
| `Makefile` | `customer/Makefile` |
| `docs/WHAT_IS_COLLECTED.md`, `docs/REPORT_FORMAT.md` | Same paths. |
| `VERSION` | Generated. |
| `MANIFEST.sha256` | Generated. Checksums of every file, used by the customer's `make verify`. |
| `LICENSE` | `LICENSE` (Apache License 2.0). |

Not in the bundle: `lab/`, `cmd/bao-seed/`, `internal/seed/`, `scripts/`,
`docs/LAB.md`, this file, the repository `README.md`, the repository
`Makefile`, `CLAUDE.md`, and git history.

The list of Go packages is not maintained by hand.
`scripts/package-customer.sh` asks the Go toolchain which packages the
discovery binary imports and copies exactly those. A new package under
`internal/` that the tool imports is picked up automatically.

## Checks the script applies

The script stops with a `[FAIL]` line if any of these does not hold:

1. **Standard library only.** Every dependency of the discovery binary is
   inside this module.
2. **Nothing lab-related is included.** No path named `lab`, `bao-seed`,
   `seed`, `CLAUDE.md`, `.state`, or `.git` exists in the bundle. If the
   discovery tool ever imported the seeder package, this check would fail.
3. **Documentation links resolve.** Every relative link in every Markdown file
   in the bundle points to a file that is in the bundle.
4. **The bundle stands alone.** Inside the staged directory, in isolation from
   this repository: `gofmt` is clean, `go vet` passes, `go test ./...` passes,
   and `make build` produces a binary that reports the expected version.

## Changing what the customer sees

| To change | Edit |
|---|---|
| The customer's instructions | `customer/README.md`. Links in it are relative to the bundle root, so they look broken when the file is viewed inside `customer/` in this repository. That is expected; the packaging script checks them. |
| The customer's make targets | `customer/Makefile` |
| Which documents ship | `CUSTOMER_DOCS` in `scripts/package-customer.sh` |
| Paths that must never ship | `FORBIDDEN_PATTERNS` in `scripts/package-customer.sh` |

When a flag of `bao-discovery` changes, update `customer/README.md` as well.
The customer's policy workflow is `make policy` (which runs
`bao-discovery -generate-policy`); if it changes, update Step 1 of
`customer/README.md` and the header of `policies/bao-discovery.hcl`.
The API path table in `docs/WHAT_IS_COLLECTED.md` is checked against the code
by a unit test and regenerated with:

```sh
UPDATE_DOCS=1 go test ./internal/discovery/ -run TestDocumentationMatchesCatalog
```

## Before you send it

1. Run `make lint test`.
2. Run `make demo` and read `lab/output/report.md`. The lab exercises every
   collector, so a broken collector shows up as `PARTIAL` or `NOT COLLECTED`
   in the coverage section. (The lab namespace `tenant-frozen` is locked on
   purpose and is always reported as one `NOT COLLECTED` entry.) The lab's
   discovery token holds only the generated policy, so a gap in the
   generated rules shows up here as well.
3. Run `make customer-bundle VERSION=<version>`.
4. Open `dist/bao-discovery-<version>/README.md` and follow it as the customer
   would: `make verify`, `make test`, `make build`, then
   `make policy > generated.hcl` against the lab (with `BAO_ADDR` and the
   lab root token in `BAO_TOKEN`) and load the file with
   `bao policy write`, to confirm that the redirected file is a valid
   policy and nothing else. The packaging script checks the same for
   `make static-policy`.
5. Confirm that `LICENSE` (Apache License 2.0) is in the staged bundle. The
   file carries no copyright notice; add one if the copyright holder requires it.
6. Send the archive and, separately, the checksum.

## What comes back

The customer returns an output directory with `report.json`, `report.md`, and
`requests.log`. `docs/REPORT_FORMAT.md` describes them. Check the `tool`
version and the `coverage` section first: collectors reported as
`NOT COLLECTED` mean the inventory has gaps. The usual causes are: the
customer used only the static policy instead of the one generated with
`-generate-policy`; mounts or namespaces were added after the policy was
generated; a namespace is locked; or the address points at a standby node
(the reason then mentions a redirect, which the tool does not follow).
`requests.log` contains real request paths unless the customer ran with
`-redact-names`; handle it like the report.
