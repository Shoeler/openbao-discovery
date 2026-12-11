# bao-discovery

`bao-discovery` takes a read-only inventory of an OpenBao cluster. The
inventory tells the migration team what exists in the cluster (mounts, auth
methods, policies, identity, PKI, transit keys, and so on) so that a move to
HashiCorp Vault Enterprise can be planned accurately.

You received the complete source code. You are encouraged to read it, build it
yourself, and inspect the output before you share anything.

## What the tool promises

| Promise | How you can check it |
|---|---|
| It only reads. Every request is an HTTP GET. | The API client in `internal/bao/client.go` has no write method. `make paths` prints every path the tool can request. A unit test scans the client source for any other HTTP verb. |
| It never requests secret values. | See "What is never read" in [docs/WHAT_IS_COLLECTED.md](docs/WHAT_IS_COLLECTED.md). The policy you generate in Step 1 does not grant access to them either: it has exact rules per mount and no wildcard for a mount name. Unit tests check it against hostile mount layouts. |
| It records every request it sends. | `requests.log` in the output directory lists method, namespace, path, HTTP status, and duration for each request. Your OpenBao audit log shows the same requests. |
| It never prints or stores the token. | There is no flag that accepts a token. The tool refuses to write a report that contains the token. |
| It sends the token only to the address you give it. | Redirects are never followed. A redirect answer is logged and reported as a gap that names the redirect host. A unit test with two servers proves that the second one receives nothing. |
| It has no third-party dependencies. | `go.mod` has no `require` lines. Only the Go standard library is used. |
| It sends nothing anywhere. | The tool talks only to the OpenBao address you give it and writes files to a local directory. You decide what to share. |

## Requirements

- Go 1.24 or newer, to build the tool. No other software is needed.
- Network access from the machine that runs the tool to the OpenBao API.
- An OpenBao token with the read-only policy described below.
- An address that answers requests directly: the active node, or a load
  balancer in front of the cluster. The tool does not follow redirects, so a
  standby node that redirects to the active node yields gaps instead of
  data. Use `https://`; the tool prints a `[WARN]` line for a plain
  `http://` address that is not a loopback address.

## Quick start

```sh
# 1. Confirm the files are the ones that were sent to you.
make verify

# 2. Run the unit tests. They use in-process fake servers and need no cluster.
make test

# 3. Build the tool.
make build

# 4. Create the read-only policy and a short-lived token (see next section).

# 5. Run discovery.
export BAO_ADDR=https://openbao.example.com:8200
export BAO_TOKEN=<the discovery token>
make run
```

`make` on its own lists every target.

## Step 1: Generate the policy and create the token

The discovery token needs a read-only policy. The policy is generated from
your cluster's real mount tables, because a rule can only be written safely
for a mount whose path and type are known. (A wildcard for the mount name,
such as `+/config/+` for database mounts, would also match secrets stored in
a KV mount. The policy therefore contains no such wildcard.)

With a token that may read `sys/namespaces`, `sys/mounts` and `sys/auth` in
every namespace (an administrator's token):

```sh
export BAO_ADDR=https://openbao.example.com:8200
export BAO_TOKEN=<an administrator's token>
make policy > bao-discovery-generated.hcl
```

This step sends only GET requests, and only to those three paths, once per
namespace. They are listed in the `requests.log` whose location is printed.
Nothing is written to the cluster.

Review `bao-discovery-generated.hcl`. It consists of:

- the static part, [policies/bao-discovery.hcl](policies/bao-discovery.hcl):
  cluster-wide paths and the `sys/` and `identity/` paths, repeated for each
  namespace. Every block is commented. It grants only `read`, `list`, and, on
  six root-protected paths, `sudo` (which OpenBao requires to read those
  paths; it does not permit writes);
- exact rules for every mount, by mount type. For example a KV version 2
  mount gets `<mount>/config`, `<mount>/metadata/*` and
  `<mount>/detailed-metadata/*`, never `<mount>/data/`; a KV version 1 mount
  gets `list` only; AppRole gets `role/+`, which does not match
  `role/<name>/secret-id`; a mount type the tool has no collector for gets
  nothing.

Then create the policy and the token in the root namespace, with your own
tools:

```sh
bao policy write bao-discovery bao-discovery-generated.hcl
bao token create -policy=bao-discovery -no-default-policy -ttl=4h -orphan
```

Things to know:

- Namespaces and mounts with multi-segment paths (for example `team/kv/`)
  are covered automatically.
- Generate the policy shortly before the run, and again if mounts or
  namespaces were added. A mount that is not in the policy is reported as
  `NOT COLLECTED`. If a mount was deleted and a mount of another type was
  created at the same path, generate the policy again before running.
- A locked namespace, and a mount or namespace whose path contains
  characters that are unsafe in a policy (for example a path segment `+`),
  is left out. The tool says so in a `[WARN]` line and in a comment in the
  policy.
- If you prefer not to use an administrator's token for this step, you can
  write the per-mount rules by hand. `make static-policy` prints the static
  part, and a run with only the static part works but reports the contents
  of every mount as `NOT COLLECTED`. Do not add wildcard rules for mount
  names.

Anything the token is not allowed to read is not an error. It appears in the
report as `NOT COLLECTED` with the reason, and the run continues.

## Step 2: Run discovery

```sh
export BAO_ADDR=https://openbao.example.com:8200
export BAO_TOKEN=<the discovery token>
make run
```

or run the binary directly:

```sh
./bin/bao-discovery
```

Connection settings come from the usual environment variables. Each `BAO_*`
variable has a `VAULT_*` fallback.

| Variable | Flag | Purpose |
|---|---|---|
| `BAO_ADDR` | `-addr` | Address of the OpenBao API. |
| `BAO_TOKEN` | `-token-file` | The token, or a file that contains it. There is no flag for the token itself, so it cannot end up in shell history or a process list. |
| `BAO_NAMESPACE` | `-namespace` | Namespace to start in. Child namespaces are walked automatically. |
| `BAO_CACERT` | `-ca-cert` | CA certificate that signed the server certificate. |
| `BAO_CLIENT_CERT`, `BAO_CLIENT_KEY` | `-client-cert`, `-client-key` | Client certificate, for listeners that require mutual TLS. |

Options you may want:

| Flag | Default | Purpose |
|---|---|---|
| `-rate-limit` | 20 | Maximum requests per second. Requests are always sent one at a time. Lower this for a busy cluster. |
| `-max-duration` | none | Stop the run after this long and write a partial report. |
| `-redact-names` | off | Replace names of secret paths, roles, users, groups, and keys with truncated SHA-256 hashes, in the report and in `requests.log`. |
| `-include-policy-bodies=false` | on | Leave the text of ACL policies out of the report. Policy text is free text written by your administrators; review it if you keep it. |
| `-kv-detail=paths` | `summary` | Also record every KV secret path. Values are never read in either mode. |
| `-skip` | none | Skip areas: `kv`, `leases`, `identity`, `policies`, `auth`, `secrets`, `host-info`. |
| `-output-dir` | `./bao-discovery-output/<UTC timestamp>/` | Where to write the output. An existing directory must be private (`chmod 700`); the tool refuses a directory that other users can access. |
| `-generate-policy` | off | Print the policy for the discovery token and exit (Step 1). |
| `-print-policy` | off | Print the static part of the policy and exit, without contacting the cluster. |

Pass flags through `make` with `ARGS`:

```sh
make run ARGS="-redact-names -rate-limit 5"
```

`./bin/bao-discovery -h` lists every flag.

### Load on the cluster

The tool sends one request at a time, at no more than 20 requests per second by
default. A large KV store is the main driver of run time, because every secret
needs one metadata read. Lists and per-mount work are capped (`-max-list`,
`-max-detail-reads`, `-max-kv-secrets`, `-max-lease-requests`); when a cap is
reached the report says so. You can interrupt the run with Ctrl-C at any time
and a partial report is written.

### Exit codes

| Code | Meaning |
|---|---|
| 0 | A report was written. Coverage gaps do not change the exit code. |
| 1 | Fatal problem: the server could not be reached, is sealed, or rejected the token; the output could not be written; or an existing output directory is accessible to other users. |
| 2 | Invalid command-line usage or configuration. |
| 3 | The run was interrupted or reached `-max-duration`. A partial report was written and is marked as incomplete. |

## Step 3: Review the output

The output directory (mode 0700, files mode 0600) contains three files:

| File | Purpose |
|---|---|
| `report.md` | Human-readable summary: findings, inventory tables, and coverage. Start here. |
| `report.json` | The complete structured result. This is what the migration team works from. |
| `requests.log` | One line per HTTP request the tool sent. |

`requests.log` contains the path of every request. Without `-redact-names`
these are the real paths, which include the names of secrets, roles, users,
and keys (never values). With `-redact-names` those names are hashed in the
log exactly as in the report. The console output and the top of the log say
which form you have.

Status and severity are always written as text labels (`BLOCKER`, `WARN`,
`INFO`, `OK`, `PARTIAL`, `NOT COLLECTED`). Nothing depends on color.
`NOT COLLECTED` always means "could not be read"; "none" or a count of 0
means "read, and nothing is configured".

The report contains configuration, and configuration contains names: mount
paths, role names, hostnames in connection URLs, and policy text. Free text
written by your administrators (mount descriptions, policy bodies, SQL
statements of database roles) is scrubbed for recognisable secrets, but the
tool cannot judge what such text says. A database connection string is
stored only if it uses the `{{password}}` template or provably contains no
credential; otherwise the value is withheld and the connection is listed in
finding `DYN-004`. Read the
section "What is stored and may deserve a look before you share the report" in
[docs/WHAT_IS_COLLECTED.md](docs/WHAT_IS_COLLECTED.md), and read `report.md`,
before you share the directory. If names are sensitive, run again with
`-redact-names` and `-include-policy-bodies=false`.

[docs/REPORT_FORMAT.md](docs/REPORT_FORMAT.md) explains every section of the
report.

## Step 4: Share the output and clean up

1. Send the whole output directory to your migration contact through the
   channel you agreed on.
2. Revoke the token: `bao token revoke <token>` (or let its TTL expire).
3. Delete the policy: `bao policy delete bao-discovery`. It describes the
   mounts as they were when it was generated, so do not keep it for a later
   run; generate a new one.

## Running on a different machine

If the machine that can reach OpenBao has no Go toolchain, build elsewhere and
copy a single binary. The binary is static and has no runtime dependencies.

```sh
make build-all     # writes bin/bao-discovery-<os>-<arch> for Linux, macOS, Windows
```

## What is in this bundle

| Path | Contents |
|---|---|
| `cmd/bao-discovery/` | The command-line entry point: flags, configuration, output. |
| `internal/bao/` | The read-only API client. |
| `internal/discovery/` | The collectors (one file per area), redaction, the path catalogue, and the migration findings rules. |
| `internal/report/` | Rendering of `report.json`, `report.md`, and the console summary. |
| `policies/` | The static part of the least-privilege policy for the discovery token. The rules for your mounts are generated in Step 1. |
| `docs/` | What is collected, and the report format. |
| `Makefile` | Build, test, verify, and run targets. |
| `MANIFEST.sha256` | Checksums of every file, used by `make verify`. |
| `LICENSE` | Apache License 2.0. |
| `VERSION` | The version of this bundle. It is stamped into the binary and the report. |

## Troubleshooting

| Symptom | Likely cause and fix |
|---|---|
| `x509: certificate signed by unknown authority` | Set `BAO_CACERT` to the CA certificate file. Avoid `-tls-skip-verify` outside test systems. |
| Exit code 1, permission denied on the first request | The token is invalid or expired, or `BAO_ADDR` points at the wrong cluster. |
| Many `NOT COLLECTED: permission denied` entries | The policy does not cover a namespace or a mount, usually because it was created after the policy was generated, or because only the static policy was used. Generate the policy again (Step 1). |
| Gaps that mention `redirect to host ...` | The address points at a node that redirects, typically a standby node. Use the address of the active node or of a load balancer. |
| `output directory ... is accessible to other users` | The directory given with `-output-dir` already exists and is not private. Run `chmod 700` on it or choose a new directory. |
| A namespace is `NOT COLLECTED` as "API-locked" or "being deleted" | The tool does not query locked or tainted namespaces. Have a locked namespace unlocked if it is in scope, then run again. |
| The run takes very long | A large KV store. Lower the work with `-max-kv-secrets`, or skip it with `-skip kv`, and tell your migration contact. |
| `make verify` reports a mismatch | A file changed after the bundle was created. Ask for the bundle again. |

## License

Apache License 2.0. See [LICENSE](LICENSE).
