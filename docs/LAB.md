# The bao-discovery test lab

The lab is a disposable OpenBao cluster on your own machine, filled with fake
data. It exists so that you can see exactly what `bao-discovery` does, and
read a complete sample report, before you point the tool at a real cluster.

Everything in the lab is fake. Nothing in it is reachable from the network:
the API is published on `127.0.0.1` only.

Contents of this document:

1. [What you get](#1-what-you-get)
2. [Prerequisites](#2-prerequisites)
3. [Quick start](#3-quick-start)
4. [Step-by-step walkthrough](#4-step-by-step-walkthrough)
5. [What gets created](#5-what-gets-created)
6. [Files and credentials in `lab/.state/`](#6-files-and-credentials-in-labstate)
7. [The seeder and its safety check](#7-the-seeder-and-its-safety-check)
8. [Restarts and re-running](#8-restarts-and-re-running)
9. [Troubleshooting](#9-troubleshooting)
10. [Teardown](#10-teardown)
11. [Changing versions](#11-changing-versions)

---

## 1. What you get

```
 your machine
+--------------------------------------------------------------------------+
|                                                                          |
|  bin/bao-seed  --------+                                                 |
|  (writes fake data)    |    http://127.0.0.1:8200  (LAB_PORT)            |
|                        +-->  published by the kind node container        |
|  bin/bao-discovery ----+             |                                   |
|  (read-only)                         v                                   |
|   +------------------------------------------------------------------+   |
|   | kind cluster "bao-discovery-lab" (one Kubernetes node)           |   |
|   |                                                                  |   |
|   |   NodePort 30820 -> service "openbao-active" -> Raft leader      |   |
|   |                                                                  |   |
|   |   namespace "openbao"            namespace "lab-postgres"        |   |
|   |   +-----------+ +-----------+    +------------+                  |   |
|   |   | openbao-0 | | openbao-1 |    | postgres   |                  |   |
|   |   +-----------+ +-----------+    +------------+                  |   |
|   |   +-----------+   3-node Raft      target of the database        |   |
|   |   | openbao-2 |   cluster (HA)     secrets engine                |   |
|   |   +-----------+                                                  |   |
|   +------------------------------------------------------------------+   |
+--------------------------------------------------------------------------+
```

| Component | Version | Notes |
|---|---|---|
| Kubernetes (kind node image) | `kindest/node:v1.37.0` (pinned by digest) | one node |
| OpenBao Helm chart | `openbao` 0.30.8 from `https://openbao.github.io/openbao-helm` | official chart |
| OpenBao | 2.7.3 (`quay.io/openbao/openbao:2.7.3`) | HA mode, integrated Raft storage, 3 replicas, Shamir seal (3 key shares, threshold 2) |
| PostgreSQL | `postgres:17.12-alpine` | one pod, no persistent storage |

All versions are pinned in [`lab/versions.env`](../lab/versions.env).

**How the API reaches your machine.** The kind node container publishes
container port 30820 on `127.0.0.1:8200` (a kind `extraPortMappings` entry).
Port 30820 is a Kubernetes NodePort of the service `openbao-active`, which
always selects the current Raft leader. There is no background
`kubectl port-forward` process that could die; the mapping lives as long as
the cluster does. TLS is disabled, which is acceptable only because the port
is bound to the loopback interface.

---

## 2. Prerequisites

Check these before the first `make demo`. `lab/up.sh` checks the tools, the
Go version, that the container runtime answers, and that the host port is
free, and stops in its first seconds with a `[FAIL]` line that says what is
missing. It also reads the memory and CPU count of the container runtime and
prints a `[WARN]` when they are below 3072 MiB or 2 CPUs (the lab runs with
that; 4 GiB is the recommended amount) (a warning, not a
stop, because the numbers cannot be read on every setup). It does not check
free disk space or network access; see the list below.

### Tools

"Minimum" is given only where it is known: a version the scripts enforce,
or the oldest version the lab was actually run with. "Not established" means
that no older version was tried, not that older versions fail. "Tested with"
is the one combination the lab was run with.

| Tool | Minimum | Tested with | Purpose |
|---|---|---|---|
| Docker **or** podman | not established | podman 6.2.1, rootless podman machine on macOS. **Docker was not tested**; the scripts support it, and kind treats Docker as its default runtime. | container runtime for kind |
| kind | not established | 0.33.0 | Kubernetes in a container |
| kubectl | not established | 1.37 | talk to the kind cluster |
| Helm | not established | 4.3. **Helm 3.x was not tested**; the scripts use only `helm upgrade --install` with `--repo`, which Helm 3 also has. | install the OpenBao chart |
| jq | not established | 1.7 | read JSON in the scripts |
| curl | not established | 8.7 | health checks |
| Go | 1.24 (from `go.mod`; enforced by `lab/up.sh`) | 1.27 | build `bao-seed` and `bao-discovery` |
| GNU make | 3.81 | 3.81 | convenience targets |
| bash | 3.2 | 3.2 (the version macOS ships) | the lab scripts |

Only macOS on Apple silicon was tested as a host. The Linux and Windows
instructions below follow the tools' own documentation and were not run.

### Installing the tools

**macOS** (Homebrew):

```sh
brew install kind kubectl helm jq go
brew install podman        # or install Docker Desktop
```

**Linux.** Use your distribution's packages where they are recent enough,
otherwise the upstream instructions:

- Docker Engine: <https://docs.docker.com/engine/install/>, or podman:
  <https://podman.io/docs/installation> (`sudo apt install podman`,
  `sudo dnf install podman`)
- kind: <https://kind.sigs.k8s.io/docs/user/quick-start/#installation>
- kubectl: <https://kubernetes.io/docs/tasks/tools/install-kubectl-linux/>
- Helm: <https://helm.sh/docs/intro/install/>
- jq, curl, make: `sudo apt install jq curl make` or
  `sudo dnf install jq curl make`
- Go: <https://go.dev/doc/install> (distribution packages are often older
  than 1.24)

**Windows.** Use WSL2 with a Linux distribution and follow the Linux
instructions inside it; run `make` and the scripts from the WSL shell, with
the repository checked out inside the WSL file system. Docker Desktop with
the WSL2 backend or podman inside WSL provides the container runtime. The
scripts are bash scripts and are not meant to run in PowerShell or cmd.

### The container runtime must be running

The tools being installed is not enough; the runtime has to be started
before `make lab-up`:

- **Docker Desktop:** start the application and wait until it reports that
  the engine is running.
- **podman on macOS or Windows:** create the virtual machine once with
  `podman machine init --cpus 4 --memory 6144`, then start it with
  `podman machine start` (again after every reboot).
- **Docker Engine or podman on Linux:** the service must be running
  (`systemctl status docker`), or for rootless podman see below.

**Resources.** Give the container runtime at least **2 CPUs and 4 GiB of
memory**; 4 CPUs and 6 GiB are comfortable. For Docker Desktop and the podman
machine this is the size of their virtual machine, not of your computer. To
resize an existing podman machine:

```sh
podman machine stop
podman machine set --cpus 4 --memory 6144
podman machine start
```

In Docker Desktop the setting is under Settings > Resources.

**Rootless podman on Linux** needs cgroup v2 with delegation of the `cpu`,
`cpuset`, `memory` and `pids` controllers to your user; without it kind
cannot start its node. Follow "Rootless" in the kind documentation
(<https://kind.sigs.k8s.io/docs/user/rootless/>). On macOS the podman machine
is already set up that way.

### Other requirements

- **Host port 8200 must be free** on 127.0.0.1 (a local Vault or OpenBao dev
  server often uses it). Otherwise choose another port for the whole
  session: `make demo LAB_PORT=8300`, and pass the same `LAB_PORT` to later
  `make` targets or leave it out (the port is remembered in `lab/.state/`).
- **Disk:** about 2 GiB free in the container runtime's storage for images.
  Not checked by the scripts.
- **Network:** the first run downloads the kind node image, the Helm chart
  and the OpenBao and PostgreSQL images from `docker.io`, `quay.io` and
  `github.io`. Not checked by the scripts; a failed download shows up as a
  timeout (see Troubleshooting).

**Docker or podman?** The scripts choose automatically:

1. If `KIND_EXPERIMENTAL_PROVIDER` is already set, that runtime is used.
2. Otherwise Docker is used when a real `docker` binary exists and its daemon
   answers.
3. Otherwise podman is used (`KIND_EXPERIMENTAL_PROVIDER=podman` is set for
   you).

A shell alias `docker=podman` is not visible to scripts and does not confuse
the detection; neither does a `docker` wrapper that is really podman.

---

## 3. Quick start

From the repository root:

```sh
make demo
```

This runs `make lab-up`, `make lab-seed` and `make lab-discover` in order.
Expect three to five minutes on the first run (image downloads) and about two
minutes afterwards. The sample report is then in `lab/output/`.

When you are done:

```sh
make lab-down
```

---

## 4. Step-by-step walkthrough

All commands are run from the repository root. Every script prints one line
per step, and every line starts with a text label:

| Label | Meaning |
|---|---|
| `[STEP]` | a new phase begins |
| `[OK]` | the step succeeded |
| `[SKIP]` | nothing to do (already done, or not supported by this OpenBao version) |
| `[INFO]` | additional information |
| `[WARN]` | something you should know about; the script continues |
| `[FAIL]` | the step failed; the message says what to do |

The labels carry the full meaning. Color is used only as decoration in an
interactive terminal and is switched off when the `NO_COLOR` environment
variable is set or the output is redirected.

### Step 1: create the lab

```sh
make lab-up            # or: lab/up.sh
```

The script:

1. checks the prerequisites,
2. creates the kind cluster `bao-discovery-lab`,
3. deploys PostgreSQL into the Kubernetes namespace `lab-postgres`,
4. installs OpenBao with Helm into the Kubernetes namespace `openbao`,
5. initializes OpenBao (3 unseal key shares, threshold 2) and saves the keys
   and the root token to `lab/.state/`,
6. unseals `openbao-0`, joins `openbao-1` and `openbao-2` to its Raft cluster
   and unseals them,
7. waits until `http://127.0.0.1:8200/v1/sys/health` answers.

It ends with:

```
The lab is up.

  OpenBao API      http://127.0.0.1:8200   (version 2.7.3, 3-node Raft cluster)
  Root token       .../lab/.state/root-token
  Unseal keys      .../lab/.state/init.json
  Kubeconfig       .../lab/.state/kubeconfig
```

If port 8200 is already used on your machine, choose another one:

```sh
make lab-up LAB_PORT=8300
```

The port is remembered in `lab/.state/lab-port`; the other `make` targets
pick it up automatically.

### Step 2: fill it with test data

```sh
make lab-seed          # or: lab/seed.sh
```

This builds `bin/bao-seed` and runs it against the lab. It takes a few
seconds and ends with a table of everything it created (see
[section 5](#5-what-gets-created)). You can run it as often as you like; the
second run reports `0` in the column "Created this run".

It also prepares the token for the discovery tool, with the workflow that is
documented for real clusters. The seeder generates the discovery policy from
the lab's namespace and mount tables (the same code as
`bao-discovery -generate-policy`: exact rules per mount, no wildcard for a
mount name), loads it as the policy `bao-discovery`, and writes a token that
carries **only** that policy (not even `default`) to
`lab/.state/discovery-token`. A copy of the generated policy is kept in
`lab/.state/bao-discovery-generated.hcl`. Discovery therefore runs in the lab
with the same least privilege it should have in production.

### Step 3: run discovery

```sh
make lab-discover
```

This builds `bin/bao-discovery` and runs it with

```sh
BAO_ADDR=http://127.0.0.1:8200 \
BAO_TOKEN="$(cat lab/.state/discovery-token)" \
bin/bao-discovery -output-dir lab/output
```

The report files appear in `lab/output/`. See `docs/REPORT_FORMAT.md` for how
to read them and `docs/WHAT_IS_COLLECTED.md` for what the tool collects.

Some things in the report are intentional features of the lab, not errors:

- The namespace `tenant-frozen` is reported as `NOT COLLECTED`, with the
  reason that it is API-locked. Its API is locked on purpose, to show what
  the report looks like when a namespace cannot be inspected. The tool sends
  no request to a locked namespace; it learns the state from the parent
  namespace's list. Everything else is collected completely.
- A mount that you create by hand after `make lab-seed` is reported as
  `NOT COLLECTED` (permission denied), because the generated policy does not
  know it yet. Run `make lab-seed` again to regenerate the policy.

The run sends about 490 requests and takes about 25 seconds at the default
rate limit of 20 requests per second.

### Step 4: look around yourself (optional)

With curl:

```sh
export BAO_ADDR=http://127.0.0.1:8200
export BAO_TOKEN="$(cat lab/.state/root-token)"

curl -s -H "X-Vault-Token: $BAO_TOKEN" "$BAO_ADDR/v1/sys/mounts" | jq '.data | keys'
curl -s -H "X-Vault-Token: $BAO_TOKEN" "$BAO_ADDR/v1/sys/namespaces?list=true" | jq '.data.keys'
curl -s -H "X-Vault-Token: $BAO_TOKEN" "$BAO_ADDR/v1/secret/metadata/payments/api/stripe" | jq '.data'
```

With the `bao` command-line client, if you have it installed, the same two
environment variables are all it needs (`bao secrets list`,
`bao namespace list`, `bao operator raft list-peers`).

With kubectl (the lab has its own kubeconfig and does not touch
`~/.kube/config`):

```sh
export KUBECONFIG="$PWD/lab/.state/kubeconfig"
kubectl -n openbao get pods
kubectl -n openbao logs openbao-0 | tail      # includes the audit log on stdout
```

The web UI is at <http://127.0.0.1:8200/ui>; log in with the root token.

### Step 5: check the state at any time

```sh
make lab-status        # or: lab/status.sh
```

Shows the pods, the seal state of each OpenBao pod, the Raft peers, whether
the API answers and whether the lab has been seeded. It changes nothing.

---

## 5. What gets created

### Infrastructure (by `lab/up.sh`)

| What | Where | Details |
|---|---|---|
| kind cluster | container `bao-discovery-lab-control-plane` | one node; host port `127.0.0.1:8200` mapped to NodePort 30820 |
| OpenBao | Kubernetes namespace `openbao`, Helm release `openbao` | pods `openbao-0`, `openbao-1`, `openbao-2`; Raft storage on 1 GiB volumes; services `openbao-active` (NodePort 30820, published), `openbao` (30821), `openbao-standby` (30822), `openbao-internal` (headless) |
| Audit devices | declared in the OpenBao configuration ([`lab/openbao-values.yaml`](../lab/openbao-values.yaml)) | `stdout/` (container log) and `audit-file/` (`/openbao/audit/audit.log` on a 1 GiB volume) |
| PostgreSQL | Kubernetes namespace `lab-postgres` | database `labdb`, table `lab_orders`, admin user `bao_admin`, two accounts for static roles |

### Seeded data (by `bao-seed`)

The numbers are for OpenBao 2.7.3 and include the objects inside namespaces.
`bao-seed` prints a similar table at the end of every run. Its table counts
the objects the seeder writes, so it is lower than this one where the server
creates objects on its own (the fourth PKI issuer, the CA certificates among
the stored certificates, and the entity of the Kubernetes login).

| Area | Count | What is in it |
|---|---|---|
| OpenBao namespaces | 6 | see the next table |
| Secrets engine mounts | 21 | 13 in the root namespace, 8 inside namespaces |
| KV version 2 | 10 mounts (one of them, `secret/` in `tenant-frozen`, is behind the API lock, so `bao-discovery` reports 9), 38 secrets, 70 versions written by the seeder. `bao-discovery` counts what is stored and reachable: 37 secrets and 64 stored versions in the 9 reachable mounts (its "KV secrets" total of 46 adds the 9 KV version 1 secrets) | root mounts `secret/`, `apps/` (check-and-set required, 5 versions kept), `cicd/` (seal-wrapped), `infra-local/` (`local=true`); deeply nested paths, paths with spaces, non-ASCII values, custom metadata, soft-deleted and destroyed versions, per-secret `max_versions` and `delete_version_after` |
| KV version 1 | 2 mounts, 9 secrets | `kv-legacy/` in root, `legacy/` in `tenant-acme` |
| Transit | 2 mounts, 16 keys | AES-128/256-GCM, ChaCha20, XChaCha20, RSA-2048/3072, Ed25519, ECDSA P-256/P-384, HMAC; exportable and non-exportable; derived; convergent; rotated to up to 4 versions; minimum decryption version raised; automatic rotation; deletion allowed; one soft-deleted key |
| PKI | 2 mounts, 4 issuers (the seeder creates 3; `pki-int/` also stores the root certificate of its chain as an issuer without a key), 4 roles, 1 CEL role, 8 stored certificates (5 in `pki-int/`, 1 of them revoked, and 3 in `pki-root/`) | `pki-root/` with two root issuers (EC P-384 and RSA-3072), `pki-int/` with an intermediate signed by the root; URLs, CRL (delta CRL, automatic rebuild), automatic tidy, ACME enabled on `pki-int/` |
| Database | 1 mount, 2 connections, 3 dynamic roles, 2 static roles, 2 leases | real connection to the lab PostgreSQL plus one unverifiable MySQL connection; two live dynamic credentials |
| SSH | 1 mount, 2 issuers, 4 roles | CA roles for users and hosts, a templated user role, one OTP role |
| TOTP | 1 mount, 3 keys | two generated, one imported |
| Kubernetes secrets engine | 1 mount, 2 roles | configured against the kind cluster |
| RabbitMQ | 1 mount, 2 roles | fake broker address, connection not verified |
| Auth method mounts | 13 created by the seeder (`bao-discovery` reports 19, because it also counts the built-in `token/` mount of each of the 6 reachable namespaces) | root: `userpass/`, `approle/`, `approle-ci/` (`local=true`), `kubernetes/`, `jwt/`, `oidc/`, `cert/`; plus `userpass/` and `approle/` inside namespaces |
| Userpass | 12 users | 6 in root, 6 in namespaces; account lockout configured |
| AppRole | 8 roles, 8 secret IDs | including a batch-token role and a role without secret ID |
| Kubernetes auth | 3 roles | validates service accounts of the kind cluster |
| JWT auth | 2 roles | static validation key (`jwt_validation_pubkeys`), bound claims, claim mappings |
| OIDC auth | 2 roles | uses the cluster's own OIDC provider as identity provider |
| TLS certificate auth | 2 roles | two trusted (fake) CA certificates |
| Token roles | 4 | 3 in root, 1 in `team-payments` |
| ACL policies | 40 | 30 in root plus `bao-discovery`, 9 in namespaces; templated policies, `sudo`, explicit `deny`, wildcards (`+`, `*`), parameter constraints, wrapping TTL limits |
| Password policies | 3 | |
| Identity entities | 15 with 15 aliases (14 created by the seeder, 1 created by OpenBao itself at the seeded Kubernetes login) | aliases on `userpass/`, `approle/` and `jwt/`; one entity with two aliases, one disabled, one without alias |
| Identity groups | 9 internal, 3 external (3 group aliases) | one nested group, one empty group; external groups on `jwt/`, `oidc/` and `kubernetes/` |
| OIDC provider | 2 keys, 1 assignment, 2 scopes, 2 clients, 1 provider, 1 identity token role | |
| Login MFA | 1 TOTP method, 1 enforcement | enforced for the group `security-team` |
| Rate-limit quotas | 8 | global, per mount, per path, per auth role, per namespace (inheritable) |
| System configuration | | CORS, 3 audited request headers, 1 custom UI header, mount tuning (TTLs, listing visibility, audit non-HMAC keys, passthrough headers) |
| Live tokens | 6 created directly, 8 from logins, 1 discovery token | orphan, periodic, use-limited, CIDR-bound and role-based tokens; logins through userpass, AppRole, JWT and Kubernetes, one of them inside a namespace |

### OpenBao namespaces

| Namespace | Purpose in the lab | Content |
|---|---|---|
| `team-payments` | ordinary team namespace | KV v2 `secret/` (3 secrets), `transit/` (2 keys), 3 policies, `userpass/` (2 users), `approle/` (1 role), 2 entities, 1 group, 1 token role, 1 live token |
| `team-platform` | parent of a nested namespace | KV v2 `kv/` (3 secrets, check-and-set required), 2 policies, `userpass/` (1 user), 1 entity, 1 group |
| `team-platform/sandbox` | **nested** namespace | KV v2 `scratch/` (2 secrets), 1 policy, `userpass/` (1 user) |
| `tenant-acme` | tenant with old and new KV | KV v2 `secret/` (2 secrets), KV v1 `legacy/` (2 secrets), 2 policies, `userpass/` (2 users), `approle/` (1 role), 1 entity, 1 group |
| `tenant-sealed` | namespace with **its own seal** | created with a separate Shamir seal (3 shares, threshold 2), unsealed by the seeder; KV v2 `secret/` (1 secret), 1 policy |
| `tenant-frozen` | namespace with a **locked API** | KV v2 `secret/` (1 secret); locked after seeding, so every request returns HTTP 503 |

### OpenBao-specific items

These exist in OpenBao but not in HashiCorp Vault (or work differently
there), which makes them the interesting part of a migration assessment. Each
was verified against OpenBao 2.7.3 before being added to the lab.

| Item | Where in the lab |
|---|---|
| Namespaces in the open-source product (an Enterprise feature in Vault) | the six namespaces above |
| Namespace with its own seal | `tenant-sealed` |
| Namespace API lock | `tenant-frozen` |
| Audit devices declared in the server configuration (the API refuses to create them) | `stdout/`, `audit-file/` |
| ACL policy options `expiration` and `cas_required` | policies `expiring-contractor-access`, `cas-protected-change-control` |
| ACL capability `scan` and attribute `pagination_limit` | policy `scan-and-paginate` |
| Transit key type `xchacha20-poly1305` | key `stream-xchacha` |
| Transit soft deletion | key `soft-deleted-key` |
| PKI CEL roles | `pki-int/cel/roles/lab-cel-internal-names` |
| Several named issuers on one SSH mount | `lab-ssh-ca-current`, `lab-ssh-ca-2019` |
| Workflows (`sys/workflows`) | `lab-seal-status-report` |

### Not seeded, and why

| Item | Reason |
|---|---|
| LDAP auth method, LDAP secrets engine, RADIUS, Kerberos | not in the plugin catalog of OpenBao 2.7.3 (`sys/plugins/catalog`); the seeder prints a `[SKIP]` line |
| AWS, Consul, Nomad and other cloud secrets engines | not shipped with OpenBao |
| External keys (`sys/external-keys`, KMS-backed keys) | need an external KMS |
| Transit keys imported from outside (bring your own key) | the wrapping format needs an algorithm that is not in the Go standard library, and the seeder uses the standard library only |
| Login through TLS certificate auth | the lab listener has TLS disabled; the method's configuration and roles are seeded |
| Batch tokens | they are not stored by OpenBao and cannot be listed; a role that issues them is seeded |

---

## 6. Files and credentials in `lab/.state/`

The directory is created with mode `0700`, every file in it with mode `0600`,
and it is listed in `.gitignore`.

| File | Content |
|---|---|
| `init.json` | output of `bao operator init`: unseal key shares and root token |
| `root-token` | the root token on a single line |
| `discovery-token` | token for `bao-discovery`: it carries only the `bao-discovery` policy |
| `bao-discovery-generated.hcl` | copy of the generated discovery policy that was loaded into the lab, for inspection |
| `kubeconfig` | kubeconfig of the kind cluster |
| `lab-port` | the host port the API is published on |
| `namespace-tenant-sealed-seal-keys.json` | key shares of the namespace with its own seal |
| `namespace-tenant-frozen-unlock-key.json` | unlock key of the API-locked namespace |

These credentials protect nothing but fake data. Storing unseal keys and a
root token in files next to the cluster is a lab shortcut; do not copy the
pattern.

The discovery policy that is loaded into the lab consists of the static file
`policies/bao-discovery.hcl`, one copy of its per-namespace section for each
lab namespace (prefixed with the namespace path, so that the single
root-namespace token can read inside the namespaces), and exact rules for
every mount in every namespace. For a real cluster,
`bao-discovery -generate-policy` produces the same thing. The locked
namespace `tenant-frozen` gets only the per-namespace section, because its
mount tables cannot be read.

To unlock the frozen namespace, for example to see the difference in the
report:

```sh
curl -s -X POST -H "X-Vault-Token: $(cat lab/.state/root-token)" \
  -d "$(cat lab/.state/namespace-tenant-frozen-unlock-key.json)" \
  http://127.0.0.1:8200/v1/sys/namespaces/api-lock/unlock/tenant-frozen
```

The next `make lab-seed` locks it again.

---

## 7. The seeder and its safety check

`bao-seed` (`cmd/bao-seed`, `internal/seed`) is the **only** program in this
repository that writes to OpenBao. `bao-discovery` never writes.

Because it creates mounts, policies, users and tokens, `bao-seed` refuses to
run unless the address is on the local machine:

- accepted: the literal name `localhost`, `127.0.0.0/8`, `::1` (names ending
  in `.localhost` are not accepted, because where they point depends on the
  machine's resolver);
- rejected: everything else, including host names that merely resolve to a
  loopback address (names are never resolved).

```
$ bin/bao-seed -addr https://bao.example.com:8200
[FAIL] address is not a loopback address: refusing to write test data to
"https://bao.example.com:8200"; the seeder only writes to localhost or a
loopback IP address unless -i-know-this-is-not-production is passed
```

The flag `-i-know-this-is-not-production` overrides the check. It exists for
disposable test clusters that are not on your own machine. Never use it with
a cluster that holds real data.

Other properties:

- **Standard library only.** No third-party Go modules; it speaks the plain
  HTTP API.
- **Idempotent.** Every step checks what exists and creates only what is
  missing. Secrets that already exist are not written again (no extra
  versions), keys are not regenerated, static database roles are not rotated
  again.
- **Tolerant of version differences.** Engines and features that the server
  does not offer are skipped with a `[SKIP]` line.
- **Honest exit status.** Any `[FAIL]` line makes the program exit with a
  non-zero status after it has tried everything else.

Run `bin/bao-seed -h` for all flags.

---

## 8. Restarts and re-running

| Situation | What to do |
|---|---|
| You ran `make lab-up` or `make lab-seed` twice | Nothing; both are idempotent. |
| The OpenBao pods restarted (they come back **sealed**) | `make lab-up` unseals them with the saved keys. Then `make lab-seed` unseals the namespace `tenant-sealed`, which is sealed again after a restart as well. |
| The machine, Docker or the podman machine was restarted | `make lab-up` starts the kind node container again and unseals OpenBao; then `make lab-seed`. |
| The lab has been running for days | Tokens and leases expire (most after 24 to 72 hours, the discovery token after 32 days). `make lab-seed` creates the missing ones again. |
| You edited `policies/bao-discovery.hcl`, or created or removed mounts by hand | `make lab-seed` rebuilds the seeder, generates the policy again and reloads it; the existing discovery token picks it up immediately. |
| You want a clean slate | `make lab-down && make lab-up && make lab-seed` |

One detail about the summary table: the content of `tenant-frozen` is
counted only in the run that creates it. Later runs cannot look inside the
locked namespace, so their "Present" total is lower by three.

---

## 9. Troubleshooting

### "Host port 8200 is already in use"

Something else on your machine listens on 8200 (often a local Vault or
OpenBao dev server). Either stop it or use another port:

```sh
make lab-up LAB_PORT=8300
```

To change the port of an existing lab, delete it first (`make lab-down`); the
port mapping is fixed when the kind node container is created.

### "No working container runtime found" / "podman is installed but not responding"

Start Docker Desktop, or for podman on macOS and Windows:

```sh
podman machine start
```

The container runtime has to be running before `make lab-up`; see "The
container runtime must be running" under Prerequisites (section 2).

### podman specifics

- **Rootless podman works**, including on macOS (the podman machine). The
  scripts set `KIND_EXPERIMENTAL_PROVIDER=podman` themselves. kind prints
  "enabling experimental podman provider"; that is expected.
- **If you run `kind` or `kubectl` by hand** against the lab, set the same
  variables the scripts use:

  ```sh
  export KIND_EXPERIMENTAL_PROVIDER=podman
  export KUBECONFIG="$PWD/lab/.state/kubeconfig"
  ```

- **Rootless podman on Linux** and **podman machine sizing** are covered in
  "The container runtime must be running" under Prerequisites (section 2).
- **After `podman machine stop`/`start`** the kind node container is stopped.
  `make lab-up` starts it again and unseals OpenBao.
- **Image pulls from `docker.io` fail with a rate-limit message.** Log in
  (`podman login docker.io`) or wait and run `make lab-up` again; the script
  continues where it stopped.

### "Timed out ... waiting for: pod openbao-0 to start"

Usually a slow or failed image download. Look at the pod:

```sh
export KUBECONFIG="$PWD/lab/.state/kubeconfig"
kubectl -n openbao describe pod openbao-0 | tail -20
```

Then run `make lab-up` again.

### Pods stay `Pending`, or the node is under memory pressure

The container runtime has too little memory or disk. Give it at least 4 GiB
(see "Resources" under Prerequisites in section 2), then
`make lab-down && make lab-up`. `lab/up.sh` prints a `[WARN]` at the start
when it can see that the runtime is too small.

### "OpenBao is already initialized, but lab/.state/init.json is missing"

The state directory was deleted while the cluster kept running, so the unseal
keys are gone. Rebuild: `make lab-down && make lab-up`.

### "OpenBao does not answer on http://127.0.0.1:8200"

Run `make lab-status`. If pods are reported as `SEALED`, run `make lab-up`.
If the cluster does not exist, create it with `make lab-up`.

### `make lab-seed` reports `[FAIL]` for the database connection

The PostgreSQL pod is not ready:

```sh
export KUBECONFIG="$PWD/lab/.state/kubeconfig"
kubectl -n lab-postgres get pods
```

Wait until it is `Running` and `1/1`, then run `make lab-seed` again.

### `make lab-discover` fails with "discovery-token does not exist"

Run `make lab-seed` first; it creates the token.

### Discovery reports "permission denied" for many paths

The discovery token may have expired, or the policy may not cover a namespace
you added by hand. Run `make lab-seed` to renew both.

---

## 10. Teardown

```sh
make lab-down          # or: lab/down.sh
```

This deletes the kind cluster `bao-discovery-lab` (and with it OpenBao,
PostgreSQL and all seeded data) and the directory `lab/.state/`. It touches
no other cluster or container.

Reports in `lab/output/` are kept. To remove them and the built binaries:

```sh
make clean
```

Container images stay in the local image store. To reclaim the disk space,
remove them with `docker image rm` or `podman image rm`
(`kindest/node`, `quay.io/openbao/openbao`, `postgres`).

---

## 11. Changing versions

Edit [`lab/versions.env`](../lab/versions.env) and recreate the lab
(`make lab-down && make lab-up`):

| Variable | Meaning |
|---|---|
| `KIND_NODE_IMAGE` | kind node image; use an image from the release notes of your kind version |
| `OPENBAO_CHART_VERSION` | version of the OpenBao Helm chart |
| `OPENBAO_IMAGE_TAG` | OpenBao server version, for example to match your production cluster |
| `POSTGRES_IMAGE` | PostgreSQL image |

Two things to keep in mind when you go back to an older OpenBao version:

- Older OpenBao versions enable audit devices through the API
  (`sys/audit/<path>`) and may not understand the `audit` blocks in
  `lab/openbao-values.yaml`. If the pods fail to start with a configuration
  error, remove those blocks.
- Namespaces need 2.3 or later. On older versions the seeder skips them, as
  it skips every other feature the server does not offer.

The lab is tested with the versions pinned in `lab/versions.env`; other
combinations may need adjustments.
