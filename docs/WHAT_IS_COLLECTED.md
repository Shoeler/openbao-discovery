# What bao-discovery collects

This document lists every API path that `bao-discovery` can request from an
OpenBao server, explains why each one is read, and states what the tool never
reads. It is meant for the security team that reviews the tool before it is
run against production.

## Guarantees and how to check them

| Guarantee | Where it is enforced | How you can verify it |
|---|---|---|
| Only HTTP GET requests are sent. A LIST is a GET with `?list=true`. | `internal/bao/client.go` is the only code that talks to the network, and it only ever builds GET requests. | Read `internal/bao/client.go` (one file, about 550 lines). The unit test `TestSourceContainsNoWriteVerbs` fails if another HTTP verb appears in the package. After a run, `requests.log` lists every request. The OpenBao audit log shows the same requests from the server's side. |
| Only the paths in this document are requested. | Collectors can only call endpoints declared in `internal/discovery/endpoints.go`. | `bao-discovery -list-paths` prints the table. The unit test `TestRunOnlySendsCataloguedGetRequests` runs a full collection against a fake server and fails on any request outside the table. `TestDocumentationMatchesCatalog` fails if this document and the code disagree. |
| No secret values are requested. | No endpoint that returns secret values is in the table. | See "What is never read" below, and the `forbidden` lists in `internal/discovery/docs_test.go` and `discovery_test.go`. |
| Sensitive-looking fields are redacted before anything is stored. | `internal/discovery/redact.go`. | See "Redaction" below and `redact_test.go`. |
| The token is never printed or stored. | The token is only placed in the `X-Vault-Token` request header. | `cmd/bao-discovery/main_test.go` checks all output files and console output for the token. Before writing, the tool also refuses to write a report that contains the token. |
| The token is only sent to the address you gave. | Redirects are never followed (`CheckRedirect` in `internal/bao/client.go` returns `http.ErrUseLastResponse`). A redirect answer is logged with its 3xx status and reported as a coverage gap that names the host of the redirect target. | `TestRedirectsAreNeverFollowed` uses two servers and fails if the second one receives any request. |
| The tool is gentle on the server. | Requests are sent one at a time and are rate limited (`-rate-limit`, default 20 per second). Lists are capped (`-max-list`), per-item reads are capped (`-max-detail-reads`), the KV walk is capped per mount (`-max-kv-secrets`) and the lease count is capped (`-max-lease-requests`). | `requests.log` contains a timestamp and duration for every request. |
| No third-party code. | `go.mod` has no `require` lines. | Read `go.mod`. |

Because redirects are not followed, point the tool at an address that answers
requests directly: the active node, or a load balancer in front of the
cluster. A standby node that redirects to the active node produces coverage
gaps instead of data. The tool prints a `[WARN]` line when the address uses
plain `http://` and is not a loopback address, because the token would then
cross the network unencrypted.

## The discovery token and its policy

The discovery token needs a read-only policy. That policy has two parts:

1. `policies/bao-discovery.hcl` is the static part: the cluster-wide paths
   and the `sys/` and `identity/` paths of a namespace. It contains no rule
   for any secrets engine or auth method mount, and no wildcard that could
   reach into a mount. It is safe as shipped. A run with only this policy
   succeeds and reports the contents of every mount as `NOT COLLECTED`.
2. `bao-discovery -generate-policy` prints the complete policy: the static
   part, repeated for every namespace, followed by exact rules for every
   mount that exists. To do so it reads three paths in every namespace, with
   GET requests and a token you already have: `sys/namespaces`, `sys/mounts`
   and `sys/auth`. The rules depend on the mount type and are derived from
   the endpoint table below, so the policy grants exactly the paths the tool
   requests: a KV version 2 mount gets `config`, `metadata/*` and
   `detailed-metadata/*` (never `data/`); a KV version 1 mount gets `list`
   only; a mount type without a collector gets nothing.

Why the rules are generated and not shipped: a rule can only be written
safely for a mount whose path and type are known. A wildcard for the mount
name, such as `+/config/+` for database mounts, would also match a secret
stored at `config/<name>` in a KV version 1 mount, and `+/metadata/*` would
match `team/metadata/data/...`, the secret values of a KV version 2 mount
mounted at `team/metadata/`. Generated rules always start with the literal
namespace and mount path. A mount or namespace whose path contains characters
that would act as a wildcard or break the policy syntax (for example a path
segment `+`) is left out and reported, in the policy as a comment and on
standard error as a `[WARN]` line.

Neither part grants create, update, patch or delete on any path, so even a
defect in the tool could not change the cluster when that token is used.
`sudo` appears on six root-protected paths that cannot be read without it
(`sys/audit`, `sys/config/auditing/request-headers`, `sys/config/cors`,
`sys/config/ui/headers`, `sys/auth/<mount>/tune` and `sys/leases/lookup`);
each was verified against OpenBao 2.7.3 to answer HTTP 403 without it.

The unit tests `TestGeneratedPolicyNeverGrantsSecretPaths` and
`TestStaticPolicyGrantsNothingInMounts` check the policies against hostile
layouts (mounts named `metadata`, `config`, `roles`, `keys` or `data`, nested
mount paths, namespaces with such names) with an implementation of the policy
path syntax, and fail if any rule grants `read` on a path that returns secret
values.

Limits you should know about:

- The policy describes the mounts that existed when it was generated.
  Generate it shortly before the run and again when mounts or namespaces
  were added. A mount created later is reported as `NOT COLLECTED`. If a
  mount is deleted and another type is mounted at the same path, the old
  rules apply to the new mount until the policy is generated again.
- A locked or tainted namespace is not queried, so its mounts are not in the
  policy.
- `sys/mounts/*` and `sys/auth/*` in the static part end in `*` because mount
  paths can have several segments. Paths below them return mount
  configuration (type, description, options, TTLs), never mount contents.

## API paths

Paths are relative to `<address>/v1/`. Namespaces are selected with the
`X-Vault-Namespace` header. Placeholders in braces are filled with names that
the server returned from an earlier LIST or mount-table request.

Every LIST request carries `list=true` and `limit=<max-list + 1>`. `limit` is
OpenBao's list pagination parameter; it lets the server stop early on
endpoints that support it and is ignored by the others.

<!-- BEGIN GENERATED ENDPOINT TABLE (do not edit by hand; see internal/discovery/docs_test.go) -->

### Cluster-wide paths (called once; most are only available in the root namespace)

| Operation | Path | Why it is read |
|---|---|---|
| GET | `sys/health` | Initialisation, seal and standby state, server version, cluster name and ID. The query parameters only ask the server to answer with HTTP 200 on standby or sealed nodes. |
| GET | `sys/seal-status` | Seal type (Shamir or auto-unseal), key shares and threshold, storage type, build date. |
| GET | `auth/token/lookup-self` | Validates the discovery token before anything else is read. Only the policies, type, TTL and namespace of the token are kept; the token ID and accessor in the response are discarded. |
| GET | `sys/leader` | Whether HA is enabled and which node is active. |
| GET | `sys/ha-status` | Cluster node list with versions. |
| GET | `sys/storage/raft/configuration` | Raft peer set (node IDs, addresses, voter status) when integrated storage is used. |
| GET | `sys/storage/raft/autopilot/state` | Raft autopilot health and failure tolerance. |
| GET | `sys/config/state/sanitized` | Server configuration with secrets removed by the server: storage type, seal stanza, listeners, telemetry. |
| GET | `sys/host-info` | Operating system, CPU count, memory and disk totals of the node answering, for sizing. Hostnames and per-process details are discarded. |
| LIST | `sys/version-history` | Versions this cluster has run, to understand its upgrade lineage. |
| GET | `sys/key-status` | Barrier keyring term and install time (metadata only; no key material is exposed by this path). |
| GET | `sys/internal/counters/entities` | Total number of identity entities. |
| GET | `sys/internal/counters/tokens` | Total number of service tokens. |
| GET | `sys/audit` | Enabled audit devices, their types and options. |
| GET | `sys/plugins/catalog` | Registered plugins and whether each is built in or external. |
| LIST | `sys/quotas/rate-limit` | Names of rate-limit quotas. |
| GET | `sys/quotas/rate-limit/{name}` | Definition of one rate-limit quota (rate, interval, path, role). |
| GET | `sys/quotas/config` | Global quota settings. |
| GET | `sys/config/cors` | CORS configuration. |
| LIST | `sys/config/ui/headers` | Names of custom UI response headers (values are not read). |
| GET | `sys/config/auditing/request-headers` | Request headers that are configured to be written to the audit log. |

### Per-namespace paths (called in every namespace found)

| Operation | Path | Why it is read |
|---|---|---|
| LIST | `sys/namespaces` | Child namespaces of the current namespace. Called recursively. A server without namespace support is treated as having none. |
| GET | `sys/mounts` | Secrets engine mounts: type, options, TTLs, plugin version, local and seal-wrap flags. |
| GET | `sys/mounts/{mount}/tune` | Effective tuning of one secrets mount. |
| GET | `sys/auth` | Auth method mounts: type, options, TTLs, plugin version. |
| GET | `sys/{mount}/tune` | Effective tuning of one auth mount (the mount placeholder includes the leading "auth/"). |
| LIST | `sys/policies/acl` | Names of ACL policies. |
| GET | `sys/policies/acl/{name}` | One ACL policy. The body is analysed (path count, sudo, deny, templating, OpenBao-only syntax) and, unless -include-policy-bodies=false, stored in the report. |
| LIST | `sys/policies/password` | Names of password policies. |
| GET | `sys/policies/password/{name}` | One password policy (generation rules, not passwords). |
| LIST | `sys/leases/lookup/{prefix}` | Lease ID prefixes, walked to a bounded number of requests to count leases per mount. Lease IDs are counted and then discarded. This path requires the sudo capability. |
| LIST | `sys/external-keys/configs` | Names of external key (KMS/HSM) configurations, an OpenBao-specific feature. Only names are listed. |
| LIST | `identity/entity/id` | Identity entities, to count them and their aliases. Entity names are not stored. |
| LIST | `identity/entity-alias/id` | Entity aliases, counted per auth mount accessor. |
| LIST | `identity/group/id` | Identity groups. |
| GET | `identity/group/id/{id}` | One identity group: internal or external type, attached policies, member counts. |
| LIST | `identity/group-alias/id` | Group aliases, counted per auth mount accessor. |
| GET | `identity/oidc/config` | Identity token issuer configuration. |
| LIST | `identity/oidc/provider` | OIDC providers hosted by this server. |
| LIST | `identity/oidc/client` | OIDC client applications. Only the list is read; the per-client endpoint, which returns the client secret, is never called. |
| LIST | `identity/oidc/key` | Names of OIDC signing keys. |
| GET | `identity/oidc/key/{name}` | Algorithm and rotation settings of one OIDC signing key (no key material). |
| LIST | `identity/oidc/assignment` | Names of OIDC assignments. |
| LIST | `identity/oidc/scope` | Names of OIDC scopes. |
| LIST | `identity/oidc/role` | Names of identity token roles. |
| LIST | `identity/mfa/method` | Login MFA methods and their non-secret settings. |
| LIST | `identity/mfa/login-enforcement` | Login MFA enforcement names. |

### Auth method paths (`{mount}` is the auth mount path, for example `auth/approle`)

| Mount type | Operation | Path | Why it is read |
|---|---|---|---|
| token | LIST | `{mount}/roles` | Token role names. |
| token | GET | `{mount}/roles/{name}` | One token role definition. |
| approle | LIST | `{mount}/role` | AppRole role names. |
| approle | GET | `{mount}/role/{name}` | One AppRole role definition. Role IDs and secret IDs are never read. |
| kubernetes | GET | `{mount}/config` | Kubernetes auth configuration (the reviewer JWT is not returned by the server). |
| kubernetes | LIST | `{mount}/role` | Kubernetes auth role names. |
| kubernetes | GET | `{mount}/role/{name}` | One Kubernetes auth role definition. |
| jwt, oidc | GET | `{mount}/config` | JWT/OIDC auth configuration (the OIDC client secret is not returned by the server). |
| jwt, oidc | LIST | `{mount}/role` | JWT/OIDC role names. |
| jwt, oidc | GET | `{mount}/role/{name}` | One JWT/OIDC role definition. |
| jwt, oidc | LIST | `{mount}/cel/role` | Names of CEL-based roles, an OpenBao-specific feature. |
| userpass | LIST | `{mount}/users` | Userpass user names, to count them. Individual users are not read. |
| ldap | GET | `{mount}/config` | LDAP auth configuration (the bind password is not returned by the server). |
| ldap | LIST | `{mount}/groups` | LDAP group mapping names. |
| ldap | LIST | `{mount}/users` | LDAP user mapping names. |
| cert | GET | `{mount}/config` | TLS certificate auth configuration. |
| cert | LIST | `{mount}/certs` | Trusted certificate role names. |
| cert | GET | `{mount}/certs/{name}` | One trusted certificate role. The public certificate PEM is dropped from the report. |

### Secrets engine paths (`{mount}` is the secrets mount path, for example `secret`)

| Mount type | Operation | Path | Why it is read |
|---|---|---|---|
| kv (version 1) | LIST | `{mount}/{path}` | Key names in one folder. KV version 1 secrets are listed, never read. |
| kv (version 2) | GET | `{mount}/config` | Mount settings: max_versions, cas_required, delete_version_after. |
| kv (version 2) | LIST | `{mount}/detailed-metadata/{path}` | Key names in one folder together with their metadata, in a single request (OpenBao-specific). Used when permitted to keep the request count low. |
| kv (version 2) | LIST | `{mount}/metadata/{path}` | Key names in one folder. Fallback when detailed-metadata is not available. |
| kv (version 2) | GET | `{mount}/metadata/{path}` | Metadata of one secret: version numbers, timestamps, deletion state, and whether custom metadata is present (its keys and values are not stored). The data/ endpoint, which returns secret values, is never called. |
| pki | LIST | `{mount}/issuers` | Issuer IDs and names. |
| pki | GET | `{mount}/issuer/{id}` | One issuer: public certificate (parsed for subject, expiry and key algorithm, then dropped), usage, linked key ID. |
| pki | LIST | `{mount}/keys` | Key IDs and names. |
| pki | GET | `{mount}/key/{id}` | Type and name of one key. This path does not return private key material. |
| pki | LIST | `{mount}/roles` | PKI role names. |
| pki | GET | `{mount}/roles/{name}` | One PKI role definition. |
| pki | LIST | `{mount}/cel/roles` | Names of CEL-based PKI roles, an OpenBao-specific feature. |
| pki | GET | `{mount}/config/{section}` | PKI configuration sections: urls, crl, acme, cluster, issuers, keys, auto-tidy. |
| pki | LIST | `{mount}/certs` | Serial numbers of stored certificates, counted up to -max-list and discarded. |
| pki | LIST | `{mount}/certs/revoked` | Serial numbers of revoked certificates, counted up to -max-list and discarded. |
| transit | LIST | `{mount}/keys` | Transit key names. |
| transit | GET | `{mount}/keys/{name}` | Configuration of one transit key: type, versions, exportable, derived, auto-rotation. Public keys in the response are dropped. The export and backup endpoints are never called. |
| transit | GET | `{mount}/config/keys` | Mount-level transit settings. |
| database | LIST | `{mount}/config` | Database connection names. |
| database | GET | `{mount}/config/{name}` | One connection: plugin name, allowed roles and connection URL. The server omits the separate password field, but it returns the connection URL as configured, so the tool stores the URL only when it uses the {{password}} template or provably contains no credential; otherwise the value is withheld. |
| database | LIST | `{mount}/roles` | Dynamic role names. |
| database | GET | `{mount}/roles/{name}` | One dynamic role definition. The creds/ endpoint, which generates credentials, is never called. |
| database | LIST | `{mount}/static-roles` | Static role names. |
| database | GET | `{mount}/static-roles/{name}` | One static role definition. The static-creds/ endpoint is never called. |
| ssh | LIST | `{mount}/roles` | SSH role names and key types. |
| ssh | GET | `{mount}/roles/{name}` | One SSH role definition. |
| ssh | GET | `{mount}/config/ca` | Whether an SSH CA is configured. The public key in the response is dropped. |
| ssh | LIST | `{mount}/issuers` | SSH CA issuer IDs (OpenBao supports several issuers per mount). Public keys in the response are dropped. |
| totp | LIST | `{mount}/keys` | TOTP key names, to count them. Keys are not read and codes are never generated. |
| kubernetes | GET | `{mount}/config` | Kubernetes secrets engine configuration (the service account JWT is not returned by the server). |
| kubernetes | LIST | `{mount}/roles` | Kubernetes secrets role names. |
| kubernetes | GET | `{mount}/roles/{name}` | One Kubernetes secrets role definition. |
| rabbitmq | LIST | `{mount}/roles` | RabbitMQ role names. |
| rabbitmq | GET | `{mount}/roles/{name}` | One RabbitMQ role definition. |
| rabbitmq | GET | `{mount}/config/lease` | RabbitMQ lease settings. |
| ldap, openldap | GET | `{mount}/config` | LDAP secrets engine configuration (the bind password is not returned by the server). |
| ldap, openldap | LIST | `{mount}/static-role` | LDAP static role names. |
| ldap, openldap | LIST | `{mount}/role` | LDAP dynamic role names. |
| ldap, openldap | LIST | `{mount}/library` | LDAP service account library set names. |

<!-- END GENERATED ENDPOINT TABLE -->

Mount types that are not listed above (for example a custom plugin) are
recorded from the mount table only; the tool does not guess at paths inside
mounts it does not know. The built-in `cubbyhole`, `identity` and `sys`
mounts have no mount-specific collector either.

The LDAP auth method and LDAP secrets engine paths follow the documented API,
but they could not be exercised against a live server while the tool was
developed, because the OpenBao image used for testing does not ship the LDAP
plugins. If they do not match your version, the affected mounts appear in the
coverage section as `NOT COLLECTED` and nothing else is affected.

## What is never read

- KV version 2 `<mount>/data/...` and KV version 1 secret reads: secret values are never requested. Only LIST and `metadata/` are used.
- `<mount>/creds/...`, `<mount>/static-creds/...`, `<mount>/issue/...`, `<mount>/sign/...`: nothing that generates or returns credentials or certificates is called.
- `<mount>/export/...`, `<mount>/backup/...` on transit mounts: key material is never requested.
- AppRole `role/<name>/role-id`, `role/<name>/secret-id` and secret-ID accessors.
- `identity/oidc/client/<name>`: the per-client read returns the client secret, so only the client list is used.
- `totp/keys/<name>` and `totp/code/<name>`.
- Token accessors, `auth/token/lookup` of other tokens, and `auth/token/accessors`.
- `sys/raw/...`, `sys/storage/raft/snapshot`, `sys/pprof/...`, `sys/rotate`, `sys/seal`, `sys/unseal` and every other path that changes state or exposes storage.
- Cubbyhole contents.

Things that are read but deliberately not stored:

- The token ID and accessor returned by `auth/token/lookup-self`.
- Certificates and public keys (PKI issuers, transit public keys, SSH CA
  public keys, cert auth entries). Issuer certificates are parsed for subject,
  validity and key algorithm; the PEM data is dropped.
- Entity names, alias names and userpass or LDAP user names. Only counts are
  kept.
- Lease IDs and certificate serial numbers. Only counts are kept.
- Keys and values of KV custom metadata. Only whether a secret has custom
  metadata is counted.
- Values of namespace custom metadata. Only the key names are kept.
- Values of audit device options that are not on a short allow-list of
  documented options (file path, format, prefix and similar). For any other
  option only the name is kept.
- The literal values in `allowed_parameters` and `denied_parameters` of ACL
  policies. The parameter names are kept.
- Connection strings that may contain a credential (see "Redaction").
- Hostnames, host IDs and CPU flags from `sys/host-info`.

## What is stored and may deserve a look before you share the report

The report describes configuration, and configuration contains names. Unless
`-redact-names` is used, the report contains:

- mount paths, namespace paths, policy names, and (by default) policy bodies;
- names of roles, transit keys, PKI issuers and roles, database connections,
  identity groups, OIDC clients and token roles, with their settings;
- hostnames and URLs that appear in configuration, for example database
  connection URLs (only when they use the `{{password}}` template or
  provably contain no credential; see "Redaction"), LDAP URLs and bind DNs,
  Kubernetes API addresses, OIDC discovery URLs, PKI CRL and AIA URLs,
  listener addresses and cluster node addresses;
- free text written by the cluster's administrators: mount and audit device
  descriptions, and (by default) ACL and password policy bodies. Free text
  is scrubbed for recognisable secrets, but the tool cannot judge what a
  comment or a description says. Please read these before sharing the
  report, or leave policy bodies out with `-include-policy-bodies=false`;
- top-level folder names of KV mounts, and every secret path (never values)
  if `-kv-detail=paths` is used;
- SQL statements of database roles. They normally contain placeholders such
  as `{{password}}`. A literal password after `IDENTIFIED BY` or `PASSWORD`
  is redacted, but statements are free text: review them.

## Redaction

Redaction is a safety net, not the primary protection. The primary protection
is that paths returning secret values are never requested. The safety net has
three layers.

**1. By field name.** Every server response passes through `Sanitize` in
`internal/discovery/redact.go` before it is stored. A field has its value
replaced with `[REDACTED]` when its name

- contains `password`, `passwd`, `passphrase`, `bindpass`, `secret`, `token`,
  `credential`, `hmac`, `jwt`, `private_key`, `apikey` or
  `service_account_json`, or
- is, or contains as an underscore-separated word, `key`, `pin`, `pass`,
  `pwd`, `seed`, `psk`, `authorization` or `headers`.

Booleans, nulls and empty values are kept, because flags such as
`token_reviewer_jwt_set` and unset options reveal nothing. Field names that
only describe a sensitive thing (`token_ttl`, `token_policies`,
`secret_id_ttl`, `password_policy`, `key_type`, `public_key`,
`allowed_headers` and similar) are not redacted; the exact rules are the
`safeNames` and `safeSuffixes` lists in the code.

**2. Connection strings.** A database `connection_url`, a RabbitMQ
`connection_uri` and any field named like them is not scrubbed by pattern,
because a password can sit almost anywhere in a connection string
(`root:pw@tcp(db:3306)/`, `server=db;password=pw`, `host=db password=pw`,
`sa/pw@host:1521/SVC`, a password that itself contains `@` or `/`). Instead,
the value is stored only when it uses the `{{password}}` template or has one
of a few shapes that cannot carry a credential (a bare host, or a URL or
key-value string without a user part and with only well-known harmless option
names). In every other case the value is withheld and replaced by

```json
{"inline_credentials": true, "note": "value withheld: it may contain a credential", "scheme": "postgresql", "host": "db:5432"}
```

where `scheme` and `host` appear only if they could be extracted without
touching anything that might be part of a password. Such connections are
listed in finding `DYN-004`, because an embedded password has to be supplied
again on the target.

**3. By value, in every string.** `RedactString` is applied to every string
the report stores. It is applied a second time to the complete report just
before it is written (`ScrubReport` walks every field by reflection), so a
field added to the report later cannot be forgotten. It replaces

- any string that contains a private key PEM block (entirely), and other PEM
  data with `[PEM data omitted]`;
- the literal after `IDENTIFIED BY` or `PASSWORD` in SQL text;
- the value of `password=`, `pwd=`, `pass=`, `secret=`, `token=` and similar
  key-value settings, and of `"password": "..."` in embedded JSON;
- the password in `scheme://user:password@host` and in `user:password@host`;
- any fragment shaped like a Vault or OpenBao token.

Template placeholders such as `{{password}}` are left as they are. The rules
are deliberately greedy: a harmless value such as `contact:ops@example.com`
in a description can lose a part. Error text from the server that ends up in
the coverage section passes through the same scrubbing.

## The -redact-names option

With `-redact-names`, names of secret paths and KV folders, roles, users,
groups, keys, database connections and similar objects are replaced with
`sha256-` followed by the first 12 hexadecimal digits of the SHA-256 hash of
the name, and the free-form settings of those objects are reduced to a fixed
list of non-identifying fields (the `keep` lists in the collectors).

Mount paths, namespace paths, policy names, quota names and mount-level
configuration are not hashed, because the migration plan is organised around
them. Policy bodies usually contain path names; combine `-redact-names` with
`-include-policy-bodies=false` if that matters to you.

The option also covers the two other places where names would otherwise
appear:

- **`requests.log`.** Without the option, `requests.log` lists the real path
  of every request, and those paths contain the names of secrets, roles,
  users and keys (never values). With the option, the same name segments are
  hashed in the log, exactly as in the report, while the fixed API segments
  and the mount path stay readable, for example
  `kv/metadata/sha256-1cf387c012cd/sha256-6754af9632a2`. The real paths were
  requested; your OpenBao audit log shows them. The first lines of the log
  and the console output say which form the log is in.
- **Coverage reasons.** The path in "first seen at ..." is hashed in the
  same way, and error text from the server is replaced by a fixed sentence,
  because server messages often quote the requested path.

The hash is not salted. This is deliberate: you can hash a name yourself to
find it in the report, and two runs can be compared. The consequence is that
somebody who guesses a name can confirm the guess. If names are that
sensitive, please tell us and do not rely on hashing alone.

## Server-side footprint

- Every request appears in the OpenBao audit log under the discovery token,
  with the user agent `bao-discovery/<version>`.
- Requests to paths that do not exist or are not permitted produce HTTP 404
  or 403 responses. These are expected; they are how the tool learns that
  something is not configured or not allowed, and they are recorded in the
  coverage section of the report.
- A request that is answered with HTTP 429, 502, 503 or 504 is tried up to
  three times, with a pause between the attempts (a `Retry-After` header is
  honoured, up to 5 seconds).
- A namespace that is locked or tainted (being deleted) according to its
  parent namespace receives no request at all. A namespace that answers its
  first request with HTTP 503 (for example a sealed namespace) is not
  queried further. Either way the report has one coverage entry that says
  why the namespace was not collected.
- No leases are created and no token is created or renewed.
