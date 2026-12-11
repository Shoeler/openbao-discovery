# Report format

`bao-discovery` writes three files into the output directory (default
`./bao-discovery-output/<UTC timestamp>/`). The directory is created with
mode 0700 and the files with mode 0600. If you name an existing directory
with `-output-dir`, it must already be private (no access for group or
others); otherwise the tool stops and tells you to run `chmod 700` on it or
to choose another directory. Files left in the directory by an earlier run
are overwritten and set to mode 0600 again.

With `-generate-policy` the tool writes no report. It prints the policy to
standard output and writes only `requests.log`, to
`./bao-discovery-output/<UTC timestamp>-policy/` or the directory given with
`-output-dir`.

| File | Purpose |
|---|---|
| `report.json` | The complete structured result. This is what the migration team works from. |
| `report.md` | A human-readable rendering of the same data: summary, findings, inventory tables and coverage. Read this before sharing the directory. |
| `requests.log` | One line per HTTP request the tool sent, for auditing. It contains request paths, and therefore names; see below. |

Nothing in the output relies on colour. Severity and status are always
written as text labels. `report.md` writes **NOT COLLECTED** where
information could not be read, and "none", "None." or a count of 0 where it
was read and nothing is configured; it never uses a dash for either.

## Labels

Finding severity:

| Label | Meaning |
|---|---|
| `BLOCKER` | The item cannot be carried over by copying configuration through the API. It needs a design decision before the migration can be planned in detail. |
| `WARN` | The item needs manual work or needs to be verified against the target Vault Enterprise version. |
| `INFO` | Context and sizing information. |

Collector status (coverage):

| Label | Meaning |
|---|---|
| `OK` | Every request of the collector succeeded, or the server answered that nothing is configured. |
| `PARTIAL` | Some requests failed. The data for this collector is incomplete. |
| `NOT COLLECTED` | Every request failed, or the collector was skipped. The reason is given as `not collected: <reason>`. |

A namespace that is locked, tainted or otherwise unavailable has a single
entry with the collector name `namespace` and the status `NOT COLLECTED`.

PKI and SSH mounts can show `PARTIAL` even when the token's policy does not
cover them, because a few of their paths (the issuer list, the CA public
key) are answered by OpenBao without authentication.

## requests.log

The file starts with a short comment header. Every following line describes
one HTTP request:

```
2026-01-01T12:00:00.123Z op=GET namespace="root" path="sys/mounts" status=200 duration_ms=4
2026-01-01T12:00:00.180Z op=LIST namespace="team-a" path="sys/policies/acl" status=200 duration_ms=3
```

- `op` is `GET` or `LIST`. Both are HTTP GET requests; `LIST` means the
  request carried `?list=true`.
- `namespace` is the value of the `X-Vault-Namespace` header, or `root`.
- `path` is relative to `/v1/`.
- `status` is the HTTP status code, or `error` when no response was received
  (an `error="..."` field follows in that case).
- A 3xx status means the server tried to redirect the request. Redirects are
  never followed; the line carries an `error="redirect to host ... was not
  followed"` field with the host of the target, and the request counts as
  failed.
- Retries appear as separate lines.

What the `path` field contains depends on `-redact-names`:

| Mode | Content of `path` |
|---|---|
| default | The real request path. It includes the names of secrets and KV folders, roles, users, groups and keys (never values). Treat the file like the report. |
| `-redact-names` | The same path with those name segments replaced by `sha256-` hashes, as in the report, for example `kv/metadata/sha256-1cf387c012cd`. Mount paths, namespace paths, fixed API segments, and policy and quota names stay readable. A comment line at the top of the file says that this mode was used. The real paths were requested, and the OpenBao audit log shows them. |

Status 404 and 403 lines are normal. OpenBao answers 404 when nothing is
stored at a path, and the tool probes a few optional OpenBao-specific paths.

## report.json

`schema_version` is currently `1.3`.

Version 1.3 differs from 1.2 as follows:

- A namespace that was not collected (`unavailable` or `not_reached`) is
  written with `path`, `info`, the reason and `"not_collected": true` only.
  Its mounts, policies, identity and lease keys are absent, not zero: treat
  an absent key as "not collected".
- A namespace that was not collected has exactly one coverage entry
  (collector `namespace`).
- `requests` of a coverage entry counts only requests that were sent. A
  collector that was skipped, or that the run did not reach, has
  `requests: 0` and still the status `NOT COLLECTED`.
- `cluster.versions_reported` is present when the health check, the seal
  status and the nodes of `sys/ha-status` report different versions.
- `leases.budget_reached` is present when `-max-lease-requests` ended the
  lease walk. `options.max_duration` records `-max-duration` when set.

Version 1.2 differs from 1.1 as follows:

- `summary.inventory_status` is new: for every key of `summary.inventory` it
  says `OK` (the number is complete), `PARTIAL` (the number is a lower
  bound) or `NOT COLLECTED` (the number is not a count). Do not use an
  inventory number without its status.
- `summary.inventory.acl_policies` no longer counts the built-in `root` and
  `default` policies and the policies of the token used for the run. The
  namespace's `acl_policies` list still contains all of them.
- A coverage entry can have `limits` (caps such as `-max-list` that cut the
  collector short; the status is then `PARTIAL`) and `notes` (remarks that
  do not change the status, for example that the server version has no
  namespaces). A status of `PARTIAL` can therefore occur with `failed: 0`.
- Audited request headers and the rate-limit quota configuration have their
  own coverage entries (`cluster.audit_request_headers`,
  `cluster.rate_limit_quota_config`).
- A namespace can have `not_reached: true` (the run stopped before it).
- KV statistics have `versions_scheduled_for_deletion` (live versions with a
  deletion time in the future, set by `delete_version_after`) and, rarely,
  `versions_with_unparsed_deletion_time`. `soft_deleted_versions` now counts
  only versions whose deletion time has passed; in 1.1 it also counted the
  scheduled ones.
- A transit key's `version_count` can be the string `"unknown"`.
- `cluster` has `rate_limit_quota_count`, and optionally
  `namespaces_unsupported` and `version_note`.
- `options` has `tls_skip_verify_source` and `proxy`.
- `cluster.audit_request_headers` maps each header name to `{"hmac": bool}`.

Version 1.1 differs from 1.0 in three places: a namespace's `info` has
`custom_metadata_keys` instead of `custom_metadata`; a namespace can have
`unavailable`; and a connection string can be an object with
`inline_credentials` instead of a string.

The version changes when a field is renamed,
removed or changes meaning. New fields may be added without changing it, so
consumers should ignore fields they do not know.

Top-level keys:

| Key | Content |
|---|---|
| `schema_version` | Version of this schema. |
| `tool` | `name` and `version` of the program that wrote the report. |
| `collected_at` | Start time of the run, RFC 3339, UTC. |
| `duration_seconds` | Duration of the run. |
| `target` | `address`, `start_namespace`, and `token`: the policies, type, TTL, orphan flag and `namespace_path` (the namespace the token belongs to) of the discovery token. The token and its accessor are never stored. |
| `options` | The flags the run used: limits, `kv_detail`, `include_policy_bodies`, `redact_names`, `skip`, rate limit, timeout. |
| `cluster` | Cluster-wide facts (see below). |
| `namespaces` | One entry per namespace, starting with the start namespace (see below). |
| `findings` | Migration findings (see below), sorted by severity and then by ID. |
| `summary` | Migration complexity summary: counts only, no score. |
| `coverage` | What was and was not collected, and request statistics. |

### cluster

| Key | Content |
|---|---|
| `version`, `build_date`, `cluster_name`, `cluster_id` | Identity of the cluster. |
| `storage_type`, `seal_type` | Storage backend and seal type as reported by the server. |
| `ha_enabled`, `node_count`, `raft_peer_count` | Topology. `raft_peer_count` is 0 when integrated storage is not used or could not be read. |
| `health`, `seal_status`, `leader`, `ha_status`, `raft_configuration`, `raft_autopilot_state`, `sanitized_config`, `version_history`, `key_status` | The redacted server responses of the corresponding `sys/` endpoints. A key is absent when the endpoint could not be read. |
| `host_info` | Operating system, kernel, CPU count, memory and disk totals of the node that answered. |
| `entity_count`, `service_token_count` | Cluster-wide counters; `-1` means not collected. |
| `replication` | A fixed note: OpenBao has no replication subsystem. |
| `audit_devices` | List of `path`, `type`, `description`, `local`, `options`. Option values are stored only for the documented options of the file, socket and syslog devices; any other option has the value `[not stored: option is not on the allow-list]`. |
| `audit_request_headers` | Headers configured for audit logging. |
| `plugins` | Plugin catalogue: `name`, `type`, `version`, `builtin`, `known_in_vault`, `deprecation_status`. |
| `rate_limit_quotas`, `quota_config` | Rate-limit quota definitions and global quota settings. |
| `cors`, `ui_header_names` | CORS settings and names of custom UI headers. |

`known_in_vault` (and `type_known_in_vault` on mounts) says whether the name
is on the list of Vault built-in plugins embedded in the tool
(`internal/discovery/vaultknown.go`). The list is a prompt for verification
and is not authoritative.

### namespaces[]

| Key | Content |
|---|---|
| `path` | Full namespace path. The root namespace is the empty string. |
| `info` | ID, lock and taint state, as listed by the parent namespace, and `custom_metadata_keys`: the key names of the namespace's custom metadata. The values are free text and are not stored. |
| `unavailable` | Present when the namespace was not collected because it is locked, tainted (being deleted) or answered with HTTP 503. It holds the reason; the other keys of the namespace are then absent and `not_collected` is `true`. |
| `secret_mounts`, `auth_mounts` | Mounts (see below). Auth mount paths include the `auth/` prefix. |
| `acl_policies` | `name`, optional `body`, `attributes` (non-body fields returned by the server), and `analysis`. The body is free text written by the cluster's administrators. It is scrubbed for recognisable secrets, and the literal values in `allowed_parameters` and `denied_parameters` are replaced with `[REDACTED]`, but comments and path names are stored as written: review the bodies before sharing the report, or run with `-include-policy-bodies=false`. |
| `password_policies` | `name` and optional `body`. |
| `identity` | Entity, group and alias counts, aliases per mount accessor, groups, OIDC provider objects and login MFA. Entity names are not stored. |
| `leases` | `total_counted`, `by_prefix`, `truncated`, `list_requests`. |
| `external_key_config_count` | Number of OpenBao external key configurations. |

`acl_policies[].analysis` is the result of a text scan, not of evaluating the
policy: `path_count`, `uses_identity_templating`, `grants_sudo`, `uses_deny`,
`uses_plus_wildcard`, `uses_parameter_constraints`,
`references_mount_accessors`, `references_identity_ids`,
`namespace_path_refs` and `openbao_only_syntax`.

### Mounts

Each mount has `path`, `type`, `accessor`, `description`, `local`,
`seal_wrap`, `external_entropy_access`, `plugin_version`,
`running_plugin_version`, `running_sha256`, `external_plugin`,
`type_known_in_vault`, `options`, `config` (from the mount table) and `tune`
(from the tune endpoint).

`detail` holds what the type-specific collector found. It has the same shape
for every mount type:

| Key | Content |
|---|---|
| `collector` | Which collector ran: `kv-v1`, `kv-v2`, `pki`, `transit`, `database`, `ssh`, `totp`, `kubernetes`, `rabbitmq`, `ldap`, `approle`, `jwt`, `oidc`, `userpass`, `cert`, `token`, or `generic` when the type has no specific collector. |
| `config` | Mount-level configuration, keyed by section. |
| `collections` | Named sets of objects. Each has `count`, `truncated` (the list hit `-max-list`), `details_truncated` (more items than `-max-detail-reads`) and optionally `items`, each with `name` and `attributes`. |
| `kv` | KV statistics (KV mounts only). |
| `notes` | Remarks from the collector. |

Collections per mount type:

| Mount type | Collections | Notes |
|---|---|---|
| `kv` | none | See `kv` statistics below. `config.config` holds the KV version 2 mount settings. |
| `pki` | `issuers`, `keys`, `roles`, `cel_roles` (count), `stored_certificates` (count), `revoked_certificates` (count) | Issuer attributes include `subject`, `not_before`, `not_after`, `is_ca`, `is_root`, `public_key_algorithm`, `has_key_in_mount`. `config` has the sections `urls`, `crl`, `acme`, `cluster`, `issuers`, `keys`, `auto-tidy`. |
| `transit` | `keys` | Attributes include `type`, `exportable`, `allow_plaintext_backup`, `derived`, `convergent_encryption`, `auto_rotate_period`, `latest_version`, `min_decryption_version`, `min_encryption_version`, `version_count`. |
| `database` | `connections`, `roles`, `static_roles` | Connection attributes include `plugin_name` and `connection_details`. `connection_details.connection_url` is the configured string when it uses the `{{password}}` template or provably contains no credential. Otherwise it is an object: `inline_credentials: true`, a `note`, and `scheme`, `host` and `transport` where they could be extracted safely (see finding `DYN-004`). Literal passwords in SQL statements are replaced with `[REDACTED]`. |
| `ssh` | `roles`, `issuers` (count) | `config.ca_configured` is `true`, `false` or `"unknown"`. |
| `totp` | `keys` (count) | |
| `kubernetes` (secrets) | `roles` | `config.config` |
| `rabbitmq` | `roles` | `config.lease` |
| `ldap`, `openldap` (secrets) | `static_roles`, `dynamic_roles`, `library_sets` (names) | `config.config` |
| `token` (auth) | `roles` | |
| `approle` | `roles` | Role IDs and secret IDs are not included. |
| `kubernetes` (auth) | `roles` | `config.config` |
| `jwt`, `oidc` | `roles`, `cel_roles` (count) | `config.config` |
| `userpass` | `users` (count) | |
| `ldap` (auth) | `groups` (names), `users` (count) | `config.config` |
| `cert` | `certs` | The certificate PEM is not included. |

`kv` statistics:

| Key | Content |
|---|---|
| `version` | 1 or 2. |
| `secret_count`, `folder_count`, `max_depth` | Size and shape of the mount. |
| `top_level_prefix_counts` | Secrets per first path segment. Secrets at the mount root are counted under `(mount root)`. |
| `total_versions`, `max_versions_on_one_secret`, `highest_version_number`, `secrets_with_more_than_one_version` | Version history (version 2 only). |
| `soft_deleted_versions`, `destroyed_versions`, `secrets_with_current_version_deleted` | Deletion state (version 2 only). |
| `secrets_with_custom_metadata`, `secrets_with_per_secret_settings` | Secrets that carry more than data (version 2 only). Custom metadata keys and values are not stored. |
| `secrets_without_readable_metadata`, `folders_not_listed` | Parts of the mount that could not be read. |
| `list_mode` | `detailed-metadata` (one request per folder) or `metadata` (one request per folder plus one per secret). |
| `truncated`, `truncated_reason` | Set when a limit stopped the walk; the counts are then lower bounds. |
| `paths` | Every secret path, only with `-kv-detail=paths`. |

### findings[]

| Key | Content |
|---|---|
| `id` | Stable identifier of the rule, for example `TRANSIT-001`. |
| `severity` | `BLOCKER`, `WARN` or `INFO`. |
| `category` | Group used in the summary. |
| `title` | One-line statement, usually with a count. |
| `detail` | What the observation means for a migration to Vault Enterprise. |
| `evidence` | The collected facts the finding rests on, at most 25 lines; the full data is elsewhere in the report. |
| `recommendation` | Suggested next step. |

Findings are produced by fixed rules in `internal/discovery/findings.go`.
They state what the collected data shows. Where a statement about Vault
Enterprise depends on the target version or could not be confirmed when the
tool was written, the text says "verify". A finding is a prompt for the
migration team, not a verdict. The absence of a finding in an area with
coverage gaps does not mean there is nothing to find.

Rule identifiers:

| Prefix | Area |
|---|---|
| `PLAT` | Version, storage, seal, replication, seal wrapping |
| `NS` | Namespaces |
| `PLUG` | External plugins, mount types and database plugins to verify, external keys |
| `KV` | KV sizing, version history, metadata, incomplete walks |
| `TRANSIT` | Exportable and non-exportable keys, derived keys |
| `PKI` | Issuers with keys in OpenBao, revocation continuity, ACME, CEL roles |
| `DYN` | Leases, connection credentials, static roles, connection strings with inline credentials |
| `SSH`, `TOTP` | SSH certificate authorities and issuers, TOTP keys |
| `AUTH` | AppRole, userpass, externally dependent methods, CEL roles, tokens, certificates |
| `ID` | Entity and alias re-mapping, OIDC provider, login MFA |
| `POL` | Policy counts, OpenBao-only syntax, accessors and identity IDs in policies |
| `GOV` | Audit devices, quotas, CORS and UI headers |
| `CLIENT` | Client-side OpenBao features that cannot be detected from the server |
| `COV` | Coverage gaps and run options that reduce detail |

### summary

| Key | Content |
|---|---|
| `inventory` | Counts of everything that was inventoried (namespaces, mounts, policies, KV secrets and versions, roles and keys per engine, entities, groups, aliases, leases). |
| `inventory_status` | For every key of `inventory`: `OK` (the number is complete), `PARTIAL` (the number is a lower bound; `report.md` prints "at least N") or `NOT COLLECTED` (the number is not a count). A number is a lower bound when a collector that feeds it was cut short, and also when a namespace was unavailable, not reached, or left out by the namespace cap. Never use an inventory number without its status. |
| `secret_mounts_by_type`, `auth_mounts_by_type` | Mount counts per type, excluding the internal `sys`, `identity` and `cubbyhole` mounts. |
| `findings_by_severity` | Number of findings per severity label. |
| `categories` | Per category: number of `blocker`, `warn` and `info` findings. |

There is deliberately no numeric complexity score. A score would suggest a
precision that a rule-based inventory does not have.

### coverage

| Key | Content |
|---|---|
| `collectors` | One entry per collector and place: `collector`, `namespace`, `mount`, `status`, `requests` (requests sent), `failed`, `reasons`, and when present `limits` (caps such as `-max-list` or `-max-detail-reads` that cut the collection short) and `notes` (remarks that are not gaps, for example "not applicable: the storage type is not raft" or an item whose name was unsafe in a request path). |
| `not_collected` | The entries whose status is not `OK`, each as a sentence containing `not collected: <reason>`. |
| `requests` | `total` number of HTTP requests and `by_status` counts. |
| `aborted` | Present when the run was interrupted or hit `-max-duration`; the report is then incomplete. |

Typical reasons are `permission denied (HTTP 403)`, `not supported by this
server or mount: ... (HTTP 404)` and `only available in the root namespace`.
A reason ends with `(first seen at <path>)`. For a mount, a permission error
adds the advice to generate the policy with `bao-discovery -generate-policy`.
A redirect is reported as `the server answered with a redirect to host
<host>, which was not followed`; only the host is given, not the full URL.
Error text from the server is scrubbed like every other string. With
`-redact-names`, the path is hashed as in `requests.log` and the server's
error text is replaced by a fixed sentence.

## Exit codes

| Code | Meaning |
|---|---|
| 0 | A report was written. Coverage gaps do not change the exit code. |
| 1 | Fatal problem: the server could not be reached, is sealed, or rejected the token; the output could not be written; or an existing output directory is accessible to other users. |
| 2 | Invalid command-line usage or configuration. |
| 3 | The run was interrupted or reached `-max-duration`. A partial report was written and is marked as incomplete. |
