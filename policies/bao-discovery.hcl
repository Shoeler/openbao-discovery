# bao-discovery.hcl
#
# Static part of the least-privilege, read-only ACL policy for the token
# used by bao-discovery.
#
# What this file covers, and what it does not
#
#   This file grants the cluster-wide paths and the sys/ and identity/ paths
#   of the namespace it is written in. It contains no rule for any secrets
#   engine or auth method mount. That is deliberate: a rule can only be
#   written safely for a mount whose path and type are known. A wildcard for
#   the mount name (for example "+/config/+", meant for database mounts)
#   would also match secrets stored in a KV mount.
#
#   A token with only this file can therefore run bao-discovery, and the
#   report then shows the cluster, namespaces, mount tables, policies and
#   identity, while the contents of each mount are reported as NOT COLLECTED.
#
# How to get the complete policy
#
#   Let the tool generate it from the real mount tables. With a token that
#   may read sys/namespaces, sys/mounts and sys/auth in every namespace (an
#   administrator's token), run
#
#     bao-discovery -generate-policy > bao-discovery-generated.hcl
#
#   It sends only GET requests to those three paths, and prints this file
#   followed by exact rules for every mount: the mount path is written out
#   and the rules depend on the mount type. Review the result, then
#
#     bao policy write bao-discovery bao-discovery-generated.hcl
#     bao token create -policy=bao-discovery -no-default-policy -ttl=4h -orphan
#
#   Write the policy and create the token in the ROOT namespace (or in the
#   namespace given with -namespace). Generate the policy again when mounts
#   or namespaces have been added.
#
# What this policy grants
#
#   - Only the "read", "list" and "sudo" capabilities. It grants no "create",
#     "update", "patch" or "delete" capability on any path, so a token with
#     only this policy cannot change anything. "sudo" is listed only on the
#     six paths where OpenBao requires it to READ a root-protected path
#     (verified against OpenBao 2.7.3: each of them answers HTTP 403 without
#     it); on its own it does not allow writes.
#   - No path outside sys/, identity/ and auth/token/lookup-self.
#
# The two comment lines that mark the beginning and the end of the
# per-namespace section are used by "bao-discovery -generate-policy", which
# repeats that section for every namespace with the namespace path as a
# prefix. Please keep them.

# Lets the tool verify its own token before doing anything else. Only the
# policies, type and TTL of the token are kept.
path "auth/token/lookup-self" {
  capabilities = ["read"]
}

# ---------------------------------------------------------------------------
# Cluster-wide paths. These exist only in the root namespace.
# sys/health, sys/seal-status and sys/leader need no policy: they are
# unauthenticated endpoints.
# ---------------------------------------------------------------------------

# Cluster node list and versions.
path "sys/ha-status" {
  capabilities = ["read"]
}

# Raft peer set and autopilot health (integrated storage only).
path "sys/storage/raft/configuration" {
  capabilities = ["read"]
}
path "sys/storage/raft/autopilot/state" {
  capabilities = ["read"]
}

# Server configuration with secrets already removed by the server: storage
# type, seal stanza, listeners, telemetry.
path "sys/config/state/sanitized" {
  capabilities = ["read"]
}

# Operating system, CPU, memory and disk totals of the answering node, for
# sizing. Optional: remove this stanza or run with "-skip host-info".
path "sys/host-info" {
  capabilities = ["read"]
}

# Versions this cluster has run.
path "sys/version-history" {
  capabilities = ["list"]
}

# Barrier keyring term and install time. Metadata only, no key material.
path "sys/key-status" {
  capabilities = ["read"]
}

# Total number of entities and of service tokens.
path "sys/internal/counters/entities" {
  capabilities = ["read"]
}
path "sys/internal/counters/tokens" {
  capabilities = ["read"]
}

# Enabled audit devices. Root-protected, so reading requires "sudo".
path "sys/audit" {
  capabilities = ["read", "sudo"]
}

# Request headers written to the audit log. Root-protected.
path "sys/config/auditing/request-headers" {
  capabilities = ["read", "sudo"]
}

# Plugin catalogue: which plugins are registered and whether they are
# built in or external.
path "sys/plugins/catalog" {
  capabilities = ["read"]
}

# Rate-limit quota names, definitions and global quota settings.
path "sys/quotas/rate-limit" {
  capabilities = ["list"]
}
path "sys/quotas/rate-limit/+" {
  capabilities = ["read", "list"]
}
path "sys/quotas/config" {
  capabilities = ["read"]
}

# CORS settings (root-protected) and names of custom UI headers.
path "sys/config/cors" {
  capabilities = ["read", "sudo"]
}
path "sys/config/ui/headers" {
  capabilities = ["list", "sudo"]
}

# A note on "list" in the rules that end in "/+": the server evaluates a LIST
# of "sys/policies/acl" as the path "sys/policies/acl/", whose empty last
# segment is matched by the more specific rule "sys/policies/acl/+". That
# rule therefore has to carry "list" as well, otherwise it would shadow the
# list rule above it. Listing below a single name returns nothing of value.

# BEGIN PER-NAMESPACE SECTION
# ---------------------------------------------------------------------------
# Per-namespace paths. As written they apply to the root namespace.
# "bao-discovery -generate-policy" repeats this section for other namespaces.
# ---------------------------------------------------------------------------

# Child namespaces of this namespace.
path "sys/namespaces" {
  capabilities = ["list"]
}

# Secrets engine and auth method mount tables, and the tuning of each mount.
# The "*" is needed because mount paths may have several segments. Everything
# below sys/mounts/ and sys/auth/ is mount configuration: these paths return
# the description, type, options and TTLs of a mount, never its contents.
path "sys/mounts" {
  capabilities = ["read"]
}
path "sys/mounts/*" {
  capabilities = ["read"]
}
path "sys/auth" {
  capabilities = ["read"]
}
# Reading the tuning of an auth mount is root-protected.
path "sys/auth/*" {
  capabilities = ["read", "sudo"]
}

# ACL policies (names and bodies) and password policies (generation rules).
path "sys/policies/acl" {
  capabilities = ["list"]
}
path "sys/policies/acl/+" {
  capabilities = ["read", "list"]
}
path "sys/policies/password" {
  capabilities = ["list"]
}
# "+" and not "*": "sys/policies/password/<name>/generate" returns a freshly
# generated password and must not be readable.
path "sys/policies/password/+" {
  capabilities = ["read", "list"]
}

# Lease ID prefixes, to count leases per mount. Root-protected. Only "list" is
# granted: looking up an individual lease is a write request, which this
# policy does not allow.
path "sys/leases/lookup" {
  capabilities = ["list", "sudo"]
}
path "sys/leases/lookup/*" {
  capabilities = ["list", "sudo"]
}

# Names of external key configurations (OpenBao-specific).
path "sys/external-keys/configs" {
  capabilities = ["list"]
}

# Identity: entities, groups and aliases are listed; only groups are read
# individually (for their type, policies and member counts).
path "identity/entity/id" {
  capabilities = ["list"]
}
path "identity/entity-alias/id" {
  capabilities = ["list"]
}
path "identity/group/id" {
  capabilities = ["list"]
}
path "identity/group/id/+" {
  capabilities = ["read", "list"]
}
path "identity/group-alias/id" {
  capabilities = ["list"]
}

# Identity OIDC provider. Clients are only LISTED; "identity/oidc/client/*"
# (which returns client secrets) is intentionally not granted.
path "identity/oidc/config" {
  capabilities = ["read"]
}
path "identity/oidc/provider" {
  capabilities = ["list"]
}
path "identity/oidc/client" {
  capabilities = ["list"]
}
path "identity/oidc/key" {
  capabilities = ["list"]
}
path "identity/oidc/key/+" {
  capabilities = ["read", "list"]
}
path "identity/oidc/assignment" {
  capabilities = ["list"]
}
path "identity/oidc/scope" {
  capabilities = ["list"]
}
path "identity/oidc/role" {
  capabilities = ["list"]
}

# Login MFA methods and enforcement names.
path "identity/mfa/method" {
  capabilities = ["list"]
}
path "identity/mfa/login-enforcement" {
  capabilities = ["list"]
}
# END PER-NAMESPACE SECTION
