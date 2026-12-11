package discovery

import (
	"fmt"
	"strings"

	"openbao-discovery/internal/bao"
)

// This file is the single source of truth for every API path the tool can
// request. Collectors cannot reach the API client directly; they can only
// call an Endpoint declared here. Three things are derived from this table:
//
//   - the "-list-paths" output of the command-line tool,
//   - the endpoint table in docs/WHAT_IS_COLLECTED.md (a unit test fails when
//     the document and this table disagree), and
//   - a unit test that runs a full collection against a fake server and fails
//     if any request does not match an entry in this table.

// Scope describes where an endpoint lives.
type Scope string

// Scopes used in the endpoint catalogue.
const (
	// ScopeCluster endpoints describe the whole cluster. In OpenBao most of
	// them can only be called in the root namespace.
	ScopeCluster Scope = "cluster"
	// ScopeNamespace endpoints are called once in every namespace.
	ScopeNamespace Scope = "namespace"
	// ScopeAuthMount endpoints are called for each auth mount of a type.
	ScopeAuthMount Scope = "auth mount"
	// ScopeSecretsMount endpoints are called for each secrets mount of a type.
	ScopeSecretsMount Scope = "secrets mount"
)

// Endpoint describes one API path template the tool may request.
type Endpoint struct {
	// Op is bao.OpGet or bao.OpList. Both are sent as HTTP GET.
	Op string
	// Template is the path relative to /v1/. Placeholders in braces are
	// replaced, in order, with the arguments of a call. "{mount}" is the
	// mount path as reported by sys/mounts or sys/auth (auth mounts include
	// the leading "auth/").
	Template string
	// Scope says where the endpoint lives.
	Scope Scope
	// MountType is the mount type the endpoint belongs to, when applicable.
	MountType string
	// Purpose explains why the tool reads this path.
	Purpose string
	// Query is a fixed query string sent with the request, if any.
	Query string
}

// Catalog lists every endpoint in declaration order.
var Catalog []*Endpoint

// reg adds an endpoint to the catalogue and returns it.
func reg(op, template string, scope Scope, mountType, purpose string) *Endpoint {
	e := &Endpoint{Op: op, Template: template, Scope: scope, MountType: mountType, Purpose: purpose}
	Catalog = append(Catalog, e)
	return e
}

// Path fills the template placeholders with args, in order.
func (e *Endpoint) Path(args ...string) string {
	var b strings.Builder
	rest := e.Template
	for _, a := range args {
		i := strings.IndexByte(rest, '{')
		j := strings.IndexByte(rest, '}')
		if i < 0 || j < i {
			break
		}
		b.WriteString(rest[:i])
		b.WriteString(a)
		rest = rest[j+1:]
	}
	b.WriteString(rest)
	return b.String()
}

// multiSegment reports whether an argument for the placeholder may contain
// "/". That is the case for mount paths, for KV paths and lease prefixes,
// and for the names of policies and quotas, which the server allows to
// contain slashes and which stay below their fixed sys/ prefix whatever
// they contain. Every other placeholder stands for exactly one path
// segment.
func (e *Endpoint) multiSegment(placeholder string) bool {
	switch placeholder {
	case "mount", "path", "prefix":
		return true
	}
	return strings.HasPrefix(e.Template, "sys/policies/") || strings.HasPrefix(e.Template, "sys/quotas/")
}

// Check validates the arguments of a call before a path is built from them.
//
// Most arguments are names the server returned from a LIST. A name is data
// chosen by whoever can write to the cluster, and the path built from it
// must stay inside the catalogued template: a role "listed" as
// "app1/secret-id" or "../creds/readonly" would otherwise turn a catalogued
// read of a role definition into a request to a path that is not in the
// catalogue and may return or even generate a credential. So an argument
// for a single-segment placeholder must not contain "/", and no argument
// may contain a "." or ".." segment. The caller does not send a request
// that fails this check.
func (e *Endpoint) Check(args ...string) error {
	rest := e.Template
	for _, a := range args {
		i := strings.IndexByte(rest, '{')
		j := strings.IndexByte(rest, '}')
		if i < 0 || j < i {
			break
		}
		placeholder := rest[i+1 : j]
		rest = rest[j+1:]
		if !e.multiSegment(placeholder) && (a == "" || strings.Contains(a, "/")) {
			return fmt.Errorf("the %s for the path %s contains a \"/\" or is empty", placeholder, e.Template)
		}
		for _, segment := range strings.Split(a, "/") {
			if segment == "." || segment == ".." {
				return fmt.Errorf("the %s for the path %s contains a \".\" or \"..\" segment", placeholder, e.Template)
			}
		}
	}
	return nil
}

// RedactedPath is Path for use with -redact-names: arguments that are names
// chosen by users of the cluster are replaced by their hashes (see HashPath),
// segment by segment. What stays readable is what the report also shows in
// clear with -redact-names: fixed API segments, mount paths, fixed
// configuration section names, and the names in sys/ paths (policies and
// quotas). Lease prefixes are the exception among sys/ paths and are hashed
// here in full; the lease collector supplies a more readable form itself.
func (e *Endpoint) RedactedPath(args ...string) string {
	var b strings.Builder
	rest := e.Template
	for _, a := range args {
		i := strings.IndexByte(rest, '{')
		j := strings.IndexByte(rest, '}')
		if i < 0 || j < i {
			break
		}
		placeholder := rest[i+1 : j]
		b.WriteString(rest[:i])
		switch {
		case placeholder == "mount" || placeholder == "section":
			b.WriteString(a)
		case strings.HasPrefix(e.Template, "sys/") && placeholder != "prefix":
			b.WriteString(a)
		default:
			b.WriteString(HashPath(a))
		}
		rest = rest[j+1:]
	}
	b.WriteString(rest)
	return b.String()
}

// Cluster-wide endpoints.
var (
	epHealth = func() *Endpoint {
		e := reg(bao.OpGet, "sys/health", ScopeCluster, "", "Initialisation, seal and standby state, server version, cluster name and ID. The query parameters only ask the server to answer with HTTP 200 on standby or sealed nodes.")
		e.Query = "standbyok=true&perfstandbyok=true&sealedcode=200&uninitcode=200"
		return e
	}()
	epSealStatus    = reg(bao.OpGet, "sys/seal-status", ScopeCluster, "", "Seal type (Shamir or auto-unseal), key shares and threshold, storage type, build date (commit date on newer releases).")
	epLookupSelf    = reg(bao.OpGet, "auth/token/lookup-self", ScopeCluster, "", "Validates the discovery token before anything else is read. Only the policies, type, TTL and namespace of the token are kept; the token ID and accessor in the response are discarded.")
	epLeader        = reg(bao.OpGet, "sys/leader", ScopeCluster, "", "Whether HA is enabled and which node is active.")
	epHAStatus      = reg(bao.OpGet, "sys/ha-status", ScopeCluster, "", "Cluster node list with versions.")
	epRaftConfig    = reg(bao.OpGet, "sys/storage/raft/configuration", ScopeCluster, "", "Raft peer set (node IDs, addresses, voter status) when integrated storage is used.")
	epRaftAutopilot = reg(bao.OpGet, "sys/storage/raft/autopilot/state", ScopeCluster, "", "Raft autopilot health and failure tolerance.")
	epSanitized     = reg(bao.OpGet, "sys/config/state/sanitized", ScopeCluster, "", "Server configuration with secrets removed by the server: storage type, seal stanza, listeners, telemetry.")
	epHostInfo      = reg(bao.OpGet, "sys/host-info", ScopeCluster, "", "Operating system, CPU count, memory and disk totals of the node answering, for sizing. Hostnames and per-process details are discarded.")
	epVersionHist   = reg(bao.OpList, "sys/version-history", ScopeCluster, "", "Versions this cluster has run, to understand its upgrade lineage.")
	epKeyStatus     = reg(bao.OpGet, "sys/key-status", ScopeCluster, "", "Barrier keyring term and install time (metadata only; no key material is exposed by this path).")
	epCountEntities = reg(bao.OpGet, "sys/internal/counters/entities", ScopeCluster, "", "Total number of identity entities.")
	epCountTokens   = reg(bao.OpGet, "sys/internal/counters/tokens", ScopeCluster, "", "Total number of service tokens.")
	epAudit         = reg(bao.OpGet, "sys/audit", ScopeCluster, "", "Enabled audit devices, their types and options.")
	epPluginCatalog = reg(bao.OpGet, "sys/plugins/catalog", ScopeCluster, "", "Registered plugins and whether each is built in or external.")
	epQuotaList     = reg(bao.OpList, "sys/quotas/rate-limit", ScopeCluster, "", "Names of rate-limit quotas.")
	epQuotaRead     = reg(bao.OpGet, "sys/quotas/rate-limit/{name}", ScopeCluster, "", "Definition of one rate-limit quota (rate, interval, path, role).")
	epQuotaConfig   = reg(bao.OpGet, "sys/quotas/config", ScopeCluster, "", "Global quota settings.")
	epCORS          = reg(bao.OpGet, "sys/config/cors", ScopeCluster, "", "CORS configuration.")
	epUIHeaders     = reg(bao.OpList, "sys/config/ui/headers", ScopeCluster, "", "Names of custom UI response headers (values are not read).")
	epAuditHeaders  = reg(bao.OpGet, "sys/config/auditing/request-headers", ScopeCluster, "", "Request headers that are configured to be written to the audit log.")
)

// Endpoints called in every namespace.
var (
	epNamespaces     = reg(bao.OpList, "sys/namespaces", ScopeNamespace, "", "Child namespaces of the current namespace. Called recursively. A server without namespace support is treated as having none.")
	epMounts         = reg(bao.OpGet, "sys/mounts", ScopeNamespace, "", "Secrets engine mounts: type, options, TTLs, plugin version, local and seal-wrap flags.")
	epMountTune      = reg(bao.OpGet, "sys/mounts/{mount}/tune", ScopeNamespace, "", "Effective tuning of one secrets mount.")
	epAuthMounts     = reg(bao.OpGet, "sys/auth", ScopeNamespace, "", "Auth method mounts: type, options, TTLs, plugin version.")
	epAuthTune       = reg(bao.OpGet, "sys/{mount}/tune", ScopeNamespace, "", "Effective tuning of one auth mount (the mount placeholder includes the leading \"auth/\").")
	epPolicyList     = reg(bao.OpList, "sys/policies/acl", ScopeNamespace, "", "Names of ACL policies.")
	epPolicyRead     = reg(bao.OpGet, "sys/policies/acl/{name}", ScopeNamespace, "", "One ACL policy. The body is analysed (path count, sudo, deny, templating, OpenBao-only syntax) and, unless -include-policy-bodies=false, stored in the report.")
	epPwPolicyList   = reg(bao.OpList, "sys/policies/password", ScopeNamespace, "", "Names of password policies.")
	epPwPolicyRead   = reg(bao.OpGet, "sys/policies/password/{name}", ScopeNamespace, "", "One password policy (generation rules, not passwords).")
	epLeaseList      = reg(bao.OpList, "sys/leases/lookup/{prefix}", ScopeNamespace, "", "Lease ID prefixes, walked to a bounded number of requests to count leases per mount. Lease IDs are counted and then discarded. This path requires the sudo capability.")
	epExternalKeys   = reg(bao.OpList, "sys/external-keys/configs", ScopeNamespace, "", "Names of external key (KMS/HSM) configurations, an OpenBao-specific feature. Only names are listed.")
	epEntityList     = reg(bao.OpList, "identity/entity/id", ScopeNamespace, "", "Identity entities, to count them and their aliases. Entity names are not stored.")
	epEntityAliases  = reg(bao.OpList, "identity/entity-alias/id", ScopeNamespace, "", "Entity aliases, counted per auth mount accessor.")
	epGroupList      = reg(bao.OpList, "identity/group/id", ScopeNamespace, "", "Identity groups.")
	epGroupRead      = reg(bao.OpGet, "identity/group/id/{id}", ScopeNamespace, "", "One identity group: internal or external type, attached policies, member counts.")
	epGroupAliases   = reg(bao.OpList, "identity/group-alias/id", ScopeNamespace, "", "Group aliases, counted per auth mount accessor.")
	epOIDCConfig     = reg(bao.OpGet, "identity/oidc/config", ScopeNamespace, "", "Identity token issuer configuration.")
	epOIDCProviders  = reg(bao.OpList, "identity/oidc/provider", ScopeNamespace, "", "OIDC providers hosted by this server.")
	epOIDCClients    = reg(bao.OpList, "identity/oidc/client", ScopeNamespace, "", "OIDC client applications. Only the list is read; the per-client endpoint, which returns the client secret, is never called.")
	epOIDCKeys       = reg(bao.OpList, "identity/oidc/key", ScopeNamespace, "", "Names of OIDC signing keys.")
	epOIDCKeyRead    = reg(bao.OpGet, "identity/oidc/key/{name}", ScopeNamespace, "", "Algorithm and rotation settings of one OIDC signing key (no key material).")
	epOIDCAssign     = reg(bao.OpList, "identity/oidc/assignment", ScopeNamespace, "", "Names of OIDC assignments.")
	epOIDCScopes     = reg(bao.OpList, "identity/oidc/scope", ScopeNamespace, "", "Names of OIDC scopes.")
	epOIDCRoles      = reg(bao.OpList, "identity/oidc/role", ScopeNamespace, "", "Names of identity token roles.")
	epMFAMethods     = reg(bao.OpList, "identity/mfa/method", ScopeNamespace, "", "Login MFA methods and their non-secret settings.")
	epMFAEnforcement = reg(bao.OpList, "identity/mfa/login-enforcement", ScopeNamespace, "", "Login MFA enforcement names.")
)

// Auth method endpoints. "{mount}" includes the "auth/" prefix.
var (
	epTokenRoles    = reg(bao.OpList, "{mount}/roles", ScopeAuthMount, "token", "Token role names.")
	epTokenRoleRead = reg(bao.OpGet, "{mount}/roles/{name}", ScopeAuthMount, "token", "One token role definition.")

	epAppRoleList = reg(bao.OpList, "{mount}/role", ScopeAuthMount, "approle", "AppRole role names.")
	epAppRoleRead = reg(bao.OpGet, "{mount}/role/{name}", ScopeAuthMount, "approle", "One AppRole role definition. Role IDs and secret IDs are never read.")

	epK8sAuthConfig   = reg(bao.OpGet, "{mount}/config", ScopeAuthMount, "kubernetes", "Kubernetes auth configuration (the reviewer JWT is not returned by the server).")
	epK8sAuthRoleList = reg(bao.OpList, "{mount}/role", ScopeAuthMount, "kubernetes", "Kubernetes auth role names.")
	epK8sAuthRoleRead = reg(bao.OpGet, "{mount}/role/{name}", ScopeAuthMount, "kubernetes", "One Kubernetes auth role definition.")

	epJWTConfig   = reg(bao.OpGet, "{mount}/config", ScopeAuthMount, "jwt, oidc", "JWT/OIDC auth configuration (the OIDC client secret is not returned by the server).")
	epJWTRoleList = reg(bao.OpList, "{mount}/role", ScopeAuthMount, "jwt, oidc", "JWT/OIDC role names.")
	epJWTRoleRead = reg(bao.OpGet, "{mount}/role/{name}", ScopeAuthMount, "jwt, oidc", "One JWT/OIDC role definition.")
	epJWTCELRoles = reg(bao.OpList, "{mount}/cel/role", ScopeAuthMount, "jwt, oidc", "Names of CEL-based roles, an OpenBao-specific feature.")

	epUserpassUsers = reg(bao.OpList, "{mount}/users", ScopeAuthMount, "userpass", "Userpass user names, to count them. Individual users are not read.")

	epLDAPAuthConfig = reg(bao.OpGet, "{mount}/config", ScopeAuthMount, "ldap", "LDAP auth configuration (the bind password is not returned by the server).")
	epLDAPAuthGroups = reg(bao.OpList, "{mount}/groups", ScopeAuthMount, "ldap", "LDAP group mapping names.")
	epLDAPAuthUsers  = reg(bao.OpList, "{mount}/users", ScopeAuthMount, "ldap", "LDAP user mapping names.")

	epCertAuthConfig = reg(bao.OpGet, "{mount}/config", ScopeAuthMount, "cert", "TLS certificate auth configuration.")
	epCertAuthList   = reg(bao.OpList, "{mount}/certs", ScopeAuthMount, "cert", "Trusted certificate role names.")
	epCertAuthRead   = reg(bao.OpGet, "{mount}/certs/{name}", ScopeAuthMount, "cert", "One trusted certificate role. The public certificate PEM is dropped from the report.")
)

// Secrets engine endpoints.
var (
	epKV1List = reg(bao.OpList, "{mount}/{path}", ScopeSecretsMount, "kv (version 1)", "Key names in one folder. KV version 1 secrets are listed, never read.")

	epKV2Config   = reg(bao.OpGet, "{mount}/config", ScopeSecretsMount, "kv (version 2)", "Mount settings: max_versions, cas_required, delete_version_after.")
	epKV2Detailed = reg(bao.OpList, "{mount}/detailed-metadata/{path}", ScopeSecretsMount, "kv (version 2)", "Key names in one folder together with their metadata, in a single request (OpenBao-specific). Used only on OpenBao 2.3 or later, where it keeps the request count low; never requested on older or unrecognised versions.")
	epKV2List     = reg(bao.OpList, "{mount}/metadata/{path}", ScopeSecretsMount, "kv (version 2)", "Key names in one folder. Used on OpenBao before 2.3 and on unrecognised versions, when detailed-metadata is refused, and to confirm that a mount is empty.")
	epKV2Metadata = reg(bao.OpGet, "{mount}/metadata/{path}", ScopeSecretsMount, "kv (version 2)", "Metadata of one secret: version numbers, timestamps, deletion state, and whether custom metadata is present (its keys and values are not stored). The data/ endpoint, which returns secret values, is never called.")

	epPKIIssuers    = reg(bao.OpList, "{mount}/issuers", ScopeSecretsMount, "pki", "Issuer IDs and names.")
	epPKIIssuerRead = reg(bao.OpGet, "{mount}/issuer/{id}", ScopeSecretsMount, "pki", "One issuer: public certificate (parsed for subject, expiry and key algorithm, then dropped), usage, linked key ID.")
	epPKIKeys       = reg(bao.OpList, "{mount}/keys", ScopeSecretsMount, "pki", "Key IDs and names.")
	epPKIKeyRead    = reg(bao.OpGet, "{mount}/key/{id}", ScopeSecretsMount, "pki", "Type and name of one key. This path does not return private key material.")
	epPKIRoles      = reg(bao.OpList, "{mount}/roles", ScopeSecretsMount, "pki", "PKI role names.")
	epPKIRoleRead   = reg(bao.OpGet, "{mount}/roles/{name}", ScopeSecretsMount, "pki", "One PKI role definition.")
	epPKICELRoles   = reg(bao.OpList, "{mount}/cel/roles", ScopeSecretsMount, "pki", "Names of CEL-based PKI roles, an OpenBao-specific feature.")
	epPKIConfig     = reg(bao.OpGet, "{mount}/config/{section}", ScopeSecretsMount, "pki", "PKI configuration sections: urls, crl, acme, cluster, issuers, keys, auto-tidy.")
	epPKICerts      = reg(bao.OpList, "{mount}/certs", ScopeSecretsMount, "pki", "Serial numbers of stored certificates, counted up to -max-list and discarded.")
	epPKIRevoked    = reg(bao.OpList, "{mount}/certs/revoked", ScopeSecretsMount, "pki", "Serial numbers of revoked certificates, counted up to -max-list and discarded.")

	epTransitKeys    = reg(bao.OpList, "{mount}/keys", ScopeSecretsMount, "transit", "Transit key names.")
	epTransitKeyRead = reg(bao.OpGet, "{mount}/keys/{name}", ScopeSecretsMount, "transit", "Configuration of one transit key: type, versions, exportable, derived, auto-rotation. Public keys in the response are dropped. The export and backup endpoints are never called.")
	epTransitConfig  = reg(bao.OpGet, "{mount}/config/keys", ScopeSecretsMount, "transit", "Mount-level transit settings.")

	epDBConnList    = reg(bao.OpList, "{mount}/config", ScopeSecretsMount, "database", "Database connection names.")
	epDBConnRead    = reg(bao.OpGet, "{mount}/config/{name}", ScopeSecretsMount, "database", "One connection: plugin name, allowed roles and connection URL. The server omits the separate password field. It masks the password of a URL-form connection string, but returns other forms (such as a MySQL data source name or a key=value string) as configured, so the tool stores the value only when it uses the {{password}} template or provably contains no credential; otherwise the value is withheld.")
	epDBRoleList    = reg(bao.OpList, "{mount}/roles", ScopeSecretsMount, "database", "Dynamic role names.")
	epDBRoleRead    = reg(bao.OpGet, "{mount}/roles/{name}", ScopeSecretsMount, "database", "One dynamic role definition. The creds/ endpoint, which generates credentials, is never called.")
	epDBStaticList  = reg(bao.OpList, "{mount}/static-roles", ScopeSecretsMount, "database", "Static role names.")
	epDBStaticRead  = reg(bao.OpGet, "{mount}/static-roles/{name}", ScopeSecretsMount, "database", "One static role definition. The static-creds/ endpoint is never called.")
	epSSHRoles      = reg(bao.OpList, "{mount}/roles", ScopeSecretsMount, "ssh", "SSH role names and key types.")
	epSSHRoleRead   = reg(bao.OpGet, "{mount}/roles/{name}", ScopeSecretsMount, "ssh", "One SSH role definition.")
	epSSHCA         = reg(bao.OpGet, "{mount}/config/ca", ScopeSecretsMount, "ssh", "Whether an SSH CA is configured. The public key in the response is dropped.")
	epSSHIssuers    = reg(bao.OpList, "{mount}/issuers", ScopeSecretsMount, "ssh", "SSH CA issuer IDs (OpenBao supports several issuers per mount). Public keys in the response are dropped.")
	epTOTPKeys      = reg(bao.OpList, "{mount}/keys", ScopeSecretsMount, "totp", "TOTP key names, to count them. Keys are not read and codes are never generated.")
	epK8sSecConfig  = reg(bao.OpGet, "{mount}/config", ScopeSecretsMount, "kubernetes", "Kubernetes secrets engine configuration (the service account JWT is not returned by the server).")
	epK8sSecRoles   = reg(bao.OpList, "{mount}/roles", ScopeSecretsMount, "kubernetes", "Kubernetes secrets role names.")
	epK8sSecRole    = reg(bao.OpGet, "{mount}/roles/{name}", ScopeSecretsMount, "kubernetes", "One Kubernetes secrets role definition.")
	epRabbitRoles   = reg(bao.OpList, "{mount}/roles", ScopeSecretsMount, "rabbitmq", "RabbitMQ role names.")
	epRabbitRole    = reg(bao.OpGet, "{mount}/roles/{name}", ScopeSecretsMount, "rabbitmq", "One RabbitMQ role definition.")
	epRabbitLease   = reg(bao.OpGet, "{mount}/config/lease", ScopeSecretsMount, "rabbitmq", "RabbitMQ lease settings.")
	epLDAPSecConfig = reg(bao.OpGet, "{mount}/config", ScopeSecretsMount, "ldap, openldap", "LDAP secrets engine configuration (the bind password is not returned by the server).")
	epLDAPSecStatic = reg(bao.OpList, "{mount}/static-role", ScopeSecretsMount, "ldap, openldap", "LDAP static role names.")
	epLDAPSecRoles  = reg(bao.OpList, "{mount}/role", ScopeSecretsMount, "ldap, openldap", "LDAP dynamic role names.")
	epLDAPSecLib    = reg(bao.OpList, "{mount}/library", ScopeSecretsMount, "ldap, openldap", "LDAP service account library set names.")
)

// NeverRead lists the classes of path the tool does not call under any
// circumstances. It is printed by "-list-paths" and mirrored in the
// documentation.
var NeverRead = []string{
	"KV version 2 `<mount>/data/...` and KV version 1 secret reads: secret values are never requested. Only LIST and `metadata/` are used.",
	"`<mount>/creds/...`, `<mount>/static-creds/...`, `<mount>/issue/...`, `<mount>/sign/...`: nothing that generates or returns credentials or certificates is called.",
	"`<mount>/export/...`, `<mount>/backup/...` on transit mounts: key material is never requested.",
	"AppRole `role/<name>/role-id`, `role/<name>/secret-id` and secret-ID accessors.",
	"`identity/oidc/client/<name>`: the per-client read returns the client secret, so only the client list is used.",
	"`totp/keys/<name>` and `totp/code/<name>`.",
	"Token accessors, `auth/token/lookup` of other tokens, and `auth/token/accessors`.",
	"`sys/raw/...`, `sys/storage/raft/snapshot`, `sys/pprof/...`, `sys/rotate`, `sys/seal`, `sys/unseal` and every other path that changes state or exposes storage.",
	"Cubbyhole contents.",
}

// CatalogMarkdown renders the endpoint catalogue as Markdown tables. The
// output is embedded verbatim in docs/WHAT_IS_COLLECTED.md.
func CatalogMarkdown() string {
	var b strings.Builder
	for _, sc := range []Scope{ScopeCluster, ScopeNamespace, ScopeAuthMount, ScopeSecretsMount} {
		switch sc {
		case ScopeCluster:
			b.WriteString("### Cluster-wide paths (called once; most are only available in the root namespace)\n\n")
		case ScopeNamespace:
			b.WriteString("### Per-namespace paths (called in every namespace found)\n\n")
		case ScopeAuthMount:
			b.WriteString("### Auth method paths (`{mount}` is the auth mount path, for example `auth/approle`)\n\n")
		case ScopeSecretsMount:
			b.WriteString("### Secrets engine paths (`{mount}` is the secrets mount path, for example `secret`)\n\n")
		}
		mounted := sc == ScopeAuthMount || sc == ScopeSecretsMount
		if mounted {
			b.WriteString("| Mount type | Operation | Path | Why it is read |\n|---|---|---|---|\n")
		} else {
			b.WriteString("| Operation | Path | Why it is read |\n|---|---|---|\n")
		}
		for _, e := range Catalog {
			if e.Scope != sc {
				continue
			}
			if mounted {
				fmt.Fprintf(&b, "| %s | %s | `%s` | %s |\n", e.MountType, e.Op, e.Template, e.Purpose)
			} else {
				fmt.Fprintf(&b, "| %s | `%s` | %s |\n", e.Op, e.Template, e.Purpose)
			}
		}
		b.WriteString("\n")
	}
	return b.String()
}
