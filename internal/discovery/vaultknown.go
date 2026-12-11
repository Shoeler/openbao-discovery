package discovery

import (
	"fmt"
	"strconv"
	"strings"
)

// This file holds the tool's knowledge of which plugin names ship with
// HashiCorp Vault. It is used only to raise "verify" findings: a mount type
// or database plugin that is not in these lists is flagged for a manual
// check against the release notes of the target Vault Enterprise version.
//
// Where the lists come from: the auth, secrets and database names were
// compared with the plugin catalogue (sys/plugins/catalog) of a Vault 2.2.2
// community edition server on 2026-12-10. The names marked "Enterprise"
// below are not in the community binary; they come from the Vault
// documentation and were not observed on a server. A Vault Enterprise
// release may ship more or fewer plugins than these lists, and other Vault
// versions differ as well, which is why findings based on them are always
// phrased as something to verify against the target version.

// vaultAuthTypes are auth method types built into Vault.
var vaultAuthTypes = set(
	// Observed in the Vault 2.2.2 community catalogue. "pcf" is the
	// deprecated former name of "cf" and is still present.
	"alicloud", "approle", "aws", "azure", "cert", "cf", "gcp", "github",
	"jwt", "kerberos", "kubernetes", "ldap", "oci", "oidc", "okta", "pcf",
	"radius", "userpass",
	// Internal to the server.
	"token",
	// Enterprise, from the documentation, not observed.
	"saml",
)

// vaultSecretTypes are secrets engine types built into Vault. The internal
// mount types are included so that they are never flagged.
var vaultSecretTypes = set(
	// Observed in the Vault 2.2.2 community catalogue. "ad" is deprecated
	// but still present.
	"ad", "alicloud", "aws", "azure", "consul", "gcp", "gcpkms", "kubernetes",
	"kv", "ldap", "mongodbatlas", "nomad", "openldap", "pki", "rabbitmq",
	"ssh", "terraform", "totp", "transit",
	// Mountable on that server although the catalogue does not list them.
	"database", "generic",
	// Internal mount types.
	"cubbyhole", "identity", "system", "ns_system", "ns_identity", "ns_cubbyhole",
	// Enterprise, from the documentation, not observed.
	"kmip", "keymgmt", "transform",
)

// vaultDatabasePlugins are database plugins built into Vault.
var vaultDatabasePlugins = set(
	"cassandra-database-plugin", "couchbase-database-plugin",
	"elasticsearch-database-plugin", "hana-database-plugin",
	"influxdb-database-plugin", "mongodb-database-plugin",
	"mongodbatlas-database-plugin", "mssql-database-plugin",
	"mysql-database-plugin", "mysql-aurora-database-plugin",
	"mysql-rds-database-plugin", "mysql-legacy-database-plugin",
	"postgresql-database-plugin", "redis-database-plugin",
	"redis-elasticache-database-plugin", "redshift-database-plugin",
	"snowflake-database-plugin",
)

func set(names ...string) map[string]bool {
	m := make(map[string]bool, len(names))
	for _, n := range names {
		m[n] = true
	}
	return m
}

// knownInVault reports whether a plugin of the given catalogue type ("auth",
// "secret" or "database") and name is in the embedded lists.
func knownInVault(pluginType, name string) bool {
	switch pluginType {
	case "auth":
		return vaultAuthTypes[name]
	case "secret":
		return vaultSecretTypes[name]
	case "database":
		return vaultDatabasePlugins[name]
	}
	return false
}

// Server versions.
//
// The tool was run against OpenBao 2.0.3, 2.1.1, 2.2.2, 2.3.2, 2.4.4, 2.5.5,
// 2.6.6 and 2.7.3. Behaviour that differs between those releases is decided
// from the version the server reports, never by probing: a probe of a path
// that an older release does not have can return a misleading answer, and on
// OpenBao 2.2 a LIST of detailed-metadata makes the server's request handler
// crash.

// TestedVersions describes the range above for messages and documentation.
const TestedVersions = "OpenBao 2.0 to 2.7"

// serverVersion is a parsed "major.minor" server version.
type serverVersion struct {
	major, minor int
	known        bool
}

// parseServerVersion reads the major and minor number from a version string
// such as "2.7.3", "v2.3.0-beta1" or "2.5.5+build". Anything else yields an
// unknown version.
func parseServerVersion(v string) serverVersion {
	v = strings.TrimPrefix(strings.TrimSpace(v), "v")
	for _, c := range v {
		// A version string consists of digits, letters, dots, "+" and "-".
		// Anything else is not a version, whatever it starts with.
		if !(c >= '0' && c <= '9') && !(c >= 'a' && c <= 'z') && !(c >= 'A' && c <= 'Z') && c != '.' && c != '+' && c != '-' {
			return serverVersion{}
		}
	}
	parts := strings.SplitN(v, ".", 3)
	if len(parts) < 2 {
		return serverVersion{}
	}
	major, err1 := strconv.Atoi(parts[0])
	minor, err2 := strconv.Atoi(parts[1])
	if err1 != nil || err2 != nil || major < 0 || minor < 0 {
		return serverVersion{}
	}
	return serverVersion{major: major, minor: minor, known: true}
}

// atLeast reports whether the version is known and not older than
// major.minor. An unknown version is never "at least" anything, so that
// version-dependent features default to the conservative path.
func (v serverVersion) atLeast(major, minor int) bool {
	return v.known && (v.major > major || (v.major == major && v.minor >= minor))
}

// tested reports whether the version lies in the range the tool was run
// against.
func (v serverVersion) tested() bool {
	return v.known && v.major == 2 && v.minor <= 7
}

// VersionNote returns an empty string for a server version in the tested
// range, and otherwise a sentence that says why the results need extra care.
func VersionNote(version string) string {
	v := parseServerVersion(version)
	switch {
	case !v.known:
		return fmt.Sprintf("the server version %q could not be understood; this tool was tested against %s, and version-dependent features fall back to the most conservative behaviour", version, TestedVersions)
	case !v.tested():
		return fmt.Sprintf("the server reports version %s, which is outside the range this tool was tested against (%s); review the results with extra care", version, TestedVersions)
	}
	return ""
}

// decideVersion sets the version that version-dependent behaviour follows:
// the oldest version any part of the cluster reported. In a rolling upgrade
// a newer standby node can answer the health check while requests are
// served by an older active node, so the health check alone is not enough.
// When any reported version cannot be understood, the result is unknown,
// which selects the most conservative behaviour everywhere.
func (r *run) decideVersion() {
	distinct := map[string]bool{}
	gate := serverVersion{}
	for i, text := range r.versions {
		distinct[text] = true
		v := parseServerVersion(text)
		if !v.known {
			gate = serverVersion{}
			break
		}
		if i == 0 || gate.atLeast(v.major, v.minor) {
			gate = v // v is older than, or equal to, the oldest so far
		}
	}
	r.gate = gate
	if len(distinct) > 1 {
		names := sortedKeys(distinct)
		r.rep.Cluster.VersionsReported = names
		quoted := make([]string, len(names))
		for i, n := range names {
			quoted[i] = fmt.Sprintf("%q", n)
		}
		note := "the cluster reported more than one version (" + strings.Join(quoted, ", ") + ", from the health check, the seal status and sys/ha-status); version-dependent behaviour follows "
		if gate.known {
			note += fmt.Sprintf("the oldest, %d.%d", gate.major, gate.minor)
		} else {
			note += "the most conservative path, because one of them could not be understood"
		}
		e := r.scope("cluster.ha_status", "", "").entry()
		e.Notes = append(e.Notes, note)
	}
}
