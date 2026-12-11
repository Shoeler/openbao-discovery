package discovery

// This file holds the tool's knowledge of which plugin names ship with
// HashiCorp Vault. It is used only to raise "verify" findings: a mount type
// or database plugin that is not in these lists is flagged for a manual
// check against the release notes of the target Vault Enterprise version.
// The lists were compiled from the Vault 1.x documentation and are not
// guaranteed to be complete or current, which is why findings based on them
// are always phrased as something to verify.

// vaultAuthTypes are auth method types built into Vault.
var vaultAuthTypes = set(
	"alicloud", "approle", "aws", "azure", "cert", "cf", "gcp", "github",
	"jwt", "kerberos", "kubernetes", "ldap", "oci", "oidc", "okta", "radius",
	"token", "userpass", "saml",
)

// vaultSecretTypes are secrets engine types built into Vault. The internal
// mount types are included so that they are never flagged.
var vaultSecretTypes = set(
	"alicloud", "aws", "azure", "consul", "cubbyhole", "database", "gcp",
	"gcpkms", "identity", "kubernetes", "kv", "ldap", "mongodbatlas", "nomad",
	"openldap", "pki", "rabbitmq", "ssh", "system", "terraform", "totp",
	"transit", "kmip", "keymgmt", "transform", "generic", "ns_system",
	"ns_identity", "ns_cubbyhole",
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
