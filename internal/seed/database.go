package seed

import "fmt"

const databaseMount = "database"

// seedDatabase configures the database secrets engine.
//
// The connection "lab-postgres" points at the PostgreSQL instance that
// lab/up.sh deploys inside the kind cluster, so OpenBao verifies it for
// real, creates real database users for the dynamic role and really rotates
// the passwords of the static roles.
//
// The administrative ("root") credential of the connection is intentionally
// not rotated: the seeder has to be able to write the same connection again
// on the next run.
func (s *Seeder) seedDatabase() {
	if !s.hasPlugin("database", "postgresql-database-plugin") {
		s.skipf("The PostgreSQL database plugin is not available on this server.")
		return
	}
	if !s.ensureSecretsMount(s.root, mountSpec{
		Path: databaseMount, Type: "database",
		Description: "Lab: dynamic and static database credentials",
		Config:      map[string]any{"default_lease_ttl": "1h", "max_lease_ttl": "168h"},
	}) {
		return
	}

	connectionOK := s.put(s.root, "Database connections", databaseMount+"/config/lab-postgres", map[string]any{
		"plugin_name": "postgresql-database-plugin",
		"connection_url": fmt.Sprintf("postgresql://{{username}}:{{password}}@%s/%s?sslmode=disable",
			s.cfg.PostgresHost, s.cfg.PostgresDatabase),
		"username":                s.cfg.PostgresAdminUser,
		"password":                s.cfg.PostgresAdminPassword,
		"allowed_roles":           []string{"readonly", "readwrite-short", "reporting-static", "billing-static"},
		"max_open_connections":    4,
		"max_connection_lifetime": "300s",
		"password_policy":         "legacy-db-compatible",
		"username_template":       "",
	})

	// A second connection to a database that does not exist. Real clusters
	// often contain connections that can no longer be verified; discovery
	// must report them without trying to connect.
	if s.hasPlugin("database", "mysql-database-plugin") {
		s.put(s.root, "Database connections", databaseMount+"/config/decommissioned-mysql", map[string]any{
			"plugin_name":       "mysql-database-plugin",
			"connection_url":    "{{username}}:{{password}}@tcp(mysql-orders.lab.example.test:3306)/",
			"username":          "bao_admin",
			"password":          "FAKE-mysql-admin-password",
			"allowed_roles":     []string{"orders-legacy"},
			"verify_connection": false,
		})
		s.put(s.root, "Database dynamic roles", databaseMount+"/roles/orders-legacy", map[string]any{
			"db_name":             "decommissioned-mysql",
			"creation_statements": []string{"CREATE USER '{{name}}'@'%' IDENTIFIED BY '{{password}}';", "GRANT SELECT ON orders.* TO '{{name}}'@'%';"},
			"default_ttl":         "1h",
			"max_ttl":             "24h",
		})
	}

	if !connectionOK {
		s.warnf("The PostgreSQL connection could not be configured; roles and credentials that depend on it are skipped. Is the 'postgres' deployment in namespace 'lab-postgres' running?")
		return
	}

	s.put(s.root, "Database dynamic roles", databaseMount+"/roles/readonly", map[string]any{
		"db_name": "lab-postgres",
		"creation_statements": []string{
			`CREATE ROLE "{{name}}" WITH LOGIN PASSWORD '{{password}}' VALID UNTIL '{{expiration}}';`,
			`GRANT SELECT ON ALL TABLES IN SCHEMA public TO "{{name}}";`,
		},
		"revocation_statements": []string{`DROP ROLE IF EXISTS "{{name}}";`},
		// Long TTLs keep the sample leases alive while the lab is in use.
		"default_ttl": "72h",
		"max_ttl":     "168h",
	})
	s.put(s.root, "Database dynamic roles", databaseMount+"/roles/readwrite-short", map[string]any{
		"db_name": "lab-postgres",
		"creation_statements": []string{
			`CREATE ROLE "{{name}}" WITH LOGIN PASSWORD '{{password}}' VALID UNTIL '{{expiration}}';`,
			`GRANT SELECT, INSERT, UPDATE, DELETE ON ALL TABLES IN SCHEMA public TO "{{name}}";`,
		},
		"default_ttl": "15m",
		"max_ttl":     "1h",
	})

	// Static roles take over existing database accounts (created by
	// lab/postgres.yaml) and rotate their passwords. Creating a static role
	// rotates the password immediately, so an existing role is left alone.
	s.create(s.root, "Database static roles", databaseMount+"/static-roles/reporting-static", map[string]any{
		"db_name": "lab-postgres", "username": "svc_reporting_static", "rotation_period": "24h",
	})
	s.create(s.root, "Database static roles", databaseMount+"/static-roles/billing-static", map[string]any{
		"db_name": "lab-postgres", "username": "svc_billing_static", "rotation_period": "720h",
		"rotation_statements": []string{`ALTER USER "{{name}}" WITH PASSWORD '{{password}}';`},
	})
}

// seedDatabaseLeases makes sure a couple of dynamic database credentials
// (and therefore leases) exist. It is called from seedTokens, after
// everything else is configured.
func (s *Seeder) seedDatabaseLeases() {
	const (
		category = "Database credential leases"
		wanted   = 2
	)
	if !s.hasPlugin("database", "postgresql-database-plugin") {
		return
	}
	if exists, _ := s.root.Exists(databaseMount + "/roles/readonly"); !exists {
		return
	}
	leases, err := s.root.List("sys/leases/lookup/" + databaseMount + "/creds/readonly")
	if err != nil {
		s.failf("%s: %v", category, err)
		return
	}
	for i := 0; i < wanted; i++ {
		if i < len(leases) {
			s.sum.Add(category, false)
			continue
		}
		if _, err := s.root.Read(databaseMount + "/creds/readonly"); err != nil {
			s.failf("%s: %v", category, err)
			return
		}
		s.sum.Add(category, true)
	}
}
