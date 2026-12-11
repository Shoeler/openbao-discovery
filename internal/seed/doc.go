// Package seed fills a throwaway OpenBao cluster with varied, obviously fake
// test data so that the read-only bao-discovery tool has something realistic
// to inspect.
//
// This package is the only code in the repository that writes to OpenBao.
// The discovery tool itself never writes. To make it hard to point the
// seeder at a real cluster by accident, [CheckAddress] refuses any address
// that is not a loopback address unless the caller explicitly overrides the
// check (the -i-know-this-is-not-production flag of cmd/bao-seed).
//
// The seeder is idempotent: every step first looks at what already exists and
// only creates what is missing, so it can be run repeatedly against the same
// cluster. It uses the Go standard library only and talks to OpenBao through
// the plain HTTP API.
//
// The data set is defined in code, one file per area:
//
//	namespaces.go   namespaces and the content inside them
//	policies.go     ACL policies and password policies
//	kv.go           KV version 2 and version 1 mounts and secrets
//	transit.go      transit keys
//	pki.go          root and intermediate certificate authorities
//	database.go     database secrets engine against the lab PostgreSQL
//	engines.go      SSH, TOTP, Kubernetes and RabbitMQ secrets engines
//	auth.go         auth methods, roles and users
//	identity.go     entities, groups, aliases, OIDC provider, login MFA
//	system.go       quotas, mount tuning, miscellaneous system configuration
//	tokens.go       live tokens and the least-privilege discovery token
package seed
