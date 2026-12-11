// Command bao-seed fills the bao-discovery test lab with fake data.
//
// It is the only program in this repository that WRITES to OpenBao. The
// discovery tool (cmd/bao-discovery) is strictly read-only; bao-seed exists
// so that there is something for it to discover in a throwaway lab.
//
// Because it writes mounts, policies, users and tokens, bao-seed refuses to
// run against anything but a loopback address (localhost, 127.0.0.0/8, ::1)
// unless the flag -i-know-this-is-not-production is given. Never run it
// against a cluster you care about.
//
// Typical use, through the lab wrapper script:
//
//	make lab-up     # create the lab cluster
//	make lab-seed   # build and run bao-seed against it
//
// Direct use:
//
//	bin/bao-seed -addr http://127.0.0.1:8200 -token-file lab/.state/root-token
//
// The program is idempotent: it can be run again at any time, creates only
// what is missing and prints, per kind of object, how many it found and how
// many it created.
package main

import (
	"errors"
	"flag"
	"fmt"
	"os"
	"strings"

	"openbao-discovery/internal/seed"
)

func main() {
	os.Exit(run())
}

func run() int {
	cfg := seed.Config{Out: os.Stdout}
	var tokenFile, kubernetesJWTFile string

	flags := flag.NewFlagSet("bao-seed", flag.ContinueOnError)
	flags.Usage = func() {
		fmt.Fprintf(flags.Output(), `bao-seed fills a throwaway OpenBao lab cluster with fake test data.

WARNING: this program writes to OpenBao. It refuses to run unless the address
is localhost or a loopback IP address, or -%s is given.

Usage:
  bao-seed [flags]

Flags:
`, seed.OverrideFlagName)
		flags.PrintDefaults()
	}

	flags.StringVar(&cfg.Addr, "addr", envOr("BAO_ADDR", "http://127.0.0.1:8200"),
		"OpenBao API address (default from BAO_ADDR)")
	flags.StringVar(&tokenFile, "token-file", "",
		"file containing a root or administrative token; when empty, the BAO_TOKEN environment variable is used")
	flags.BoolVar(&cfg.AllowNonLoopback, seed.OverrideFlagName, false,
		"allow an address that is not localhost or a loopback IP; only for disposable test clusters")
	flags.StringVar(&cfg.StateDir, "state-dir", "lab/.state",
		"directory for generated credentials (discovery token, namespace keys)")
	flags.StringVar(&cfg.PostgresHost, "postgres-host", "postgres.lab-postgres.svc.cluster.local:5432",
		"host:port of the lab PostgreSQL as seen from the OpenBao pods")
	flags.StringVar(&cfg.PostgresDatabase, "postgres-database", "labdb", "PostgreSQL database name")
	flags.StringVar(&cfg.PostgresAdminUser, "postgres-admin-user", "bao_admin", "PostgreSQL administrative user (see lab/postgres.yaml)")
	flags.StringVar(&cfg.PostgresAdminPassword, "postgres-admin-password", "lab-only-not-a-real-password", "PostgreSQL administrative password (see lab/postgres.yaml)")
	flags.StringVar(&kubernetesJWTFile, "kubernetes-jwt-file", "",
		"optional file with a Kubernetes service account token of the lab cluster, used for one login through the Kubernetes auth method")

	if err := flags.Parse(os.Args[1:]); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return 0
		}
		return 2
	}
	if flags.NArg() > 0 {
		fmt.Fprintf(os.Stderr, "[FAIL] Unexpected argument %q. Run 'bao-seed -h' for usage.\n", flags.Arg(0))
		return 2
	}

	cfg.Token = strings.TrimSpace(os.Getenv("BAO_TOKEN"))
	if tokenFile != "" {
		raw, err := os.ReadFile(tokenFile)
		if err != nil {
			fmt.Fprintf(os.Stderr, "[FAIL] Cannot read the token file: %v\n", err)
			return 1
		}
		cfg.Token = strings.TrimSpace(string(raw))
	}
	if kubernetesJWTFile != "" {
		raw, err := os.ReadFile(kubernetesJWTFile)
		if err != nil {
			fmt.Fprintf(os.Stderr, "[FAIL] Cannot read the Kubernetes token file: %v\n", err)
			return 1
		}
		cfg.KubernetesJWT = strings.TrimSpace(string(raw))
	}

	seeder, err := seed.New(cfg)
	if err != nil {
		fmt.Fprintf(os.Stderr, "[FAIL] %v\n", err)
		return 1
	}
	if err := seeder.Run(); err != nil {
		fmt.Fprintf(os.Stderr, "[FAIL] %v\n", err)
		return 1
	}
	return 0
}

// envOr returns the value of the environment variable key, or fallback when
// it is unset or empty.
func envOr(key, fallback string) string {
	if value := strings.TrimSpace(os.Getenv(key)); value != "" {
		return value
	}
	return fallback
}
