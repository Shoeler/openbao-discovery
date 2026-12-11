// Command bao-discovery takes a read-only inventory of an OpenBao cluster and
// writes a report that is used to plan a migration to HashiCorp Vault
// Enterprise.
//
// The tool is meant to be run by the cluster's owner against production, so
// it is built to be easy to audit:
//
//   - It uses only the Go standard library.
//   - It can only send HTTP GET requests (see internal/bao).
//   - It never requests secret values, and it redacts sensitive-looking
//     fields from everything it stores (see internal/discovery).
//   - It never follows redirects, so the token only ever goes to the address
//     it was given.
//   - It writes every request it sends to requests.log.
//   - The complete list of API paths it can call is printed by -list-paths.
//
// Exit codes: 0 when a report was written (coverage gaps do not change the
// exit code); 1 for fatal problems such as an unreachable server or a
// rejected token; 2 for invalid command-line usage; 3 when the run was
// interrupted or hit -max-duration and the report is therefore incomplete.
package main

import (
	"bytes"
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"net"
	"net/url"
	"os"
	"os/signal"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"syscall"
	"time"

	"openbao-discovery/internal/bao"
	"openbao-discovery/internal/discovery"
	"openbao-discovery/internal/report"
	"openbao-discovery/policies"
)

// version is the tool version. It can be overridden at build time with
// -ldflags "-X main.version=...".
var version = "0.1.0"

const toolName = "bao-discovery"

func main() {
	os.Exit(run(os.Args[1:], os.Stdout, os.Stderr))
}

// settings are the parsed command-line flags.
type settings struct {
	addr, tokenFile, namespace, outputDir   string
	caCert, clientCert, clientKey           string
	tlsSkipVerify                           bool
	timeout, maxDuration                    time.Duration
	rateLimit                               float64
	maxList, maxDetailReads, maxKVSecrets   int
	maxLeaseRequests                        int
	kvDetail, skip                          string
	includePolicyBodies, redactNames, quiet bool
	listPaths, showVersion, printPolicy     bool
	generatePolicy                          bool
}

func run(args []string, stdout, stderr io.Writer) int {
	var s settings
	fs := flag.NewFlagSet(toolName, flag.ContinueOnError)
	fs.SetOutput(stderr)
	fs.StringVar(&s.addr, "addr", "", "OpenBao server address, for example https://bao.example.com:8200 (default: $BAO_ADDR, then $VAULT_ADDR)")
	fs.StringVar(&s.tokenFile, "token-file", "", "file containing the token (default: $BAO_TOKEN, then $VAULT_TOKEN). There is deliberately no flag that takes the token itself.")
	fs.StringVar(&s.namespace, "namespace", "", "namespace to start in; its child namespaces are walked recursively (default: $BAO_NAMESPACE, then $VAULT_NAMESPACE, then the root namespace)")
	fs.StringVar(&s.outputDir, "output-dir", "", "directory for report.json, report.md and requests.log (default: ./bao-discovery-output/<UTC timestamp>/)")
	fs.StringVar(&s.caCert, "ca-cert", "", "PEM file with the CA certificate(s) that signed the server certificate (default: $BAO_CACERT, then $VAULT_CACERT)")
	fs.StringVar(&s.clientCert, "client-cert", "", "PEM client certificate for listeners that require mutual TLS (default: $BAO_CLIENT_CERT, then $VAULT_CLIENT_CERT)")
	fs.StringVar(&s.clientKey, "client-key", "", "PEM private key for -client-cert (default: $BAO_CLIENT_KEY, then $VAULT_CLIENT_KEY)")
	fs.BoolVar(&s.tlsSkipVerify, "tls-skip-verify", false, "do not verify the server certificate; for test systems only (default: $BAO_SKIP_VERIFY, then $VAULT_SKIP_VERIFY)")
	fs.DurationVar(&s.timeout, "timeout", 30*time.Second, "timeout of a single request")
	fs.DurationVar(&s.maxDuration, "max-duration", 0, "stop the whole run after this long and write a partial report (0 means no limit)")
	fs.Float64Var(&s.rateLimit, "rate-limit", 20, "maximum requests per second; requests are always sent one at a time (0 means no limit)")
	fs.IntVar(&s.maxList, "max-list", 10000, "maximum number of keys accepted from a single LIST request")
	fs.IntVar(&s.maxDetailReads, "max-detail-reads", 1000, "maximum number of items read individually per collection (for example the roles of one mount); further items are counted only")
	fs.IntVar(&s.maxKVSecrets, "max-kv-secrets", 100000, "maximum number of secrets visited per KV mount")
	fs.IntVar(&s.maxLeaseRequests, "max-lease-requests", 500, "maximum number of LIST requests spent counting leases per namespace")
	fs.StringVar(&s.kvDetail, "kv-detail", "summary", "\"summary\" records counts per KV mount; \"paths\" additionally records every secret path (never values)")
	fs.BoolVar(&s.includePolicyBodies, "include-policy-bodies", true, "store the text of ACL and password policies in the report")
	fs.BoolVar(&s.redactNames, "redact-names", false, "replace names of secret paths, roles, users, groups and keys with truncated SHA-256 hashes")
	fs.StringVar(&s.skip, "skip", "", "comma-separated areas to skip: "+strings.Join(discovery.SkippableAreas, ", "))
	fs.BoolVar(&s.quiet, "quiet", false, "do not print progress messages")
	fs.BoolVar(&s.listPaths, "list-paths", false, "print every API path the tool can request, and what it never requests, then exit")
	fs.BoolVar(&s.printPolicy, "print-policy", false, "print the static part of the ACL policy for the discovery token (policies/bao-discovery.hcl: cluster, sys/ and identity/ paths, no mounts), then exit without contacting the server")
	fs.BoolVar(&s.generatePolicy, "generate-policy", false, "print a complete least-privilege ACL policy for the discovery token, with exact rules for every existing mount, then exit. Reads only sys/namespaces, sys/mounts and sys/auth in every namespace (GET requests), using a token that may read them")
	fs.BoolVar(&s.showVersion, "version", false, "print the version and exit")
	fs.Usage = func() {
		fmt.Fprintf(stderr, "Usage: %s [flags]\n\nTakes a read-only inventory of an OpenBao cluster. The token is read from\n$BAO_TOKEN, $VAULT_TOKEN or -token-file and is never printed or stored.\n\nFlags:\n", toolName)
		fs.PrintDefaults()
	}
	if err := fs.Parse(args); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return 0
		}
		return 2
	}
	if fs.NArg() > 0 {
		fmt.Fprintf(stderr, "%s: unexpected argument %q\n", toolName, fs.Arg(0))
		return 2
	}
	if s.showVersion {
		fmt.Fprintf(stdout, "%s %s (report schema %s)\n", toolName, version, discovery.SchemaVersion)
		return 0
	}
	if s.listPaths {
		printPaths(stdout)
		return 0
	}
	if s.printPolicy {
		fmt.Fprint(stdout, policies.Discovery)
		return 0
	}

	opts, cfg, err := resolve(&s)
	if err != nil {
		fmt.Fprintf(stderr, "%s: %v\n", toolName, err)
		return 2
	}

	display := bao.DisplayAddress(cfg.Address)
	if warning := addressWarning(cfg.Address); warning != "" {
		fmt.Fprintf(stderr, "[WARN] %s\n", warning)
	}

	// Create the output directory before contacting the server, so that the
	// request log exists from the very first request.
	started := time.Now().UTC()
	outDir := s.outputDir
	if outDir == "" {
		suffix := ""
		if s.generatePolicy {
			suffix = "-policy"
		}
		outDir = filepath.Join("bao-discovery-output", started.Format("20060102T150405Z")+suffix)
	}
	if err := prepareOutputDir(outDir); err != nil {
		fmt.Fprintf(stderr, "%s: %v\n", toolName, err)
		return 1
	}
	logPath := filepath.Join(outDir, "requests.log")
	logFile, err := openPrivate(logPath)
	if err != nil {
		fmt.Fprintf(stderr, "%s: creating request log: %v\n", toolName, err)
		return 1
	}
	defer logFile.Close()
	fmt.Fprint(logFile, bao.RequestLogHeader)
	if opts.RedactNames && !s.generatePolicy {
		fmt.Fprint(logFile, "# This run used -redact-names: names of secrets, roles, users, groups and keys in the paths\n"+
			"# below are replaced by the same hashes as in the report. The real paths were requested.\n")
	}
	cfg.RequestLog = logFile

	client, err := bao.New(cfg)
	if err != nil {
		fmt.Fprintf(stderr, "%s: %v\n", toolName, err)
		return 2
	}

	// Ctrl-C and -max-duration cancel the context. Collection then stops and
	// whatever was gathered is still written, marked as incomplete.
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	if s.maxDuration > 0 {
		var cancel context.CancelFunc
		ctx, cancel = context.WithTimeout(ctx, s.maxDuration)
		defer cancel()
	}

	progress := func(msg string) {
		if !s.quiet {
			fmt.Fprintln(stderr, msg)
		}
	}
	if s.generatePolicy {
		return generatePolicy(ctx, client, opts, stdout, stderr, logPath)
	}
	progress(fmt.Sprintf("%s %s: read-only discovery of %s", toolName, version, display))

	rep, err := discovery.Run(ctx, client, opts, discovery.ToolInfo{Name: toolName, Version: version}, cfg.Address, progress)
	if err != nil {
		fmt.Fprintf(stderr, "%s: FATAL: %v\n", toolName, err)
		fmt.Fprintf(stderr, "The requests that were sent are listed in %s\n", logPath)
		return 1
	}

	jsonBytes, err := report.JSON(rep)
	if err != nil {
		fmt.Fprintf(stderr, "%s: encoding report: %v\n", toolName, err)
		return 1
	}
	mdBytes := []byte(report.Markdown(rep))
	// Final safety net: refuse to write a report that contains the token.
	// This cannot happen by design (the token is only ever placed in a
	// request header), but the check is cheap. Very short tokens such as the
	// development-mode token "root" are skipped because they occur as
	// ordinary words.
	if len(cfg.Token) >= 16 && (bytes.Contains(jsonBytes, []byte(cfg.Token)) || bytes.Contains(mdBytes, []byte(cfg.Token))) {
		fmt.Fprintf(stderr, "%s: FATAL: the generated report contains the token; nothing was written. Please report this as a bug.\n", toolName)
		return 1
	}
	jsonPath := filepath.Join(outDir, "report.json")
	mdPath := filepath.Join(outDir, "report.md")
	for path, data := range map[string][]byte{jsonPath: jsonBytes, mdPath: mdBytes} {
		if err := report.WriteFile(path, data); err != nil {
			fmt.Fprintf(stderr, "%s: writing %s: %v\n", toolName, path, err)
			return 1
		}
	}

	logNote := "requests.log lists every request with its real path, including the names of secrets, roles and users (never values)."
	if opts.RedactNames {
		logNote = "requests.log lists every request; because of -redact-names, the names in its paths are hashed like the names in the report."
	}
	fmt.Fprintf(stdout, "\nDiscovery finished.\n\n%s\nOutput files (readable by the current user only):\n  %s\n  %s\n  %s\n\n%s\n"+
		"Please review report.md before sharing the directory.\n", report.Console(rep), mdPath, jsonPath, logPath, logNote)
	if rep.Coverage.Aborted != "" {
		return 3
	}
	return 0
}

// generatePolicy implements -generate-policy: it reads the namespace and
// mount tables and prints a policy with exact rules per mount.
func generatePolicy(ctx context.Context, client *bao.Client, opts discovery.Options, stdout, stderr io.Writer, logPath string) int {
	layout, err := discovery.CollectLayout(ctx, client, opts.StartNamespace, opts.MaxList)
	if err != nil {
		fmt.Fprintf(stderr, "%s: FATAL: %v\n", toolName, err)
		fmt.Fprintf(stderr, "The requests that were sent are listed in %s\n", logPath)
		return 1
	}
	policy, warnings, err := discovery.GeneratePolicy(layout)
	if err != nil {
		fmt.Fprintf(stderr, "%s: FATAL: %v\n", toolName, err)
		return 1
	}
	fmt.Fprint(stdout, policy)
	mounts := 0
	for _, ns := range layout.Namespaces {
		mounts += len(ns.Secrets) + len(ns.Auth)
	}
	fmt.Fprintf(stderr, "[INFO] Policy generated for %d namespace(s) and %d mount(s) from %d GET requests, listed in %s\n",
		len(layout.Namespaces), mounts, client.Stats().Total, logPath)
	for _, w := range warnings {
		fmt.Fprintf(stderr, "[WARN] %s\n", w)
	}
	fmt.Fprintln(stderr, "[INFO] Review the policy, write it with \"bao policy write bao-discovery <file>\", and create the discovery token from it with -no-default-policy.")
	return 0
}

// addressWarning returns a warning when the token would travel unencrypted
// over a network: the address uses plain HTTP and is not a loopback address.
func addressWarning(address string) string {
	u, err := url.Parse(address)
	if err != nil || !strings.EqualFold(u.Scheme, "http") {
		return ""
	}
	host := u.Hostname()
	if host == "localhost" || strings.HasSuffix(host, ".localhost") {
		return ""
	}
	if ip := net.ParseIP(host); ip != nil && ip.IsLoopback() {
		return ""
	}
	return "The address uses plain http:// and is not a loopback address: the token and all responses cross the network unencrypted. Use https:// for anything but a local test system."
}

// prepareOutputDir creates the output directory with owner-only permissions.
// An existing directory is accepted only when it is already private: the
// tool does not change the permissions of a directory it did not create,
// and it does not write a report where other users of the machine can read
// the file names or replace the files.
func prepareOutputDir(dir string) error {
	info, err := os.Stat(dir)
	switch {
	case errors.Is(err, os.ErrNotExist):
		if err := os.MkdirAll(dir, 0o700); err != nil {
			return fmt.Errorf("creating output directory: %w", err)
		}
		// MkdirAll is subject to the umask only in the restrictive
		// direction, but be explicit for the directory that holds the files.
		return os.Chmod(dir, 0o700)
	case err != nil:
		return fmt.Errorf("checking output directory: %w", err)
	case !info.IsDir():
		return fmt.Errorf("output path %s exists and is not a directory", dir)
	}
	if runtime.GOOS != "windows" && info.Mode().Perm()&0o077 != 0 {
		return fmt.Errorf("output directory %s already exists and is accessible to other users (mode %04o). "+
			"Run \"chmod 700 %s\" or choose a new directory with -output-dir", dir, info.Mode().Perm(), dir)
	}
	return nil
}

// openPrivate creates or truncates a file and makes sure it is readable by
// the current user only, also when the file already existed with wider
// permissions (the mode given to OpenFile applies only to new files).
func openPrivate(path string) (*os.File, error) {
	f, err := os.OpenFile(path, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, 0o600)
	if err != nil {
		return nil, err
	}
	if err := f.Chmod(0o600); err != nil && runtime.GOOS != "windows" {
		f.Close()
		return nil, err
	}
	return f, nil
}

// resolve combines flags and environment variables into the options for the
// discovery run and the configuration of the API client.
func resolve(s *settings) (discovery.Options, bao.Config, error) {
	var opts discovery.Options
	var cfg bao.Config

	cfg.Address = firstNonEmpty(s.addr, os.Getenv("BAO_ADDR"), os.Getenv("VAULT_ADDR"))
	if cfg.Address == "" {
		return opts, cfg, errors.New("no server address: set -addr or BAO_ADDR")
	}
	if u, err := url.Parse(cfg.Address); err != nil || u.Host == "" || (u.Scheme != "http" && u.Scheme != "https") {
		// The address itself is not echoed: it may contain credentials.
		return opts, cfg, errors.New("the server address must look like https://host:port")
	}
	if s.tokenFile != "" {
		raw, err := os.ReadFile(s.tokenFile)
		if err != nil {
			return opts, cfg, fmt.Errorf("reading -token-file: %w", err)
		}
		cfg.Token = strings.TrimSpace(string(raw))
	} else {
		cfg.Token = strings.TrimSpace(firstNonEmpty(os.Getenv("BAO_TOKEN"), os.Getenv("VAULT_TOKEN")))
	}
	if cfg.Token == "" {
		return opts, cfg, errors.New("no token: set BAO_TOKEN or use -token-file")
	}
	cfg.CACertFile = firstNonEmpty(s.caCert, os.Getenv("BAO_CACERT"), os.Getenv("VAULT_CACERT"))
	cfg.ClientCertFile = firstNonEmpty(s.clientCert, os.Getenv("BAO_CLIENT_CERT"), os.Getenv("VAULT_CLIENT_CERT"))
	cfg.ClientKeyFile = firstNonEmpty(s.clientKey, os.Getenv("BAO_CLIENT_KEY"), os.Getenv("VAULT_CLIENT_KEY"))
	cfg.TLSSkipVerify = s.tlsSkipVerify
	if !cfg.TLSSkipVerify {
		if v := firstNonEmpty(os.Getenv("BAO_SKIP_VERIFY"), os.Getenv("VAULT_SKIP_VERIFY")); v != "" {
			b, err := strconv.ParseBool(v)
			if err != nil {
				return opts, cfg, fmt.Errorf("BAO_SKIP_VERIFY must be true or false, not %q", v)
			}
			cfg.TLSSkipVerify = b
		}
	}
	cfg.Timeout = s.timeout
	cfg.RateLimit = s.rateLimit
	cfg.MaxList = s.maxList
	cfg.UserAgent = toolName + "/" + version

	if s.kvDetail != "summary" && s.kvDetail != "paths" {
		return opts, cfg, fmt.Errorf("-kv-detail must be \"summary\" or \"paths\", not %q", s.kvDetail)
	}
	for name, v := range map[string]int{"-max-list": s.maxList, "-max-detail-reads": s.maxDetailReads, "-max-kv-secrets": s.maxKVSecrets, "-max-lease-requests": s.maxLeaseRequests} {
		if v < 1 {
			return opts, cfg, fmt.Errorf("%s must be at least 1", name)
		}
	}
	if s.timeout <= 0 {
		return opts, cfg, errors.New("-timeout must be positive")
	}
	skip := []string{}
	for _, area := range strings.Split(s.skip, ",") {
		area = strings.TrimSpace(area)
		if area == "" {
			continue
		}
		known := false
		for _, k := range discovery.SkippableAreas {
			known = known || k == area
		}
		if !known {
			return opts, cfg, fmt.Errorf("-skip: unknown area %q (known areas: %s)", area, strings.Join(discovery.SkippableAreas, ", "))
		}
		skip = append(skip, area)
	}

	opts = discovery.Options{
		StartNamespace:      strings.Trim(firstNonEmpty(s.namespace, os.Getenv("BAO_NAMESPACE"), os.Getenv("VAULT_NAMESPACE")), "/"),
		KVDetail:            s.kvDetail,
		IncludePolicyBodies: s.includePolicyBodies,
		RedactNames:         s.redactNames,
		MaxList:             s.maxList,
		MaxDetailReads:      s.maxDetailReads,
		MaxKVSecrets:        s.maxKVSecrets,
		MaxLeaseRequests:    s.maxLeaseRequests,
		RateLimit:           s.rateLimit,
		TimeoutSeconds:      s.timeout.Seconds(),
		Skip:                skip,
		TLSSkipVerify:       cfg.TLSSkipVerify,
	}
	return opts, cfg, nil
}

// printPaths prints the endpoint catalogue in a plain, greppable form.
func printPaths(w io.Writer) {
	fmt.Fprintln(w, "Every request is an HTTP GET. LIST means GET with the query parameter list=true.")
	fmt.Fprintln(w, "Paths are relative to <address>/v1/. {mount} is a mount path taken from sys/mounts or sys/auth.")
	fmt.Fprintln(w)
	for _, e := range discovery.Catalog {
		kind := string(e.Scope)
		if e.MountType != "" {
			kind += ": " + e.MountType
		}
		fmt.Fprintf(w, "%-4s %-45s [%s]\n     %s\n", e.Op, e.Template, kind, e.Purpose)
	}
	fmt.Fprintln(w, "\nNever requested:")
	for _, n := range discovery.NeverRead {
		fmt.Fprintf(w, "  - %s\n", strings.ReplaceAll(n, "`", ""))
	}
}

func firstNonEmpty(values ...string) string {
	for _, v := range values {
		if v != "" {
			return v
		}
	}
	return ""
}
