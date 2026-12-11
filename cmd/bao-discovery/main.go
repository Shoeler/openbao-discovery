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
	"runtime/debug"
	"strconv"
	"strings"
	"syscall"
	"time"

	"openbao-discovery/internal/bao"
	"openbao-discovery/internal/discovery"
	"openbao-discovery/internal/privatefile"
	"openbao-discovery/internal/report"
	"openbao-discovery/policies"
)

// version is the tool version. The Makefiles set it at build time with
// -ldflags "-X main.version=...". A plain "go build" leaves it at "dev", so
// that a report never carries a release number the build did not have; the
// revision of the source tree is appended when the Go toolchain recorded it.
var version = "dev"

func init() {
	if version != "dev" {
		return
	}
	if info, ok := debug.ReadBuildInfo(); ok {
		for _, setting := range info.Settings {
			if setting.Key == "vcs.revision" && len(setting.Value) >= 12 {
				version = "dev+" + setting.Value[:12]
			}
		}
	}
}

const toolName = "bao-discovery"

func main() {
	os.Exit(run(os.Args[1:], os.Stdout, os.Stderr))
}

// settings are the parsed command-line flags.
type settings struct {
	addr, tokenFile, namespace, outputDir   string
	caCert, clientCert, clientKey           string
	tlsSkipVerify, useEnvProxy              bool
	timeout, maxDuration                    time.Duration
	rateLimit                               float64
	maxList, maxDetailReads, maxKVSecrets   int
	maxLeaseRequests                        int
	kvDetail, skip                          string
	includePolicyBodies, redactNames, quiet bool
	listPaths, showVersion, printPolicy     bool
	generatePolicy                          bool
}

// cleanWriter removes terminal control characters from everything written
// through it. Mount names, descriptions and error messages come from the
// server; an escape sequence in one of them must not be able to recolour,
// clear or rewrite the operator's terminal. All console output of the tool
// goes through a cleanWriter, so no print statement has to remember this.
type cleanWriter struct{ w io.Writer }

func (c cleanWriter) Write(p []byte) (int, error) {
	if _, err := io.WriteString(c.w, bao.CleanText(string(p))); err != nil {
		return 0, err
	}
	return len(p), nil
}

func run(args []string, stdout, stderr io.Writer) int {
	stdout, stderr = cleanWriter{stdout}, cleanWriter{stderr}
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
	fs.BoolVar(&s.useEnvProxy, "use-env-proxy", false, "send requests through the proxy named by HTTP_PROXY, HTTPS_PROXY and NO_PROXY. Without this flag those variables are ignored and requests go directly to the server, so that the token cannot reach a proxy unnoticed")
	fs.DurationVar(&s.timeout, "timeout", 30*time.Second, "timeout of a single request")
	fs.DurationVar(&s.maxDuration, "max-duration", 0, "stop the whole run after this long and write a partial report (0 means no limit)")
	fs.Float64Var(&s.rateLimit, "rate-limit", 20, "maximum requests per second; requests are always sent one at a time (0 means no limit)")
	fs.IntVar(&s.maxList, "max-list", 10000, "maximum number of keys accepted from a single LIST request, and maximum number of namespaces visited; a list that is cut short is reported as PARTIAL and its counts as lower bounds")
	fs.IntVar(&s.maxDetailReads, "max-detail-reads", 1000, "maximum number of items read individually per collection (for example the roles of one mount); further items are counted only, and the collector is reported as PARTIAL")
	fs.IntVar(&s.maxKVSecrets, "max-kv-secrets", 100000, "maximum number of secrets visited per KV mount")
	fs.IntVar(&s.maxLeaseRequests, "max-lease-requests", 500, "maximum number of LIST requests spent counting leases per namespace; when the budget runs out the lease count is a lower bound")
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
	if cfg.TLSSkipVerify {
		fmt.Fprintf(stderr, "[WARN] TLS certificate verification is DISABLED by %s: the identity of the server is not checked, so the token could be sent to an impostor. Use this for test systems only.\n", opts.TLSSkipVerifySource)
	}
	// Proxy variables in the environment are ignored unless the operator
	// asks for them, and when they are used the operator is told where the
	// requests, and with them the token, are going.
	proxyHost, proxyErr := bao.EnvironmentProxy(cfg.Address)
	switch {
	case s.useEnvProxy && proxyErr != nil:
		fmt.Fprintf(stderr, "%s: -use-env-proxy: %v\n", toolName, proxyErr)
		return 2
	case s.useEnvProxy && proxyHost != "":
		cfg.UseEnvironmentProxy = true
		opts.Proxy = proxyHost
		how := "The connection to the server is encrypted end to end (https), so the proxy sees the server's host name but not the token."
		if strings.HasPrefix(strings.ToLower(cfg.Address), "http://") {
			how = "The address uses plain http://, so the proxy receives the token and every response in clear text."
		}
		fmt.Fprintf(stderr, "[WARN] -use-env-proxy: all requests are sent through the proxy %s named by the environment. %s\n", proxyHost, how)
	case s.useEnvProxy:
		fmt.Fprintln(stderr, "[INFO] -use-env-proxy: the environment names no proxy for this address; requests are sent directly.")
	case proxyHost != "":
		fmt.Fprintf(stderr, "[INFO] The environment names the proxy %s for this address. It is ignored: requests are sent directly to the server. Use -use-env-proxy if the server can only be reached through the proxy.\n", proxyHost)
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
	// The default location lies below ./bao-discovery-output, which the
	// tool chose; that parent is checked too. A directory named with
	// -output-dir is the operator's choice and only checked itself.
	freshDir, err := privatefile.PrepareDir(outDir, s.outputDir == "")
	if err != nil {
		fmt.Fprintf(stderr, "%s: %v\n", toolName, err)
		return 1
	}
	logPath := filepath.Join(outDir, "requests.log")
	logFile, err := privatefile.Create(logPath, freshDir)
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
	if cfg.UseEnvironmentProxy {
		fmt.Fprintf(logFile, "# This run used -use-env-proxy: every request below was sent through the proxy %s.\n", strconv.Quote(opts.Proxy))
	}
	if cfg.TLSSkipVerify {
		fmt.Fprintf(logFile, "# TLS certificate verification was disabled by %s.\n", opts.TLSSkipVerifySource)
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
		code := generatePolicy(ctx, client, opts, stdout, stderr, logPath)
		if err := client.LogError(); err != nil {
			fmt.Fprintf(stderr, "%s: FATAL: %v. Requests were stopped; do not use the policy printed above.\n", toolName, err)
			return 1
		}
		return code
	}
	progress(fmt.Sprintf("%s %s: read-only discovery of %s", toolName, version, display))

	rep, err := discovery.Run(ctx, client, opts, discovery.ToolInfo{Name: toolName, Version: version}, cfg.Address, progress)
	if err != nil {
		fmt.Fprintf(stderr, "%s: FATAL: %v\n", toolName, err)
		fmt.Fprintf(stderr, "The requests that were sent are listed in %s\n", logPath)
		return 1
	}

	if rep.Cluster.VersionNote != "" && s.quiet {
		// Without -quiet the warning was already printed as a progress line.
		fmt.Fprintf(stderr, "[WARN] %s\n", rep.Cluster.VersionNote)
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
		if err := report.WriteFile(path, data, freshDir); err != nil {
			fmt.Fprintf(stderr, "%s: writing %s: %v\n", toolName, path, err)
			return 1
		}
	}

	logNote := "requests.log lists every request with its real path, including the names of secrets, roles and users (never values)."
	if opts.RedactNames {
		logNote = "requests.log lists every request; because of -redact-names, the names in its paths are hashed like the names in the report."
	}
	headline := "Discovery finished."
	if rep.Coverage.Aborted != "" {
		// A stopped run is not a finished one, and the first line the
		// operator reads must not say otherwise.
		headline = "Discovery stopped early; a partial report was written."
	}
	fmt.Fprintf(stdout, "\n%s\n\n%s\nOutput files (readable by the current user only):\n  %s\n  %s\n  %s\n\n%s\n"+
		"Please review report.md before sharing the directory.\n", headline, report.Console(rep), mdPath, jsonPath, logPath, logNote)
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
	fmt.Fprintf(stderr, "[INFO] Policy generated for %s and %s from %s.\n",
		discovery.Plural(len(layout.Namespaces), "namespace", "namespaces"), discovery.Plural(mounts, "mount", "mounts"), discovery.Plural(client.Stats().Total, "GET request", "GET requests"))
	fmt.Fprintf(stderr, "[INFO] The requests of this step are listed in %s (choose the directory with -output-dir).\n", logPath)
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
	if strings.EqualFold(host, "localhost") {
		return ""
	}
	if ip := net.ParseIP(host); ip != nil && ip.IsLoopback() {
		return ""
	}
	return "The address uses plain http:// and is not a loopback address: the token and all responses cross the network unencrypted. Use https:// for anything but a local test system."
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
	skipSource := "the -tls-skip-verify flag"
	if !cfg.TLSSkipVerify {
		for _, name := range []string{"BAO_SKIP_VERIFY", "VAULT_SKIP_VERIFY"} {
			v := os.Getenv(name)
			if v == "" {
				continue
			}
			b, err := strconv.ParseBool(v)
			if err != nil {
				return opts, cfg, fmt.Errorf("%s must be true or false, not %q", name, v)
			}
			cfg.TLSSkipVerify = b
			skipSource = "the environment variable " + name
			break
		}
	}
	if !cfg.TLSSkipVerify {
		skipSource = ""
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
	if s.rateLimit < 0 {
		return opts, cfg, errors.New("-rate-limit must not be negative (0 means no limit)")
	}
	if s.maxDuration < 0 {
		return opts, cfg, errors.New("-max-duration must not be negative (0 means no limit)")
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
		TLSSkipVerifySource: skipSource,
	}
	if s.maxDuration > 0 {
		opts.MaxDuration = s.maxDuration.String()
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
