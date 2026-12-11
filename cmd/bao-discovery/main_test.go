package main

import (
	"bytes"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
)

// minimalServer answers the pre-flight requests and returns the empty 404
// for everything else, which the tool treats as "nothing configured".
func minimalServer(t *testing.T, token string) *httptest.Server {
	t.Helper()
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodGet {
			t.Errorf("non-GET request: %s %s", r.Method, r.URL.Path)
		}
		switch {
		case r.URL.Path == "/v1/sys/health":
			fmt.Fprint(w, `{"initialized":true,"sealed":false,"version":"2.7.3"}`)
		case r.Header.Get("X-Vault-Token") != token:
			w.WriteHeader(403)
			fmt.Fprint(w, `{"errors":["permission denied"]}`)
		case r.URL.Path == "/v1/auth/token/lookup-self":
			fmt.Fprintf(w, `{"data":{"id":%q,"policies":["bao-discovery"]}}`, token)
		default:
			w.WriteHeader(404)
			fmt.Fprint(w, `{"errors":[]}`)
		}
	}))
	t.Cleanup(srv.Close)
	return srv
}

func clearEnv(t *testing.T) {
	for _, k := range []string{"BAO_ADDR", "VAULT_ADDR", "BAO_TOKEN", "VAULT_TOKEN", "BAO_NAMESPACE", "VAULT_NAMESPACE", "BAO_CACERT", "VAULT_CACERT", "BAO_SKIP_VERIFY", "VAULT_SKIP_VERIFY"} {
		t.Setenv(k, "")
	}
}

func TestEndToEndWritesPrivateFilesWithoutToken(t *testing.T) {
	clearEnv(t)
	const token = "s.a-very-secret-token-value-1234567890"
	srv := minimalServer(t, token)
	out := filepath.Join(t.TempDir(), "out")
	t.Setenv("BAO_ADDR", srv.URL)
	t.Setenv("BAO_TOKEN", token)

	var stdout, stderr bytes.Buffer
	if code := run([]string{"-output-dir", out, "-rate-limit", "0"}, &stdout, &stderr); code != 0 {
		t.Fatalf("exit code %d, stderr: %s", code, stderr.String())
	}
	dir, err := os.Stat(out)
	if err != nil || dir.Mode().Perm() != 0o700 {
		t.Errorf("output directory must have mode 0700, got %v (%v)", dir.Mode().Perm(), err)
	}
	for _, name := range []string{"report.json", "report.md", "requests.log"} {
		path := filepath.Join(out, name)
		info, err := os.Stat(path)
		if err != nil {
			t.Fatalf("%s was not written: %v", name, err)
		}
		if info.Mode().Perm() != 0o600 {
			t.Errorf("%s must have mode 0600, got %v", name, info.Mode().Perm())
		}
		data, _ := os.ReadFile(path)
		if bytes.Contains(data, []byte(token)) {
			t.Errorf("%s contains the token", name)
		}
		if !strings.Contains(stdout.String(), path) {
			t.Errorf("stdout does not mention %s", path)
		}
	}
	if strings.Contains(stdout.String()+stderr.String(), token) {
		t.Errorf("the token was printed")
	}
	log, _ := os.ReadFile(filepath.Join(out, "requests.log"))
	if !strings.Contains(string(log), `op=GET namespace="root" path="sys/mounts" status=404`) {
		t.Errorf("requests.log does not record requests as expected:\n%s", log)
	}
}

func TestExitCodes(t *testing.T) {
	clearEnv(t)
	srv := minimalServer(t, "right-token")
	var stdout, stderr bytes.Buffer

	t.Setenv("BAO_ADDR", srv.URL)
	t.Setenv("BAO_TOKEN", "wrong-token")
	if code := run([]string{"-output-dir", filepath.Join(t.TempDir(), "out"), "-quiet"}, &stdout, &stderr); code != 1 {
		t.Errorf("rejected token: exit code %d, want 1", code)
	}
	if !strings.Contains(stderr.String(), "FATAL") || strings.Contains(stderr.String(), "wrong-token") {
		t.Errorf("unexpected stderr: %s", stderr.String())
	}

	t.Setenv("BAO_ADDR", "http://127.0.0.1:1")
	if code := run([]string{"-output-dir", filepath.Join(t.TempDir(), "out"), "-quiet", "-timeout", "2s"}, &stdout, &stderr); code != 1 {
		t.Errorf("unreachable server: exit code %d, want 1", code)
	}

	t.Setenv("BAO_TOKEN", "")
	if code := run([]string{"-output-dir", filepath.Join(t.TempDir(), "out")}, &stdout, &stderr); code != 2 {
		t.Errorf("missing token: exit code %d, want 2", code)
	}
	if code := run([]string{"-kv-detail", "everything"}, &stdout, &stderr); code != 2 {
		t.Errorf("bad -kv-detail: exit code %d, want 2", code)
	}
}

func TestInformationalFlags(t *testing.T) {
	var stdout, stderr bytes.Buffer
	if code := run([]string{"-version"}, &stdout, &stderr); code != 0 || !strings.Contains(stdout.String(), "bao-discovery") {
		t.Errorf("-version: code %d, output %q", code, stdout.String())
	}
	stdout.Reset()
	if code := run([]string{"-list-paths"}, &stdout, &stderr); code != 0 || !strings.Contains(stdout.String(), "sys/mounts") || !strings.Contains(stdout.String(), "Never requested") {
		t.Errorf("-list-paths output unexpected")
	}
	stdout.Reset()
	if code := run([]string{"-print-policy"}, &stdout, &stderr); code != 0 || !strings.Contains(stdout.String(), `path "sys/mounts"`) ||
		strings.Contains(stdout.String(), `path "+/`) {
		t.Errorf("-print-policy output unexpected")
	}
}

// routeServer answers GET requests from a table keyed by "<OP> <path>",
// where OP is GET or LIST. A value starting with "status:" sets the status
// code, a value starting with "redirect:" answers with a 307 to that URL,
// and a missing route is the empty 404 that means "nothing here".
func routeServer(t *testing.T, routes map[string]string) (*httptest.Server, *[]string) {
	t.Helper()
	var requests []string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		op := "GET"
		if r.URL.Query().Get("list") == "true" {
			op = "LIST"
		}
		key := op + " " + strings.TrimPrefix(r.URL.Path, "/v1/")
		requests = append(requests, r.Method+" "+key)
		body, ok := routes[key]
		if r.Header.Get("X-Vault-Namespace") != "" && key == "LIST sys/namespaces" {
			ok = false // the child namespace has no children of its own
		}
		switch {
		case !ok:
			w.WriteHeader(404)
			fmt.Fprint(w, `{"errors":[]}`)
		case strings.HasPrefix(body, "redirect:"):
			w.Header().Set("Location", strings.TrimPrefix(body, "redirect:"))
			w.WriteHeader(307)
		case strings.HasPrefix(body, "status:"):
			var code int
			fmt.Sscanf(body, "status:%d", &code)
			w.WriteHeader(code)
			fmt.Fprint(w, `{"errors":["permission denied for path kv/metadata/payroll"]}`)
		default:
			fmt.Fprint(w, body)
		}
	}))
	t.Cleanup(srv.Close)
	return srv, &requests
}

func namedRoutes() map[string]string {
	return map[string]string{
		"GET sys/health":                                        `{"initialized":true,"sealed":false,"version":"2.7.3"}`,
		"GET auth/token/lookup-self":                            `{"data":{"policies":["bao-discovery"]}}`,
		"GET sys/mounts":                                        `{"data":{"kv/":{"type":"kv","options":{"version":"2"}},"old/":{"type":"kv","options":{"version":"1"}},"db/":{"type":"database"},"odd+name/":{"type":"transit"}}}`,
		"GET sys/auth":                                          `{"data":{"approle/":{"type":"approle"},"token/":{"type":"token"}}}`,
		"LIST sys/namespaces":                                   `{"data":{"keys":["team-a/"],"key_info":{"team-a/":{"locked":false}}}}`,
		"LIST kv/detailed-metadata/":                            `{"data":{"keys":["payroll","hr/"],"key_info":{"payroll":{"current_version":1}}}}`,
		"LIST kv/detailed-metadata/hr/":                         `status:403`,
		"LIST kv/metadata/hr/":                                  `status:403`,
		"LIST auth/approle/role":                                `{"data":{"keys":["deploy-bot"]}}`,
		"GET auth/approle/role/deploy-bot":                      `status:403`,
		"LIST sys/leases/lookup/":                               `{"data":{"keys":["auth/"]}}`,
		"LIST sys/leases/lookup/auth/":                          `{"data":{"keys":["approle/"]}}`,
		"LIST sys/leases/lookup/auth/approle/":                  `{"data":{"keys":["login/"]}}`,
		"LIST sys/leases/lookup/auth/approle/login/":            `{"data":{"keys":["deploy-bot/"]}}`,
		"LIST sys/leases/lookup/auth/approle/login/deploy-bot/": `{"data":{"keys":["h1"]}}`,
	}
}

// TestRedactNamesCoversRequestLogAndCoverage is the regression test for the
// finding that -redact-names hashed names in the report body but left them
// readable in requests.log and in coverage reasons.
func TestRedactNamesCoversRequestLogAndCoverage(t *testing.T) {
	clearEnv(t)
	srv, _ := routeServer(t, namedRoutes())
	t.Setenv("BAO_ADDR", srv.URL)
	t.Setenv("BAO_TOKEN", "test-token-for-redaction-0123456789")
	names := []string{"payroll", "deploy-bot", "/hr/"}

	read := func(dir string) string {
		var all strings.Builder
		for _, name := range []string{"report.json", "report.md", "requests.log"} {
			data, err := os.ReadFile(filepath.Join(dir, name))
			if err != nil {
				t.Fatal(err)
			}
			all.Write(data)
		}
		return all.String()
	}

	var stdout, stderr bytes.Buffer
	plain := filepath.Join(t.TempDir(), "plain")
	if code := run([]string{"-output-dir", plain, "-rate-limit", "0", "-quiet", "-kv-detail", "paths"}, &stdout, &stderr); code != 0 {
		t.Fatalf("exit code %d: %s", code, stderr.String())
	}
	for _, name := range names {
		if !strings.Contains(read(plain), name) {
			t.Fatalf("test setup: without -redact-names the output should contain %q", name)
		}
	}
	if !strings.Contains(stdout.String(), "requests.log lists every request with its real path") {
		t.Errorf("the console output must say what requests.log contains: %s", stdout.String())
	}

	stdout.Reset()
	hashed := filepath.Join(t.TempDir(), "hashed")
	if code := run([]string{"-output-dir", hashed, "-rate-limit", "0", "-quiet", "-kv-detail", "paths", "-redact-names"}, &stdout, &stderr); code != 0 {
		t.Fatalf("exit code %d: %s", code, stderr.String())
	}
	out := read(hashed)
	for _, name := range names {
		if i := strings.Index(out, name); i >= 0 {
			t.Errorf("-redact-names left %q in the output near: %s", name, out[max(0, i-100):min(len(out), i+60)])
		}
	}
	log, _ := os.ReadFile(filepath.Join(hashed, "requests.log"))
	for _, want := range []string{`path="kv/detailed-metadata/sha256-`, `path="auth/approle/role/sha256-`, `path="sys/mounts"`,
		`path="sys/leases/lookup/auth/approle/login/sha256-`, "This run used -redact-names"} {
		if !strings.Contains(string(log), want) {
			t.Errorf("requests.log with -redact-names should contain %s:\n%s", want, log)
		}
	}
	if !strings.Contains(stdout.String(), "the names in its paths are hashed") {
		t.Errorf("the console output must say that requests.log is hashed: %s", stdout.String())
	}
}

func TestRedirectIsReportedNotFollowed(t *testing.T) {
	clearEnv(t)
	otherHits := 0
	other := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { otherHits++ }))
	defer other.Close()
	routes := namedRoutes()
	routes["GET sys/ha-status"] = "redirect:" + other.URL + "/v1/sys/ha-status?x=LEAKQUERY"
	srv, _ := routeServer(t, routes)
	t.Setenv("BAO_ADDR", srv.URL)
	t.Setenv("BAO_TOKEN", "test-token-for-redirect-0123456789")

	var stdout, stderr bytes.Buffer
	out := filepath.Join(t.TempDir(), "out")
	if code := run([]string{"-output-dir", out, "-rate-limit", "0", "-quiet"}, &stdout, &stderr); code != 0 {
		t.Fatalf("a redirect on one path must not abort the run: exit code %d: %s", code, stderr.String())
	}
	if otherHits != 0 {
		t.Errorf("the redirect target received %d requests", otherHits)
	}
	report, _ := os.ReadFile(filepath.Join(out, "report.json"))
	log, _ := os.ReadFile(filepath.Join(out, "requests.log"))
	host := strings.TrimPrefix(other.URL, "http://")
	if !strings.Contains(string(report), "redirect to host "+host) || !strings.Contains(string(report), "answers directly") {
		t.Errorf("the coverage section must name the redirect host and say what to do")
	}
	if !strings.Contains(string(log), `path="sys/ha-status" status=307`) || !strings.Contains(string(log), host) {
		t.Errorf("requests.log must record the redirect:\n%s", log)
	}
	if strings.Contains(string(report)+string(log), "LEAKQUERY") {
		t.Errorf("the full redirect URL must not be stored")
	}
}

func TestGeneratePolicyMode(t *testing.T) {
	clearEnv(t)
	srv, requests := routeServer(t, namedRoutes())
	t.Setenv("BAO_ADDR", srv.URL)
	t.Setenv("BAO_TOKEN", "test-token-for-policy-0123456789")
	var stdout, stderr bytes.Buffer
	out := filepath.Join(t.TempDir(), "out")
	if code := run([]string{"-generate-policy", "-output-dir", out, "-rate-limit", "0"}, &stdout, &stderr); code != 0 {
		t.Fatalf("exit code %d: %s", code, stderr.String())
	}
	for _, req := range *requests {
		switch req {
		case "GET LIST sys/namespaces", "GET GET sys/mounts", "GET GET sys/auth":
		default:
			t.Errorf("-generate-policy sent an unexpected request: %s", req)
		}
	}
	if len(*requests) != 6 {
		t.Errorf("want 3 requests for each of the 2 namespaces, got %d: %v", len(*requests), *requests)
	}
	policy := stdout.String()
	for _, want := range []string{`path "kv/metadata/*"`, `path "old/*" {` + "\n" + `  capabilities = ["list"]`, `path "db/config/+"`,
		`path "auth/approle/role/+"`, `path "team-a/sys/mounts"`, `path "team-a/kv/detailed-metadata/*"`, `path "sys/audit"`} {
		if !strings.Contains(policy, want) {
			t.Errorf("the generated policy is missing %s", want)
		}
	}
	for _, unwanted := range []string{`path "+/`, `odd+name/keys`, `/data/`, `secret-id`} {
		if strings.Contains(policy, unwanted) {
			t.Errorf("the generated policy must not contain %s", unwanted)
		}
	}
	if !strings.Contains(stderr.String(), `[WARN] mount "odd+name"`) {
		t.Errorf("a mount with an unsafe name must be reported on stderr: %s", stderr.String())
	}
	if _, err := os.Stat(filepath.Join(out, "report.json")); err == nil {
		t.Errorf("-generate-policy must not write a report")
	}
	log, err := os.ReadFile(filepath.Join(out, "requests.log"))
	if err != nil || strings.Count(string(log), " duration_ms=") != 6 {
		t.Errorf("-generate-policy must log its requests: %v\n%s", err, log)
	}
}

func TestOutputDirectoryPermissions(t *testing.T) {
	if os.Getuid() == 0 {
		t.Skip("permission checks are not meaningful as root")
	}
	clearEnv(t)
	srv := minimalServer(t, "test-token-for-permissions-0123456789")
	t.Setenv("BAO_ADDR", srv.URL)
	t.Setenv("BAO_TOKEN", "test-token-for-permissions-0123456789")
	var stdout, stderr bytes.Buffer

	// An existing directory that other users can enter is refused.
	open := filepath.Join(t.TempDir(), "open")
	if err := os.Mkdir(open, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(open, 0o755); err != nil {
		t.Fatal(err)
	}
	if code := run([]string{"-output-dir", open, "-quiet"}, &stdout, &stderr); code != 1 || !strings.Contains(stderr.String(), "chmod 700") {
		t.Errorf("a non-private output directory must be refused with advice: code %d, stderr %s", code, stderr.String())
	}
	if entries, _ := os.ReadDir(open); len(entries) != 0 {
		t.Errorf("nothing may be written into a refused directory")
	}

	// A private directory with files left over from an earlier run, which
	// someone made world-readable: the files are tightened again.
	reused := filepath.Join(t.TempDir(), "reused")
	if err := os.Mkdir(reused, 0o700); err != nil {
		t.Fatal(err)
	}
	for _, name := range []string{"report.json", "report.md", "requests.log"} {
		path := filepath.Join(reused, name)
		if err := os.WriteFile(path, []byte("old"), 0o644); err != nil {
			t.Fatal(err)
		}
		if err := os.Chmod(path, 0o644); err != nil {
			t.Fatal(err)
		}
	}
	stderr.Reset()
	if code := run([]string{"-output-dir", reused, "-quiet", "-rate-limit", "0"}, &stdout, &stderr); code != 0 {
		t.Fatalf("exit code %d: %s", code, stderr.String())
	}
	for _, name := range []string{"report.json", "report.md", "requests.log"} {
		info, err := os.Stat(filepath.Join(reused, name))
		if err != nil || info.Mode().Perm() != 0o600 {
			t.Errorf("%s must be 0600 after reuse, got %v (%v)", name, info.Mode().Perm(), err)
		}
	}
}

func TestAddressHandling(t *testing.T) {
	for address, wantWarning := range map[string]bool{
		"http://bao.example.com:8200": true,
		"http://10.1.2.3:8200":        true,
		"http://127.0.0.1:8200":       false,
		"http://[::1]:8200":           false,
		"http://localhost:8200":       false,
		"https://bao.example.com":     false,
	} {
		if got := addressWarning(address) != ""; got != wantWarning {
			t.Errorf("addressWarning(%q) = %t, want %t", address, got, wantWarning)
		}
	}

	// Credentials in the address are used for the connection but never
	// printed or stored.
	clearEnv(t)
	srv := minimalServer(t, "test-token-for-address-0123456789")
	t.Setenv("BAO_ADDR", strings.Replace(srv.URL, "http://", "http://proxyuser:LEAKproxypass@", 1))
	t.Setenv("BAO_TOKEN", "test-token-for-address-0123456789")
	var stdout, stderr bytes.Buffer
	out := filepath.Join(t.TempDir(), "out")
	if code := run([]string{"-output-dir", out, "-rate-limit", "0"}, &stdout, &stderr); code != 0 {
		t.Fatalf("exit code %d: %s", code, stderr.String())
	}
	all := stdout.String() + stderr.String()
	for _, name := range []string{"report.json", "report.md", "requests.log"} {
		data, _ := os.ReadFile(filepath.Join(out, name))
		all += string(data)
	}
	if strings.Contains(all, "LEAKproxypass") || strings.Contains(all, "proxyuser") {
		t.Errorf("the credentials of the address were printed or stored")
	}

	stderr.Reset()
	t.Setenv("BAO_ADDR", "not a url with LEAKsecret")
	if code := run([]string{"-output-dir", filepath.Join(t.TempDir(), "x")}, &stdout, &stderr); code != 2 || strings.Contains(stderr.String(), "LEAKsecret") {
		t.Errorf("an invalid address must be rejected without echoing it: code %d, %s", code, stderr.String())
	}
}

func TestTLSVerificationDisabledIsAnnounced(t *testing.T) {
	const token = "s.a-very-secret-token-value-1234567890"
	for name, setup := range map[string]func(t *testing.T) []string{
		"environment": func(t *testing.T) []string { t.Setenv("VAULT_SKIP_VERIFY", "true"); return nil },
		"flag":        func(t *testing.T) []string { return []string{"-tls-skip-verify"} },
	} {
		t.Run(name, func(t *testing.T) {
			clearEnv(t)
			srv := minimalServer(t, token)
			out := filepath.Join(t.TempDir(), "out")
			t.Setenv("BAO_ADDR", srv.URL)
			t.Setenv("BAO_TOKEN", token)
			args := append([]string{"-output-dir", out, "-rate-limit", "0", "-quiet"}, setup(t)...)
			var stdout, stderr bytes.Buffer
			if code := run(args, &stdout, &stderr); code != 0 {
				t.Fatalf("exit code %d: %s", code, stderr.String())
			}
			if !strings.Contains(stderr.String(), "[WARN] TLS certificate verification is DISABLED") {
				t.Errorf("no warning on stderr: %s", stderr.String())
			}
			md, _ := os.ReadFile(filepath.Join(out, "report.md"))
			log, _ := os.ReadFile(filepath.Join(out, "requests.log"))
			if !strings.Contains(string(md), "| TLS certificate verification | DISABLED by ") || !strings.Contains(string(log), "# TLS certificate verification was disabled") {
				t.Error("the disabled verification is missing from report.md or requests.log")
			}
		})
	}
}

func TestProxyFlagAndNotice(t *testing.T) {
	clearEnv(t)
	const token = "s.a-very-secret-token-value-1234567890"
	srv := minimalServer(t, token)
	t.Setenv("BAO_ADDR", srv.URL)
	t.Setenv("BAO_TOKEN", token)
	// The test server is on a loopback address, for which Go never uses a
	// proxy; the opt-in itself is tested in internal/bao. Here: the flag
	// exists, and without a proxy for the address the run says so.
	var stdout, stderr bytes.Buffer
	if code := run([]string{"-output-dir", filepath.Join(t.TempDir(), "out"), "-rate-limit", "0", "-quiet", "-use-env-proxy"}, &stdout, &stderr); code != 0 {
		t.Fatalf("exit code %d: %s", code, stderr.String())
	}
	if !strings.Contains(stderr.String(), "-use-env-proxy: the environment names no proxy") {
		t.Errorf("missing notice: %s", stderr.String())
	}
}

func TestOutputFilesDoNotFollowSymlinks(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("creating symbolic links needs a privilege on Windows")
	}
	clearEnv(t)
	const token = "s.a-very-secret-token-value-1234567890"
	srv := minimalServer(t, token)
	t.Setenv("BAO_ADDR", srv.URL)
	t.Setenv("BAO_TOKEN", token)
	for _, name := range []string{"report.json", "report.md", "requests.log"} {
		base := t.TempDir()
		out := filepath.Join(base, "out")
		if err := os.Mkdir(out, 0o700); err != nil {
			t.Fatal(err)
		}
		victim := filepath.Join(base, "victim")
		if err := os.WriteFile(victim, []byte("precious"), 0o600); err != nil {
			t.Fatal(err)
		}
		if err := os.Symlink(victim, filepath.Join(out, name)); err != nil {
			t.Fatal(err)
		}
		var stdout, stderr bytes.Buffer
		code := run([]string{"-output-dir", out, "-rate-limit", "0", "-quiet"}, &stdout, &stderr)
		if got, _ := os.ReadFile(victim); string(got) != "precious" {
			t.Errorf("%s: the target of the symbolic link was overwritten", name)
		}
		if code != 1 || !strings.Contains(stderr.String(), "symbolic link") {
			t.Errorf("%s: want exit 1 with an explanation, got %d: %s", name, code, stderr.String())
		}
	}
	// The default location is refused when its parent is writable by others.
	work := t.TempDir()
	t.Chdir(work)
	os.Mkdir("bao-discovery-output", 0o777)
	os.Chmod("bao-discovery-output", 0o777)
	var stdout, stderr bytes.Buffer
	if code := run([]string{"-rate-limit", "0", "-quiet"}, &stdout, &stderr); code != 1 || !strings.Contains(stderr.String(), "writable by other users") {
		t.Errorf("a world-writable default parent must be refused, got %d: %s", code, stderr.String())
	}
}

func TestConsoleOutputHasNoControlCharacters(t *testing.T) {
	clearEnv(t)
	const token = "s.a-very-secret-token-value-1234567890"
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/v1/sys/health":
			fmt.Fprint(w, `{"initialized":true,"sealed":false,"version":"2.7.3\u001b[31m","cluster_name":"evil\u001b[2J"}`)
		case "/v1/auth/token/lookup-self":
			fmt.Fprint(w, `{"data":{"policies":["p\u001b[0m"]}}`)
		case "/v1/sys/mounts":
			fmt.Fprint(w, `{"data":{"kv\u001b[5m/":{"type":"kv","description":"d\u0007\u001b]0;owned\u0007","options":{"version":"1"}}}}`)
		default:
			w.WriteHeader(400)
			fmt.Fprint(w, `{"errors":["bad \u001b[2J request"]}`)
		}
	}))
	defer srv.Close()
	t.Setenv("BAO_ADDR", srv.URL)
	t.Setenv("BAO_TOKEN", token)
	out := filepath.Join(t.TempDir(), "out")
	var stdout, stderr bytes.Buffer
	run([]string{"-output-dir", out, "-rate-limit", "0"}, &stdout, &stderr)
	files := map[string][]byte{"stdout": stdout.Bytes(), "stderr": stderr.Bytes()}
	for _, name := range []string{"report.md", "requests.log", "report.json"} {
		files[name], _ = os.ReadFile(filepath.Join(out, name))
	}
	for name, data := range files {
		if len(data) == 0 {
			t.Errorf("%s is empty", name)
		}
		if bytes.ContainsAny(data, "\x1b\x07") || bytes.Contains(data, []byte(`\u001b`)) {
			t.Errorf("%s contains terminal control characters", name)
		}
	}
}

func TestMissingNamespaceIsNamedAsPossibleCause(t *testing.T) {
	clearEnv(t)
	const token = "s.a-very-secret-token-value-1234567890"
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/v1/sys/health" {
			fmt.Fprint(w, `{"initialized":true,"sealed":false,"version":"2.7.3"}`)
			return
		}
		w.WriteHeader(403)
		fmt.Fprint(w, `{"errors":["permission denied"]}`)
	}))
	defer srv.Close()
	t.Setenv("BAO_ADDR", srv.URL)
	t.Setenv("BAO_TOKEN", token)
	var stdout, stderr bytes.Buffer
	code := run([]string{"-output-dir", filepath.Join(t.TempDir(), "out"), "-rate-limit", "0", "-quiet", "-namespace", "does-not-exist"}, &stdout, &stderr)
	if code != 1 || !strings.Contains(stderr.String(), `namespace "does-not-exist"`) || !strings.Contains(stderr.String(), "does not exist") {
		t.Errorf("want exit 1 naming the namespace as a possible cause, got %d: %s", code, stderr.String())
	}
}

// TestNumericFlagsAreValidated: a negative rate limit or duration is a
// usage error, not a silently different run.
func TestNumericFlagsAreValidated(t *testing.T) {
	clearEnv(t)
	t.Setenv("BAO_ADDR", "http://127.0.0.1:1")
	t.Setenv("BAO_TOKEN", "some-token")
	for _, args := range [][]string{
		{"-rate-limit", "-1"}, {"-max-duration", "-2s"}, {"-max-list", "0"}, {"-max-detail-reads", "-5"},
		{"-max-kv-secrets", "0"}, {"-max-lease-requests", "0"}, {"-timeout", "0s"},
	} {
		var stdout, stderr bytes.Buffer
		if code := run(args, &stdout, &stderr); code != 2 || !strings.Contains(stderr.String(), args[0]) {
			t.Errorf("%v: exit code %d, stderr %q; want 2 and a message naming the flag", args, code, stderr.String())
		}
	}
}

// TestVersionDefaultsToDev: a build without the Makefile's version stamp
// must not claim a release number.
func TestVersionDefaultsToDev(t *testing.T) {
	if !strings.HasPrefix(version, "dev") {
		t.Errorf("version of an unstamped build = %q, want it to start with \"dev\"", version)
	}
}

// TestStoppedRunDoesNotSayFinished: a run that reached -max-duration exits
// with 3, names the limit in plain words and does not print "finished".
func TestStoppedRunDoesNotSayFinished(t *testing.T) {
	clearEnv(t)
	srv := minimalServer(t, "right-token")
	t.Setenv("BAO_ADDR", srv.URL)
	t.Setenv("BAO_TOKEN", "right-token")
	var stdout, stderr bytes.Buffer
	code := run([]string{"-output-dir", filepath.Join(t.TempDir(), "out"), "-quiet", "-rate-limit", "2", "-max-duration", "1200ms"}, &stdout, &stderr)
	out := stdout.String()
	if code != 3 || strings.Contains(out, "Discovery finished.") || !strings.Contains(out, "Discovery stopped early") ||
		!strings.Contains(out, "-max-duration (1.2s) was reached") || strings.Contains(out, "context deadline exceeded") {
		t.Errorf("exit code %d, output:\n%s\n%s", code, out, stderr.String())
	}
}
