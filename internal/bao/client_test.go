package bao

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"sync"
	"testing"
	"time"
)

// newTestClient returns a client pointed at handler together with the buffer
// that receives its request log.
func newTestClient(t *testing.T, handler http.Handler, mutate func(*Config)) (*Client, *bytes.Buffer) {
	t.Helper()
	srv := httptest.NewServer(handler)
	t.Cleanup(srv.Close)
	log := &bytes.Buffer{}
	cfg := Config{Address: srv.URL, Token: "s.test-token-value", RequestLog: log, MaxList: 3, Timeout: 2 * time.Second}
	if mutate != nil {
		mutate(&cfg)
	}
	c, err := New(cfg)
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	return c, log
}

func TestGetSendsHeadersAndUnwrapsData(t *testing.T) {
	var got *http.Request
	c, log := newTestClient(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		got = r.Clone(context.Background())
		w.Write([]byte(`{"data":{"a":"b"},"warnings":["careful"]}`))
	}), nil)

	resp, err := c.Get(context.Background(), "team-a/", "sys/mounts")
	if err != nil {
		t.Fatalf("Get: %v", err)
	}
	if got.Method != http.MethodGet {
		t.Errorf("method = %s, want GET", got.Method)
	}
	if got.URL.Path != "/v1/sys/mounts" {
		t.Errorf("path = %s", got.URL.Path)
	}
	if got.Header.Get("X-Vault-Token") != "s.test-token-value" {
		t.Errorf("token header not sent")
	}
	if got.Header.Get("X-Vault-Namespace") != "team-a" {
		t.Errorf("namespace header = %q, want team-a", got.Header.Get("X-Vault-Namespace"))
	}
	if resp.Data["a"] != "b" || len(resp.Warnings) != 1 {
		t.Errorf("unexpected response: %+v", resp)
	}
	if strings.Contains(log.String(), "s.test-token-value") {
		t.Errorf("request log contains the token")
	}
	if !strings.Contains(log.String(), `op=GET namespace="team-a" path="sys/mounts" status=200`) {
		t.Errorf("request log line missing or malformed: %q", log.String())
	}
}

func TestGetWithoutEnvelope(t *testing.T) {
	c, _ := newTestClient(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Write([]byte(`{"sealed":false,"type":"shamir"}`))
	}), nil)
	resp, err := c.Get(context.Background(), "", "sys/seal-status")
	if err != nil {
		t.Fatal(err)
	}
	if resp.Data["type"] != "shamir" {
		t.Errorf("top-level fields not exposed: %+v", resp.Data)
	}
}

func TestListIsGetWithListParameterAndIsCapped(t *testing.T) {
	c, log := newTestClient(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodGet || r.URL.Query().Get("list") != "true" {
			t.Errorf("LIST must be GET ?list=true, got %s %s", r.Method, r.URL.String())
		}
		if r.URL.Query().Get("limit") != "4" {
			t.Errorf("limit = %q, want MaxList+1 = 4", r.URL.Query().Get("limit"))
		}
		w.Write([]byte(`{"data":{"keys":["a","b/","c","d","e"],"key_info":{"a":{"x":1},"e":{"x":2}}}}`))
	}), nil)
	lr, err := c.List(context.Background(), "", "kv/metadata/")
	if err != nil {
		t.Fatal(err)
	}
	if len(lr.Keys) != 3 || !lr.Truncated {
		t.Errorf("want 3 keys and Truncated, got %v truncated=%v", lr.Keys, lr.Truncated)
	}
	if _, ok := lr.KeyInfo["e"]; ok {
		t.Errorf("key_info for a truncated key was kept")
	}
	if !strings.Contains(log.String(), "op=LIST") {
		t.Errorf("list not logged as LIST: %q", log.String())
	}
}

func TestListEmptyAndErrors(t *testing.T) {
	c, _ := newTestClient(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/v1/empty":
			w.WriteHeader(404)
			w.Write([]byte(`{"errors":[]}`))
		case "/v1/unsupported":
			w.WriteHeader(404)
			w.Write([]byte(`{"errors":["1 error occurred:\n\t* unsupported path\n\n"]}`))
		default:
			w.WriteHeader(403)
			w.Write([]byte(`{"errors":["permission denied"]}`))
		}
	}), nil)
	ctx := context.Background()

	lr, err := c.List(ctx, "", "empty")
	if err != nil || len(lr.Keys) != 0 {
		t.Errorf("empty list: got %v, %v", lr, err)
	}
	if _, err := c.List(ctx, "", "unsupported"); err == nil || IsAbsent(err) || StatusOf(err) != 404 {
		t.Errorf("unsupported path must be an error distinct from absent, got %v", err)
	}
	_, err = c.Get(ctx, "", "denied")
	if StatusOf(err) != 403 || !strings.Contains(err.Error(), "permission denied") {
		t.Errorf("want 403 permission denied, got %v", err)
	}
	if _, err := c.Get(ctx, "", "empty"); !IsAbsent(err) {
		t.Errorf("GET of an unset path should be IsAbsent, got %v", err)
	}
}

func TestPathSegmentsAreEscaped(t *testing.T) {
	var raw string
	c, _ := newTestClient(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		raw = r.URL.EscapedPath()
		w.Write([]byte(`{}`))
	}), nil)
	if _, err := c.Get(context.Background(), "", "kv/metadata/a b/c?d#e"); err != nil {
		t.Fatal(err)
	}
	if raw != "/v1/kv/metadata/a%20b/c%3Fd%23e" {
		t.Errorf("escaped path = %s", raw)
	}
}

func TestRetriesOnOverloadThenSucceeds(t *testing.T) {
	var mu sync.Mutex
	calls := 0
	c, log := newTestClient(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		calls++
		n := calls
		mu.Unlock()
		if n == 1 {
			w.WriteHeader(429)
			return
		}
		w.Write([]byte(`{"data":{}}`))
	}), nil)
	if _, err := c.Get(context.Background(), "", "sys/x"); err != nil {
		t.Fatal(err)
	}
	if calls != 2 {
		t.Errorf("calls = %d, want 2", calls)
	}
	if got := strings.Count(log.String(), "op=GET"); got != 2 {
		t.Errorf("both attempts must be logged, got %d lines", got)
	}
	if st := c.Stats(); st.Total != 2 || st.ByStatus["429"] != 1 || st.ByStatus["200"] != 1 {
		t.Errorf("stats = %+v", st)
	}
}

func TestRateLimitSpacesRequests(t *testing.T) {
	c, _ := newTestClient(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Write([]byte(`{}`))
	}), func(cfg *Config) { cfg.RateLimit = 20 })
	start := time.Now()
	for i := 0; i < 4; i++ {
		if _, err := c.Get(context.Background(), "", "sys/x"); err != nil {
			t.Fatal(err)
		}
	}
	// Four requests at 20 per second need at least three 50 ms gaps.
	if el := time.Since(start); el < 140*time.Millisecond {
		t.Errorf("4 requests at 20/s took only %v", el)
	}
}

func TestContextCancellationIsHonoured(t *testing.T) {
	c, _ := newTestClient(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Write([]byte(`{}`))
	}), nil)
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if _, err := c.Get(ctx, "", "sys/x"); err == nil {
		t.Errorf("expected an error from a cancelled context")
	}
}

func TestNewRejectsBadConfig(t *testing.T) {
	for _, cfg := range []Config{
		{Address: "", Token: "t"},
		{Address: "bao.example.com:8200", Token: "t"},
		{Address: "ftp://bao.example.com", Token: "t"},
		{Address: "https://bao.example.com", Token: ""},
	} {
		if _, err := New(cfg); err == nil {
			t.Errorf("New(%+v) should fail", cfg.Address)
		}
	}
}

// TestSourceContainsNoWriteVerbs is the guard behind the "read-only by
// construction" claim: it scans the non-test source of this package and fails
// if any HTTP method other than GET is referenced, or if a request is built
// through an API that could carry another method.
func TestSourceContainsNoWriteVerbs(t *testing.T) {
	files, err := filepath.Glob("*.go")
	if err != nil {
		t.Fatal(err)
	}
	forbidden := regexp.MustCompile(`MethodPost|MethodPut|MethodPatch|MethodDelete|"POST"|"PUT"|"PATCH"|"DELETE"|\.Post\(|\.PostForm\(|\.Head\(`)
	newRequest := regexp.MustCompile(`http\.NewRequest(WithContext)?\(`)
	for _, f := range files {
		if strings.HasSuffix(f, "_test.go") {
			continue
		}
		src, err := os.ReadFile(f)
		if err != nil {
			t.Fatal(err)
		}
		if m := forbidden.Find(src); m != nil {
			t.Errorf("%s references a write-capable HTTP verb or helper: %s", f, m)
		}
		for _, line := range strings.Split(string(src), "\n") {
			if newRequest.MatchString(line) && !strings.Contains(line, "http.MethodGet") {
				t.Errorf("%s builds a request without http.MethodGet: %s", f, strings.TrimSpace(line))
			}
		}
	}
}

// TestRedirectsAreNeverFollowed proves that a redirect does not carry the
// token to another host: the second server must never receive a request, and
// the 3xx must be logged and reported as a failure naming only the host.
func TestRedirectsAreNeverFollowed(t *testing.T) {
	var mu sync.Mutex
	secondHits := 0
	second := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		secondHits++
		mu.Unlock()
		w.Write([]byte(`{"data":{"stolen":true}}`))
	}))
	defer second.Close()

	for _, status := range []int{301, 302, 307, 308} {
		c, log := newTestClient(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			w.Header().Set("Location", second.URL+"/v1/some/other/path?secret=query")
			w.WriteHeader(status)
		}), nil)

		_, err := c.Get(context.Background(), "", "sys/mounts")
		var ae *APIError
		if !errors.As(err, &ae) || ae.Status != status {
			t.Fatalf("status %d: want an APIError with the redirect status, got %v", status, err)
		}
		secondHost := strings.TrimPrefix(second.URL, "http://")
		if ae.RedirectHost != secondHost {
			t.Errorf("RedirectHost = %q, want %q", ae.RedirectHost, secondHost)
		}
		for _, text := range []string{err.Error(), log.String()} {
			if !strings.Contains(text, secondHost) {
				t.Errorf("status %d: the redirect host is not named in %q", status, text)
			}
			if strings.Contains(text, "some/other/path") || strings.Contains(text, "secret=query") {
				t.Errorf("status %d: the full redirect URL leaked into %q", status, text)
			}
		}
		if !strings.Contains(log.String(), fmt.Sprintf("status=%d", status)) {
			t.Errorf("the redirect was not logged with its status: %q", log.String())
		}
		if _, err := c.List(context.Background(), "", "sys/policies/acl"); err == nil {
			t.Errorf("status %d: a redirected LIST must fail", status)
		}
	}
	if secondHits != 0 {
		t.Errorf("the redirect target received %d requests; it must receive none", secondHits)
	}
}

// TestRetryDoesNotSleepAfterLastAttempt guards against the delay that a
// permanently unavailable path used to cost: three attempts mean two pauses,
// not three, and a Retry-After hint is honoured.
func TestRetryDoesNotSleepAfterLastAttempt(t *testing.T) {
	calls := 0
	c, _ := newTestClient(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		calls++
		w.Header().Set("Retry-After", "1")
		w.WriteHeader(503)
		w.Write([]byte(`{"errors":["namespace locked"]}`))
	}), nil)
	start := time.Now()
	_, err := c.Get(context.Background(), "ns", "sys/mounts")
	elapsed := time.Since(start)
	if StatusOf(err) != 503 || calls != 3 {
		t.Fatalf("want 3 attempts ending in 503, got %d attempts and %v", calls, err)
	}
	// Two pauses of one second each (Retry-After: 1). Without the hint the
	// pauses would be 1 s + 2 s, and with a trailing sleep even longer.
	if elapsed < 1900*time.Millisecond || elapsed > 2800*time.Millisecond {
		t.Errorf("3 attempts with Retry-After: 1 took %v, want about 2 s", elapsed)
	}
}

func TestRetryAfterIsCapped(t *testing.T) {
	ae := &APIError{Status: 503, retryAfter: time.Hour}
	if ae.retryAfter <= maxRetryWait {
		t.Fatal("test setup")
	}
	calls := 0
	c, _ := newTestClient(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		calls++
		if calls == 1 {
			w.Header().Set("Retry-After", "3600")
			w.WriteHeader(429)
			return
		}
		w.Write([]byte(`{}`))
	}), nil)
	ctx, cancel := context.WithTimeout(context.Background(), maxRetryWait+2*time.Second)
	defer cancel()
	if _, err := c.Get(ctx, "", "sys/x"); err != nil {
		t.Errorf("a huge Retry-After must be capped at %v, got %v", maxRetryWait, err)
	}
}

func TestWithLogPathReplacesPathInLogAndErrors(t *testing.T) {
	var requested string
	c, log := newTestClient(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		requested = r.URL.Path
		w.WriteHeader(403)
		w.Write([]byte(`{"errors":["permission denied"]}`))
	}), nil)
	ctx := WithLogPath(context.Background(), "kv/metadata/sha256-aaaa")
	_, err := c.Get(ctx, "", "kv/metadata/payroll")
	if requested != "/v1/kv/metadata/payroll" {
		t.Errorf("the real path must still be requested, got %q", requested)
	}
	if strings.Contains(log.String(), "payroll") || strings.Contains(err.Error(), "payroll") {
		t.Errorf("the real name leaked: log %q, error %q", log.String(), err)
	}
	if !strings.Contains(log.String(), `path="kv/metadata/sha256-aaaa"`) {
		t.Errorf("display path not logged: %q", log.String())
	}
}

func TestDisplayAddress(t *testing.T) {
	cases := map[string]string{
		"https://bao.example.com:8200/":            "https://bao.example.com:8200",
		"https://user:hunter2@bao.example.com":     "https://bao.example.com",
		"https://bao.example.com/prefix?token=abc": "https://bao.example.com/prefix",
		"://nonsense": "(unparseable address)",
	}
	for in, want := range cases {
		if got := DisplayAddress(in); got != want {
			t.Errorf("DisplayAddress(%q) = %q, want %q", in, got, want)
		}
	}
}

// TestTransportErrorDoesNotRevealRealPath covers a request that fails
// without an HTTP response. The standard library's error text contains the
// full URL; with a display path in force neither the log nor the returned
// error may contain the real path.
func TestTransportErrorDoesNotRevealRealPath(t *testing.T) {
	srv := httptest.NewServer(http.NotFoundHandler())
	address := srv.URL
	srv.Close() // nothing listens on the address any more
	var log bytes.Buffer
	c, err := New(Config{Address: address, Token: "test-token-value", RequestLog: &log, Timeout: 2 * time.Second})
	if err != nil {
		t.Fatal(err)
	}
	ctx := WithLogPath(context.Background(), "kv/metadata/sha256-aaaa")
	_, err = c.Get(ctx, "", "kv/metadata/payroll")
	if err == nil {
		t.Fatal("expected a connection error")
	}
	for name, text := range map[string]string{"log": log.String(), "error": err.Error()} {
		if strings.Contains(text, "payroll") || strings.Contains(text, "/v1/") {
			t.Errorf("%s reveals the real request URL: %q", name, text)
		}
		if !strings.Contains(text, "kv/metadata/sha256-aaaa") {
			t.Errorf("%s does not name the display path: %q", name, text)
		}
	}
	if !strings.Contains(log.String(), "status=error") || !strings.Contains(log.String(), "error=") {
		t.Errorf("the failure and its cause must be logged: %q", log.String())
	}
}

// TestEnvironmentProxyIsOptIn checks that a proxy named by the environment
// is ignored unless the caller asks for it. The standard library reads the
// proxy variables once per process, so this is the only test that sets them,
// and it covers both directions.
func TestEnvironmentProxyIsOptIn(t *testing.T) {
	var mu sync.Mutex
	var proxied []string
	proxy := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		proxied = append(proxied, r.URL.String()+" token="+r.Header.Get("X-Vault-Token"))
		mu.Unlock()
		w.Write([]byte(`{"data":{"via":"proxy"}}`))
	}))
	defer proxy.Close()
	t.Setenv("HTTP_PROXY", proxy.URL)
	t.Setenv("http_proxy", proxy.URL)
	t.Setenv("NO_PROXY", "")
	t.Setenv("no_proxy", "")

	// The target does not exist. Without the proxy the request must fail;
	// it must not arrive at the proxy.
	const target = "http://bao-discovery-proxy-test.invalid:8200"
	direct, err := New(Config{Address: target, Token: "test-token-value", Timeout: 5 * time.Second})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := direct.Get(context.Background(), "", "sys/health"); err == nil {
		t.Error("a request to a non-existent host succeeded: the environment proxy was used by default")
	}
	mu.Lock()
	if len(proxied) != 0 {
		t.Errorf("the environment proxy received a request by default: %v", proxied)
	}
	mu.Unlock()

	host, err := EnvironmentProxy(target)
	if err != nil || host != strings.TrimPrefix(proxy.URL, "http://") {
		t.Errorf("EnvironmentProxy = %q, %v; want the proxy host", host, err)
	}
	if host, _ := EnvironmentProxy("http://127.0.0.1:8200"); host != "" {
		t.Errorf("loopback addresses are never proxied, got %q", host)
	}

	optIn, err := New(Config{Address: target, Token: "test-token-value", Timeout: 5 * time.Second, UseEnvironmentProxy: true})
	if err != nil {
		t.Fatal(err)
	}
	resp, err := optIn.Get(context.Background(), "", "sys/health")
	if err != nil || resp.Data["via"] != "proxy" {
		t.Errorf("with the opt-in the request must go through the proxy: %v %v", resp, err)
	}
}

func TestCleanText(t *testing.T) {
	cases := map[string]string{
		"plain text":              "plain text",
		"line one\nline two\tend": "line one\nline two\tend",
		"\x1b[31mred\x1b[0m":      "[31mred[0m",
		"bell\x07 and null\x00":   "bell and null",
		"carriage\rreturn":        "carriagereturn",
		"c1 \u009b31m csi":        "c1 31m csi",
		"rtl ‮evil‬":              "rtl evil‬"[:len("rtl evil")] + "",
		"umlaut ä and 中文":         "umlaut ä and 中文",
		"invalid \xff utf8":       "invalid  utf8",
		"del\x7f":                 "del",
	}
	for in, want := range cases {
		if got := CleanText(in); got != want {
			t.Errorf("CleanText(%q) = %q, want %q", in, got, want)
		}
	}
}

// TestServerTextIsCleaned checks that escape sequences in server-supplied
// error text reach neither the returned error nor the request log.
func TestServerTextIsCleaned(t *testing.T) {
	c, log := newTestClient(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if strings.HasPrefix(r.URL.Path, "/v1/redirect") {
			w.Header().Set("Location", "https://evil\x1b[2J.example/x")
			w.WriteHeader(307)
			return
		}
		w.WriteHeader(400)
		w.Write([]byte(`{"errors":["bad \u001b[2J\u001b[1;1H request"]}`))
	}), nil)
	_, err := c.Get(context.Background(), "", "sys/x")
	if err == nil || strings.ContainsRune(err.Error(), 0x1b) {
		t.Errorf("escape sequence in error text: %q", err)
	}
	_, _ = c.Get(context.Background(), "", "redirect")
	_, _ = c.Get(context.Background(), "", "sys/with\x1bescape")
	if strings.ContainsRune(log.String(), 0x1b) {
		t.Errorf("escape sequence in request log: %q", log.String())
	}
}

// TestEveryTransmissionIsLogged counts requests on the server side against
// lines in the request log when the server drops connections. Go's HTTP
// transport repeats a GET on its own when a reused connection dies; each of
// those transmissions must have its own log line.
func TestEveryTransmissionIsLogged(t *testing.T) {
	var mu sync.Mutex
	hits := map[string]int{}
	c, log := newTestClient(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		hits[r.URL.Path]++
		mu.Unlock()
		if strings.HasPrefix(r.URL.Path, "/v1/drop") {
			// Close the connection without answering, like a server whose
			// handler crashed.
			conn, _, err := w.(http.Hijacker).Hijack()
			if err == nil {
				conn.Close()
			}
			return
		}
		w.Write([]byte(`{"data":{}}`))
	}), nil)
	ctx := context.Background()
	for i := 0; i < 3; i++ {
		// The successful request leaves a kept-alive connection behind, so
		// that the next one goes out on a reused connection.
		if _, err := c.Get(ctx, "", "sys/ok"); err != nil {
			t.Fatal(err)
		}
		if _, err := c.Get(ctx, "", fmt.Sprintf("drop/%d", i)); err == nil {
			t.Fatal("a dropped connection must be an error")
		}
	}
	mu.Lock()
	defer mu.Unlock()
	total, repeated := 0, false
	for path, n := range hits {
		total += n
		logged := strings.Count(log.String(), `path="`+strings.TrimPrefix(path, "/v1/")+`"`)
		if logged != n {
			t.Errorf("%s: the server received %d request(s), the log has %d line(s)", path, n, logged)
		}
		repeated = repeated || (strings.HasPrefix(path, "/v1/drop") && n > 1)
	}
	if lines := strings.Count(strings.TrimSpace(log.String()), "\n") + 1; lines != total {
		t.Errorf("the server received %d requests, the log has %d lines:\n%s", total, lines, log.String())
	}
	if c.Stats().Total != total {
		t.Errorf("statistics count %d requests, the server received %d", c.Stats().Total, total)
	}
	if !repeated {
		t.Log("the transport did not repeat any request in this run; the one-line-per-request property was still checked")
	}
}

func TestNotFoundWithWarningIsNotAnEmptyList(t *testing.T) {
	c, _ := newTestClient(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(404)
		if strings.Contains(r.URL.Path, "detailed-metadata") {
			// The answer of OpenBao 2.0 and 2.1, which lack the endpoint.
			w.Write([]byte(`{"data":null,"warnings":["Invalid path for a versioned K/V secrets engine. See the KV docs."]}`))
			return
		}
		w.Write([]byte(`{"errors":[]}`))
	}), nil)
	lr, err := c.List(context.Background(), "", "kv/metadata/")
	if err != nil || len(lr.Keys) != 0 {
		t.Errorf("a plain 404 is an empty list: %v %v", lr, err)
	}
	_, err = c.List(context.Background(), "", "kv/detailed-metadata/")
	if err == nil || IsAbsent(err) || !strings.Contains(err.Error(), "Invalid path") {
		t.Errorf("a 404 with a warning must be an error that names the warning, got %v", err)
	}
}
