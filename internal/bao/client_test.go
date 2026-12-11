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
