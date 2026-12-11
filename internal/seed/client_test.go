package seed

import (
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"testing"
)

func TestClientSendsTokenNamespaceAndBody(t *testing.T) {
	var gotToken, gotNamespace, gotPath, gotMethod string
	var gotBody map[string]any
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		gotToken = r.Header.Get("X-Vault-Token")
		gotNamespace = r.Header.Get("X-Vault-Namespace")
		gotPath = r.URL.Path
		gotMethod = r.Method
		raw, _ := io.ReadAll(r.Body)
		_ = json.Unmarshal(raw, &gotBody)
		_, _ = w.Write([]byte(`{"data":{"answer":42,"name":"x"},"lease_id":"lease/1"}`))
	}))
	defer server.Close()

	client := NewClient(server.URL+"/", " token-value\n").WithNamespace("/team-a/sub/")
	resp, err := client.Write("/secret/data/app", map[string]any{"data": map[string]any{"k": "v"}})
	if err != nil {
		t.Fatalf("Write returned error: %v", err)
	}
	if gotMethod != http.MethodPost || gotPath != "/v1/secret/data/app" {
		t.Errorf("request = %s %s, want POST /v1/secret/data/app", gotMethod, gotPath)
	}
	if gotToken != "token-value" {
		t.Errorf("token header = %q, want trimmed token", gotToken)
	}
	if gotNamespace != "team-a/sub" {
		t.Errorf("namespace header = %q, want team-a/sub", gotNamespace)
	}
	if data, _ := gotBody["data"].(map[string]any); data["k"] != "v" {
		t.Errorf("request body = %v, want data.k = v", gotBody)
	}
	if num(resp.Data, "answer") != 42 || str(resp.Data, "name") != "x" || resp.LeaseID != "lease/1" {
		t.Errorf("unexpected response: %+v", resp)
	}
}

func TestClientErrorsAndNotFound(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/v1/missing":
			w.WriteHeader(http.StatusNotFound)
			_, _ = w.Write([]byte(`{"errors":[]}`))
		case "/v1/denied":
			w.WriteHeader(http.StatusForbidden)
			_, _ = w.Write([]byte(`{"errors":["permission denied"]}`))
		case "/v1/empty":
			w.WriteHeader(http.StatusNoContent)
		case "/v1/keys":
			if r.URL.Query().Get("list") != "true" {
				t.Errorf("List did not send list=true")
			}
			_, _ = w.Write([]byte(`{"data":{"keys":["a","b/"]}}`))
		}
	}))
	defer server.Close()
	client := NewClient(server.URL, "t")

	if exists, err := client.Exists("missing"); err != nil || exists {
		t.Errorf("Exists(missing) = %v, %v; want false, nil", exists, err)
	}
	if _, err := client.Exists("denied"); err == nil {
		t.Errorf("Exists(denied) returned no error")
	}
	_, err := client.Read("denied")
	if err == nil || IsNotFound(err) || !errorContains(err, "Permission Denied") {
		t.Errorf("Read(denied) error = %v, want a 403 containing 'permission denied'", err)
	}
	if resp, err := client.Write("empty", nil); err != nil || resp.Data == nil {
		t.Errorf("Write(empty) = %+v, %v; want non-nil empty data", resp, err)
	}
	if keys, err := client.List("missing"); err != nil || len(keys) != 0 {
		t.Errorf("List(missing) = %v, %v; want empty, nil", keys, err)
	}
	if keys, err := client.List("keys"); err != nil || len(keys) != 2 || keys[1] != "b/" {
		t.Errorf("List(keys) = %v, %v", keys, err)
	}
}

// TestClientFollowsNeitherRedirectsNorProxies guards the loopback check: it
// only inspects the address the seeder was given, so nothing may carry a
// request (and the root token) to another host afterwards.
func TestClientFollowsNeitherRedirectsNorProxies(t *testing.T) {
	elsewhere := 0
	other := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		elsewhere++
		_, _ = w.Write([]byte(`{"data":{}}`))
	}))
	defer other.Close()
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, other.URL+r.URL.Path, http.StatusTemporaryRedirect)
	}))
	defer server.Close()

	client := NewClient(server.URL, "root-token-value")
	if _, err := client.Write("secret/data/app", map[string]any{"k": "v"}); err == nil {
		t.Error("a redirected write must be reported as an error")
	}
	if _, err := client.Read("secret/data/app"); err == nil {
		t.Error("a redirected read must be reported as an error")
	}
	if elsewhere != 0 {
		t.Errorf("%d request(s) followed the redirect to another host", elsewhere)
	}
	transport, ok := client.http.Transport.(*http.Transport)
	if !ok || transport.Proxy != nil {
		t.Error("the seeder client must not use a proxy from the environment")
	}
}
