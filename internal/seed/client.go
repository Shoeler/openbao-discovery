package seed

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"strings"
	"time"
)

// Client is a minimal OpenBao HTTP API client built on the standard library.
// It supports exactly what the seeder needs: read, list, write and delete of
// JSON documents, with an optional namespace.
type Client struct {
	addr      string
	token     string
	namespace string
	http      *http.Client
}

// NewClient returns a client for the OpenBao API at addr (for example
// "http://127.0.0.1:8200") that authenticates with token.
func NewClient(addr, token string) *Client {
	return &Client{
		addr:  strings.TrimRight(strings.TrimSpace(addr), "/"),
		token: strings.TrimSpace(token),
		http: &http.Client{
			Timeout: 60 * time.Second,
			// The seeder writes test data, and CheckAddress has verified
			// only the address it was given. Two things could take a
			// request elsewhere after that check, and both are turned off:
			// a proxy named by HTTP_PROXY or HTTPS_PROXY in the environment,
			// and a redirect, which would send the root token and the write
			// to whatever host the Location header names.
			Transport: &http.Transport{Proxy: nil, MaxIdleConnsPerHost: 4, IdleConnTimeout: 30 * time.Second},
			CheckRedirect: func(*http.Request, []*http.Request) error {
				return http.ErrUseLastResponse
			},
		},
	}
}

// WithNamespace returns a copy of the client that sends every request to the
// given namespace (for example "team-platform/sandbox"). An empty string
// selects the root namespace.
func (c *Client) WithNamespace(namespace string) *Client {
	clone := *c
	clone.namespace = strings.Trim(namespace, "/")
	return &clone
}

// WithToken returns a copy of the client that authenticates with another
// token. An empty token produces unauthenticated requests (used for logins).
func (c *Client) WithToken(token string) *Client {
	clone := *c
	clone.token = token
	return &clone
}

// Namespace returns the namespace this client addresses ("" for root).
func (c *Client) Namespace() string { return c.namespace }

// Response is the part of an OpenBao API response the seeder cares about.
type Response struct {
	// Data is the "data" object of the response. It is never nil.
	Data map[string]any `json:"data"`
	// Auth is set by login and token-creation endpoints.
	Auth *AuthInfo `json:"auth"`
	// LeaseID is set when the response carries a lease (dynamic secrets).
	LeaseID  string   `json:"lease_id"`
	Warnings []string `json:"warnings"`
}

// AuthInfo describes a token returned by a login or token-creation request.
type AuthInfo struct {
	ClientToken string   `json:"client_token"`
	Accessor    string   `json:"accessor"`
	Policies    []string `json:"policies"`
	EntityID    string   `json:"entity_id"`
}

// APIError is returned for every response with an HTTP status of 400 or
// above.
type APIError struct {
	Method string
	Path   string
	Status int
	Errors []string
}

func (e *APIError) Error() string {
	msg := strings.Join(e.Errors, "; ")
	if msg == "" {
		msg = http.StatusText(e.Status)
	}
	return fmt.Sprintf("%s %s: HTTP %d: %s", e.Method, e.Path, e.Status, strings.TrimSpace(msg))
}

// IsNotFound reports whether err is an API error with HTTP status 404.
func IsNotFound(err error) bool {
	var apiErr *APIError
	return errors.As(err, &apiErr) && apiErr.Status == http.StatusNotFound
}

// errorContains reports whether err is an API error whose message contains
// the given text. It is used for the few endpoints that signal "already
// exists" with a generic 400 status.
func errorContains(err error, text string) bool {
	var apiErr *APIError
	if !errors.As(err, &apiErr) {
		return false
	}
	return strings.Contains(strings.ToLower(strings.Join(apiErr.Errors, " ")), strings.ToLower(text))
}

// Read performs a GET request. A 404 response is returned as an *APIError
// (see IsNotFound).
func (c *Client) Read(path string) (*Response, error) {
	return c.do(http.MethodGet, path, nil)
}

// Exists reports whether a GET on path succeeds. A 404 means "does not
// exist"; any other error is returned to the caller.
func (c *Client) Exists(path string) (bool, error) {
	_, err := c.Read(path)
	switch {
	case err == nil:
		return true, nil
	case IsNotFound(err):
		return false, nil
	default:
		return false, err
	}
}

// List returns the keys below path. OpenBao answers 404 for an empty list;
// that case is returned as an empty slice, not as an error.
func (c *Client) List(path string) ([]string, error) {
	resp, err := c.do(http.MethodGet, path+"?list=true", nil)
	if err != nil {
		if IsNotFound(err) {
			return nil, nil
		}
		return nil, err
	}
	raw, _ := resp.Data["keys"].([]any)
	keys := make([]string, 0, len(raw))
	for _, k := range raw {
		if s, ok := k.(string); ok {
			keys = append(keys, s)
		}
	}
	return keys, nil
}

// Write performs a POST request with a JSON body. body may be nil.
func (c *Client) Write(path string, body any) (*Response, error) {
	return c.do(http.MethodPost, path, body)
}

// Delete performs a DELETE request.
func (c *Client) Delete(path string) error {
	_, err := c.do(http.MethodDelete, path, nil)
	return err
}

func (c *Client) do(method, path string, body any) (*Response, error) {
	path = strings.TrimLeft(path, "/")
	var reader io.Reader
	if body != nil {
		encoded, err := json.Marshal(body)
		if err != nil {
			return nil, fmt.Errorf("encode request body for %s %s: %w", method, path, err)
		}
		reader = bytes.NewReader(encoded)
	}
	req, err := http.NewRequest(method, c.addr+"/v1/"+path, reader)
	if err != nil {
		return nil, fmt.Errorf("build request %s %s: %w", method, path, err)
	}
	// OpenBao accepts the X-Vault-* header names for compatibility with
	// HashiCorp Vault clients; using them keeps this client usable against
	// either product.
	if c.token != "" {
		req.Header.Set("X-Vault-Token", c.token)
	}
	if c.namespace != "" {
		req.Header.Set("X-Vault-Namespace", c.namespace)
	}
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}

	httpResp, err := c.http.Do(req)
	if err != nil {
		return nil, fmt.Errorf("%s %s: %w", method, c.describe(path), err)
	}
	defer httpResp.Body.Close()
	payload, err := io.ReadAll(io.LimitReader(httpResp.Body, 16<<20))
	if err != nil {
		return nil, fmt.Errorf("%s %s: read response: %w", method, c.describe(path), err)
	}

	if httpResp.StatusCode >= 300 && httpResp.StatusCode <= 399 {
		// Redirects are not followed (see NewClient), and a redirect is not
		// a successful write: report it instead of treating it as done.
		return nil, fmt.Errorf("%s %s: the server answered with a redirect (HTTP %d), which is not followed; use the address of the active node",
			method, c.describe(path), httpResp.StatusCode)
	}
	if httpResp.StatusCode >= 400 {
		apiErr := &APIError{Method: method, Path: c.describe(path), Status: httpResp.StatusCode}
		var parsed struct {
			Errors []string `json:"errors"`
		}
		if json.Unmarshal(payload, &parsed) == nil {
			apiErr.Errors = parsed.Errors
		}
		return nil, apiErr
	}

	resp := &Response{}
	if len(bytes.TrimSpace(payload)) > 0 {
		if err := json.Unmarshal(payload, resp); err != nil {
			return nil, fmt.Errorf("%s %s: decode response: %w", method, c.describe(path), err)
		}
	}
	if resp.Data == nil {
		// A few system endpoints (sys/seal-status, sys/health) answer with
		// their fields at the top level instead of inside "data". Expose
		// those fields through Data so that callers need not care.
		resp.Data = map[string]any{}
		if len(bytes.TrimSpace(payload)) > 0 {
			_ = json.Unmarshal(payload, &resp.Data)
		}
	}
	return resp, nil
}

// describe prefixes a path with the namespace for error messages.
func (c *Client) describe(path string) string {
	if c.namespace == "" {
		return path
	}
	return c.namespace + "/" + path
}

// str returns the string stored under key in a response data map, or "".
func str(data map[string]any, key string) string {
	s, _ := data[key].(string)
	return s
}

// num returns the number stored under key as an int, or 0. JSON numbers are
// decoded as float64.
func num(data map[string]any, key string) int {
	switch v := data[key].(type) {
	case float64:
		return int(v)
	case json.Number:
		n, _ := v.Int64()
		return int(n)
	}
	return 0
}
