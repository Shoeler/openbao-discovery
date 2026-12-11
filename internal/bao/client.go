// Package bao is a deliberately minimal, read-only HTTP client for the
// OpenBao API.
//
// Design goals, in order of importance:
//
//  1. Read-only by construction. The package exposes exactly two kinds of
//     operation, Get and List, and both are sent as HTTP GET requests (a LIST
//     is a GET with the "list=true" query parameter, which OpenBao accepts as
//     an alternative to the non-standard LIST verb). There is no method in
//     this package that can send POST, PUT, PATCH or DELETE, and a unit test
//     (TestSourceContainsNoWriteVerbs) fails the build if one is ever added.
//
//  2. Auditable. Every request, including failed ones and retries, is written
//     to a request log with its method, namespace, path, HTTP status and
//     duration. The token is never written to the log, to errors, or to any
//     other output.
//
//  3. Gentle on production. Requests are issued one at a time, spaced out by a
//     configurable rate limit, bounded by a per-request timeout, and LIST
//     results are capped.
//
// The package uses only the Go standard library.
package bao

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptrace"
	"net/url"
	"os"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"
	"unicode/utf8"
)

// maxResponseBytes bounds how much of a single response body is read into
// memory. It protects the machine running the tool from an unexpectedly huge
// response; a response larger than this is reported as an error.
const maxResponseBytes = 256 << 20

// Operation names used in the request log and in the endpoint catalogue.
const (
	OpGet  = "GET"
	OpList = "LIST"
)

// Config holds everything needed to construct a Client.
type Config struct {
	// Address is the base URL of the OpenBao server, for example
	// "https://bao.example.com:8200".
	Address string
	// Token is the OpenBao token. It is only ever placed in the
	// X-Vault-Token request header.
	Token string
	// CACertFile is an optional PEM file with CA certificates used to verify
	// the server certificate.
	CACertFile string
	// ClientCertFile and ClientKeyFile optionally enable mutual TLS for
	// listeners that require a client certificate.
	ClientCertFile string
	ClientKeyFile  string
	// TLSSkipVerify disables server certificate verification. It should only
	// be used against test systems.
	TLSSkipVerify bool
	// Timeout is the maximum duration of a single HTTP request.
	Timeout time.Duration
	// RateLimit is the maximum number of requests per second. Zero or a
	// negative value disables rate limiting.
	RateLimit float64
	// MaxList caps the number of keys returned by List. The cap is sent to
	// the server as the OpenBao "limit" list parameter (so that the server
	// does less work where it supports pagination) and is also enforced on
	// the client side.
	MaxList int
	// RequestLog receives one line per HTTP request. It may be nil.
	RequestLog io.Writer
	// UserAgent is sent with every request so that the tool is easy to
	// identify in the server's audit log.
	UserAgent string
	// UseEnvironmentProxy makes the client honour HTTP_PROXY, HTTPS_PROXY
	// and NO_PROXY. It is off by default: a proxy named by an environment
	// variable receives the token in clear text for http:// addresses, and
	// nothing in the output would show that it was involved. The caller
	// that turns this on is expected to tell the operator which proxy is
	// used (see EnvironmentProxy).
	UseEnvironmentProxy bool
}

// EnvironmentProxy returns the host of the proxy that the environment
// variables HTTP_PROXY, HTTPS_PROXY and NO_PROXY select for address, or an
// empty string when requests to address would be sent directly. Only the
// host and port are returned; credentials in the proxy URL are left out.
func EnvironmentProxy(address string) (string, error) {
	req, err := http.NewRequest(http.MethodGet, strings.TrimRight(address, "/")+"/v1/sys/health", nil)
	if err != nil {
		return "", errors.New("the server address cannot be parsed")
	}
	proxy, err := http.ProxyFromEnvironment(req)
	if err != nil {
		return "", errors.New("the proxy setting in the environment cannot be parsed")
	}
	if proxy == nil {
		return "", nil
	}
	return CleanText(proxy.Host), nil
}

// CleanText removes characters that could change how a terminal or a text
// viewer displays what follows: the C0 and C1 control characters (which
// include ESC, the start of terminal escape sequences), DEL, and the Unicode
// bidirectional override and isolate characters. Line feeds and tabs are
// kept. Every string that comes from the server passes through this function
// before it is printed or written to a file.
func CleanText(s string) string {
	clean := true
	for _, r := range s {
		if isUnsafeRune(r) {
			clean = false
			break
		}
	}
	if clean && utf8.ValidString(s) {
		return s
	}
	var b strings.Builder
	for _, r := range s {
		if isUnsafeRune(r) || r == utf8.RuneError {
			continue
		}
		b.WriteRune(r)
	}
	return b.String()
}

func isUnsafeRune(r rune) bool {
	switch {
	case r == '\n' || r == '\t':
		return false
	case r < 0x20 || r == 0x7f:
		return true
	case r >= 0x80 && r <= 0x9f:
		return true
	case r >= 0x202a && r <= 0x202e, r >= 0x2066 && r <= 0x2069, r == 0x200e, r == 0x200f:
		return true
	}
	return false
}

// Client is a read-only OpenBao API client. It is safe for concurrent use,
// although the discovery tool itself issues requests sequentially.
type Client struct {
	base      *url.URL
	token     string
	http      *http.Client
	timeout   time.Duration
	maxList   int
	userAgent string

	mu       sync.Mutex // guards the fields below
	interval time.Duration
	next     time.Time
	log      io.Writer
	logErr   error // first failure to write the request log
	stats    Stats
}

// Stats summarises the requests a Client has made.
type Stats struct {
	// Total is the number of HTTP requests sent, including retries.
	Total int `json:"total"`
	// ByStatus counts requests per HTTP status code. Requests that failed
	// before a status was received are counted under "error".
	ByStatus map[string]int `json:"by_status"`
}

// Response is a decoded API response.
type Response struct {
	// Status is the HTTP status code.
	Status int
	// Data is the "data" object of the response envelope when one is
	// present, and otherwise the whole response body. Some system endpoints
	// (for example sys/seal-status) do not use the envelope.
	Data map[string]any
	// Warnings are the server-supplied warnings, if any.
	Warnings []string
}

// ListResponse is the decoded result of a LIST operation.
type ListResponse struct {
	// Keys are the listed names. Names that end in "/" are folders.
	Keys []string
	// KeyInfo is the optional per-key detail some endpoints return.
	KeyInfo map[string]any
	// Truncated is true when the server returned more keys than MaxList and
	// the result was cut short.
	Truncated bool
}

// APIError is returned when the server answers with a non-success status.
type APIError struct {
	Status int
	Op     string
	Path   string
	// Errors are the messages from the server's {"errors": [...]} body.
	Errors []string
	// Warnings are the messages from the "warnings" field of an error
	// response. Some servers explain an unsupported path there and leave
	// "errors" empty.
	Warnings []string
	// RedirectHost is the host named by the Location header when the server
	// answered with a redirect (HTTP 3xx). Only the host is kept; the full
	// URL is not, because it may carry a path or query worth hiding.
	RedirectHost string
	// retryAfter is the server's Retry-After hint, if it sent one.
	retryAfter time.Duration
}

// Error implements the error interface. It never includes the token.
func (e *APIError) Error() string {
	msg := strings.Join(e.Errors, "; ")
	if msg == "" {
		msg = strings.Join(e.Warnings, "; ")
	}
	msg = strings.Join(strings.Fields(msg), " ")
	if e.RedirectHost != "" {
		msg = "redirect to host " + e.RedirectHost + " was not followed"
	}
	if msg == "" {
		msg = http.StatusText(e.Status)
	}
	return fmt.Sprintf("%s %s: HTTP %d: %s", e.Op, e.Path, e.Status, msg)
}

// StatusOf returns the HTTP status carried by err, or 0 when err is not an
// APIError (for example a network failure).
func StatusOf(err error) int {
	var ae *APIError
	if errors.As(err, &ae) {
		return ae.Status
	}
	return 0
}

// IsAbsent reports whether err is the response OpenBao gives when a path is
// routable but there is nothing stored there: HTTP 404 with neither an error
// message nor a warning. An empty LIST and a GET of an unset configuration
// both look like this.
//
// A 404 that carries a warning is a different answer. OpenBao 2.0 and 2.1,
// for example, answer a LIST of a KV path they do not have with HTTP 404, no
// "errors" and the warning "Invalid path for a versioned K/V secrets
// engine". Reading that as "empty" would report a full mount as empty, so
// it is treated as "this path is not supported" (see IsUnsupported).
func IsAbsent(err error) bool {
	var ae *APIError
	return errors.As(err, &ae) && ae.Status == http.StatusNotFound && len(ae.Errors) == 0 && len(ae.Warnings) == 0
}

// New validates cfg and returns a Client.
func New(cfg Config) (*Client, error) {
	if cfg.Address == "" {
		return nil, errors.New("no server address configured")
	}
	base, err := url.Parse(strings.TrimRight(cfg.Address, "/"))
	if err != nil || base.Host == "" || (base.Scheme != "http" && base.Scheme != "https") {
		return nil, fmt.Errorf("invalid server address %q: expected http://host:port or https://host:port", cfg.Address)
	}
	if cfg.Token == "" {
		return nil, errors.New("no token configured")
	}

	tlsCfg := &tls.Config{MinVersion: tls.VersionTLS12, InsecureSkipVerify: cfg.TLSSkipVerify}
	if cfg.CACertFile != "" {
		pem, err := os.ReadFile(cfg.CACertFile)
		if err != nil {
			return nil, fmt.Errorf("reading CA certificate file: %w", err)
		}
		pool := x509.NewCertPool()
		if !pool.AppendCertsFromPEM(pem) {
			return nil, fmt.Errorf("no PEM certificates found in %s", cfg.CACertFile)
		}
		tlsCfg.RootCAs = pool
	}
	if cfg.ClientCertFile != "" || cfg.ClientKeyFile != "" {
		pair, err := tls.LoadX509KeyPair(cfg.ClientCertFile, cfg.ClientKeyFile)
		if err != nil {
			return nil, fmt.Errorf("loading client certificate: %w", err)
		}
		tlsCfg.Certificates = []tls.Certificate{pair}
	}

	// No proxy unless the caller asked for the environment's proxy.
	var proxy func(*http.Request) (*url.URL, error)
	if cfg.UseEnvironmentProxy {
		proxy = http.ProxyFromEnvironment
	}
	c := &Client{
		base:      base,
		token:     cfg.Token,
		timeout:   cfg.Timeout,
		maxList:   cfg.MaxList,
		userAgent: cfg.UserAgent,
		log:       cfg.RequestLog,
		stats:     Stats{ByStatus: map[string]int{}},
		http: &http.Client{
			Transport: &http.Transport{
				Proxy:               proxy,
				TLSClientConfig:     tlsCfg,
				MaxIdleConnsPerHost: 2,
				IdleConnTimeout:     60 * time.Second,
			},
			// Redirects are never followed. A redirect would send the
			// token to whatever host and path the Location header names,
			// and that second request would be neither logged nor checked
			// against the endpoint catalogue. Returning ErrUseLastResponse
			// hands the 3xx response back to the caller, where it is logged
			// and reported as a failed request. The operator must point the
			// tool at an address that answers directly: the active node or
			// a load balancer in front of the cluster.
			CheckRedirect: func(*http.Request, []*http.Request) error {
				return http.ErrUseLastResponse
			},
		},
	}
	if c.timeout <= 0 {
		c.timeout = 30 * time.Second
	}
	if c.maxList <= 0 {
		c.maxList = 10000
	}
	if cfg.RateLimit > 0 {
		c.interval = time.Duration(float64(time.Second) / cfg.RateLimit)
	}
	return c, nil
}

// Stats returns a copy of the request statistics.
func (c *Client) Stats() Stats {
	c.mu.Lock()
	defer c.mu.Unlock()
	out := Stats{Total: c.stats.Total, ByStatus: make(map[string]int, len(c.stats.ByStatus))}
	for k, v := range c.stats.ByStatus {
		out.ByStatus[k] = v
	}
	return out
}

// Get reads a single API path. The namespace may be empty for the root
// namespace. The path is relative to "/v1/", for example "sys/mounts".
func (c *Client) Get(ctx context.Context, namespace, path string) (*Response, error) {
	return c.do(ctx, OpGet, namespace, path, nil)
}

// GetWithQuery is Get with additional query parameters. It exists for the
// handful of system endpoints (such as sys/health) whose behaviour is tuned
// through the query string.
func (c *Client) GetWithQuery(ctx context.Context, namespace, path string, query url.Values) (*Response, error) {
	return c.do(ctx, OpGet, namespace, path, query)
}

// List performs a LIST operation on path. A path with nothing stored under
// it yields an empty result rather than an error.
func (c *Client) List(ctx context.Context, namespace, path string) (*ListResponse, error) {
	// Ask for one more key than the cap so that truncation can be detected.
	// "limit" is OpenBao's list pagination parameter; endpoints that do not
	// support it ignore it, in which case the cap is applied below.
	q := url.Values{"list": {"true"}, "limit": {strconv.Itoa(c.maxList + 1)}}
	resp, err := c.do(ctx, OpList, namespace, path, q)
	if err != nil {
		if IsAbsent(err) {
			return &ListResponse{}, nil
		}
		return nil, err
	}
	out := &ListResponse{}
	if raw, ok := resp.Data["keys"].([]any); ok {
		for _, k := range raw {
			if s, ok := k.(string); ok {
				out.Keys = append(out.Keys, s)
			}
		}
	}
	if ki, ok := resp.Data["key_info"].(map[string]any); ok {
		out.KeyInfo = ki
	}
	if len(out.Keys) > c.maxList {
		for _, dropped := range out.Keys[c.maxList:] {
			delete(out.KeyInfo, dropped)
		}
		out.Keys = out.Keys[:c.maxList]
		out.Truncated = true
	}
	return out, nil
}

// maxRetryWait caps how long the client waits between attempts, whatever
// the server asks for in a Retry-After header.
const maxRetryWait = 5 * time.Second

// do sends one logical request, retrying a small number of times when the
// server signals that it is overloaded or temporarily unavailable.
func (c *Client) do(ctx context.Context, op, namespace, path string, query url.Values) (*Response, error) {
	const maxAttempts = 3
	for attempt := 1; ; attempt++ {
		resp, err := c.once(ctx, op, namespace, path, query)
		if err == nil {
			return resp, nil
		}
		switch StatusOf(err) {
		case http.StatusTooManyRequests, http.StatusBadGateway, http.StatusServiceUnavailable, http.StatusGatewayTimeout:
		default:
			return nil, err
		}
		if attempt == maxAttempts {
			// No pause after the last attempt: nothing follows it.
			return nil, err
		}
		// Back off before retrying so that a struggling server is given
		// room to recover. A Retry-After hint from the server is honoured
		// up to maxRetryWait.
		wait := time.Duration(attempt) * time.Second
		var ae *APIError
		if errors.As(err, &ae) && ae.retryAfter > 0 {
			wait = ae.retryAfter
		}
		if wait > maxRetryWait {
			wait = maxRetryWait
		}
		select {
		case <-ctx.Done():
			return nil, ctx.Err()
		case <-time.After(wait):
		}
	}
}

// logPathKey is the context key under which a caller can supply the path
// text to use in the request log and in error messages.
type logPathKey struct{}

// WithLogPath returns a context that makes the client write display instead
// of the real request path to the request log and into errors. The request
// itself is unchanged. The discovery tool uses this with -redact-names, so
// that the names it hashes in the report are hashed in the request log too.
func WithLogPath(ctx context.Context, display string) context.Context {
	return context.WithValue(ctx, logPathKey{}, display)
}

// once sends exactly one HTTP GET request and logs it.
func (c *Client) once(ctx context.Context, op, namespace, path string, query url.Values) (*Response, error) {
	if c.logErr != nil {
		return nil, c.logErr
	}
	if err := c.wait(ctx); err != nil {
		return nil, err
	}

	u := *c.base
	// Escape every path segment individually so that secret names containing
	// spaces, "?" or "#" are requested correctly, while "/" keeps its meaning
	// as a separator.
	segments := strings.Split(path, "/")
	for i, s := range segments {
		segments[i] = url.PathEscape(s)
	}
	u.Path = strings.TrimRight(c.base.Path, "/") + "/v1/" + path
	u.RawPath = strings.TrimRight(c.base.EscapedPath(), "/") + "/v1/" + strings.Join(segments, "/")
	u.RawQuery = query.Encode()

	// From here on "path" is only used for logging and error messages.
	if display, ok := ctx.Value(logPathKey{}).(string); ok {
		path = display
	}

	rctx, cancel := context.WithTimeout(ctx, c.timeout)
	defer cancel()
	// http.MethodGet is the only HTTP method this package ever uses.
	req, err := http.NewRequestWithContext(rctx, http.MethodGet, u.String(), nil)
	if err != nil {
		return nil, fmt.Errorf("%s %s: building request: %w", op, path, err)
	}
	req.Header.Set("X-Vault-Token", c.token)
	req.Header.Set("X-Vault-Request", "true")
	req.Header.Set("Accept", "application/json")
	if c.userAgent != "" {
		req.Header.Set("User-Agent", c.userAgent)
	}
	if ns := strings.Trim(namespace, "/"); ns != "" {
		req.Header.Set("X-Vault-Namespace", ns)
	}

	// Go's HTTP transport repeats a GET on its own when a kept-alive
	// connection turns out to be dead (for example because the server
	// closed it). Such a repeat is a second request on the wire, and the
	// request log promises one line per request. The trace counts how often
	// the request was actually written, so that every write gets its line.
	var writes atomic.Int32
	req = req.WithContext(httptrace.WithClientTrace(req.Context(), &httptrace.ClientTrace{
		WroteRequest: func(info httptrace.WroteRequestInfo) {
			if info.Err == nil {
				writes.Add(1)
			}
		},
	}))

	start := time.Now()
	httpResp, err := c.http.Do(req)
	for extra := int(writes.Load()) - 1; extra > 0; extra-- {
		c.record(op, namespace, path, 0, time.Since(start),
			errors.New("the connection failed after the request was sent; the HTTP transport sent the request again (next line)"))
	}
	if err != nil {
		// The standard library wraps the failure in a url.Error whose text
		// contains the complete request URL. Only the cause is kept: the
		// path is already part of the log line and of the message below, in
		// the form the caller wants it shown (hashed with -redact-names),
		// and the real URL must not appear next to it.
		var ue *url.Error
		if errors.As(err, &ue) && ue.Err != nil {
			err = ue.Err
		}
		c.record(op, namespace, path, 0, time.Since(start), err)
		return nil, fmt.Errorf("%s %s: %w", op, path, err)
	}
	defer httpResp.Body.Close()
	if httpResp.StatusCode >= 300 && httpResp.StatusCode <= 399 {
		// A redirect is a failed request; see CheckRedirect in New.
		host := "unknown"
		if loc, err := url.Parse(httpResp.Header.Get("Location")); err == nil && loc.Host != "" {
			host = CleanText(loc.Host)
		}
		c.record(op, namespace, path, httpResp.StatusCode, time.Since(start), fmt.Errorf("redirect to host %s was not followed", host))
		return nil, &APIError{Status: httpResp.StatusCode, Op: op, Path: path, RedirectHost: host}
	}
	body, readErr := io.ReadAll(io.LimitReader(httpResp.Body, maxResponseBytes+1))
	c.record(op, namespace, path, httpResp.StatusCode, time.Since(start), readErr)
	if readErr != nil {
		return nil, fmt.Errorf("%s %s: reading response: %w", op, path, readErr)
	}
	if len(body) > maxResponseBytes {
		return nil, fmt.Errorf("%s %s: response larger than %d bytes; lower -max-list", op, path, maxResponseBytes)
	}

	var decoded map[string]any
	if len(body) > 0 {
		// A body that is not a JSON object (some endpoints return plain
		// text) is simply treated as having no fields.
		_ = json.Unmarshal(body, &decoded)
	}
	if httpResp.StatusCode < 200 || httpResp.StatusCode > 299 {
		ae := &APIError{Status: httpResp.StatusCode, Op: op, Path: path}
		if secs, err := strconv.Atoi(strings.TrimSpace(httpResp.Header.Get("Retry-After"))); err == nil && secs > 0 {
			ae.retryAfter = time.Duration(secs) * time.Second
		}
		if errs, ok := decoded["errors"].([]any); ok {
			for _, e := range errs {
				if s, ok := e.(string); ok && strings.TrimSpace(s) != "" {
					ae.Errors = append(ae.Errors, strings.TrimSpace(CleanText(s)))
				}
			}
		}
		if ws, ok := decoded["warnings"].([]any); ok {
			for _, w := range ws {
				if s, ok := w.(string); ok && strings.TrimSpace(s) != "" {
					ae.Warnings = append(ae.Warnings, strings.TrimSpace(CleanText(s)))
				}
			}
		}
		return nil, ae
	}

	out := &Response{Status: httpResp.StatusCode, Data: decoded}
	if d, ok := decoded["data"].(map[string]any); ok {
		out.Data = d
	}
	if out.Data == nil {
		out.Data = map[string]any{}
	}
	if ws, ok := decoded["warnings"].([]any); ok {
		for _, w := range ws {
			if s, ok := w.(string); ok {
				out.Warnings = append(out.Warnings, CleanText(s))
			}
		}
	}
	return out, nil
}

// wait blocks until the rate limiter allows the next request or ctx ends.
func (c *Client) wait(ctx context.Context) error {
	c.mu.Lock()
	now := time.Now()
	at := c.next
	if at.Before(now) {
		at = now
	}
	c.next = at.Add(c.interval)
	c.mu.Unlock()

	if d := time.Until(at); d > 0 {
		t := time.NewTimer(d)
		defer t.Stop()
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-t.C:
		}
	}
	return ctx.Err()
}

// RequestLogHeader is written at the top of the request log so that the file
// explains itself to an auditor.
const RequestLogHeader = "# bao-discovery request log. One line per HTTP request sent to the server.\n" +
	"# Every request is an HTTP GET. op=LIST means a GET with the query parameter list=true.\n" +
	"# status=error means no HTTP response was received; when the HTTP transport repeated a request\n" +
	"# after a failed connection, each transmission has its own line. A 3xx status means the server tried to\n" +
	"# redirect; redirects are never followed. The token is never logged.\n" +
	"# Fields: time (UTC), op, namespace, path, status, duration_ms\n"

// record updates the statistics and appends one line to the request log.
func (c *Client) record(op, namespace, path string, status int, d time.Duration, err error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	st := "error"
	if status != 0 {
		st = strconv.Itoa(status)
	}
	c.stats.Total++
	c.stats.ByStatus[st]++
	if c.log == nil {
		return
	}
	ns := strings.Trim(namespace, "/")
	if ns == "" {
		ns = "root"
	}
	line := fmt.Sprintf("%s op=%s namespace=%s path=%s status=%s duration_ms=%d",
		time.Now().UTC().Format("2006-01-02T15:04:05.000Z"), op, strconv.Quote(ns), strconv.Quote(path), st, d.Milliseconds())
	if err != nil && (status == 0 || (status >= 300 && status <= 399)) {
		line += " error=" + strconv.Quote(err.Error())
	}
	if _, werr := fmt.Fprintln(c.log, line); werr != nil && c.logErr == nil {
		c.logErr = fmt.Errorf("%w: %v", ErrRequestLog, werr)
	}
}

// ErrRequestLog is returned for every request after a line of the request
// log could not be written. The promise is that every request is logged, so
// the client stops sending requests when it can no longer keep it.
var ErrRequestLog = errors.New("the request log could not be written")

// LogError returns the first error from writing the request log, or nil.
func (c *Client) LogError() error { return c.logErr }

// DisplayAddress returns address without any user name or password it may
// contain ("https://user:pass@host" becomes "https://host"), for use in
// reports and messages. An address that cannot be parsed is replaced by a
// placeholder rather than echoed.
func DisplayAddress(address string) string {
	u, err := url.Parse(strings.TrimRight(address, "/"))
	if err != nil || u.Host == "" {
		return "(unparseable address)"
	}
	u.User = nil
	u.RawQuery, u.Fragment = "", ""
	return u.String()
}
