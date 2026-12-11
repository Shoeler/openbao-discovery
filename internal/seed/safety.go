package seed

import (
	"errors"
	"fmt"
	"net"
	"net/url"
	"strings"
)

// OverrideFlagName is the command-line flag that disables the loopback-only
// safety check. It is intentionally long and explicit.
const OverrideFlagName = "i-know-this-is-not-production"

// ErrNotLoopback is returned by CheckAddress when the address does not point
// at the local machine and the override was not given.
var ErrNotLoopback = errors.New("address is not a loopback address")

// CheckAddress decides whether the seeder is allowed to write to addr.
//
// The seeder creates mounts, policies, users and tokens. That is exactly what
// one wants in a disposable lab and exactly what one does not want in a real
// cluster. The rule is therefore deliberately strict:
//
//   - The address must be an http or https URL with a host.
//   - The host must be the literal name "localhost" or a literal loopback
//     IP address (127.0.0.0/8 or ::1). Names ending in ".localhost" are not
//     accepted: where they point depends on the resolver of the machine.
//   - Host names are never resolved through DNS. A name such as
//     "bao.example.com" is rejected even if it happens to resolve to
//     127.0.0.1, because the name says nothing about where it points
//     tomorrow.
//
// When allowNonLoopback is true (the caller passed the override flag), only
// the URL syntax is validated.
func CheckAddress(addr string, allowNonLoopback bool) error {
	u, err := url.Parse(strings.TrimSpace(addr))
	if err != nil {
		return fmt.Errorf("address %q is not a valid URL: %w", addr, err)
	}
	if u.Scheme != "http" && u.Scheme != "https" {
		return fmt.Errorf("address %q must start with http:// or https://", addr)
	}
	host := u.Hostname()
	if host == "" {
		return fmt.Errorf("address %q has no host", addr)
	}
	if allowNonLoopback || IsLoopbackHost(host) {
		return nil
	}
	return fmt.Errorf("%w: refusing to write test data to %q; the seeder only writes to localhost or a loopback IP address unless -%s is passed",
		ErrNotLoopback, addr, OverrideFlagName)
}

// IsLoopbackHost reports whether host (without port) names the local machine
// without needing a DNS lookup.
func IsLoopbackHost(host string) bool {
	h := strings.ToLower(strings.TrimSuffix(host, "."))
	// Only the literal name "localhost" is accepted. A name such as
	// "db.localhost" is meant to resolve to the local machine, but whether
	// it does is up to the resolver of the machine, and this function
	// promises an answer that needs no lookup.
	if h == "localhost" {
		return true
	}
	// Strip an IPv6 zone such as "%lo0" before parsing.
	if i := strings.IndexByte(h, '%'); i >= 0 {
		h = h[:i]
	}
	ip := net.ParseIP(h)
	return ip != nil && ip.IsLoopback()
}
