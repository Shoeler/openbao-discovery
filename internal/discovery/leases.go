package discovery

import (
	"context"
	"fmt"
	"strings"
)

// collectLeases counts leases by walking the lease ID tree with LIST
// requests. The walk is bounded by -max-lease-requests; when the budget runs
// out the counts are lower bounds, the result is marked as truncated and the
// collector as PARTIAL. Lease IDs themselves are counted and discarded.
// Listing leases requires the sudo capability on sys/leases/lookup/*.
//
// The walk is depth-first. Leases sit at the leaves of the tree, below
// folders such as auth/<mount>/login/<user>/. A breadth-first walk would
// spend the whole budget listing the folders of a wide level (one per user
// or role) and could end without having counted a single lease; going deep
// first means that every part of the budget that reaches a leaf adds to the
// count.
func (r *run) collectLeases(ctx context.Context, ns *Namespace) {
	out := &ns.Leases
	out.ByPrefix = map[string]int{}
	s := r.scope("leases", ns.Path, "")
	stack := []string{""}
	for len(stack) > 0 {
		if ctx.Err() != nil {
			out.Truncated = true
			s.fail("", errRunStopped)
			return
		}
		if out.Requests >= r.opts.MaxLeaseRequests {
			out.Truncated = true
			out.BudgetReached = true
			s.limit(fmt.Sprintf("the lease walk used its budget of -max-lease-requests (%d) with %s still unvisited; the lease counts are lower bounds", r.opts.MaxLeaseRequests, Plural(len(stack), "folder", "folders")))
			return
		}
		prefix := stack[len(stack)-1]
		stack = stack[:len(stack)-1]
		lr := s.listShown(ctx, epLeaseList, epLeaseList.Path(r.leaseShown(ns, prefix)), prefix)
		out.Requests++
		if lr == nil {
			if prefix == "" {
				// Without access to the top of the tree there is nothing to
				// walk; the failure is already recorded in coverage.
				return
			}
			continue
		}
		if lr.Truncated {
			out.Truncated = true
		}
		// Folders are pushed in reverse so that they are visited in the
		// order the server listed them.
		for i := len(lr.Keys) - 1; i >= 0; i-- {
			if key := lr.Keys[i]; strings.HasSuffix(key, "/") {
				stack = append(stack, prefix+key)
			}
		}
		for _, key := range lr.Keys {
			if !strings.HasSuffix(key, "/") {
				out.Total++
				out.ByPrefix[r.leaseBucket(ns, prefix)]++
			}
		}
	}
}

// leaseBucket maps a lease ID prefix such as "database/creds/readonly/" to
// the key used in the report. Leases are grouped by mount plus one or two
// further path segments: "database/creds/readonly" for secrets engines and
// "auth/userpass/login" for auth methods (so that user names are not
// recorded).
func (r *run) leaseBucket(ns *Namespace, prefix string) string {
	prefix = strings.Trim(prefix, "/")
	mount, isAuth := "", false
	for _, m := range ns.AuthMounts {
		if strings.HasPrefix(prefix+"/", m.Path+"/") && len(m.Path) > len(mount) {
			mount, isAuth = m.Path, true
		}
	}
	for _, m := range ns.SecretMounts {
		if strings.HasPrefix(prefix+"/", m.Path+"/") && len(m.Path) > len(mount) {
			mount, isAuth = m.Path, false
		}
	}
	if mount == "" {
		// Unknown mount (for example the mount table could not be read):
		// fall back to the first two segments.
		parts := strings.Split(prefix, "/")
		if len(parts) > 2 {
			parts = parts[:2]
		}
		return strings.Join(parts, "/")
	}
	rest := strings.Split(strings.Trim(strings.TrimPrefix(prefix, mount), "/"), "/")
	if rest[0] == "" {
		return mount
	}
	bucket := mount + "/" + rest[0]
	if !isAuth && len(rest) > 1 {
		// The second segment is normally a role name.
		bucket += "/" + r.name(rest[1])
	}
	return bucket
}

// leaseShown returns a lease prefix as it is written to the request log with
// -redact-names: the mount path and the first segment below it ("creds",
// "login") stay readable, everything deeper is hashed. When the mount is not
// known, only the first two segments stay readable.
func (r *run) leaseShown(ns *Namespace, prefix string) string {
	mount := ""
	for _, list := range [][]*Mount{ns.AuthMounts, ns.SecretMounts} {
		for _, m := range list {
			if strings.HasPrefix(prefix, m.Path+"/") && len(m.Path) > len(mount) {
				mount = m.Path
			}
		}
	}
	clear := 2
	if mount != "" {
		clear = strings.Count(mount, "/") + 2
	}
	parts := strings.Split(prefix, "/")
	for i := clear; i < len(parts); i++ {
		if parts[i] != "" {
			parts[i] = HashName(parts[i])
		}
	}
	return strings.Join(parts, "/")
}
