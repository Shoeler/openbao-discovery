package discovery

import (
	"context"
	"fmt"
	"sort"
	"strings"

	"openbao-discovery/internal/bao"
)

// discoverNamespaces returns the start namespace followed by all of its
// descendants, found by listing sys/namespaces recursively with the
// X-Vault-Namespace header. A server without namespace support (OpenBao
// before 2.3) answers the first LIST with an error; that is recorded as a
// coverage note and the run continues with the start namespace only.
func (r *run) discoverNamespaces(ctx context.Context) []*Namespace {
	start := &Namespace{Path: strings.Trim(r.opts.StartNamespace, "/")}
	all := []*Namespace{start}
	// Breadth-first walk; "all" doubles as the queue.
	for i := 0; i < len(all) && ctx.Err() == nil; i++ {
		parent := all[i]
		if unavailableFromInfo(parent) != "" {
			// A locked or tainted namespace cannot be listed; it is
			// reported once, by collectNamespace.
			continue
		}
		s := r.scope("namespaces", parent.Path, "")
		lr, err := s.tryList(ctx, epNamespaces)
		if err != nil {
			if bao.StatusOf(err) == 503 && i > 0 {
				// The first request to a child namespace already shows
				// that it is unavailable (for example sealed); it is
				// reported once, by collectNamespace, and not probed
				// any further. The client has retried before giving up.
				r.unavailable[parent.Path] = "the server answered the first request to this namespace with: " + r.reasonFor(err)
				continue
			}
			if status := bao.StatusOf(err); (status == 404 || status == 405) && !bao.IsAbsent(err) {
				// OpenBao before 2.3 has no namespaces and answers
				// "unsupported path". That is a property of the release,
				// not something that could not be read: the collector is
				// OK and the report says why there is only one namespace.
				r.rep.Cluster.NamespacesUnsupported = true
				s.entry().Notes = append(s.entry().Notes, "namespaces are not supported by this server version (sys/namespaces answered HTTP "+fmt.Sprint(status)+"); only the start namespace exists")
				continue
			}
			s.fail(s.shown(epNamespaces, nil), err)
			continue
		}
		// The server does not return namespaces in a fixed order. Sorting
		// makes the walk, and the set that a cap leaves out, the same on
		// every run.
		keys := append([]string{}, lr.Keys...)
		sort.Strings(keys)
		for _, key := range keys {
			if len(all) >= r.opts.MaxList {
				s.limit(fmt.Sprintf("more namespaces exist than -max-list (%d) allows; the walk stopped and the remaining namespaces, which sort after %q, were not visited", r.opts.MaxList, all[len(all)-1].Path))
				return all
			}
			child := &Namespace{Path: strings.Trim(parent.Path+"/"+strings.Trim(key, "/"), "/")}
			if info, ok := lr.KeyInfo[key].(map[string]any); ok {
				child.Info = namespaceInfo(info)
			}
			all = append(all, child)
		}
	}
	return all
}

// collectExternalKeys counts OpenBao external key configurations. Only the
// names are listed and only the count is kept.
func (r *run) collectExternalKeys(ctx context.Context, ns *Namespace) {
	// The API exists from OpenBao 2.7. On an older release there are no
	// external key configurations, which is not a coverage gap, and the
	// path is not requested at all: the decision comes from the version the
	// cluster reports, never from probing. On a version the tool cannot
	// place, the request is not sent either, and a note says so.
	s := r.scope("external_keys", ns.Path, "")
	if !r.gate.atLeast(2, 7) {
		e := s.entry()
		if r.gate.known {
			e.Notes = append(e.Notes, "not applicable: external keys exist from OpenBao 2.7, so no request was sent")
		} else {
			e.Notes = append(e.Notes, "not requested: the server version could not be determined, and external keys only exist from OpenBao 2.7; check sys/external-keys/configs by hand if the server is 2.7 or later")
		}
		return
	}
	if lr := s.optionalList(ctx, epExternalKeys); lr != nil {
		ns.ExternalKeyConfigs = len(lr.Keys)
	}
}

// namespaceInfo sanitises the key_info of a namespace. Custom metadata is
// free text written by the customer's teams (owners, contract numbers and
// occasionally worse), so only the key names are kept.
func namespaceInfo(info map[string]any) map[string]any {
	out := SanitizeMap(info)
	delete(out, "custom_metadata")
	if custom := object(info, "custom_metadata"); len(custom) > 0 {
		keys := make([]any, 0, len(custom))
		for _, k := range sortedKeys(custom) {
			keys = append(keys, RedactString(k))
		}
		out["custom_metadata_keys"] = keys
	}
	return out
}
