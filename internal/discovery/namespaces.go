package discovery

import (
	"context"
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
			if ctx.Err() == nil {
				s.fail(s.shown(epNamespaces, nil), err)
			}
			continue
		}
		for _, key := range lr.Keys {
			if len(all) >= r.opts.MaxList {
				s.note("more namespaces exist than -max-list allows; the remaining namespaces were not visited")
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
	if lr := r.scope("external_keys", ns.Path, "").list(ctx, epExternalKeys); lr != nil {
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
