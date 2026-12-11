package discovery

import (
	"context"
	"fmt"
	"strings"

	"openbao-discovery/internal/bao"
)

// This file supports the -generate-policy mode of the command-line tool.
//
// A least-privilege policy for the discovery token can only be written
// safely when the real mounts are known: a wildcard for the mount name, such
// as "+/config/+", is meant for database mounts but also matches a secret
// stored in a KV version 1 mount. CollectLayout therefore reads the mount
// tables with a token the operator already has, and GeneratePolicy (in
// policy_generate.go) writes one exact rule per real mount.
//
// CollectLayout requests three catalogued paths per namespace and nothing
// else: LIST sys/namespaces, GET sys/mounts and GET sys/auth.

// MountRef identifies one mount for policy generation.
type MountRef struct {
	// Path has no trailing slash. Auth mounts include the "auth/" prefix.
	Path string
	// Type is the mount type as reported by the server.
	Type string
	// KVVersion is 1 or 2 for KV mounts and 0 for all other types.
	KVVersion int
}

// NamespaceLayout is the mount layout of one namespace.
type NamespaceLayout struct {
	// Path is relative to the start namespace; "" is the start namespace.
	Path string
	// Unavailable is set when the namespace is locked or being deleted and
	// was therefore not queried.
	Unavailable string
	// Problems lists the mount tables that could not be read, with reasons.
	Problems []string
	Secrets  []MountRef
	Auth     []MountRef
}

// Layout is the namespace and mount layout of a cluster.
type Layout struct {
	Namespaces []NamespaceLayout
}

// CollectLayout walks the namespaces below start and reads the two mount
// tables of each. It fails only when the secrets mount table of the start
// namespace cannot be read, because nothing useful can be generated then.
func CollectLayout(ctx context.Context, api API, start string, maxList int) (*Layout, error) {
	start = strings.Trim(start, "/")
	type queued struct {
		rel  string // path relative to start
		info map[string]any
	}
	queue := []queued{{}}
	layout := &Layout{}
	for i := 0; i < len(queue); i++ {
		if err := ctx.Err(); err != nil {
			return nil, &FatalError{Err: err}
		}
		rel := queue[i].rel
		full := strings.Trim(start+"/"+rel, "/")
		nl := NamespaceLayout{Path: rel}
		if reason := unavailableFromInfo(&Namespace{Info: queue[i].info}); reason != "" {
			nl.Unavailable = reason
			layout.Namespaces = append(layout.Namespaces, nl)
			continue
		}
		problem := func(ep *Endpoint, err error) {
			nl.Problems = append(nl.Problems, fmt.Sprintf("%s %s: %s", ep.Op, ep.Template, (&run{}).reasonFor(err)))
		}

		if lr, err := api.List(ctx, full, epNamespaces.Path()); err != nil {
			// A server without namespace support answers with an error;
			// that is not a problem for the policy.
			if bao.StatusOf(err) != 404 && bao.StatusOf(err) != 405 {
				problem(epNamespaces, err)
			}
		} else {
			for _, key := range lr.Keys {
				if len(queue) >= maxList {
					nl.Problems = append(nl.Problems, "more namespaces exist than -max-list allows; the remaining namespaces are not covered")
					break
				}
				info, _ := lr.KeyInfo[key].(map[string]any)
				queue = append(queue, queued{rel: strings.Trim(rel+"/"+strings.Trim(key, "/"), "/"), info: info})
			}
		}

		resp, err := api.Get(ctx, full, epMounts.Path())
		switch {
		case err != nil && i == 0:
			return nil, &FatalError{Err: fmt.Errorf("cannot read the secrets mount table (sys/mounts) of the start namespace, "+
				"so no policy can be generated; use a token that may read sys/mounts and sys/auth: %w", err)}
		case err != nil:
			problem(epMounts, err)
		default:
			nl.Secrets = mountRefs(resp.Data, "")
		}

		if resp, err := api.Get(ctx, full, epAuthMounts.Path()); err != nil {
			problem(epAuthMounts, err)
		} else {
			nl.Auth = mountRefs(resp.Data, "auth/")
		}
		layout.Namespaces = append(layout.Namespaces, nl)
	}
	return layout, nil
}

// mountRefs converts a sys/mounts or sys/auth response into MountRefs,
// sorted by path. Only the type and, for KV, the version are used.
func mountRefs(table map[string]any, prefix string) []MountRef {
	var out []MountRef
	for _, path := range sortedKeys(table) {
		info, ok := table[path].(map[string]any)
		if !ok {
			continue
		}
		ref := MountRef{Path: prefix + strings.TrimSuffix(path, "/"), Type: str(info, "type")}
		if isKVType(baseType(ref.Type)) {
			ref.KVVersion = 1
			if str(object(info, "options"), "version") == "2" {
				ref.KVVersion = 2
			}
		}
		out = append(out, ref)
	}
	return out
}

// isKVType reports whether a mount type is the key-value secrets engine.
func isKVType(mountType string) bool {
	return mountType == "kv"
}
