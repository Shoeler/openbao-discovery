package discovery

import (
	"context"
	"fmt"
	"strings"

	"openbao-discovery/internal/bao"
)

// rootPrefixLabel is the bucket for secrets stored directly at the root of a
// KV mount, which have no top-level folder.
const rootPrefixLabel = "(mount root)"

// collectKV sizes a KV mount without reading any secret value.
//
// For KV version 1 only LIST is used. For KV version 2 the walk uses LIST on
// metadata/ plus the metadata of each secret (version numbers, timestamps
// and deletion state). The data/ endpoint is never requested.
func (r *run) collectKV(ctx context.Context, ns *Namespace, m *Mount) {
	version := 1
	if str(m.Options, "version") == "2" {
		version = 2
	}
	s := r.scope(fmt.Sprintf("secrets.kv-v%d", version), ns.Path, m.Path)
	d := &Detail{Collector: fmt.Sprintf("kv-v%d", version)}
	m.Detail = d

	if version == 2 {
		if cfg := s.get(ctx, epKV2Config, m.Path); cfg != nil {
			d.Config = map[string]any{"config": SanitizeMap(cfg)}
		}
	}
	if r.skip["kv"] {
		s.note("the KV walk was skipped by -skip")
		return
	}
	d.KV = r.walkKV(ctx, s, m.Path, version)
}

// walkKV visits every folder of a KV mount depth-first and accumulates
// statistics. The walk stops early when -max-kv-secrets is reached or the
// run is cancelled; the result is then marked as truncated.
func (r *run) walkKV(ctx context.Context, s *scope, mount string, version int) *KVStats {
	st := &KVStats{Version: version, TopLevel: map[string]int{}}
	// OpenBao's detailed-metadata LIST returns the metadata of every secret
	// in a folder in one response. It is tried first for version 2 mounts
	// because it reduces the number of requests from one per secret to one
	// per folder. If the server or the token's policy does not allow it, the
	// walk falls back to the classic LIST plus one metadata read per secret.
	detailed := version == 2
	if version == 2 {
		st.ListMode = "detailed-metadata"
	}

	stack := []string{""}
	for len(stack) > 0 {
		if ctx.Err() != nil {
			st.Truncated, st.TruncatedReason = true, "the run was cancelled or timed out"
			return st
		}
		dir := stack[len(stack)-1]
		stack = stack[:len(stack)-1]

		var lr *bao.ListResponse
		switch {
		case version == 1:
			lr = s.list(ctx, epKV1List, mount, dir)
		case detailed:
			var err error
			lr, err = s.tryList(ctx, epKV2Detailed, mount, dir)
			if err != nil && dir == "" {
				detailed, st.ListMode = false, "metadata"
				lr = s.list(ctx, epKV2List, mount, dir)
				if lr == nil {
					// Neither listing works, so the mount is unreadable
					// rather than merely lacking the optional endpoint.
					s.fail(s.shown(epKV2Detailed, []string{mount, dir}), err)
				}
			} else if err != nil {
				s.fail(s.shown(epKV2Detailed, []string{mount, dir}), err)
				lr = nil
			}
		default:
			lr = s.list(ctx, epKV2List, mount, dir)
		}
		if lr == nil {
			st.FoldersNotListed++
			continue
		}
		if lr.Truncated {
			st.Truncated = true
			st.TruncatedReason = "a folder holds more entries than -max-list"
		}

		for _, key := range lr.Keys {
			if strings.HasSuffix(key, "/") {
				st.FolderCount++
				stack = append(stack, dir+key)
				continue
			}
			if st.SecretCount >= r.opts.MaxKVSecrets {
				st.Truncated = true
				st.TruncatedReason = "the mount holds more secrets than -max-kv-secrets"
				return st
			}
			path := dir + key
			st.SecretCount++
			segments := strings.Split(path, "/")
			if len(segments) > st.MaxDepth {
				st.MaxDepth = len(segments)
			}
			top := rootPrefixLabel
			if len(segments) > 1 {
				top = r.name(segments[0])
			}
			st.TopLevel[top]++
			if r.opts.KVDetail == "paths" {
				if r.opts.RedactNames {
					st.Paths = append(st.Paths, HashPath(path))
				} else {
					st.Paths = append(st.Paths, path)
				}
			}
			if version != 2 {
				continue
			}
			meta, _ := lr.KeyInfo[key].(map[string]any)
			if len(meta) == 0 {
				meta = s.get(ctx, epKV2Metadata, mount, path)
			}
			if meta == nil {
				st.MetadataUnavailable++
				continue
			}
			st.addMetadata(meta)
		}
	}
	return st
}

// addMetadata folds the metadata of one KV version 2 secret into the
// statistics. Custom metadata is only checked for presence; its keys and
// values are not stored.
func (st *KVStats) addMetadata(meta map[string]any) {
	versions := object(meta, "versions")
	n := len(versions)
	st.TotalVersions += n
	if n > st.MaxVersionsOnOneSecret {
		st.MaxVersionsOnOneSecret = n
	}
	if n > 1 {
		st.SecretsWithHistory++
	}
	current := integer(meta, "current_version")
	if current > st.HighestVersionNumber {
		st.HighestVersionNumber = current
	}
	for number, raw := range versions {
		v, _ := raw.(map[string]any)
		gone := false
		if boolean(v, "destroyed") {
			st.DestroyedVersions++
			gone = true
		} else if str(v, "deletion_time") != "" {
			st.DeletedVersions++
			gone = true
		}
		if gone && number == fmt.Sprint(current) {
			st.SecretsCurrentlyDeleted++
		}
	}
	if len(object(meta, "custom_metadata")) > 0 {
		st.SecretsWithCustomMetadata++
	}
	dva := str(meta, "delete_version_after")
	if integer(meta, "max_versions") != 0 || boolean(meta, "cas_required") || (dva != "" && dva != "0s") {
		st.SecretsWithOwnSettings++
	}
}
