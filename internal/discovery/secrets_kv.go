package discovery

import (
	"context"
	"fmt"
	"strings"
	"time"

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
			d.Config = map[string]any{"config": r.config(cfg)}
		}
	}
	if r.skip["kv"] {
		s.note("the KV walk was skipped by -skip")
		// The mount configuration was read, so the entry is PARTIAL, but
		// nothing was counted: the secret count is not a lower bound.
		s.entry().noCount = true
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
	// in a folder in one response, which reduces the number of requests
	// from one per secret to one per folder. It exists from OpenBao 2.3.
	// Whether it is used is decided from the server version and never by
	// probing: OpenBao 2.0 and 2.1 answer the path with a 404 that looks
	// like an empty folder, and on OpenBao 2.2 the request makes the
	// server's handler crash. On those versions, and when the version is
	// unknown, the walk uses the classic LIST plus one metadata read per
	// secret. The same fallback applies when the endpoint is refused.
	detailed := version == 2 && r.gate.atLeast(2, 3)
	if version == 2 {
		st.ListMode = "metadata"
		if detailed {
			st.ListMode = "detailed-metadata"
		}
	}

	stack := []string{""}
	for len(stack) > 0 {
		if ctx.Err() != nil {
			st.Truncated, st.TruncatedReason = true, "the run was cancelled or timed out"
			s.fail("", errRunStopped)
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
			} else if dir == "" && len(lr.Keys) == 0 {
				// An empty answer from the optional endpoint is not proof
				// that the mount is empty. It is confirmed with the
				// standard listing (one extra request per empty mount); if
				// that one finds keys, the walk continues with it.
				if plain := s.list(ctx, epKV2List, mount, dir); plain == nil {
					lr = nil
				} else if len(plain.Keys) > 0 {
					detailed, st.ListMode = false, "metadata"
					e := s.entry()
					e.Notes = append(e.Notes, "the detailed-metadata listing of the mount root was empty although the metadata listing is not; the walk used the metadata listing with one read per secret")
					lr = plain
				}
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
				s.limit(fmt.Sprintf("the mount holds more secrets than -max-kv-secrets (%d); the walk stopped and all counts are lower bounds", r.opts.MaxKVSecrets))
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
			st.addMetadata(meta, r.started)
		}
	}
	return st
}

// addMetadata folds the metadata of one KV version 2 secret into the
// statistics. Custom metadata is only checked for presence; its keys and
// values are not stored.
//
// A version counts as soft-deleted only when its deletion time has passed
// at the time of collection. With delete_version_after set, OpenBao gives
// every new version a deletion time in the future; such a version is alive
// and is counted as scheduled for deletion instead.
func (st *KVStats) addMetadata(meta map[string]any, now time.Time) {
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
		} else if dt := str(v, "deletion_time"); dt != "" {
			at, err := time.Parse(time.RFC3339Nano, dt)
			switch {
			case err != nil:
				st.UnparsedDeletionTimes++
			case at.After(now):
				st.ScheduledDeletionVersions++
			default:
				st.DeletedVersions++
				gone = true
			}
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
