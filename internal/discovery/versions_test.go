package discovery

import (
	"strings"
	"testing"
)

// oldVersionRoutes returns the base cluster as a given OpenBao version would
// present it. Before 2.3 there is no detailed-metadata endpoint (2.0 and 2.1
// answer it with a 404 that carries only a warning), no namespace support
// and no external-keys API.
func oldVersionRoutes(version string) map[string]string {
	routes := baseRoutes()
	routes["|GET sys/health"] = `{"initialized":true,"sealed":false,"version":"` + version + `","cluster_name":"c1","cluster_id":"id1"}`
	for key := range routes {
		if strings.Contains(key, "detailed-metadata") || strings.HasPrefix(key, "team-a|") {
			delete(routes, key)
		}
	}
	routes["|LIST kv2/detailed-metadata/"] = "warn404"
	routes["|LIST kv2/detailed-metadata/app/"] = "warn404"
	routes["|LIST kv2/metadata/"] = `{"data":{"keys":["app/","solo"]}}`
	routes["|LIST kv2/metadata/app/"] = `{"data":{"keys":["db","deep/"]}}`
	routes["|LIST kv2/metadata/app/deep/"] = `{"data":{"keys":["leaf"]}}`
	routes["|GET kv2/metadata/solo"] = `{"data":{"current_version":3,"versions":{"1":{"deletion_time":"","destroyed":true},"2":{"deletion_time":"2020-01-01T00:00:00Z","destroyed":false},"3":{"deletion_time":"","destroyed":false}}}}`
	routes["|GET kv2/metadata/app/db"] = `{"data":{"current_version":1,"versions":{"1":{"deletion_time":"","destroyed":false}}}}`
	routes["|GET kv2/metadata/app/deep/leaf"] = `{"data":{"current_version":2,"versions":{"1":{"deletion_time":"","destroyed":false},"2":{"deletion_time":"","destroyed":false}}}}`
	routes["|LIST sys/namespaces"] = "unsupported"
	routes["|LIST sys/external-keys/configs"] = "unsupported"
	return routes
}

// TestKVListingStrategyFollowsServerVersion is the regression test for the
// two worst version defects: on OpenBao 2.0 and 2.1 every KV v2 mount was
// reported as empty with coverage OK, and on 2.2 the probe of
// detailed-metadata crashed the server's request handler. The endpoint must
// not be requested at all on those versions or on an unrecognised one, and
// the counts must come from the metadata listing.
func TestKVListingStrategyFollowsServerVersion(t *testing.T) {
	for _, version := range []string{"2.0.3", "2.1.1", "2.2.2", "", "garbage", "1.14.0"} {
		rep, fake := runFake(t, oldVersionRoutes(version), defaultOptions())
		for _, req := range fake.requests {
			if strings.Contains(req, "detailed-metadata") {
				t.Errorf("version %q: detailed-metadata was requested: %s", version, req)
			}
		}
		kv := findMount(t, rep.Namespaces[0].SecretMounts, "kv2").Detail.KV
		if kv.ListMode != "metadata" || kv.SecretCount != 3 || kv.FolderCount != 2 || kv.TotalVersions != 6 ||
			kv.DeletedVersions != 1 || kv.DestroyedVersions != 1 || kv.FoldersNotListed != 0 {
			t.Errorf("version %q: KV v2 counts are wrong: %+v", version, kv)
		}
		if e := coverageOf(rep, "secrets.kv-v2", "root", "kv2"); e == nil || e.Status != StatusOK {
			t.Errorf("version %q: coverage of kv2: %+v", version, e)
		}
	}
	// From 2.3 the endpoint is used.
	rep, fake := runFake(t, baseRoutes(), defaultOptions())
	used := false
	for _, req := range fake.requests {
		used = used || strings.Contains(req, "kv2/detailed-metadata")
	}
	if kv := findMount(t, rep.Namespaces[0].SecretMounts, "kv2").Detail.KV; !used || kv.ListMode != "detailed-metadata" {
		t.Errorf("OpenBao 2.7 must use detailed-metadata (used=%t, mode=%q)", used, kv.ListMode)
	}
}

// TestEmptyDetailedListingIsConfirmed covers a server of a supported
// version whose detailed-metadata listing claims that a mount is empty: the
// claim is checked against the metadata listing before it is believed.
func TestEmptyDetailedListingIsConfirmed(t *testing.T) {
	for _, answer := range []string{"warn404", `{"data":{"keys":[]}}`, ""} {
		routes := baseRoutes()
		if answer == "" {
			delete(routes, "|LIST kv2/detailed-metadata/") // plain 404, the "empty" answer
		} else {
			routes["|LIST kv2/detailed-metadata/"] = answer
		}
		routes["|LIST kv2/metadata/"] = `{"data":{"keys":["solo"]}}`
		routes["|GET kv2/metadata/solo"] = `{"data":{"current_version":1,"versions":{"1":{"deletion_time":"","destroyed":false}}}}`
		rep, _ := runFake(t, routes, defaultOptions())
		kv := findMount(t, rep.Namespaces[0].SecretMounts, "kv2").Detail.KV
		if kv.SecretCount != 1 || kv.TotalVersions != 1 || kv.ListMode != "metadata" {
			t.Errorf("answer %q: a non-empty mount was reported as %+v", answer, kv)
		}
	}
	// A mount that really is empty costs one extra request and is OK.
	routes := baseRoutes()
	delete(routes, "|LIST kv2/detailed-metadata/")
	rep, fake := runFake(t, routes, defaultOptions())
	confirmed := false
	for _, req := range fake.requests {
		confirmed = confirmed || req == "GET LIST kv2/metadata/"
	}
	kv := findMount(t, rep.Namespaces[0].SecretMounts, "kv2").Detail.KV
	if !confirmed || kv.SecretCount != 0 || coverageOf(rep, "secrets.kv-v2", "root", "kv2").Status != StatusOK {
		t.Errorf("empty mount: confirmed=%t stats=%+v", confirmed, kv)
	}
}

// TestFeaturesMissingInOldVersionsAreNotGaps covers namespaces (from 2.3)
// and external keys (from 2.7): their absence is a property of the release.
func TestFeaturesMissingInOldVersionsAreNotGaps(t *testing.T) {
	rep, _ := runFake(t, oldVersionRoutes("2.1.1"), defaultOptions())
	if len(rep.Namespaces) != 1 || !rep.Cluster.NamespacesUnsupported {
		t.Fatalf("want one namespace and the unsupported flag: %d %t", len(rep.Namespaces), rep.Cluster.NamespacesUnsupported)
	}
	ns := coverageOf(rep, "namespaces", "root", "")
	if ns == nil || ns.Status != StatusOK || len(ns.Notes) == 0 || !strings.Contains(ns.Notes[0], "not supported by this server version") {
		t.Errorf("missing namespace support must be OK with a note: %+v", ns)
	}
	if e := coverageOf(rep, "external_keys", "root", ""); e == nil || e.Status != StatusOK {
		t.Errorf("a missing external-keys API must not be a gap: %+v", e)
	}
	if f := findFinding(rep, "NS-003"); f == nil {
		t.Error("NS-003 must say that the version has no namespaces")
	}
	if cov := findFinding(rep, "COV-001"); cov != nil && (strings.Contains(findingText(cov), "external_keys") || strings.Contains(findingText(cov), "namespaces [")) {
		t.Errorf("COV-001 lists version properties as gaps: %s", findingText(cov))
	}
	// A forbidden namespace listing is still a gap.
	routes := baseRoutes()
	routes["|LIST sys/namespaces"] = "403"
	rep, _ = runFake(t, routes, defaultOptions())
	if e := coverageOf(rep, "namespaces", "root", ""); e.Status != StatusNotCollected || rep.Cluster.NamespacesUnsupported {
		t.Errorf("HTTP 403 on sys/namespaces must stay a gap: %+v", e)
	}
}

func TestVersionDependentText(t *testing.T) {
	text := func(version string) string {
		rep, _ := runFake(t, oldVersionRoutes(version), defaultOptions())
		return findFinding(rep, "CLIENT-001").Detail
	}
	if d := text("2.0.3"); !strings.Contains(d, "this server is older and does not offer it") {
		t.Errorf("2.0.3 has no scan operation: %s", d)
	}
	if d := text("2.2.2"); !strings.Contains(d, "which includes this server") {
		t.Errorf("2.2.2 has the scan operation: %s", d)
	}
	if d := text(""); !strings.Contains(d, "could not be determined") {
		t.Errorf("unknown version: %s", d)
	}

	cases := map[string]bool{"2.0.3": true, "2.7.3": true, "v2.3.0-beta1": true, "2.5.5+build": true,
		"1.14.0": false, "2.8.0": false, "3.0.0": false, "": false, "garbage": false}
	for version, tested := range cases {
		if got := VersionNote(version) == ""; got != tested {
			t.Errorf("VersionNote(%q) empty = %t, want %t", version, got, tested)
		}
	}
	rep, _ := runFake(t, oldVersionRoutes("2.9.1"), defaultOptions())
	if f := findFinding(rep, "PLAT-006"); f == nil || rep.Cluster.VersionNote == "" {
		t.Error("an untested version must raise PLAT-006 and set the version note")
	}
	rep, _ = runFake(t, baseRoutes(), defaultOptions())
	if f := findFinding(rep, "PLAT-006"); f != nil {
		t.Error("PLAT-006 must not be raised for a tested version")
	}
}
