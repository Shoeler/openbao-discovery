package seed

import "strings"

// seedSystem writes cluster-wide configuration that is not tied to a single
// secrets engine or auth method.
func (s *Seeder) seedSystem() {
	s.seedQuotas()
	s.seedMountTuning()
	s.seedMiscConfig()
	s.seedWorkflows()
	s.reportAuditDevices()
}

// seedQuotas creates rate-limit quotas at every scope OpenBao supports:
// global, per namespace, per mount, per path and per role.
func (s *Seeder) seedQuotas() {
	s.configure(s.root, "Quota configuration", "sys/quotas/config", map[string]any{
		"enable_rate_limit_audit_logging":    true,
		"enable_rate_limit_response_headers": true,
		"rate_limit_exempt_paths":            []string{"sys/health", "sys/seal-status", "sys/unseal", "sys/generate-root/attempt", "sys/generate-root/update"},
	})
	// The global limit is generous on purpose: the discovery tool sends many
	// requests in a short time and must not be throttled by the lab itself.
	quotas := map[string]map[string]any{
		"global-default":  {"rate": 5000, "interval": "1s"},
		"kv-legacy-mount": {"path": "kv-legacy/", "rate": 200, "interval": "1s", "block_interval": "10s"},
		"userpass-login":  {"path": "auth/userpass/login", "rate": 20, "interval": "1m", "block_interval": "5m"},
		// A quota for one role of an auth method: the path is the mount.
		"approle-ci-runner-login": {"path": "auth/approle/", "role": "ci-runner", "rate": 60, "interval": "1m"},
		"pki-issue-short-lived":   {"path": "pki-int/issue/short-lived", "rate": 30, "interval": "1s"},
	}
	for name, quota := range quotas {
		s.put(s.root, "Rate-limit quotas", "sys/quotas/rate-limit/"+name, quota)
	}
}

// seedMountTuning changes the tuning of a few existing mounts so that the
// cluster shows the variety of settings discovery has to capture.
func (s *Seeder) seedMountTuning() {
	tunings := []struct {
		what, path string
		body       map[string]any
	}{
		{"Tuning of secret/", "sys/mounts/secret/tune", map[string]any{
			"listing_visibility": "unauth",
			"description":        "Lab: general application secrets (KV version 2)",
		}},
		{"Tuning of transit/", "sys/mounts/transit/tune", map[string]any{
			// Request and response fields that are written to the audit log
			// in clear text instead of as an HMAC.
			"audit_non_hmac_request_keys":  []string{"key_version", "context"},
			"audit_non_hmac_response_keys": []string{"key_version"},
		}},
		{"Tuning of kv-legacy/", "sys/mounts/kv-legacy/tune", map[string]any{
			"passthrough_request_headers": []string{"X-Request-Id", "X-Forwarded-For"},
			"allowed_response_headers":    []string{"X-Lab-Trace"},
		}},
		{"Tuning of auth/approle/", "sys/auth/approle/tune", map[string]any{
			"audit_non_hmac_request_keys": []string{"role_id"},
			"listing_visibility":          "hidden",
			"token_type":                  "default-service",
		}},
		{"Tuning of the token auth method", "sys/auth/token/tune", map[string]any{
			"default_lease_ttl": "768h",
			"max_lease_ttl":     "768h",
			"description":       "token based credentials (tuned by the lab seeder)",
		}},
	}
	for _, tuning := range tunings {
		s.configure(s.root, tuning.what, tuning.path, tuning.body)
	}
}

// seedMiscConfig sets CORS, audited request headers and custom UI headers.
func (s *Seeder) seedMiscConfig() {
	s.configure(s.root, "CORS configuration", "sys/config/cors", map[string]any{
		"allowed_origins": []string{"https://portal.lab.example.test", "https://grafana.lab.example.test"},
		"allowed_headers": []string{"X-Lab-Trace"},
	})

	// Request headers that are copied into the audit log. The endpoint for
	// a single header answers "400" instead of "404" for an unknown header,
	// so existence is determined from the complete list.
	if all, err := s.root.Read("sys/config/auditing/request-headers"); err != nil {
		s.failf("Audited request headers: %v", err)
	} else {
		// The server stores header names in lower case.
		audited := map[string]bool{}
		if headers, ok := all.Data["headers"].(map[string]any); ok {
			for name := range headers {
				audited[strings.ToLower(name)] = true
			}
		}
		for header, hmac := range map[string]bool{"X-Forwarded-For": false, "X-Request-Id": false, "X-Lab-Client-Secret": true} {
			if _, err := s.root.Write("sys/config/auditing/request-headers/"+header, map[string]any{"hmac": hmac}); err != nil {
				s.failf("Audited request headers: %v", err)
				continue
			}
			s.sum.Add("Audited request headers", !audited[strings.ToLower(header)])
		}
	}
	s.put(s.root, "Custom UI response headers", "sys/config/ui/headers/X-Lab-Environment", map[string]any{"values": []string{"bao-discovery-lab"}})
}

// seedWorkflows stores one workflow. Workflows are an OpenBao-only feature:
// a named sequence of API requests kept on the server and executed on
// demand. The sample only reads the seal status, so executing it is safe.
func (s *Seeder) seedWorkflows() {
	const (
		category = "Workflows (OpenBao-specific)"
		path     = "sys/workflows/manage/lab-seal-status-report"
	)
	exists, err := s.root.Exists(path)
	if err != nil {
		if isUnsupported(err) {
			s.skipf("Workflows are not supported by this server.")
			return
		}
		s.failf("%s: %v", category, err)
		return
	}
	if exists {
		// Every write creates a new version of the workflow, so an existing
		// one is left alone.
		s.sum.Add(category, false)
		return
	}
	if _, err := s.root.Write(path, map[string]any{
		"description": "Lab sample: reads the seal status. Created by bao-seed.",
		"workflow": `flow "report" {
  request "seal-status" {
    operation = "read"
    path      = "sys/seal-status"
  }
}
`,
	}); err != nil {
		if isUnsupported(err) || IsNotFound(err) {
			s.skipf("Workflows are not supported by this server.")
			return
		}
		s.failf("%s: %v", category, err)
		return
	}
	s.sum.Add(category, true)
}

// reportAuditDevices lists the audit devices. The seeder does not create
// them: current OpenBao versions (2.7.3 was tested) refuse to enable audit
// devices through the API; they are declared in the server configuration
// file instead (see lab/openbao-values.yaml).
func (s *Seeder) reportAuditDevices() {
	devices, err := s.root.Read("sys/audit")
	if err != nil {
		s.failf("Audit devices: %v", err)
		return
	}
	if len(devices.Data) == 0 {
		s.warnf("No audit device is enabled. The lab declares two in lab/openbao-values.yaml; a cluster started another way has to declare its own.")
		return
	}
	for range devices.Data {
		s.sum.Add("Audit devices (declared in server configuration)", false)
	}
}
