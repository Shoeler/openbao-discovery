package discovery

import (
	"encoding/json"

	"openbao-discovery/internal/bao"
)

// SchemaVersion identifies the layout of report.json. It changes whenever a
// field is renamed, removed, or changes meaning; adding fields does not
// change it. docs/REPORT_FORMAT.md describes the schema.
const SchemaVersion = "1.3"

// Status labels used in the coverage section. They are plain text so that a
// report never depends on colour to convey state.
const (
	StatusOK           = "OK"
	StatusPartial      = "PARTIAL"
	StatusNotCollected = "NOT COLLECTED"
)

// Severity labels used for findings, again plain text by design.
const (
	// SeverityBlocker marks something that cannot be carried over by copying
	// configuration through the API and that needs a design decision.
	SeverityBlocker = "BLOCKER"
	// SeverityWarn marks something that needs manual work or verification.
	SeverityWarn = "WARN"
	// SeverityInfo marks context and sizing information.
	SeverityInfo = "INFO"
)

// Report is the root of report.json.
type Report struct {
	SchemaVersion   string       `json:"schema_version"`
	Tool            ToolInfo     `json:"tool"`
	CollectedAt     string       `json:"collected_at"`
	DurationSeconds float64      `json:"duration_seconds"`
	Target          Target       `json:"target"`
	Options         Options      `json:"options"`
	Cluster         Cluster      `json:"cluster"`
	Namespaces      []*Namespace `json:"namespaces"`
	Findings        []Finding    `json:"findings"`
	Summary         Summary      `json:"summary"`
	Coverage        Coverage     `json:"coverage"`

	// cov is a lookup over Coverage.Collectors, built by Analyze and
	// Summarize. It is not part of the report.
	cov *coverageIndex
}

// ToolInfo identifies the program that wrote the report.
type ToolInfo struct {
	Name    string `json:"name"`
	Version string `json:"version"`
}

// Target describes the server that was inspected and the token used. The
// token itself is never stored.
type Target struct {
	Address        string `json:"address"`
	StartNamespace string `json:"start_namespace"`
	// Token holds non-secret properties of the discovery token.
	Token TokenInfo `json:"token"`
}

// TokenInfo records what the discovery token was allowed to do, so that
// coverage gaps can be explained. It contains neither the token nor its
// accessor.
type TokenInfo struct {
	Policies      []string `json:"policies"`
	Type          string   `json:"type,omitempty"`
	TTLSeconds    int64    `json:"ttl_seconds"`
	Orphan        bool     `json:"orphan"`
	NamespacePath string   `json:"namespace_path,omitempty"`
}

// Options are the settings a run was started with. They are echoed into the
// report so that a reader knows how the data was bounded.
type Options struct {
	// StartNamespace is the namespace the walk starts in ("" is root).
	StartNamespace string `json:"start_namespace"`
	// KVDetail is "summary" or "paths".
	KVDetail string `json:"kv_detail"`
	// IncludePolicyBodies stores ACL and password policy text in the report.
	IncludePolicyBodies bool `json:"include_policy_bodies"`
	// RedactNames replaces names of secrets, roles, users, groups and keys
	// with truncated SHA-256 hashes.
	RedactNames bool `json:"redact_names"`
	// MaxList caps the keys accepted from one LIST request.
	MaxList int `json:"max_list"`
	// MaxDetailReads caps the per-item reads for one collection (for example
	// the roles of one mount). Items beyond the cap are counted, not read.
	MaxDetailReads int `json:"max_detail_reads"`
	// MaxKVSecrets caps the secrets visited per KV mount.
	MaxKVSecrets int `json:"max_kv_secrets"`
	// MaxLeaseRequests caps the LIST requests spent counting leases in one
	// namespace.
	MaxLeaseRequests int `json:"max_lease_requests"`
	// RateLimit is the request rate limit in requests per second.
	RateLimit float64 `json:"rate_limit_per_second"`
	// TimeoutSeconds is the per-request timeout.
	TimeoutSeconds float64 `json:"request_timeout_seconds"`
	// Skip lists collector areas that were disabled with -skip.
	Skip []string `json:"skip"`
	// TLSSkipVerify records that certificate verification was disabled.
	TLSSkipVerify bool `json:"tls_skip_verify"`
	// MaxDuration is the -max-duration of the run as text ("2s"), or "".
	MaxDuration string `json:"max_duration,omitempty"`
	// TLSSkipVerifySource says what disabled it: the flag or the name of
	// the environment variable.
	TLSSkipVerifySource string `json:"tls_skip_verify_source,omitempty"`
	// Proxy is the host of the HTTP proxy the requests were sent through
	// (only with -use-env-proxy), or empty when they were sent directly.
	Proxy string `json:"proxy,omitempty"`
}

// Cluster holds cluster-wide facts. The map-valued fields are the server
// responses after redaction; the scalar fields are extracted from them for
// convenience.
type Cluster struct {
	Version     string `json:"version,omitempty"`
	BuildDate   string `json:"build_date,omitempty"`
	ClusterName string `json:"cluster_name,omitempty"`
	ClusterID   string `json:"cluster_id,omitempty"`
	StorageType string `json:"storage_type,omitempty"`
	SealType    string `json:"seal_type,omitempty"`
	HAEnabled   bool   `json:"ha_enabled"`
	NodeCount   int    `json:"node_count"`
	RaftPeers   int    `json:"raft_peer_count"`

	Health            map[string]any `json:"health,omitempty"`
	SealStatus        map[string]any `json:"seal_status,omitempty"`
	Leader            map[string]any `json:"leader,omitempty"`
	HAStatus          map[string]any `json:"ha_status,omitempty"`
	RaftConfiguration map[string]any `json:"raft_configuration,omitempty"`
	RaftAutopilot     map[string]any `json:"raft_autopilot_state,omitempty"`
	SanitizedConfig   map[string]any `json:"sanitized_config,omitempty"`
	HostInfo          map[string]any `json:"host_info,omitempty"`
	VersionHistory    map[string]any `json:"version_history,omitempty"`
	KeyStatus         map[string]any `json:"key_status,omitempty"`

	// EntityCount and ServiceTokenCount come from sys/internal/counters and
	// are -1 when they could not be read.
	EntityCount       int `json:"entity_count"`
	ServiceTokenCount int `json:"service_token_count"`

	// Replication is a fixed note: OpenBao has no replication subsystem.
	Replication string `json:"replication"`

	AuditDevices        []AuditDevice  `json:"audit_devices"`
	AuditRequestHeaders map[string]any `json:"audit_request_headers,omitempty"`
	Plugins             []Plugin       `json:"plugins"`
	// NamespacesUnsupported is true when the server has no namespace
	// support (OpenBao before 2.3).
	NamespacesUnsupported bool `json:"namespaces_unsupported,omitempty"`
	// VersionNote is set when the server version is outside the range the
	// tool was tested against, or could not be understood.
	VersionNote string `json:"version_note,omitempty"`
	// VersionsReported lists the distinct version strings when the health
	// check, the seal status and the nodes of sys/ha-status do not agree
	// (a rolling upgrade). Version-dependent behaviour then follows the
	// oldest of them.
	VersionsReported []string         `json:"versions_reported,omitempty"`
	RateLimitQuotas  []map[string]any `json:"rate_limit_quotas"`
	// RateLimitQuotaCount is the number of quotas the server listed. It is
	// larger than len(RateLimitQuotas) when -max-detail-reads stopped the
	// reading of the individual definitions.
	RateLimitQuotaCount int            `json:"rate_limit_quota_count"`
	QuotaConfig         map[string]any `json:"quota_config,omitempty"`
	CORS                map[string]any `json:"cors,omitempty"`
	UIHeaderNames       []string       `json:"ui_header_names"`
}

// AuditDevice describes one enabled audit device.
type AuditDevice struct {
	Path        string         `json:"path"`
	Type        string         `json:"type"`
	Description string         `json:"description,omitempty"`
	Local       bool           `json:"local"`
	Options     map[string]any `json:"options,omitempty"`
}

// Plugin is one entry of the plugin catalogue.
type Plugin struct {
	Name    string `json:"name"`
	Type    string `json:"type"`
	Version string `json:"version,omitempty"`
	Builtin bool   `json:"builtin"`
	// KnownInVault is true when a plugin with this name and type ships with
	// HashiCorp Vault according to the list embedded in this tool. It is a
	// hint to verify, not an authoritative statement.
	KnownInVault      bool   `json:"known_in_vault"`
	DeprecationStatus string `json:"deprecation_status,omitempty"`
}

// Namespace holds everything collected in one namespace.
type Namespace struct {
	// Path is the full namespace path without a trailing slash; the root
	// namespace is "" and is displayed as "root".
	Path string `json:"path"`
	// Info is the key_info the parent's namespace list returned (ID, lock
	// and taint state). Custom metadata values are free text and are not
	// stored; "custom_metadata_keys" lists the key names only.
	Info map[string]any `json:"info,omitempty"`
	// Unavailable is set when the namespace could not be collected because
	// it is locked, sealed or being deleted. It holds the reason.
	Unavailable string `json:"unavailable,omitempty"`
	// NotReached is set when the run stopped (interrupt or -max-duration)
	// before any request was sent to this namespace.
	NotReached bool `json:"not_reached,omitempty"`

	SecretMounts []*Mount `json:"secret_mounts"`
	AuthMounts   []*Mount `json:"auth_mounts"`

	Policies         []Policy `json:"acl_policies"`
	PasswordPolicies []Policy `json:"password_policies"`
	Identity         Identity `json:"identity"`
	Leases           Leases   `json:"leases"`
	// ExternalKeyConfigs counts OpenBao external key configurations.
	ExternalKeyConfigs int `json:"external_key_config_count"`
}

// MarshalJSON writes a namespace that was not collected (unavailable, or
// not reached before the run stopped) with its path, its listing
// information and the reason only. Its mounts, policies, identity and lease
// figures are unknown, and a zero or an empty list in the report would read
// as "none exist". A reader of report.json must treat the absent fields as
// "not collected".
func (n Namespace) MarshalJSON() ([]byte, error) {
	if n.Unavailable != "" || n.NotReached {
		return json.Marshal(struct {
			Path         string         `json:"path"`
			Info         map[string]any `json:"info,omitempty"`
			Unavailable  string         `json:"unavailable,omitempty"`
			NotReached   bool           `json:"not_reached,omitempty"`
			NotCollected bool           `json:"not_collected"`
		}{n.Path, n.Info, n.Unavailable, n.NotReached, true})
	}
	type plain Namespace // without the method, to avoid recursion
	return json.Marshal(plain(n))
}

// Mount describes one secrets or auth mount.
type Mount struct {
	// Path has no trailing slash. Auth mounts include the "auth/" prefix.
	Path                 string         `json:"path"`
	Type                 string         `json:"type"`
	Accessor             string         `json:"accessor,omitempty"`
	Description          string         `json:"description,omitempty"`
	Local                bool           `json:"local"`
	SealWrap             bool           `json:"seal_wrap"`
	ExternalEntropy      bool           `json:"external_entropy_access"`
	PluginVersion        string         `json:"plugin_version,omitempty"`
	RunningPluginVersion string         `json:"running_plugin_version,omitempty"`
	RunningSHA256        string         `json:"running_sha256,omitempty"`
	External             bool           `json:"external_plugin"`
	KnownInVault         bool           `json:"type_known_in_vault"`
	Options              map[string]any `json:"options,omitempty"`
	Config               map[string]any `json:"config,omitempty"`
	Tune                 map[string]any `json:"tune,omitempty"`
	// Detail is the output of the type-specific collector. It is nil for
	// internal mounts (system, identity, cubbyhole).
	Detail *Detail `json:"detail,omitempty"`
}

// Detail is the generic shape every type-specific collector fills in.
type Detail struct {
	// Collector names the collector that ran, for example "kv-v2", "pki" or
	// "generic" when the mount type has no specific collector.
	Collector string `json:"collector"`
	// Config holds mount-level configuration read from the mount, keyed by
	// configuration section.
	Config map[string]any `json:"config,omitempty"`
	// Collections holds the named sets of objects on the mount, for example
	// "roles", "keys" or "connections".
	Collections map[string]*Collection `json:"collections,omitempty"`
	// KV holds the statistics of a KV walk.
	KV *KVStats `json:"kv,omitempty"`
	// Notes are human-readable remarks from the collector.
	Notes []string `json:"notes,omitempty"`
}

// Collection is a set of named objects on a mount.
type Collection struct {
	// Count is the number of names the LIST returned (after the -max-list
	// cap).
	Count int `json:"count"`
	// Truncated is true when the LIST was cut at -max-list, so Count is a
	// lower bound.
	Truncated bool `json:"truncated"`
	// DetailsTruncated is true when there were more items than
	// -max-detail-reads, so only the first items have attributes.
	DetailsTruncated bool `json:"details_truncated"`
	// Items is omitted for collections that are only counted.
	Items []Item `json:"items,omitempty"`
}

// Item is one named object with its redacted attributes.
type Item struct {
	Name       string         `json:"name"`
	Attributes map[string]any `json:"attributes,omitempty"`
}

// KVStats is the result of walking a KV mount. No secret values are read to
// produce it.
type KVStats struct {
	Version     int `json:"version"`
	SecretCount int `json:"secret_count"`
	FolderCount int `json:"folder_count"`
	MaxDepth    int `json:"max_depth"`
	// TopLevel counts secrets under each first path segment. Secrets stored
	// directly at the mount root are counted under "(mount root)".
	TopLevel map[string]int `json:"top_level_prefix_counts"`

	// The fields below are only populated for KV version 2.
	TotalVersions          int `json:"total_versions"`
	MaxVersionsOnOneSecret int `json:"max_versions_on_one_secret"`
	HighestVersionNumber   int `json:"highest_version_number"`
	SecretsWithHistory     int `json:"secrets_with_more_than_one_version"`
	// DeletedVersions counts versions whose deletion time has passed.
	DeletedVersions int `json:"soft_deleted_versions"`
	// ScheduledDeletionVersions counts live versions that carry a deletion
	// time in the future. OpenBao stamps every new version in this way when
	// delete_version_after is set on the mount or the secret; such a version
	// is still readable and is not deleted yet.
	ScheduledDeletionVersions int `json:"versions_scheduled_for_deletion"`
	// UnparsedDeletionTimes counts versions whose deletion time could not
	// be understood. They are counted neither as deleted nor as scheduled.
	UnparsedDeletionTimes     int `json:"versions_with_unparsed_deletion_time,omitempty"`
	DestroyedVersions         int `json:"destroyed_versions"`
	SecretsCurrentlyDeleted   int `json:"secrets_with_current_version_deleted"`
	SecretsWithCustomMetadata int `json:"secrets_with_custom_metadata"`
	SecretsWithOwnSettings    int `json:"secrets_with_per_secret_settings"`
	MetadataUnavailable       int `json:"secrets_without_readable_metadata"`

	// ListMode records how the mount was walked: "detailed-metadata" or
	// "metadata".
	ListMode string `json:"list_mode,omitempty"`
	// Truncated is true when a cap stopped the walk, so the counts are lower
	// bounds.
	Truncated       bool   `json:"truncated"`
	TruncatedReason string `json:"truncated_reason,omitempty"`
	// FoldersNotListed counts folders that could not be listed.
	FoldersNotListed int `json:"folders_not_listed"`
	// Paths lists every secret path when -kv-detail=paths.
	Paths []string `json:"paths,omitempty"`
}

// Policy is one ACL or password policy.
type Policy struct {
	Name string `json:"name"`
	// Body is present when -include-policy-bodies is true.
	Body string `json:"body,omitempty"`
	// Analysis is present for ACL policies.
	Analysis *PolicyAnalysis `json:"analysis,omitempty"`
	// Attributes holds non-body fields the server returned for the policy
	// (for example OpenBao's version, modified time and expiration).
	Attributes map[string]any `json:"attributes,omitempty"`
}

// PolicyAnalysis is a heuristic, text-based analysis of an ACL policy. The
// policy is not evaluated; the numbers are meant for sizing and for spotting
// syntax that needs attention.
type PolicyAnalysis struct {
	PathCount            int  `json:"path_count"`
	UsesTemplating       bool `json:"uses_identity_templating"`
	GrantsSudo           bool `json:"grants_sudo"`
	UsesDeny             bool `json:"uses_deny"`
	UsesWildcardSegments bool `json:"uses_plus_wildcard"`
	UsesParameterRules   bool `json:"uses_parameter_constraints"`
	// ReferencesAccessors is true when the text contains something shaped
	// like a mount accessor (for example auth_userpass_1a2b3c4d). Accessors
	// change on a new cluster.
	ReferencesAccessors bool `json:"references_mount_accessors"`
	// ReferencesEntityID is true when templating uses identity.entity.id or
	// group IDs, which change on a new cluster.
	ReferencesEntityID bool `json:"references_identity_ids"`
	// NamespacePathRefs counts paths that manage namespaces or start with
	// the name of a child namespace.
	NamespacePathRefs int `json:"namespace_path_refs"`
	// OpenBaoOnlySyntax lists OpenBao-specific policy syntax found in the
	// text (for example the "scan" capability).
	OpenBaoOnlySyntax []string `json:"openbao_only_syntax,omitempty"`
}

// Identity summarises the identity store of one namespace.
type Identity struct {
	EntityCount int `json:"entity_count"`
	// EntitiesTruncated is true when the entity list hit -max-list.
	EntitiesTruncated      bool `json:"entities_truncated"`
	EntitiesWithoutAlias   int  `json:"entities_without_alias"`
	EntitiesMultipleAlias  int  `json:"entities_with_multiple_aliases"`
	EntityAliasCount       int  `json:"entity_alias_count"`
	GroupCount             int  `json:"group_count"`
	InternalGroupCount     int  `json:"internal_group_count"`
	ExternalGroupCount     int  `json:"external_group_count"`
	GroupTypeUnknownCount  int  `json:"group_type_unknown_count"`
	GroupAliasCount        int  `json:"group_alias_count"`
	GroupsWithPolicies     int  `json:"groups_with_policies"`
	GroupsDetailsTruncated bool `json:"groups_details_truncated"`
	// EntityAliasesByMount and GroupAliasesByMount count aliases per auth
	// mount accessor.
	EntityAliasesByMount []AliasCount `json:"entity_aliases_by_mount"`
	GroupAliasesByMount  []AliasCount `json:"group_aliases_by_mount"`
	Groups               []Item       `json:"groups,omitempty"`

	OIDC OIDC `json:"oidc"`
	MFA  MFA  `json:"mfa"`
}

// AliasCount is the number of aliases bound to one auth mount.
type AliasCount struct {
	MountAccessor string `json:"mount_accessor"`
	MountPath     string `json:"mount_path,omitempty"`
	MountType     string `json:"mount_type,omitempty"`
	Count         int    `json:"count"`
}

// OIDC summarises the OIDC provider configuration of the identity store.
type OIDC struct {
	Config      map[string]any `json:"config,omitempty"`
	Providers   *Collection    `json:"providers,omitempty"`
	Clients     *Collection    `json:"clients,omitempty"`
	Keys        *Collection    `json:"keys,omitempty"`
	Assignments *Collection    `json:"assignments,omitempty"`
	Scopes      *Collection    `json:"scopes,omitempty"`
	Roles       *Collection    `json:"roles,omitempty"`
}

// MFA summarises login MFA.
type MFA struct {
	Methods      *Collection `json:"methods,omitempty"`
	Enforcements *Collection `json:"login_enforcements,omitempty"`
}

// Leases is the bounded lease count of one namespace.
type Leases struct {
	// Total is the number of leases counted.
	Total int `json:"total_counted"`
	// ByPrefix counts leases per mount and first path segments.
	ByPrefix map[string]int `json:"by_prefix"`
	// Truncated is true when the request budget ran out, so the counts are
	// lower bounds.
	Truncated bool `json:"truncated"`
	// Requests is the number of LIST requests spent.
	Requests int `json:"list_requests"`
	// BudgetReached is true when the walk stopped at -max-lease-requests
	// (as opposed to a stopped run or a failed request).
	BudgetReached bool `json:"budget_reached,omitempty"`
}

// Finding is one rule-based observation about migrating to Vault Enterprise.
type Finding struct {
	ID string `json:"id"`
	// Severity is BLOCKER, WARN or INFO.
	Severity string `json:"severity"`
	// Category groups findings for the complexity summary.
	Category string `json:"category"`
	Title    string `json:"title"`
	Detail   string `json:"detail"`
	// Evidence lists the collected facts the finding is based on.
	Evidence       []string `json:"evidence"`
	Recommendation string   `json:"recommendation"`
}

// Summary is the migration complexity summary: plain counts, deliberately
// without a synthetic score.
type Summary struct {
	Inventory map[string]int `json:"inventory"`
	// InventoryStatus says, per inventory item, how far the number can be
	// trusted: OK (complete), PARTIAL (a lower bound, because a collector
	// that feeds it was cut short or failed in places) or NOT COLLECTED
	// (nothing that feeds it could be read, so the number is not a count).
	InventoryStatus    map[string]string `json:"inventory_status"`
	SecretMountsByType map[string]int    `json:"secret_mounts_by_type"`
	AuthMountsByType   map[string]int    `json:"auth_mounts_by_type"`
	FindingsBySeverity map[string]int    `json:"findings_by_severity"`
	Categories         []CategorySummary `json:"categories"`
}

// CategorySummary counts findings per category and severity.
type CategorySummary struct {
	Category string `json:"category"`
	Blocker  int    `json:"blocker"`
	Warn     int    `json:"warn"`
	Info     int    `json:"info"`
}

// Coverage records what was and was not collected.
type Coverage struct {
	Collectors []CoverageEntry `json:"collectors"`
	// NotCollected repeats the entries whose status is not OK, each
	// formatted as "not collected: <reason>", for quick reading.
	NotCollected []string  `json:"not_collected"`
	Requests     bao.Stats `json:"requests"`
	// Aborted is set when the run stopped early (timeout or interrupt).
	Aborted string `json:"aborted,omitempty"`
}

// CoverageEntry is the outcome of one collector in one place.
type CoverageEntry struct {
	Collector string `json:"collector"`
	Namespace string `json:"namespace"`
	Mount     string `json:"mount,omitempty"`
	// Status is OK, PARTIAL or NOT COLLECTED.
	Status   string `json:"status"`
	Requests int    `json:"requests"`
	Failed   int    `json:"failed"`
	// Reasons lists the distinct failure reasons with the path of the first
	// request that produced each.
	Reasons []string `json:"reasons,omitempty"`
	// Notes are remarks that do not affect the status, for example that a
	// feature does not exist in this server version.
	Notes []string `json:"notes,omitempty"`
	// Limits lists the caps (-max-list, -max-detail-reads and so on) that
	// cut this collector short although no request failed. A collector with
	// a limit is PARTIAL and its counts are lower bounds.
	Limits []string `json:"limits,omitempty"`

	// gaps counts things that were not collected without a request having
	// been sent (a skipped area, an unavailable namespace, a stopped run).
	// It decides the status together with Failed, but is not a request.
	gaps int
	// detailLimits counts the entries of Limits that only capped how many
	// listed objects were read individually (-max-detail-reads). Such a
	// limit leaves the counts of the collector exact.
	detailLimits int
	// noCount is set when the entry delivered configuration but none of the
	// numbers it normally produces (a KV mount with -skip kv).
	noCount bool
}
