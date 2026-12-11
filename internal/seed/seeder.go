package seed

import (
	"errors"
	"fmt"
	"io"
	"net/http"
	"strings"
)

// Config holds everything the seeder needs to know about its target.
type Config struct {
	// Addr is the OpenBao API address, for example "http://127.0.0.1:8200".
	Addr string
	// Token is a token with full administrative rights in the lab cluster
	// (the root token written by lab/up.sh).
	Token string
	// AllowNonLoopback disables the loopback-only safety check. It is set by
	// the -i-know-this-is-not-production flag and by nothing else.
	AllowNonLoopback bool

	// StateDir is the directory that receives generated credentials: the
	// discovery token and the keys of the sealed and locked namespaces.
	StateDir string
	// PostgresHost is the host:port of the lab PostgreSQL as seen from the
	// OpenBao pods (not from the machine running the seeder).
	PostgresHost string
	// PostgresDatabase, PostgresAdminUser and PostgresAdminPassword must
	// match lab/postgres.yaml.
	PostgresDatabase      string
	PostgresAdminUser     string
	PostgresAdminPassword string

	// KubernetesJWT is an optional service account token of the lab
	// Kubernetes cluster. When set, the seeder logs in once through the
	// Kubernetes auth method so that the cluster contains a live token and
	// an entity alias from that method.
	KubernetesJWT string

	// Out receives the progress messages. It must not be nil.
	Out io.Writer
}

// Seeder creates the lab data set. Create one with New and call Run.
type Seeder struct {
	cfg  Config
	root *Client
	out  io.Writer
	sum  *Summary

	// failures counts the items that could not be created.
	failures int

	// version is the OpenBao version reported by the server.
	version string
	// catalog holds the builtin plugin names by type ("auth", "secret",
	// "database"), as reported by sys/plugins/catalog.
	catalog map[string]map[string]bool
	// namespaces lists the namespaces the seeder created or found, for the
	// final summary.
	namespaces []string
	// discoveryTokenSource describes where the discovery token came from,
	// for the final summary.
	discoveryTokenSource string
}

// New validates the configuration, including the loopback-only safety check,
// and returns a Seeder.
func New(cfg Config) (*Seeder, error) {
	if err := CheckAddress(cfg.Addr, cfg.AllowNonLoopback); err != nil {
		return nil, err
	}
	if strings.TrimSpace(cfg.Token) == "" {
		return nil, errors.New("no token given: pass -token-file or set BAO_TOKEN")
	}
	if cfg.Out == nil {
		return nil, errors.New("Config.Out must not be nil")
	}
	return &Seeder{
		cfg:     cfg,
		root:    NewClient(cfg.Addr, cfg.Token),
		out:     cfg.Out,
		sum:     NewSummary(),
		catalog: map[string]map[string]bool{},
	}, nil
}

// Run seeds the cluster. It keeps going when individual items fail, so that
// one unsupported feature does not hide everything else, and returns an error
// at the end when anything failed.
func (s *Seeder) Run() error {
	if err := s.preflight(); err != nil {
		return err
	}

	// The order matters in a few places: policies come first because roles,
	// users and tokens refer to them; auth methods come before identity
	// because aliases need the mount accessors; logins and tokens come last
	// because they depend on everything else.
	s.section("ACL policies and password policies", s.seedPolicies)
	s.section("KV secrets engines", s.seedKV)
	s.section("Transit secrets engine", s.seedTransit)
	s.section("PKI secrets engines", s.seedPKI)
	s.section("Database secrets engine", s.seedDatabase)
	s.section("SSH, TOTP, Kubernetes and RabbitMQ secrets engines", s.seedOtherEngines)
	s.section("Auth methods", s.seedAuth)
	s.section("Identity: entities, groups, OIDC provider, login MFA", s.seedIdentity)
	s.section("System configuration: quotas, tuning, headers, workflows", s.seedSystem)
	s.section("Namespaces", s.seedNamespaces)
	s.section("Live tokens and leases", s.seedTokens)
	s.section("Discovery token", s.seedDiscoveryToken)

	s.printSummary()
	if s.failures > 0 {
		return fmt.Errorf("%d item(s) could not be seeded; see the [FAIL] lines above", s.failures)
	}
	return nil
}

// preflight checks that the server is reachable, unsealed and that the token
// works, and loads the plugin catalog.
func (s *Seeder) preflight() error {
	fmt.Fprintf(s.out, "\n[STEP] Connecting to OpenBao at %s\n", s.cfg.Addr)
	if s.cfg.AllowNonLoopback && !addressIsLoopback(s.cfg.Addr) {
		s.warnf("The loopback-only safety check was overridden with -%s. Test data will be written to %s.", OverrideFlagName, s.cfg.Addr)
	}

	status, err := s.root.Read("sys/seal-status")
	if err != nil {
		return fmt.Errorf("cannot reach OpenBao: %w (is the lab running? try 'make lab-up')", err)
	}
	if sealed, _ := status.Data["sealed"].(bool); sealed {
		return errors.New("OpenBao is sealed; run 'lab/up.sh' again to unseal it")
	}
	s.version = str(status.Data, "version")

	if _, err := s.root.Read("auth/token/lookup-self"); err != nil {
		return fmt.Errorf("the token was rejected: %w", err)
	}

	catalog, err := s.root.Read("sys/plugins/catalog")
	if err != nil {
		return fmt.Errorf("cannot read the plugin catalog: %w", err)
	}
	for _, kind := range []string{"auth", "secret", "database"} {
		s.catalog[kind] = map[string]bool{}
		names, _ := catalog.Data[kind].([]any)
		for _, name := range names {
			if n, ok := name.(string); ok {
				s.catalog[kind][n] = true
			}
		}
	}

	versionText := s.version
	if versionText == "" {
		versionText = "unknown version"
	}
	s.okf("Connected to OpenBao %s; the token is valid.", versionText)
	return nil
}

func addressIsLoopback(addr string) bool {
	return CheckAddress(addr, false) == nil
}

// hasPlugin reports whether the server ships a builtin plugin of the given
// kind ("auth", "secret" or "database").
func (s *Seeder) hasPlugin(kind, name string) bool {
	return s.catalog[kind][name]
}

// ---------------------------------------------------------------------------
// Progress output
// ---------------------------------------------------------------------------
// Every line starts with a text label. No color is used, so the output reads
// the same in a terminal, in a log file and for readers who cannot
// distinguish colors.

// section runs one group of seeding steps under a [STEP] heading and then
// prints one [OK] line per kind of object that the group touched.
func (s *Seeder) section(title string, fn func()) {
	fmt.Fprintf(s.out, "\n[STEP] %s\n", title)
	before := s.sum.snapshot()
	fn()
	for _, line := range s.sum.changesSince(before) {
		fmt.Fprintf(s.out, "[OK]   %s\n", line)
	}
}

func (s *Seeder) okf(format string, args ...any) {
	fmt.Fprintf(s.out, "[OK]   "+format+"\n", args...)
}

func (s *Seeder) skipf(format string, args ...any) {
	fmt.Fprintf(s.out, "[SKIP] "+format+"\n", args...)
}

func (s *Seeder) warnf(format string, args ...any) {
	fmt.Fprintf(s.out, "[WARN] "+format+"\n", args...)
}

// failf reports an item that could not be seeded and remembers the failure
// for the exit status.
func (s *Seeder) failf(format string, args ...any) {
	s.failures++
	fmt.Fprintf(s.out, "[FAIL] "+format+"\n", args...)
}

// ---------------------------------------------------------------------------
// Idempotent write helpers
// ---------------------------------------------------------------------------

// put writes body to path and records the object under category. Use it for
// endpoints with "create or update" semantics (roles, policies, users,
// configuration): writing the same body twice leaves the cluster unchanged.
// The object counts as "created" when it did not exist before the write.
func (s *Seeder) put(c *Client, category, path string, body any) bool {
	existed, err := c.Exists(path)
	if err != nil && !isUnsupported(err) {
		s.failf("%s: cannot check %s: %v", category, c.describe(path), err)
		return false
	}
	if _, err := c.Write(path, body); err != nil {
		s.failf("%s: %v", category, err)
		return false
	}
	s.sum.Add(category, !existed)
	return true
}

// create writes body to path only when a GET on path reports that the object
// does not exist yet. Use it for endpoints where a second write would have a
// side effect, such as generating a new key or rotating a password.
// It returns the response of the write (nil when the object already existed)
// and whether the object is present afterwards.
func (s *Seeder) create(c *Client, category, path string, body any) (*Response, bool) {
	existed, err := c.Exists(path)
	if err != nil {
		s.failf("%s: cannot check %s: %v", category, c.describe(path), err)
		return nil, false
	}
	if existed {
		s.sum.Add(category, false)
		return nil, true
	}
	resp, err := c.Write(path, body)
	if err != nil {
		s.failf("%s: %v", category, err)
		return nil, false
	}
	s.sum.Add(category, true)
	return resp, true
}

// configure writes a configuration document that always exists (for example
// a mount's tuning or an engine's "config" endpoint). Nothing is counted;
// only failures are reported.
func (s *Seeder) configure(c *Client, what, path string, body any) bool {
	if _, err := c.Write(path, body); err != nil {
		s.failf("%s: %v", what, err)
		return false
	}
	return true
}

// isUnsupported reports whether err means "this server does not have that
// endpoint or operation", as opposed to a genuine failure.
func isUnsupported(err error) bool {
	var apiErr *APIError
	if !errors.As(err, &apiErr) {
		return false
	}
	if apiErr.Status == http.StatusMethodNotAllowed {
		return true
	}
	return errorContains(err, "unsupported path") || errorContains(err, "unsupported operation")
}

// mountSpec describes a secrets engine or auth method mount.
type mountSpec struct {
	Path        string
	Type        string
	Description string
	// Options are the mount options, for example {"version": "2"} for KV.
	Options map[string]string
	// Config is the tuning block of the mount (TTLs, listing visibility,
	// audit and header settings).
	Config map[string]any
	// Local marks the mount as local (not replicated). OpenBao has no
	// replication, but it stores and reports the flag, and it matters when
	// planning a move to Vault Enterprise replication.
	Local bool
	// SealWrap requests seal wrapping for the mount.
	SealWrap bool
}

func (m mountSpec) body() map[string]any {
	body := map[string]any{"type": m.Type, "description": m.Description}
	if len(m.Options) > 0 {
		body["options"] = m.Options
	}
	if len(m.Config) > 0 {
		body["config"] = m.Config
	}
	if m.Local {
		body["local"] = true
	}
	if m.SealWrap {
		body["seal_wrap"] = true
	}
	return body
}

// ensureSecretsMount mounts a secrets engine when the path is still free.
// It returns false when the mount is not usable afterwards.
func (s *Seeder) ensureSecretsMount(c *Client, m mountSpec) bool {
	return s.ensureMount(c, "sys/mounts", "Secrets engine mounts", m)
}

// ensureAuthMount enables an auth method when the path is still free.
func (s *Seeder) ensureAuthMount(c *Client, m mountSpec) bool {
	return s.ensureMount(c, "sys/auth", "Auth method mounts", m)
}

func (s *Seeder) ensureMount(c *Client, base, category string, m mountSpec) bool {
	mounts, err := c.Read(base)
	if err != nil {
		s.failf("%s: cannot list mounts: %v", category, err)
		return false
	}
	if _, exists := mounts.Data[m.Path+"/"]; exists {
		s.sum.Add(category, false)
		return true
	}
	if _, err := c.Write(base+"/"+m.Path, m.body()); err != nil {
		s.failf("%s: %v", category, err)
		return false
	}
	s.sum.Add(category, true)
	return true
}

// authAccessor returns the accessor of the auth mount at path (without a
// trailing slash) in the namespace of c. Identity aliases and templated
// policies refer to auth mounts by accessor.
func (s *Seeder) authAccessor(c *Client, path string) (string, error) {
	mounts, err := c.Read("sys/auth")
	if err != nil {
		return "", err
	}
	mount, ok := mounts.Data[path+"/"].(map[string]any)
	if !ok {
		return "", fmt.Errorf("auth mount %q does not exist", c.describe(path))
	}
	return str(mount, "accessor"), nil
}
