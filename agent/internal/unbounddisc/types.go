package unbounddisc

// SchemaVersion of the observation. The manager rejects an observation it does not understand rather than guess.
const SchemaVersion = 1

// States an observation can report. The manager adds its own judgement (the support matrix, unreachable agents) on top.
const (
	StateNotInstalled        = "not_installed"
	StateDiscoveredUnmanaged = "discovered_unmanaged"
	StateExistingUnsupported = "existing_unsupported"
	StateUnknown             = "unknown"
)

// Check statuses. A check is "pass" only when it was actually performed and succeeded.
const (
	CheckPass       = "pass"
	CheckFail       = "fail"
	CheckNotChecked = "not_checked"
)

type Observation struct {
	SchemaVersion int        `json:"schema_version"`
	ObservedAt    string     `json:"observed_at"`
	State         string     `json:"state"`
	StateReason   string     `json:"state_reason"`
	Host          Host       `json:"host"`
	Package       Package    `json:"package"`
	Service       Service    `json:"service"`
	Listeners     []Listener `json:"listeners"`
	Config        Config     `json:"config"`
	Settings      Settings   `json:"settings"`
	Certificates  []Cert     `json:"certificates"`
	Control       Control    `json:"control"`
	System        System     `json:"system"`
	Checks        Checks     `json:"checks"`
	Conflicts     []Conflict `json:"conflicts"`
	Truncated     bool       `json:"truncated"`
	// DiscoveryHash binds an approval to exactly what was observed. It covers the stable facts only (no clock, PID or uptime), so
	// repeated discovery of an unchanged host gives the same value and any change in the observed configuration changes it.
	DiscoveryHash string `json:"discovery_hash"`
}

type Host struct {
	OSID       string `json:"os_id"`
	VersionID  string `json:"version_id"`
	Codename   string `json:"codename"`
	PrettyName string `json:"pretty_name"`
	Arch       string `json:"arch"`
	Systemd    bool   `json:"systemd"`
}

type PackageEntry struct {
	Name    string `json:"name"`
	Version string `json:"version"`
	Status  string `json:"status"`
}

type Package struct {
	// Source is "distribution_package" (dpkg owns the binary), "binary_without_package" or "none".
	Source     string         `json:"source"`
	BinaryPath string         `json:"binary_path"`
	Version    string         `json:"version"`
	Packages   []PackageEntry `json:"packages"`
}

type Service struct {
	Unit                 string   `json:"unit"`
	ActiveState          string   `json:"active_state"`
	SubState             string   `json:"sub_state"`
	UnitFileState        string   `json:"unit_file_state"`
	MainPID              int      `json:"main_pid"`
	ActiveEnterTimestamp string   `json:"active_enter_timestamp"`
	FragmentPath         string   `json:"fragment_path"`
	DropIns              []string `json:"drop_ins"`
	User                 string   `json:"user"`
}

type Listener struct {
	Address  string `json:"address"`
	Port     int    `json:"port"`
	Proto    string `json:"proto"` // udp | tcp
	Loopback bool   `json:"loopback"`
	// Role is plain, tls, control or other, from the configured ports.
	Role string `json:"role"`
	// Sockets counts the sockets of one address/port/protocol (several with so-reuseport and more than one worker).
	Sockets int `json:"sockets"`
}

type File struct {
	Path     string `json:"path"`
	Kind     string `json:"kind"` // main | include
	Owner    string `json:"owner"`
	Group    string `json:"group"`
	Mode     string `json:"mode"`
	Size     int64  `json:"size"`
	SHA256   string `json:"sha256,omitempty"` // configuration files only, never anything that could hold a key
	Symlink  bool   `json:"symlink"`
	Followed bool   `json:"followed"`
	Note     string `json:"note,omitempty"`

	changed int64 // unix seconds of the last modification or status change; used by the upstream proof only, never reported
}

type Validation struct {
	Ran    bool     `json:"ran"`
	Valid  bool     `json:"valid"`
	Errors []string `json:"errors"`
}

type Config struct {
	Files         []File              `json:"files"`
	Effective     map[string][]string `json:"effective"`
	Validation    Validation          `json:"validation"`
	IncludeIssues []string            `json:"include_issues"`

	dirChanged map[string]int64 // include directories and when they last changed; used by the upstream proof only
}

// Settings is the part of the effective configuration the interface shows, in typed form.
type Settings struct {
	PlainPorts         []int    `json:"plain_ports"`
	TLSPorts           []int    `json:"tls_ports"`
	Threads            int      `json:"threads"`
	MsgCacheBytes      int64    `json:"msg_cache_bytes"`
	RRsetCacheBytes    int64    `json:"rrset_cache_bytes"`
	Prefetch           string   `json:"prefetch"`
	PrefetchKey        string   `json:"prefetch_key"`
	ServeExpired       string   `json:"serve_expired"`
	QnameMinimisation  string   `json:"qname_minimisation"`
	DNSSEC             DNSSEC   `json:"dnssec"`
	ReusePort          string   `json:"so_reuseport"`
	RunsAsUser         string   `json:"username"`
	Chroot             string   `json:"chroot"`
	QueryLogging       string   `json:"log_queries"`
	CacheMinTTL        string   `json:"cache_min_ttl"`
	CacheMaxTTL        string   `json:"cache_max_ttl"`
	ConfiguredBindings []string `json:"configured_bindings"`
}

type PathFact struct {
	Path     string `json:"path"`
	Exists   bool   `json:"exists"`
	Owner    string `json:"owner"`
	Group    string `json:"group"`
	Mode     string `json:"mode"`
	Size     int64  `json:"size"`
	Symlink  bool   `json:"symlink"`
	Writable bool   `json:"writable_by_unbound"`
}

type DNSSEC struct {
	AutoTrustAnchor PathFact `json:"auto_trust_anchor"`
	TrustAnchorFile string   `json:"trust_anchor_file"`
	RootHints       PathFact `json:"root_hints"`
	// Validator reports whether the validator module is configured (from the control status), which is not a test of validation.
	ValidatorModule string `json:"validator_module"`
}

type KeyFile struct {
	Path              string `json:"path"`
	Exists            bool   `json:"exists"`
	Owner             string `json:"owner"`
	Group             string `json:"group"`
	Mode              string `json:"mode"`
	Size              int64  `json:"size"`
	ReadableByUnbound bool   `json:"readable_by_unbound"`
}

type Cert struct {
	Role           string   `json:"role"`
	Path           string   `json:"path"`
	Exists         bool     `json:"exists"`
	Owner          string   `json:"owner"`
	Group          string   `json:"group"`
	Mode           string   `json:"mode"`
	Size           int64    `json:"size"`
	Parsed         bool     `json:"parsed"`
	Problem        string   `json:"problem,omitempty"`
	Subject        string   `json:"subject"`
	Issuer         string   `json:"issuer"`
	NotBefore      string   `json:"not_before"`
	NotAfter       string   `json:"not_after"`
	DaysRemaining  int      `json:"days_remaining"`
	Expired        bool     `json:"expired"`
	DNSNames       []string `json:"dns_names"`
	IPAddresses    []string `json:"ip_addresses"`
	SerialHex      string   `json:"serial_hex"`
	SHA256         string   `json:"sha256_fingerprint"`
	SelfSigned     bool     `json:"self_signed"`
	CoversLoopback bool     `json:"covers_loopback"`
	Key            KeyFile  `json:"key"`
	// KeyMatch is always "not_verified": the private key is never read, so correspondence is not claimed.
	KeyMatch string `json:"key_match"`
	// TLS is what a verifying handshake to a loopback listener showed, one entry per probed address.
	TLS []TLSProbe `json:"tls"`
}

type TLSProbe struct {
	Address           string `json:"address"`
	Port              int    `json:"port"`
	Status            string `json:"status"` // pass | fail | not_checked
	Detail            string `json:"detail"`
	VerifiedWith      string `json:"verified_with"` // system_roots | local_issuer_next_to_certificate | none
	Version           string `json:"tls_version,omitempty"`
	Cipher            string `json:"cipher,omitempty"`
	ServedMatchesFile bool   `json:"served_matches_file"`
}

type Control struct {
	Enabled   bool     `json:"enabled"`
	Interface string   `json:"interface"`
	Reachable bool     `json:"reachable"`
	Version   string   `json:"version"`
	Threads   int      `json:"threads"`
	Modules   []string `json:"modules"`
	UptimeS   int64    `json:"uptime_s"`
	Options   []string `json:"options"`
}

type System struct {
	ResolvConf       string   `json:"resolv_conf"` // what it is, never its contents
	ResolvConfTarget string   `json:"resolv_conf_target"`
	SystemdResolved  string   `json:"systemd_resolved"`
	PolicyRcD        PathFact `json:"policy_rc_d"`
	PolicyRcDSHA256  string   `json:"policy_rc_d_sha256"`
}

type Check struct {
	Status string `json:"status"`
	Detail string `json:"detail"`
}

// Checks keeps the six statements apart: one passing says nothing about the others.
type Checks struct {
	ConfigValid       Check `json:"config_valid"`
	ProcessRunning    Check `json:"process_running"`
	SocketsListening  Check `json:"sockets_listening"`
	TransportVerified Check `json:"transport_verified"`
	DNSResolution     Check `json:"dns_resolution"`
	DNSSECValidation  Check `json:"dnssec_validation"`
}

type Conflict struct {
	Code     string `json:"code"`
	Severity string `json:"severity"` // info | warning | error
	Detail   string `json:"detail"`
}
