// SPDX-License-Identifier: LicenseRef-MITNC-1.0

package config

import (
	"errors"
	"fmt"
	"io"
	"math"
	"math/bits"
	"net"
	"net/url"
	"os"
	posixpath "path"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
	"time"

	pkgml "github.com/Codfish789/OpenGFW-for-OpenWrt/pkg/ml"
	"github.com/Codfish789/OpenGFW-for-OpenWrt/pkg/protocol"
	"gopkg.in/yaml.v3"
)

var validIfaceRe = regexp.MustCompile(`^[a-zA-Z0-9][a-zA-Z0-9_.-]{0,14}$`)

// ValidInterfaceName reports whether name is a safe Linux/OpenWrt network interface identifier
// (prevents path traversal into /proc/sys/net and nftables/command injection).
func ValidInterfaceName(name string) bool {
	return validIfaceRe.MatchString(name) && !strings.Contains(name, "..")
}

// Config is the root runtime configuration for opengfwd.
type Config struct {
	Mode       protocol.Mode    `yaml:"mode" json:"mode"`
	RulesFile  string           `yaml:"rules_file" json:"rules_file"`
	IO         IOConfig         `yaml:"io" json:"io"`
	Workers    WorkersConfig    `yaml:"workers" json:"workers"`
	Intel      IntelConfig      `yaml:"intel" json:"intel"`
	ML         MLConfig         `yaml:"ml" json:"ml"`
	Classifier ClassifierConfig `yaml:"classifier" json:"classifier"`
	Routing    RoutingConfig    `yaml:"routing" json:"routing"`
	Audit      AuditConfig      `yaml:"audit" json:"audit"`
	Notify     NotifyConfig     `yaml:"notify" json:"notify"`
	API        APIConfig        `yaml:"api" json:"api"`
}

// MLConfig configures the decoupled multi-modal ML recognition subsystem (opengfw-ml).
// Mode controls HOW flows are inspected (streaming | realtime | hybrid); Shadow is an
// independent orthogonal switch so BOTH streaming and hybrid can be observed safely before enforcement.
type MLConfig struct {
	Mode                    pkgml.Mode    `yaml:"mode" json:"mode"`                                           // off | streaming | realtime | hybrid
	Shadow                  bool          `yaml:"shadow" json:"shadow"`                                       // Orthogonal switch: true = observe/audit only, never enforce
	ActiveTier              pkgml.Tier    `yaml:"active_tier" json:"active_tier"`                             // auto | M1 | M2 | M3 | M4
	SidecarSocket           string        `yaml:"sidecar_socket,omitempty" json:"sidecar_socket,omitempty"`   // Unix socket to opengfw-ml
	SHMPath                 string        `yaml:"shm_path,omitempty" json:"shm_path,omitempty"`               // Optional POSIX SHM ring prefix
	ModelFile               string        `yaml:"model_file,omitempty" json:"model_file,omitempty"`           // .ogml2 signed model bundle
	PublicKeyFile           string        `yaml:"public_key_file,omitempty" json:"public_key_file,omitempty"` // Ed25519 public key PEM for .ogml2 verification
	VerifySignature         bool          `yaml:"verify_signature" json:"verify_signature"`                   // Ed25519 signature verification
	EscalatePolicy          string        `yaml:"escalate_policy,omitempty" json:"escalate_policy,omitempty"` // "gray_only" (recommended) | "mid_and_gray" | "always" | "never"
	BlockScope              string        `yaml:"block_scope,omitempty" json:"block_scope,omitempty"`         // "flow" (safe default, no shared-IP collateral damage) | "ip" (opt-in non-CDN IP ban)
	PrototypeFile           string        `yaml:"prototype_file,omitempty" json:"prototype_file,omitempty"`   // Persistent local benign prototype list
	RealtimeTimeout         time.Duration `yaml:"realtime_timeout,omitempty" json:"realtime_timeout,omitempty"` // Bounded sync timeout (fail-open)
	EarlyReleaseEnabled     bool          `yaml:"early_release_enabled" json:"early_release_enabled"`         // Release state after 2 consecutive low-score windows
	EarlyReleaseHoldoutRate float64       `yaml:"early_release_holdout_rate" json:"early_release_holdout_rate"` // Shadow 5% holdout probe to measure RAM saved vs recall lost
	MinProb                 float64       `yaml:"min_prob" json:"min_prob"`                                   // Calibrated confidence threshold below which model abstains
	MinMargin               float64       `yaml:"min_margin" json:"min_margin"`                               // Top1-Top2 probability margin below which model abstains
	OSRThreshold            float64       `yaml:"osr_threshold" json:"osr_threshold"`                         // Open-set distance threshold for Audit-Only novel traffic
	QueueHighWatermark      float64       `yaml:"queue_high_watermark" json:"queue_high_watermark"`             // Backpressure drop threshold (default 0.75)
}

// ClassifierConfig defines user-configurable Layer-2 traffic classification rules.
// If Rules is empty (and Configured is false), built-in defaults (circumvention / accelerator / other) apply.
type ClassifierConfig struct {
	Configured bool                   `yaml:"configured,omitempty" json:"configured,omitempty"`
	Rules      []ClassifierRuleConfig `yaml:"rules,omitempty" json:"rules,omitempty"`
}

// ClassifierRuleConfig defines a single ordered Layer-2 traffic classification rule.
type ClassifierRuleConfig struct {
	Name             string   `yaml:"name" json:"name"`
	Enabled          bool     `yaml:"enabled" json:"enabled"`
	Category         string   `yaml:"category" json:"category"`
	Protocols        []string `yaml:"protocols,omitempty" json:"protocols,omitempty"`
	GeoIPExclude     []string `yaml:"geoip_exclude,omitempty" json:"geoip_exclude,omitempty"`
	GeoIPInclude     []string `yaml:"geoip_include,omitempty" json:"geoip_include,omitempty"`
	GeoSiteInclude   []string `yaml:"geosite_include,omitempty" json:"geosite_include,omitempty"`
	GeoSiteExclude   []string `yaml:"geosite_exclude,omitempty" json:"geosite_exclude,omitempty"`
	Domains          []string `yaml:"domains,omitempty" json:"domains,omitempty"`
	CIDRs            []string `yaml:"cidrs,omitempty" json:"cidrs,omitempty"`
	MatchAccelVendor bool     `yaml:"match_accel_vendor,omitempty" json:"match_accel_vendor,omitempty"`
}

// NotifyConfig configures asynchronous bounded Webhook and Syslog SIEM alerting.
type NotifyConfig struct {
	Enabled           bool          `yaml:"enabled" json:"enabled"`
	WebhookURL        string        `yaml:"webhook_url,omitempty" json:"-"`
	WebhookURLFile    string        `yaml:"webhook_url_file,omitempty" json:"webhook_url_file,omitempty"`
	WebhookSecret     string        `yaml:"webhook_secret,omitempty" json:"-"`
	WebhookSecretFile string        `yaml:"webhook_secret_file,omitempty" json:"webhook_secret_file,omitempty"`
	SyslogAddr        string        `yaml:"syslog_addr,omitempty" json:"syslog_addr,omitempty"`
	Actions           []string      `yaml:"actions,omitempty" json:"actions,omitempty"` // default: ["block", "route"]
	Cooldown          time.Duration `yaml:"cooldown" json:"cooldown"`
	Timeout           time.Duration `yaml:"timeout" json:"timeout"`
}

// IOConfig controls Linux packet capture (NFQUEUE / AF_PACKET fallback) and firewall hook setup.
type IOConfig struct {
	CaptureMode       string   `yaml:"capture_mode" json:"capture_mode"` // "auto", "nfqueue", "afpacket"
	CaptureInterfaces []string `yaml:"capture_interfaces,omitempty" json:"capture_interfaces,omitempty"`
	QueueNum          uint16   `yaml:"queue_num" json:"queue_num"`
	QueueSize         uint32   `yaml:"queue_size" json:"queue_size"`
	ReadBuffer        int      `yaml:"read_buffer" json:"read_buffer"`
	WriteBuffer       int      `yaml:"write_buffer" json:"write_buffer"`
	HookMode          string   `yaml:"hook_mode" json:"hook_mode"`               // "prerouting", "forward", "local"
	FirewallBackend   string   `yaml:"firewall_backend" json:"firewall_backend"` // "auto", "nftables", "iptables"
	EnableDNSSnoop    bool     `yaml:"enable_dns_snoop" json:"enable_dns_snoop"`
	RST               bool     `yaml:"rst" json:"rst"`
	AcceptMark        uint32   `yaml:"accept_mark" json:"accept_mark"`
	DropMark          uint32   `yaml:"drop_mark" json:"drop_mark"`
	MarkMask          uint32   `yaml:"mark_mask" json:"mark_mask"`
	BypassInterfaces  []string `yaml:"bypass_interfaces,omitempty" json:"bypass_interfaces,omitempty"`
	BypassSubnets     []string `yaml:"bypass_subnets,omitempty" json:"bypass_subnets,omitempty"`
	LANInterfaces     []string `yaml:"lan_interfaces,omitempty" json:"lan_interfaces,omitempty"`
	ManageFirewall    bool     `yaml:"manage_firewall" json:"manage_firewall"`
	// RouteMarks is populated during Config.Validate() from Routing.Targets so nftables
	// post-verdict commit chains can emit portable constant-RHS rules on all Linux kernels (>= 5.4).
	RouteMarks []uint32 `yaml:"-" json:"-"`
	// WhitelistSrcV4/V6, WhitelistDstV4/V6, and WhitelistSrcMAC are synchronized from Hub
	// static + runtime whitelists so opengfw_dpi / AF_PACKET fast-path whitelisted flows (IPv4 + IPv6).
	WhitelistSrcV4  []string `yaml:"-" json:"-"`
	WhitelistSrcV6  []string `yaml:"-" json:"-"`
	WhitelistDstV4  []string `yaml:"-" json:"-"`
	WhitelistDstV6  []string `yaml:"-" json:"-"`
	WhitelistSrcMAC []string `yaml:"-" json:"-"`
}

// CommitBit returns the highest spare bit inside mask not used by acceptMark or dropMark.
// Returns 0 when no spare bit exists (for example, a 2-bit mask).
func CommitBit(mask, acceptMark, dropMark uint32) uint32 {
	spare := mask &^ (acceptMark | dropMark)
	if spare == 0 {
		return 0
	}
	return uint32(1) << (31 - bits.LeadingZeros32(spare))
}

// WorkersConfig tunes sharded worker pools and bounded memory limits.
type WorkersConfig struct {
	Count                      int `yaml:"count" json:"count"`
	QueueSize                  int `yaml:"queue_size" json:"queue_size"`
	TCPMaxBufferedPagesTotal   int `yaml:"tcp_max_buffered_pages_total" json:"tcp_max_buffered_pages_total"`
	TCPMaxBufferedPagesPerConn int `yaml:"tcp_max_buffered_pages_per_conn" json:"tcp_max_buffered_pages_per_conn"`
	UDPMaxStreams              int `yaml:"udp_max_streams" json:"udp_max_streams"`
}

// IntelConfig configures cross-layer DNS-SNI correlation, port-hopping intelligence,
// and offline CIDR/domain rule lists.
type IntelConfig struct {
	DNSCacheMaxEntries   int               `yaml:"dns_cache_max_entries" json:"dns_cache_max_entries"`
	DNSMinTTL            time.Duration     `yaml:"dns_min_ttl" json:"dns_min_ttl"`
	DNSMaxTTL            time.Duration     `yaml:"dns_max_ttl" json:"dns_max_ttl"`
	WarmupGrace          time.Duration     `yaml:"warmup_grace" json:"warmup_grace"`
	EnableUpstreamVerify bool              `yaml:"enable_upstream_verify" json:"enable_upstream_verify"`
	UpstreamDNS          string            `yaml:"upstream_dns" json:"upstream_dns"`
	VerifyTimeout        time.Duration     `yaml:"verify_timeout" json:"verify_timeout"`
	PortHopWindow        time.Duration     `yaml:"port_hop_window" json:"port_hop_window"`
	PortHopThreshold     int               `yaml:"port_hop_threshold" json:"port_hop_threshold"`
	PortHopMaxTracked    int               `yaml:"port_hop_max_tracked" json:"port_hop_max_tracked"`
	SharedCDNCIDRs       []string          `yaml:"shared_cdn_cidrs,omitempty" json:"shared_cdn_cidrs,omitempty"`
	IPLists              map[string]string `yaml:"ip_lists,omitempty" json:"ip_lists,omitempty"`
	DomainLists          map[string]string `yaml:"domain_lists,omitempty" json:"domain_lists,omitempty"`
	GeoIPFile            string            `yaml:"geoip_file,omitempty" json:"geoip_file,omitempty"`
	GeoSiteFile          string            `yaml:"geosite_file,omitempty" json:"geosite_file,omitempty"`
	GeoAutoUpdate        bool              `yaml:"geo_auto_update" json:"geo_auto_update"`
	GeoUpdateInterval    time.Duration     `yaml:"geo_update_interval,omitempty" json:"geo_update_interval,omitempty"`
	GeoIPURL             string            `yaml:"geoip_url,omitempty" json:"geoip_url,omitempty"`
	GeoSiteURL           string            `yaml:"geosite_url,omitempty" json:"geosite_url,omitempty"`
	AcceleratorDomains   []string          `yaml:"accelerator_domains,omitempty" json:"accelerator_domains,omitempty"`
	AcceleratorCIDRs     []string          `yaml:"accelerator_cidrs,omitempty" json:"accelerator_cidrs,omitempty"`
	WhitelistFile        string            `yaml:"whitelist_file,omitempty" json:"whitelist_file,omitempty"`
	BlacklistFile        string            `yaml:"blacklist_file,omitempty" json:"blacklist_file,omitempty"`
	WhitelistEntries     []string          `yaml:"whitelist_entries,omitempty" json:"whitelist_entries,omitempty"`
	BlacklistEntries     []string          `yaml:"blacklist_entries,omitempty" json:"blacklist_entries,omitempty"`
}

// RoutingConfig configures multi-WAN Policy-Based Routing (PBR).
type RoutingConfig struct {
	Enabled         bool                 `yaml:"enabled" json:"enabled"`
	FirewallBackend string               `yaml:"firewall_backend" json:"firewall_backend"` // "auto", "nftables", "iptables"
	MarkMask        uint32               `yaml:"mark_mask" json:"mark_mask"`
	AcceptMark      uint32               `yaml:"accept_mark,omitempty" json:"accept_mark,omitempty"`
	DropMark        uint32               `yaml:"drop_mark,omitempty" json:"drop_mark,omitempty"`
	DefaultTTL      time.Duration        `yaml:"default_ttl" json:"default_ttl"`
	LooseRPFilter   bool                 `yaml:"loose_rp_filter" json:"loose_rp_filter"`
	Targets         []protocol.WANTarget `yaml:"targets" json:"targets"`
}

// AuditConfig configures zero-flash-wear in-memory auditing and structured logging.
type AuditConfig struct {
	RingSize          int           `yaml:"ring_size" json:"ring_size"`
	LogLevel          string        `yaml:"log_level" json:"log_level"`
	JSONLogs          bool          `yaml:"json_logs" json:"json_logs"`
	LogEnforcedBlocks bool          `yaml:"log_enforced_blocks" json:"log_enforced_blocks"`
	BlockLogInterval  time.Duration `yaml:"block_log_interval,omitempty" json:"block_log_interval,omitempty"`
}

// APIConfig configures the local control API consumed by LuCI / rpcd / CLI.
type APIConfig struct {
	Enabled    bool   `yaml:"enabled" json:"enabled"`
	UnixSocket string `yaml:"unix_socket" json:"unix_socket"`
	ListenAddr string `yaml:"listen_addr,omitempty" json:"listen_addr,omitempty"`
	AuthToken  string `yaml:"auth_token,omitempty" json:"-"`
}

// Default returns a router-safe production baseline configuration.
func Default() *Config {
	return &Config{
		Mode:      protocol.ModeSmart,
		RulesFile: "/etc/opengfw/rules.yaml",
		IO: IOConfig{
			CaptureMode:     "auto",
			QueueNum:        100,
			QueueSize:       512,
			ReadBuffer:      2 * 1024 * 1024,
			WriteBuffer:     2 * 1024 * 1024,
			HookMode:        "prerouting",
			FirewallBackend: "auto",
			EnableDNSSnoop:  true,
			RST:             true,
			AcceptMark:      0x00010000,
			DropMark:        0x00020000,
			MarkMask:        0x00FF0000,
			ManageFirewall:  true,
		},
		Workers: WorkersConfig{
			Count:                      0, // Auto = NumCPU
			QueueSize:                  128,
			TCPMaxBufferedPagesTotal:   4096,
			TCPMaxBufferedPagesPerConn: 48,
			UDPMaxStreams:              4096,
		},
		Intel: IntelConfig{
			DNSCacheMaxEntries:   8192,
			DNSMinTTL:            2 * time.Minute,
			DNSMaxTTL:            1 * time.Hour,
			WarmupGrace:          30 * time.Second,
			EnableUpstreamVerify: true,
			UpstreamDNS:          "127.0.0.1:53",
			VerifyTimeout:        500 * time.Millisecond,
			PortHopWindow:        60 * time.Second,
			PortHopThreshold:     4,
			PortHopMaxTracked:    4096,
			GeoAutoUpdate:        false,
			GeoUpdateInterval:    7 * 24 * time.Hour,
		},
		ML: MLConfig{
			Mode:                    pkgml.ModeOff,
			Shadow:                  true, // Safe default: observe first, enforce explicitly
			ActiveTier:              pkgml.TierM2,
			SidecarSocket:           "/var/run/opengfw-ml.sock",
			SHMPath:                 "/dev/shm/opengfw_ml",
			ModelFile:               "/etc/opengfw/models/opengfw_model.ogml2",
			PublicKeyFile:           "/etc/opengfw/models/opengfw_ml_pub.pem",
			VerifySignature:         true,
			EscalatePolicy:          "gray_only",
			BlockScope:              "flow",
			PrototypeFile:           "/etc/opengfw/ml_local_benign.list",
			RealtimeTimeout:         8 * time.Millisecond,
			EarlyReleaseEnabled:     true,
			EarlyReleaseHoldoutRate: 0.05,
			MinProb:                 0.90,
			MinMargin:               0.25,
			OSRThreshold:            2.50,
			QueueHighWatermark:      0.75,
		},
		Routing: RoutingConfig{
			Enabled:         true,
			FirewallBackend: "auto",
			MarkMask:        0x00FF0000,
			AcceptMark:      0x00010000,
			DropMark:        0x00020000,
			DefaultTTL:      30 * time.Minute,
			LooseRPFilter:   true,
		},
		Audit: AuditConfig{
			RingSize:          1024,
			LogLevel:          "info",
			JSONLogs:          false,
			LogEnforcedBlocks: true,
			BlockLogInterval:  60 * time.Second,
		},
		Notify: NotifyConfig{
			Enabled:  false,
			Actions:  []string{"block", "route"},
			Cooldown: 60 * time.Second,
			Timeout:  3 * time.Second,
		},
		API: APIConfig{
			Enabled:    true,
			UnixSocket: "/var/run/opengfw.sock",
		},
	}
}

// Load reads, merges defaults, and validates a YAML configuration file.
func Load(path string) (*Config, error) {
	raw, err := os.ReadFile(path)
	if err != nil {
		return nil, fmt.Errorf("read config %q: %w", path, err)
	}
	cfg := Default()
	if err := yaml.Unmarshal(raw, cfg); err != nil {
		return nil, fmt.Errorf("parse config %q: %w", path, err)
	}
	if strings.TrimSpace(cfg.Notify.WebhookURL) == "" {
		if uf := strings.TrimSpace(cfg.Notify.WebhookURLFile); uf != "" {
			if urlVal, uErr := readBoundedSecretFile(uf, 8192); uErr == nil {
				cfg.Notify.WebhookURL = urlVal
			} else if !errors.Is(uErr, os.ErrNotExist) {
				return nil, fmt.Errorf("read notify.webhook_url_file %q: %w", uf, uErr)
			}
		}
	}
	if strings.TrimSpace(cfg.Notify.WebhookSecret) == "" {
		if sf := strings.TrimSpace(cfg.Notify.WebhookSecretFile); sf != "" {
			if secVal, sErr := readBoundedSecretFile(sf, 8192); sErr == nil {
				cfg.Notify.WebhookSecret = secVal
			} else if !errors.Is(sErr, os.ErrNotExist) {
				return nil, fmt.Errorf("read notify.webhook_secret_file %q: %w", sf, sErr)
			}
		}
	}
	if err := cfg.Validate(); err != nil {
		return nil, fmt.Errorf("validate config %q: %w", path, err)
	}
	return cfg, nil
}

// Validate checks invariants, bounds, and mark collisions.
func (c *Config) Validate() error {
	if c == nil {
		return errors.New("config is nil")
	}
	if c.Mode == "" {
		c.Mode = protocol.ModeSmart
	}
	if !c.Mode.Valid() {
		return fmt.Errorf("invalid mode %q (expected smart|audit|strict)", c.Mode)
	}
	switch strings.ToLower(strings.TrimSpace(c.IO.CaptureMode)) {
	case "", "auto":
		c.IO.CaptureMode = "auto"
	case "nfqueue", "afpacket":
		c.IO.CaptureMode = strings.ToLower(strings.TrimSpace(c.IO.CaptureMode))
	default:
		return fmt.Errorf("invalid io.capture_mode %q (expected auto|nfqueue|afpacket)", c.IO.CaptureMode)
	}
	for _, iface := range c.IO.CaptureInterfaces {
		iface = strings.TrimSpace(iface)
		if iface != "" && !ValidInterfaceName(iface) {
			return fmt.Errorf("invalid io.capture_interfaces entry %q", iface)
		}
	}
	switch strings.ToLower(c.IO.HookMode) {
	case "", "prerouting":
		c.IO.HookMode = "prerouting"
	case "forward", "local":
		c.IO.HookMode = strings.ToLower(c.IO.HookMode)
	default:
		return fmt.Errorf("invalid io.hook_mode %q", c.IO.HookMode)
	}
	if c.IO.HookMode == "local" && c.IO.RST {
		return errors.New("io.rst cannot be enabled when io.hook_mode is local")
	}
	switch strings.ToLower(c.IO.FirewallBackend) {
	case "", "auto", "nftables", "iptables":
		if c.IO.FirewallBackend == "" {
			c.IO.FirewallBackend = "auto"
		} else {
			c.IO.FirewallBackend = strings.ToLower(c.IO.FirewallBackend)
		}
	default:
		return fmt.Errorf("invalid io.firewall_backend %q", c.IO.FirewallBackend)
	}
	if c.IO.MarkMask == 0 {
		c.IO.MarkMask = 0x00FF0000
	}
	if c.IO.AcceptMark == 0 || c.IO.DropMark == 0 || c.IO.AcceptMark == c.IO.DropMark {
		return errors.New("io.accept_mark and io.drop_mark must be distinct non-zero values")
	}
	if (c.IO.AcceptMark & ^c.IO.MarkMask) != 0 {
		return fmt.Errorf("io.accept_mark 0x%x lies outside io.mark_mask 0x%x", c.IO.AcceptMark, c.IO.MarkMask)
	}
	if (c.IO.DropMark & ^c.IO.MarkMask) != 0 {
		return fmt.Errorf("io.drop_mark 0x%x lies outside io.mark_mask 0x%x", c.IO.DropMark, c.IO.MarkMask)
	}
	if c.IO.QueueSize > 65535 {
		return fmt.Errorf("io.queue_size %d exceeds safety cap (65535)", c.IO.QueueSize)
	}
	if c.IO.ReadBuffer < 0 || c.IO.ReadBuffer > 64*1024*1024 {
		return fmt.Errorf("io.read_buffer %d must be in [0, 67108864]", c.IO.ReadBuffer)
	}
	if c.IO.WriteBuffer < 0 || c.IO.WriteBuffer > 64*1024*1024 {
		return fmt.Errorf("io.write_buffer %d must be in [0, 67108864]", c.IO.WriteBuffer)
	}
	if c.Workers.Count < 0 || c.Workers.Count > 128 {
		return fmt.Errorf("workers.count %d must be in [0, 128]", c.Workers.Count)
	}
	if c.Workers.QueueSize < 0 || c.Workers.QueueSize > 65536 {
		return fmt.Errorf("workers.queue_size %d must be in [0, 65536]", c.Workers.QueueSize)
	}
	if c.Workers.TCPMaxBufferedPagesTotal < 0 || c.Workers.TCPMaxBufferedPagesTotal > 262144 {
		return fmt.Errorf("workers.tcp_max_buffered_pages_total %d must be in [0, 262144]", c.Workers.TCPMaxBufferedPagesTotal)
	}
	if c.Workers.TCPMaxBufferedPagesPerConn < 0 || c.Workers.TCPMaxBufferedPagesPerConn > 4096 {
		return fmt.Errorf("workers.tcp_max_buffered_pages_per_conn %d must be in [0, 4096]", c.Workers.TCPMaxBufferedPagesPerConn)
	}
	if c.Workers.UDPMaxStreams < 0 || c.Workers.UDPMaxStreams > 262144 {
		return fmt.Errorf("workers.udp_max_streams %d must be in [0, 262144]", c.Workers.UDPMaxStreams)
	}
	if c.Intel.DNSMinTTL > 0 && c.Intel.DNSMaxTTL > 0 && c.Intel.DNSMinTTL > c.Intel.DNSMaxTTL {
		return fmt.Errorf("intel.dns_min_ttl (%v) must not exceed intel.dns_max_ttl (%v)", c.Intel.DNSMinTTL, c.Intel.DNSMaxTTL)
	}
	for _, iface := range c.IO.BypassInterfaces {
		iface = strings.TrimSpace(iface)
		if iface != "" && !ValidInterfaceName(iface) {
			return fmt.Errorf("invalid io.bypass_interfaces entry %q", iface)
		}
	}
	for _, iface := range c.IO.LANInterfaces {
		iface = strings.TrimSpace(iface)
		if iface != "" && !ValidInterfaceName(iface) {
			return fmt.Errorf("invalid io.lan_interfaces entry %q", iface)
		}
	}
	for _, cidr := range c.IO.BypassSubnets {
		if _, _, err := net.ParseCIDR(cidr); err != nil {
			return fmt.Errorf("invalid io.bypass_subnets entry %q: %w", cidr, err)
		}
	}
	for _, cidr := range c.Intel.SharedCDNCIDRs {
		if _, _, err := net.ParseCIDR(cidr); err != nil {
			return fmt.Errorf("invalid intel.shared_cdn_cidrs entry %q: %w", cidr, err)
		}
	}
	for _, cidr := range c.Intel.AcceleratorCIDRs {
		if _, _, err := net.ParseCIDR(cidr); err != nil {
			return fmt.Errorf("invalid intel.accelerator_cidrs entry %q: %w", cidr, err)
		}
	}
	if c.Audit.RingSize <= 0 {
		c.Audit.RingSize = 1024
	}
	if c.Audit.RingSize > 32768 {
		return errors.New("audit.ring_size exceeds router memory safety cap (32768)")
	}
	if c.Audit.BlockLogInterval <= 0 {
		c.Audit.BlockLogInterval = 60 * time.Second
	}
	if c.Notify.Enabled && c.Notify.WebhookURL != "" {
		u, err := url.Parse(strings.TrimSpace(c.Notify.WebhookURL))
		if err != nil || (u.Scheme != "http" && u.Scheme != "https") || strings.TrimSpace(u.Hostname()) == "" {
			return fmt.Errorf("notify.webhook_url must be a valid http:// or https:// URL with non-empty host")
		}
	}
	if c.Notify.Cooldown <= 0 {
		c.Notify.Cooldown = 60 * time.Second
	}
	if c.Notify.Timeout <= 0 || c.Notify.Timeout > 15*time.Second {
		c.Notify.Timeout = 3 * time.Second
	}
	if p := strings.TrimSpace(c.Intel.GeoIPFile); p != "" {
		if err := validateGeoDataPath(p); err != nil {
			return fmt.Errorf("invalid intel.geoip_file %q: %w", p, err)
		}
	}
	if p := strings.TrimSpace(c.Intel.GeoSiteFile); p != "" {
		if err := validateGeoDataPath(p); err != nil {
			return fmt.Errorf("invalid intel.geosite_file %q: %w", p, err)
		}
	}
	if addr := strings.TrimSpace(c.API.ListenAddr); addr != "" {
		host, _, err := net.SplitHostPort(addr)
		if err != nil {
			return fmt.Errorf("invalid api.listen_addr %q: %w", addr, err)
		}
		if !isLoopbackHost(host) && len(strings.TrimSpace(c.API.AuthToken)) < 16 {
			return fmt.Errorf("api.listen_addr %q exposes non-loopback interface; api.auth_token (>= 16 chars) is required", addr)
		}
	}

	// Validate multi-WAN policy routing targets for uniqueness and mark safety.
	if c.Routing.MarkMask == 0 {
		c.Routing.MarkMask = c.IO.MarkMask
	}
	if c.Routing.MarkMask != c.IO.MarkMask {
		return fmt.Errorf("routing.mark_mask 0x%x must match io.mark_mask 0x%x", c.Routing.MarkMask, c.IO.MarkMask)
	}
	c.Routing.AcceptMark = c.IO.AcceptMark
	c.Routing.DropMark = c.IO.DropMark
	if c.Routing.DefaultTTL <= 0 {
		c.Routing.DefaultTTL = 30 * time.Minute
	}
	if c.Routing.FirewallBackend == "" {
		c.Routing.FirewallBackend = c.IO.FirewallBackend
	}
	commitBit := CommitBit(c.IO.MarkMask, c.IO.AcceptMark, c.IO.DropMark)
	seenNames := make(map[string]struct{}, len(c.Routing.Targets))
	seenTables := make(map[int]struct{}, len(c.Routing.Targets))
	seenMarks := map[uint32]string{
		c.IO.AcceptMark: "io.accept_mark",
		c.IO.DropMark:   "io.drop_mark",
	}
	routeMarks := make([]uint32, 0, len(c.Routing.Targets))
	for i := range c.Routing.Targets {
		t := &c.Routing.Targets[i]
		t.Name = strings.TrimSpace(t.Name)
		if t.Name == "" {
			return fmt.Errorf("routing.targets[%d].name must not be empty", i)
		}
		if _, dup := seenNames[t.Name]; dup {
			return fmt.Errorf("duplicate routing target name %q", t.Name)
		}
		seenNames[t.Name] = struct{}{}
		t.Interface = strings.TrimSpace(t.Interface)
		t.Gateway = strings.TrimSpace(t.Gateway)
		t.Gateway6 = strings.TrimSpace(t.Gateway6)
		t.TargetType = strings.ToLower(strings.TrimSpace(t.TargetType))
		if t.Interface != "" && !ValidInterfaceName(t.Interface) {
			return fmt.Errorf("routing target %q: invalid interface name %q", t.Name, t.Interface)
		}
		if t.Gateway != "" {
			gw4 := net.ParseIP(t.Gateway)
			if gw4 == nil || gw4.To4() == nil {
				return fmt.Errorf("routing target %q: invalid IPv4 gateway %q", t.Name, t.Gateway)
			}
		}
		if t.Gateway6 != "" {
			gw6 := net.ParseIP(t.Gateway6)
			if gw6 == nil || gw6.To4() != nil {
				return fmt.Errorf("routing target %q: invalid IPv6 gateway6 %q", t.Name, t.Gateway6)
			}
		}
		if t.Interface == "" && t.Gateway == "" && t.Gateway6 == "" {
			return fmt.Errorf("routing target %q: must specify either interface or gateway IP", t.Name)
		}
		if t.TargetType == "" {
			if t.Interface == "" && (t.Gateway != "" || t.Gateway6 != "") {
				t.TargetType = "gateway_ip"
			} else {
				t.TargetType = "wan"
			}
		}
		switch t.TargetType {
		case "wan", "gateway_ip":
		default:
			return fmt.Errorf("routing target %q: invalid target_type %q (expected wan|gateway_ip)", t.Name, t.TargetType)
		}
		if (t.Mark & ^c.Routing.MarkMask) != 0 {
			return fmt.Errorf("routing target %q: mark 0x%x lies outside routing.mark_mask 0x%x", t.Name, t.Mark, c.Routing.MarkMask)
		}
		if commitBit != 0 && (t.Mark&commitBit) != 0 {
			return fmt.Errorf("routing target %q: mark 0x%x collides with internal NFQUEUE commit bit 0x%x", t.Name, t.Mark, commitBit)
		}
		if t.TableID <= 0 || t.TableID > 252 {
			return fmt.Errorf("routing target %q: table_id %d must be in range 1..252", t.Name, t.TableID)
		}
		if _, dup := seenTables[t.TableID]; dup {
			return fmt.Errorf("routing target %q: duplicate table_id %d", t.Name, t.TableID)
		}
		seenTables[t.TableID] = struct{}{}
		if t.Mark == 0 {
			return fmt.Errorf("routing target %q: mark must be non-zero", t.Name)
		}
		if prev, dup := seenMarks[t.Mark]; dup {
			return fmt.Errorf("routing target %q: mark 0x%x collides with %s", t.Name, t.Mark, prev)
		}
		seenMarks[t.Mark] = "target:" + t.Name
		if t.Mask == 0 {
			t.Mask = c.Routing.MarkMask
		} else if t.Mask != c.Routing.MarkMask {
			return fmt.Errorf("routing target %q: mask 0x%x must match routing.mark_mask 0x%x", t.Name, t.Mask, c.Routing.MarkMask)
		}
		if t.TTL <= 0 {
			t.TTL = c.Routing.DefaultTTL
		}
		if t.Granularity == "" {
			t.Granularity = protocol.GranularityDstIP
		}
		switch t.Granularity {
		case protocol.GranularityDstIP, protocol.GranularityDstEndpoint, protocol.GranularitySrcDstIP:
		default:
			return fmt.Errorf("routing target %q: invalid granularity %q", t.Name, t.Granularity)
		}
		routeMarks = append(routeMarks, t.Mark)
	}
	sort.Slice(routeMarks, func(i, j int) bool { return routeMarks[i] < routeMarks[j] })
	c.IO.RouteMarks = routeMarks
	// Validate ML configuration (orthogonal mode + shadow controls).
	if c.ML.Mode == "" {
		c.ML.Mode = pkgml.ModeOff
	}
	if !c.ML.Mode.Valid() {
		return fmt.Errorf("invalid ml.mode %q (expected off|streaming|realtime|hybrid)", c.ML.Mode)
	}
	if c.ML.ActiveTier == "" {
		c.ML.ActiveTier = pkgml.TierM2
	}
	c.ML.ActiveTier = c.ML.ActiveTier.Normalize()
	if !c.ML.ActiveTier.Valid() {
		return fmt.Errorf("invalid ml.active_tier %q (expected auto|M1|M2|M3|M4)", c.ML.ActiveTier)
	}
	switch strings.ToLower(strings.TrimSpace(c.ML.EscalatePolicy)) {
	case "", "gray_only":
		c.ML.EscalatePolicy = "gray_only"
	case "mid_and_gray", "mid_plus_gray":
		c.ML.EscalatePolicy = "mid_and_gray"
	case "always", "never":
		c.ML.EscalatePolicy = strings.ToLower(strings.TrimSpace(c.ML.EscalatePolicy))
	default:
		return fmt.Errorf("invalid ml.escalate_policy %q (expected gray_only|mid_and_gray|always|never)", c.ML.EscalatePolicy)
	}
	switch strings.ToLower(strings.TrimSpace(c.ML.BlockScope)) {
	case "", "flow":
		c.ML.BlockScope = "flow"
	case "ip":
		c.ML.BlockScope = "ip"
	default:
		return fmt.Errorf("invalid ml.block_scope %q (expected flow|ip)", c.ML.BlockScope)
	}
	if c.ML.RealtimeTimeout <= 0 {
		c.ML.RealtimeTimeout = 8 * time.Millisecond
	}
	if c.ML.RealtimeTimeout > 50*time.Millisecond {
		return fmt.Errorf("ml.realtime_timeout %v exceeds 50ms fail-open ceiling", c.ML.RealtimeTimeout)
	}
	if math.IsNaN(c.ML.EarlyReleaseHoldoutRate) || math.IsInf(c.ML.EarlyReleaseHoldoutRate, 0) ||
		c.ML.EarlyReleaseHoldoutRate < 0 || c.ML.EarlyReleaseHoldoutRate > 1 {
		return fmt.Errorf("ml.early_release_holdout_rate %.4f must be finite in [0, 1]", c.ML.EarlyReleaseHoldoutRate)
	}
	if math.IsNaN(c.ML.MinProb) || math.IsInf(c.ML.MinProb, 0) {
		return fmt.Errorf("ml.min_prob must be a finite number in (0, 1]")
	}
	if c.ML.MinProb <= 0 {
		c.ML.MinProb = 0.90
	}
	if c.ML.MinProb > 1 {
		return fmt.Errorf("ml.min_prob %.4f must be in (0, 1]", c.ML.MinProb)
	}
	if math.IsNaN(c.ML.MinMargin) || math.IsInf(c.ML.MinMargin, 0) ||
		c.ML.MinMargin < 0 || c.ML.MinMargin > 1 {
		return fmt.Errorf("ml.min_margin %.4f must be finite in [0, 1]", c.ML.MinMargin)
	}
	if math.IsNaN(c.ML.OSRThreshold) || math.IsInf(c.ML.OSRThreshold, 0) || c.ML.OSRThreshold > 100 {
		return fmt.Errorf("ml.osr_threshold %.4f must be finite in (0, 100]", c.ML.OSRThreshold)
	}
	if c.ML.OSRThreshold <= 0 {
		c.ML.OSRThreshold = 2.50
	}
	if math.IsNaN(c.ML.QueueHighWatermark) || math.IsInf(c.ML.QueueHighWatermark, 0) {
		return fmt.Errorf("ml.queue_high_watermark must be a finite number in (0, 1]")
	}
	if c.ML.QueueHighWatermark <= 0 || c.ML.QueueHighWatermark > 1 {
		c.ML.QueueHighWatermark = 0.75
	}
	return nil
}

func readBoundedSecretFile(rawPath string, maxBytes int64) (string, error) {
	if strings.Contains(rawPath, "\x00") {
		return "", errors.New("null byte in secret file path")
	}
	for _, seg := range strings.FieldsFunc(rawPath, func(r rune) bool { return r == '/' || r == '\\' }) {
		if seg == ".." {
			return "", errors.New("path traversal '..' is not allowed")
		}
	}
	allowed := false
	if strings.HasPrefix(rawPath, "/") {
		cp := posixpath.Clean(rawPath)
		for _, prefix := range []string{"/etc/opengfw/", "/var/etc/opengfw/"} {
			if strings.HasPrefix(cp, prefix) && len(cp) > len(prefix) {
				allowed = true
				break
			}
		}
	}
	if !allowed {
		clean := filepath.Clean(rawPath)
		tempRoot := filepath.Clean(os.TempDir())
		if filepath.IsAbs(clean) {
			if rel, err := filepath.Rel(tempRoot, clean); err == nil && rel != "." && rel != ".." && !strings.HasPrefix(rel, ".."+string(filepath.Separator)) {
				allowed = true
			}
		}
	}
	if !allowed {
		return "", fmt.Errorf("secret file path %q must reside under /etc/opengfw or /var/etc/opengfw", rawPath)
	}
	lfi, err := os.Lstat(rawPath)
	if err != nil {
		return "", err
	}
	if lfi.Mode()&os.ModeSymlink != 0 || !lfi.Mode().IsRegular() {
		return "", errors.New("secret file must be a regular non-symlink file")
	}
	f, err := os.Open(rawPath)
	if err != nil {
		return "", err
	}
	defer f.Close()
	fi, err := f.Stat()
	if err != nil {
		return "", err
	}
	if !fi.Mode().IsRegular() || !os.SameFile(lfi, fi) {
		return "", errors.New("secret file must be a regular file")
	}
	if fi.Size() > maxBytes {
		return "", fmt.Errorf("secret file exceeds %d byte cap", maxBytes)
	}
	raw, err := io.ReadAll(io.LimitReader(f, maxBytes+1))
	if err != nil {
		return "", err
	}
	if int64(len(raw)) > maxBytes {
		return "", fmt.Errorf("secret file exceeds %d byte cap", maxBytes)
	}
	return strings.TrimSpace(string(raw)), nil
}

func isLoopbackHost(host string) bool {
	host = strings.TrimSpace(strings.Trim(host, "[]"))
	if strings.EqualFold(host, "localhost") {
		return true
	}
	ip := net.ParseIP(host)
	return ip != nil && ip.IsLoopback()
}

func validateGeoDataPath(raw string) error {
	if strings.Contains(raw, "\x00") {
		return errors.New("null byte in path")
	}
	for _, seg := range strings.FieldsFunc(raw, func(r rune) bool { return r == '/' || r == '\\' }) {
		if seg == ".." {
			return errors.New("path traversal '..' is not allowed")
		}
	}
	// Accept canonical POSIX router paths on all platforms (including cross-platform config validation on Windows).
	if strings.HasPrefix(raw, "/") {
		p := posixpath.Clean(raw)
		if !strings.HasSuffix(strings.ToLower(p), ".dat") {
			return errors.New("geo database file must have .dat extension")
		}
		if strings.HasPrefix(p, "/etc/opengfw/models/") {
			return errors.New("geo database path must not reside under /etc/opengfw/models")
		}
		for _, prefix := range []string{"/etc/opengfw/", "/var/etc/opengfw/"} {
			if strings.HasPrefix(p, prefix) && len(p) > len(prefix) {
				return nil
			}
		}
		return errors.New("must reside under /etc/opengfw or /var/etc/opengfw")
	}
	clean := filepath.Clean(raw)
	if !filepath.IsAbs(clean) {
		return errors.New("path must be absolute")
	}
	tempRoot := filepath.Clean(os.TempDir())
	rel, err := filepath.Rel(tempRoot, clean)
	if err == nil && rel != "." && rel != ".." && !strings.HasPrefix(rel, ".."+string(filepath.Separator)) {
		return nil
	}
	return errors.New("must reside under /etc/opengfw, /var/etc/opengfw, or /tmp")
}
