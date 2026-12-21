// SPDX-License-Identifier: LicenseRef-MITNC-1.0

package api

import (
	"context"
	"crypto/subtle"
	"encoding/json"
	"errors"
	"log/slog"
	"math"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"runtime"
	"runtime/metrics"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/Codfish789/OpenGFW-for-OpenWrt/internal/classifier"
	"github.com/Codfish789/OpenGFW-for-OpenWrt/internal/config"
	"github.com/Codfish789/OpenGFW-for-OpenWrt/internal/intel"
	"github.com/Codfish789/OpenGFW-for-OpenWrt/internal/ml"
	"github.com/Codfish789/OpenGFW-for-OpenWrt/internal/notify"
	"github.com/Codfish789/OpenGFW-for-OpenWrt/internal/sysinfo"
	pkgaudit "github.com/Codfish789/OpenGFW-for-OpenWrt/pkg/audit"
	pkgintel "github.com/Codfish789/OpenGFW-for-OpenWrt/pkg/intel"
	pkgml "github.com/Codfish789/OpenGFW-for-OpenWrt/pkg/ml"
	pkgpolicy "github.com/Codfish789/OpenGFW-for-OpenWrt/pkg/policy"
	"github.com/Codfish789/OpenGFW-for-OpenWrt/pkg/protocol"
	pkgrouting "github.com/Codfish789/OpenGFW-for-OpenWrt/pkg/routing"
)

// Controller exposes runtime lifecycle operations invoked by the local API.
type Controller struct {
	Version       string
	Backend       string
	Policy        func() pkgpolicy.Engine
	Classifier    func() *classifier.Engine
	Audit         pkgaudit.Recorder
	Intel         pkgintel.Hub
	Router        pkgrouting.PolicyRouter
	Notifier         *notify.Dispatcher
	ML               *ml.Bridge
	ReloadFunc       func() error
	OnMLConfigChange func()
	GeoUpdateFunc    func(context.Context) intel.GeoUpdateResult
	SetModeFunc      func(protocol.Mode) (uint64, error)
	OnModeChange     func(protocol.Mode) error
	OnBlockIP        func(net.IP, time.Duration)
	OnUnblockIP      func(net.IP) bool
	LANInterfaces    func() []string
}

// readMemMetrics reads heap and OS memory usage via runtime/metrics without triggering
// the global stop-the-world (STW) pause caused by runtime.ReadMemStats.
func readMemMetrics() (heapAlloc, sysBytes uint64) {
	samples := []metrics.Sample{
		{Name: "/memory/classes/heap/objects:bytes"},
		{Name: "/memory/classes/total:bytes"},
	}
	metrics.Read(samples)
	if samples[0].Value.Kind() == metrics.KindUint64 {
		heapAlloc = samples[0].Value.Uint64()
	}
	if samples[1].Value.Kind() == metrics.KindUint64 {
		sysBytes = samples[1].Value.Uint64()
	}
	return heapAlloc, sysBytes
}

// Server serves a lightweight JSON control API over Unix domain socket and/or loopback TCP
// for LuCI / rpcd / CLI integrations.
type Server struct {
	cfg      config.APIConfig
	ctrl     Controller
	logger   *slog.Logger
	servers  []*http.Server
	sockPath string
	sockInfo os.FileInfo
	modeMu   sync.Mutex
	mlMu     sync.Mutex
}

// NewServer prepares the control API server.
func NewServer(cfg config.APIConfig, ctrl Controller, logger *slog.Logger) *Server {
	if logger == nil {
		logger = slog.Default()
	}
	return &Server{cfg: cfg, ctrl: ctrl, logger: logger}
}

func (s *Server) routes() http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("/api/v1/healthz", s.handleHealthz)
	mux.HandleFunc("/api/v1/status", s.handleStatus)
	mux.HandleFunc("/api/v1/dashboard", s.handleDashboard)
	mux.HandleFunc("/api/v1/metrics", s.handleMetrics)
	mux.HandleFunc("/metrics", s.handleMetrics)
	mux.HandleFunc("/api/v1/audit", s.handleAudit)
	mux.HandleFunc("/api/v1/audit/clear", s.handleAuditClear)
	mux.HandleFunc("/api/v1/mode", s.handleMode)
	mux.HandleFunc("/api/v1/reload", s.handleReload)
	mux.HandleFunc("/api/v1/routing/targets", s.handleRoutingTargets)
	mux.HandleFunc("/api/v1/routing/active", s.handleRoutingActive)
	mux.HandleFunc("/api/v1/routing/sync", s.handleRoutingSync)
	mux.HandleFunc("/api/v1/routing/add", s.handleRoutingAdd)
	mux.HandleFunc("/api/v1/routing/remove", s.handleRoutingRemove)
	mux.HandleFunc("/api/v1/blocklist", s.handleBlocklist)
	mux.HandleFunc("/api/v1/blocklist/add", s.handleBlocklistAdd)
	mux.HandleFunc("/api/v1/blocklist/remove", s.handleBlocklistRemove)
	mux.HandleFunc("/api/v1/autolist", s.handleAutoList)
	mux.HandleFunc("/api/v1/autolist/remove", s.handleAutoListRemove)
	mux.HandleFunc("/api/v1/clients", s.handleClients)
	mux.HandleFunc("/api/v1/doctor", s.handleDoctor)
	mux.HandleFunc("/api/v1/test", s.handlePolicyTest)
	mux.HandleFunc("/api/v1/timeseries", s.handleTimeSeries)
	mux.HandleFunc("/api/v1/geo", s.handleGeoStats)
	mux.HandleFunc("/api/v1/geo/update", s.handleGeoUpdate)
	mux.HandleFunc("/api/v1/geo/lookup", s.handleGeoLookup)
	mux.HandleFunc("/api/v1/classifier", s.handleClassifier)
	mux.HandleFunc("/api/v1/ml/status", s.handleMLStatus)
	mux.HandleFunc("/api/v1/ml/config", s.handleMLConfig)
	mux.HandleFunc("/api/v1/ml/prototype/add", s.handleMLPrototypeAdd)

	return s.authMiddleware(mux)
}

func (s *Server) authMiddleware(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("X-Content-Type-Options", "nosniff")
		w.Header().Set("Cache-Control", "no-store")
		if r.URL.Path != "/api/v1/healthz" && s.cfg.AuthToken != "" {
			got := strings.TrimPrefix(r.Header.Get("Authorization"), "Bearer ")
			if subtle.ConstantTimeCompare([]byte(got), []byte(s.cfg.AuthToken)) != 1 {
				writeJSON(w, http.StatusUnauthorized, map[string]string{"error": "unauthorized"})
				return
			}
		}
		next.ServeHTTP(w, r)
	})
}

func (s *Server) handleHealthz(w http.ResponseWriter, _ *http.Request) {
	writeJSON(w, http.StatusOK, map[string]any{"ok": true, "version": s.ctrl.Version})
}

// tcpSecurityMiddleware hardens the TCP control listener against browser CSRF and
// DNS-rebinding attacks (especially when ListenAddr binds loopback without an auth token).
func (s *Server) tcpSecurityMiddleware(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		// Reject DNS-rebinding Host headers when serving loopback without an explicit token.
		if s.cfg.AuthToken == "" {
			host := r.Host
			if h, _, err := net.SplitHostPort(host); err == nil {
				host = h
			}
			host = strings.TrimSpace(strings.Trim(host, "[]"))
			ip := net.ParseIP(host)
			if !strings.EqualFold(host, "localhost") && (ip == nil || !ip.IsLoopback()) {
				writeJSON(w, http.StatusForbidden, map[string]string{"error": "disallowed Host header"})
				return
			}
		}
		// Block cross-site browser requests (CSRF).
		if secSite := strings.ToLower(strings.TrimSpace(r.Header.Get("Sec-Fetch-Site"))); secSite == "cross-site" {
			writeJSON(w, http.StatusForbidden, map[string]string{"error": "cross-site request blocked"})
			return
		}
		if origin := strings.TrimSpace(r.Header.Get("Origin")); origin != "" {
			writeJSON(w, http.StatusForbidden, map[string]string{"error": "cross-origin browser requests not permitted"})
			return
		}
		if r.Method == http.MethodPost && r.ContentLength != 0 {
			ct := strings.ToLower(strings.TrimSpace(r.Header.Get("Content-Type")))
			if !strings.HasPrefix(ct, "application/json") {
				writeJSON(w, http.StatusUnsupportedMediaType, map[string]string{"error": "Content-Type: application/json required"})
				return
			}
		}
		next.ServeHTTP(w, r)
	})
}

// Start launches configured listeners (Unix socket and/or TCP).
func (s *Server) Start() error {
	if !s.cfg.Enabled {
		return nil
	}
	handler := s.routes()

	var started []*http.Server
	cleanupPartial := func() {
		for _, srv := range started {
			_ = srv.Close()
		}
		if s.sockPath != "" {
			_ = os.Remove(s.sockPath)
			s.sockPath = ""
		}
		s.servers = nil
	}

	if s.cfg.UnixSocket != "" {
		dir := filepath.Dir(s.cfg.UnixSocket)
		if err := os.MkdirAll(dir, 0o700); err != nil {
			return err
		}
		if fi, err := os.Lstat(s.cfg.UnixSocket); err == nil && (fi.Mode()&os.ModeSocket) != 0 {
			_ = os.Remove(s.cfg.UnixSocket)
		}
		// Bind inside a private 0700 staging directory, chmod 0600, then atomically rename
		// into place so there is no window where the socket is world-accessible.
		var ln net.Listener
		if stageDir, mkErr := os.MkdirTemp(dir, ".opengfw-sock-*"); mkErr == nil {
			_ = os.Chmod(stageDir, 0o700)
			stagePath := filepath.Join(stageDir, "api.sock")
			if stagedLn, lErr := net.Listen("unix", stagePath); lErr == nil {
				if ul, ok := stagedLn.(*net.UnixListener); ok {
					ul.SetUnlinkOnClose(false)
				}
				if cErr := os.Chmod(stagePath, 0o600); cErr == nil {
					if rErr := os.Rename(stagePath, s.cfg.UnixSocket); rErr == nil {
						ln = stagedLn
					} else {
						_ = stagedLn.Close()
						_ = os.Remove(stagePath)
					}
				} else {
					_ = stagedLn.Close()
					_ = os.Remove(stagePath)
				}
			}
			_ = os.RemoveAll(stageDir)
		}
		if ln == nil {
			_ = os.Remove(s.cfg.UnixSocket)
			var err error
			ln, err = net.Listen("unix", s.cfg.UnixSocket)
			if err != nil {
				return err
			}
			if ul, ok := ln.(*net.UnixListener); ok {
				ul.SetUnlinkOnClose(false)
			}
			if err := os.Chmod(s.cfg.UnixSocket, 0o600); err != nil {
				_ = ln.Close()
				_ = os.Remove(s.cfg.UnixSocket)
				return err
			}
		}
		s.sockPath = s.cfg.UnixSocket
		s.sockInfo, _ = os.Lstat(s.sockPath)
		srv := &http.Server{
			Handler:           handler,
			ReadHeaderTimeout: 5 * time.Second,
			ReadTimeout:       15 * time.Second,
			WriteTimeout:      30 * time.Second,
			IdleTimeout:       60 * time.Second,
		}
		started = append(started, srv)
		s.servers = append(s.servers, srv)
		go func() {
			if err := srv.Serve(ln); err != nil && !errors.Is(err, http.ErrServerClosed) {
				s.logger.Error("unix api server error", slog.Any("err", err))
			}
		}()
	}

	if s.cfg.ListenAddr != "" {
		ln, err := net.Listen("tcp", s.cfg.ListenAddr)
		if err != nil {
			cleanupPartial()
			return err
		}
		srv := &http.Server{
			Handler:           s.tcpSecurityMiddleware(handler),
			ReadHeaderTimeout: 5 * time.Second,
			ReadTimeout:       15 * time.Second,
			WriteTimeout:      30 * time.Second,
			IdleTimeout:       60 * time.Second,
		}
		started = append(started, srv)
		s.servers = append(s.servers, srv)
		go func() {
			if err := srv.Serve(ln); err != nil && !errors.Is(err, http.ErrServerClosed) {
				s.logger.Error("tcp api server error", slog.Any("err", err))
			}
		}()
	}
	return nil
}

// Shutdown gracefully stops all API listeners and removes the Unix socket only if it
// still refers to the same inode created by this server instance.
func (s *Server) Shutdown(ctx context.Context) error {
	for _, srv := range s.servers {
		_ = srv.Shutdown(ctx)
	}
	if s.sockPath != "" {
		if cur, err := os.Lstat(s.sockPath); err == nil {
			if s.sockInfo == nil || os.SameFile(s.sockInfo, cur) {
				_ = os.Remove(s.sockPath)
			}
		}
		s.sockPath = ""
		s.sockInfo = nil
	}
	return nil
}

func (s *Server) buildStatusPayload() map[string]any {
	var mode protocol.Mode
	if s.ctrl.Policy != nil {
		if p := s.ctrl.Policy(); p != nil {
			mode = p.Mode()
		}
	}
	var stats pkgaudit.Stats
	if s.ctrl.Audit != nil {
		stats = s.ctrl.Audit.Stats()
	}
	var targets []protocol.WANTarget
	var activeCount int
	if s.ctrl.Router != nil {
		targets = s.ctrl.Router.Targets()
		activeCount = len(s.ctrl.Router.ActiveRoutes())
	}
	if targets == nil {
		targets = []protocol.WANTarget{}
	}
	var dnsCacheSize int
	var inWarmup bool
	var blockedCount int
	var geoStats pkgintel.GeoStats
	if s.ctrl.Intel != nil {
		dnsCacheSize = s.ctrl.Intel.DNSCacheSize()
		inWarmup = s.ctrl.Intel.InWarmup()
		blockedCount = len(s.ctrl.Intel.ListBlockedIPs())
		geoStats = s.ctrl.Intel.GeoStats()
	}
	var clsRulesCount, clsEnabledCount int
	clsEng := s.activeClassifier()
	if clsEng != nil {
		rules := clsEng.Rules()
		clsRulesCount = len(rules)
		for _, r := range rules {
			if r.Enabled {
				clsEnabledCount++
			}
		}
	}
	heapAlloc, sysBytes := readMemMetrics()
	out := map[string]any{
		"running":                  true,
		"pid":                      os.Getpid(),
		"version":                  s.ctrl.Version,
		"backend":                  s.ctrl.Backend,
		"mode":                     mode,
		"stats":                    stats,
		"wan_targets":              targets,
		"active_routes_count":      activeCount,
		"dns_cache_entries":        dnsCacheSize,
		"blocked_ips_count":        blockedCount,
		"geo":                      geoStats,
		"classifier_rules_count":   clsRulesCount,
		"classifier_enabled_count": clsEnabledCount,
		"notify":                   s.ctrl.Notifier.Stats(),
		"in_warmup":                inWarmup,
		"heap_alloc_bytes":         heapAlloc,
		"sys_bytes":                sysBytes,
		"goroutines":               runtime.NumGoroutine(),
	}
	if s.ctrl.ML != nil {
		out["ml"] = s.ctrl.ML.Telemetry()
	}
	return out
}

func (s *Server) handleStatus(w http.ResponseWriter, _ *http.Request) {
	writeJSON(w, http.StatusOK, s.buildStatusPayload())
}

// handleDashboard returns status, time-series points, and recent audit events in a single
// batched RPC call to minimize rpcd/opengfwd process forks on embedded routers.
func (s *Server) handleDashboard(w http.ResponseWriter, r *http.Request) {
	tsRaw := r.URL.Query().Get("ts_limit")
	if tsRaw == "" {
		tsRaw = r.URL.Query().Get("limit")
	}
	tsLimit, _ := strconv.Atoi(tsRaw)
	if tsLimit <= 0 || tsLimit > 60 {
		tsLimit = 30
	}
	auditLimit, _ := strconv.Atoi(r.URL.Query().Get("audit_limit"))
	if auditLimit <= 0 || auditLimit > 100 {
		auditLimit = 20
	}
	var pts []pkgaudit.TimeSeriesPoint
	var events []pkgaudit.Event
	if s.ctrl.Audit != nil {
		pts = s.ctrl.Audit.TimeSeries(tsLimit)
		if len(pts) == 0 {
			s.ctrl.Audit.SampleNow()
			pts = s.ctrl.Audit.TimeSeries(tsLimit)
		}
		events = s.ctrl.Audit.Recent(auditLimit, pkgaudit.Filter{})
	}
	if pts == nil {
		pts = []pkgaudit.TimeSeriesPoint{}
	}
	if events == nil {
		events = []pkgaudit.Event{}
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"status":     s.buildStatusPayload(),
		"timeseries": pts,
		"events":     events,
	})
}

func (s *Server) handleMetrics(w http.ResponseWriter, _ *http.Request) {
	var st pkgaudit.Stats
	if s.ctrl.Audit != nil {
		st = s.ctrl.Audit.Stats()
	}
	var activeRoutes int
	if s.ctrl.Router != nil {
		activeRoutes = len(s.ctrl.Router.ActiveRoutes())
	}
	var dnsCacheSize int
	var blockedCount int
	if s.ctrl.Intel != nil {
		dnsCacheSize = s.ctrl.Intel.DNSCacheSize()
		blockedCount = len(s.ctrl.Intel.ListBlockedIPs())
	}
	heapAlloc, sysBytes := readMemMetrics()

	var b strings.Builder
	b.WriteString("# HELP opengfw_uptime_seconds Daemon uptime in seconds.\n")
	b.WriteString("# TYPE opengfw_uptime_seconds gauge\n")
	b.WriteString("opengfw_uptime_seconds " + strconv.FormatInt(st.UptimeSeconds, 10) + "\n")
	b.WriteString("# HELP opengfw_packets_total Total packets inspected by the OpenGFW DPI engine.\n")
	b.WriteString("# TYPE opengfw_packets_total counter\n")
	b.WriteString("opengfw_packets_total " + strconv.FormatUint(st.PacketsTotal, 10) + "\n")
	b.WriteString("# HELP opengfw_streams_total Total TCP/UDP flows created.\n")
	b.WriteString("# TYPE opengfw_streams_total counter\n")
	b.WriteString("opengfw_streams_total " + strconv.FormatUint(st.StreamsTotal, 10) + "\n")
	b.WriteString("# HELP opengfw_verdicts_total Dispositions issued by action.\n")
	b.WriteString("# TYPE opengfw_verdicts_total counter\n")
	b.WriteString("opengfw_verdicts_total{action=\"allow\"} " + strconv.FormatUint(st.AllowedTotal, 10) + "\n")
	b.WriteString("opengfw_verdicts_total{action=\"block\"} " + strconv.FormatUint(st.BlockedTotal, 10) + "\n")
	b.WriteString("opengfw_verdicts_total{action=\"drop\"} " + strconv.FormatUint(st.DroppedTotal, 10) + "\n")
	b.WriteString("opengfw_verdicts_total{action=\"modify\"} " + strconv.FormatUint(st.ModifiedTotal, 10) + "\n")
	b.WriteString("opengfw_verdicts_total{action=\"route\"} " + strconv.FormatUint(st.RoutedTotal, 10) + "\n")
	b.WriteString("opengfw_verdicts_total{action=\"audit_only\"} " + strconv.FormatUint(st.AuditOnlyTotal, 10) + "\n")
	b.WriteString("# HELP opengfw_protocol_hits_total Protocol detections by analyzer.\n")
	b.WriteString("# TYPE opengfw_protocol_hits_total counter\n")
	for proto, cnt := range st.ProtocolHits {
		b.WriteString("opengfw_protocol_hits_total{protocol=\"" + promEscape(proto) + "\"} " + strconv.FormatUint(cnt, 10) + "\n")
	}
	b.WriteString("# HELP opengfw_category_hits_total Layer-2 traffic classification counts.\n")
	b.WriteString("# TYPE opengfw_category_hits_total counter\n")
	for cat, cnt := range st.CategoryHits {
		b.WriteString("opengfw_category_hits_total{category=\"" + promEscape(cat) + "\"} " + strconv.FormatUint(cnt, 10) + "\n")
	}
	b.WriteString("# HELP opengfw_route_hits_total Multi-WAN policy routing matches by target.\n")
	b.WriteString("# TYPE opengfw_route_hits_total counter\n")
	for tgt, cnt := range st.RouteTargetHits {
		b.WriteString("opengfw_route_hits_total{target=\"" + promEscape(tgt) + "\"} " + strconv.FormatUint(cnt, 10) + "\n")
	}
	b.WriteString("# HELP opengfw_active_pbr_routes Currently active dynamic multi-WAN policy routes.\n")
	b.WriteString("# TYPE opengfw_active_pbr_routes gauge\n")
	b.WriteString("opengfw_active_pbr_routes " + strconv.Itoa(activeRoutes) + "\n")
	b.WriteString("# HELP opengfw_dns_cache_entries Active IP entries in snooped DNS cache.\n")
	b.WriteString("# TYPE opengfw_dns_cache_entries gauge\n")
	b.WriteString("opengfw_dns_cache_entries " + strconv.Itoa(dnsCacheSize) + "\n")
	b.WriteString("# HELP opengfw_dynamic_blocklist_entries Active IPs in runtime dynamic blocklist.\n")
	b.WriteString("# TYPE opengfw_dynamic_blocklist_entries gauge\n")
	b.WriteString("opengfw_dynamic_blocklist_entries " + strconv.Itoa(blockedCount) + "\n")
	b.WriteString("# HELP opengfw_go_heap_alloc_bytes Current Go heap allocation in bytes.\n")
	b.WriteString("# TYPE opengfw_go_heap_alloc_bytes gauge\n")
	b.WriteString("opengfw_go_heap_alloc_bytes " + strconv.FormatUint(heapAlloc, 10) + "\n")
	b.WriteString("# HELP opengfw_go_sys_bytes Total bytes of memory obtained from the OS.\n")
	b.WriteString("# TYPE opengfw_go_sys_bytes gauge\n")
	b.WriteString("opengfw_go_sys_bytes " + strconv.FormatUint(sysBytes, 10) + "\n")
	b.WriteString("# HELP opengfw_go_goroutines Number of live goroutines.\n")
	b.WriteString("# TYPE opengfw_go_goroutines gauge\n")
	b.WriteString("opengfw_go_goroutines " + strconv.Itoa(runtime.NumGoroutine()) + "\n")

	w.Header().Set("Content-Type", "text/plain; version=0.0.4; charset=utf-8")
	w.WriteHeader(http.StatusOK)
	_, _ = w.Write([]byte(b.String()))
}

func promEscape(s string) string {
	s = strings.ReplaceAll(s, `\`, `\\`)
	s = strings.ReplaceAll(s, `"`, `\"`)
	return strings.ReplaceAll(s, "\n", "")
}

func (s *Server) handleAudit(w http.ResponseWriter, r *http.Request) {
	limit, _ := strconv.Atoi(r.URL.Query().Get("limit"))
	if limit <= 0 || limit > 500 {
		limit = 100
	}
	filter := pkgaudit.Filter{
		Protocol: r.URL.Query().Get("protocol"),
		Category: r.URL.Query().Get("category"),
		Action:   r.URL.Query().Get("action"),
		Query:    r.URL.Query().Get("q"),
	}
	var events []pkgaudit.Event
	if s.ctrl.Audit != nil {
		events = s.ctrl.Audit.Recent(limit, filter)
	}
	if events == nil {
		events = []pkgaudit.Event{}
	}
	writeJSON(w, http.StatusOK, map[string]any{"events": events})
}

func (s *Server) handleAuditClear(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		writeJSON(w, http.StatusMethodNotAllowed, map[string]string{"error": "POST required"})
		return
	}
	if s.ctrl.Audit != nil {
		s.ctrl.Audit.Clear()
	}
	writeJSON(w, http.StatusOK, map[string]string{"status": "cleared"})
}

func decodeBoundedJSON(w http.ResponseWriter, r *http.Request, dst any) error {
	r.Body = http.MaxBytesReader(w, r.Body, 64*1024)
	dec := json.NewDecoder(r.Body)
	dec.DisallowUnknownFields()
	return dec.Decode(dst)
}

func (s *Server) handleMode(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		writeJSON(w, http.StatusMethodNotAllowed, map[string]string{"error": "POST required"})
		return
	}
	var req struct {
		Mode protocol.Mode `json:"mode"`
	}
	if err := decodeBoundedJSON(w, r, &req); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": err.Error()})
		return
	}
	s.modeMu.Lock()
	defer s.modeMu.Unlock()

	var prevMode protocol.Mode
	if s.ctrl.Policy != nil {
		if p := s.ctrl.Policy(); p != nil {
			prevMode = p.Mode()
		}
	}

	var epoch uint64
	var setModeWarn string
	if s.ctrl.SetModeFunc != nil {
		var err error
		epoch, err = s.ctrl.SetModeFunc(req.Mode)
		if err != nil {
			// If entering audit mode succeeded in-memory but ctnetlink flush returned a non-fatal
			// warning (e.g. missing nf_conntrack_netlink), still invoke OnModeChange(ModeAudit)
			// so opengfw_guard is never left active while reporting the warning.
			if req.Mode == protocol.ModeAudit && s.ctrl.Policy != nil && s.ctrl.Policy() != nil && s.ctrl.Policy().Mode() == protocol.ModeAudit {
				setModeWarn = err.Error()
			} else {
				writeJSON(w, http.StatusBadRequest, map[string]string{"error": err.Error()})
				return
			}
		}
	} else {
		if s.ctrl.Policy == nil || s.ctrl.Policy() == nil {
			writeJSON(w, http.StatusServiceUnavailable, map[string]string{"error": "policy unavailable"})
			return
		}
		if err := s.ctrl.Policy().SetMode(req.Mode); err != nil {
			writeJSON(w, http.StatusBadRequest, map[string]string{"error": err.Error()})
			return
		}
	}
	if s.ctrl.OnModeChange != nil {
		if err := s.ctrl.OnModeChange(req.Mode); err != nil {
			// When transitioning OUT of audit fails at firewall layer, roll back engine mode
			// so DPI and firewall guard state stay consistent. When transitioning INTO audit,
			// keep audit mode active (fail-safe non-interference) while reporting the error.
			actualMode := req.Mode
			if req.Mode != protocol.ModeAudit && prevMode.Valid() && prevMode != req.Mode {
				actualMode = prevMode
				if s.ctrl.SetModeFunc != nil {
					if rbEpoch, rbErr := s.ctrl.SetModeFunc(prevMode); rbErr == nil {
						epoch = rbEpoch
					}
				} else if s.ctrl.Policy != nil && s.ctrl.Policy() != nil {
					_ = s.ctrl.Policy().SetMode(prevMode)
				}
			}
			writeJSON(w, http.StatusInternalServerError, map[string]any{
				"error":      err.Error(),
				"mode":       actualMode,
				"mode_epoch": epoch,
			})
			return
		}
	}
	resp := map[string]any{"status": "ok", "mode": req.Mode, "mode_epoch": epoch}
	if setModeWarn != "" {
		resp["warning"] = setModeWarn
	}
	writeJSON(w, http.StatusOK, resp)
}

func (s *Server) handleReload(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		writeJSON(w, http.StatusMethodNotAllowed, map[string]string{"error": "POST required"})
		return
	}
	if s.ctrl.ReloadFunc == nil {
		writeJSON(w, http.StatusNotImplemented, map[string]string{"error": "reload unsupported"})
		return
	}
	if err := s.ctrl.ReloadFunc(); err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": err.Error()})
		return
	}
	writeJSON(w, http.StatusOK, map[string]string{"status": "reloaded"})
}

func (s *Server) handleRoutingTargets(w http.ResponseWriter, _ *http.Request) {
	var targets []protocol.WANTarget
	if s.ctrl.Router != nil {
		targets = s.ctrl.Router.Targets()
	}
	if targets == nil {
		targets = []protocol.WANTarget{}
	}
	writeJSON(w, http.StatusOK, map[string]any{"targets": targets})
}

func (s *Server) handleRoutingActive(w http.ResponseWriter, _ *http.Request) {
	var routes []pkgrouting.RouteEntry
	if s.ctrl.Router != nil {
		routes = s.ctrl.Router.ActiveRoutes()
	}
	if routes == nil {
		routes = []pkgrouting.RouteEntry{}
	}
	writeJSON(w, http.StatusOK, map[string]any{"routes": routes})
}

func (s *Server) handleRoutingSync(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		writeJSON(w, http.StatusMethodNotAllowed, map[string]string{"error": "POST required"})
		return
	}
	if s.ctrl.Router != nil {
		if err := s.ctrl.Router.SyncInterfaces(); err != nil {
			writeJSON(w, http.StatusInternalServerError, map[string]string{"error": err.Error()})
			return
		}
	}
	writeJSON(w, http.StatusOK, map[string]string{"status": "synced"})
}

func sanitizeShortNote(raw string, fallback string) string {
	var b strings.Builder
	for _, r := range strings.TrimSpace(raw) {
		if r < 0x20 || r == 0x7f {
			continue
		}
		b.WriteRune(r)
		if b.Len() >= 128 {
			break
		}
	}
	if b.Len() == 0 {
		return fallback
	}
	return b.String()
}

func (s *Server) isAuditMode() bool {
	if s.ctrl.Policy != nil {
		if p := s.ctrl.Policy(); p != nil {
			return p.Mode() == protocol.ModeAudit
		}
	}
	return false
}

func (s *Server) handleRoutingAdd(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		writeJSON(w, http.StatusMethodNotAllowed, map[string]string{"error": "POST required"})
		return
	}
	var req struct {
		Target  string `json:"target"`
		SrcIP   string `json:"src_ip"`
		DstIP   string `json:"dst_ip"`
		DstPort int    `json:"dst_port"`
		Reason  string `json:"reason"`
	}
	if err := decodeBoundedJSON(w, r, &req); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": err.Error()})
		return
	}
	if s.isAuditMode() {
		writeJSON(w, http.StatusConflict, map[string]string{"error": "refusing to add dynamic policy route while in audit mode"})
		return
	}
	ip := net.ParseIP(strings.TrimSpace(req.DstIP))
	if ip == nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid dst_ip"})
		return
	}
	if ip.IsLoopback() || ip.IsPrivate() || ip.IsLinkLocalUnicast() || ip.IsLinkLocalMulticast() || ip.IsMulticast() || ip.IsUnspecified() ||
		(s.ctrl.Intel != nil && s.ctrl.Intel.IsPrivateOrLocal(ip)) {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "refusing to policy-route private or local destination IP"})
		return
	}
	var srcIP net.IP
	if strings.TrimSpace(req.SrcIP) != "" {
		srcIP = net.ParseIP(strings.TrimSpace(req.SrcIP))
		if srcIP == nil {
			writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid src_ip"})
			return
		}
	}
	if req.DstPort < 0 || req.DstPort > 65535 {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid dst_port"})
		return
	}
	if s.ctrl.Router == nil {
		writeJSON(w, http.StatusServiceUnavailable, map[string]string{"error": "routing disabled"})
		return
	}
	ruleName := sanitizeShortNote(req.Reason, "manual-ui-route")
	meta := protocol.FlowMeta{
		SrcIP:   srcIP,
		DstIP:   ip,
		DstPort: uint16(req.DstPort),
	}
	mark, _, err := s.ctrl.Router.RouteFlow(req.Target, meta, ruleName)
	if err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": err.Error()})
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"status": "routed", "target": req.Target, "mark": mark})
}

func (s *Server) handleRoutingRemove(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		writeJSON(w, http.StatusMethodNotAllowed, map[string]string{"error": "POST required"})
		return
	}
	var req struct {
		Target string `json:"target"`
		Key    string `json:"key"`
	}
	if err := decodeBoundedJSON(w, r, &req); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": err.Error()})
		return
	}
	req.Key = strings.TrimSpace(req.Key)
	if !isValidRouteKey(req.Key) {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid route key"})
		return
	}
	if s.ctrl.Router == nil {
		writeJSON(w, http.StatusServiceUnavailable, map[string]string{"error": "routing disabled"})
		return
	}
	if err := s.ctrl.Router.RemoveDynamicRoute(req.Target, req.Key); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": err.Error()})
		return
	}
	writeJSON(w, http.StatusOK, map[string]string{"status": "removed"})
}

func (s *Server) handleBlocklist(w http.ResponseWriter, _ *http.Request) {
	var entries []pkgintel.BlockedEntry
	if s.ctrl.Intel != nil {
		entries = s.ctrl.Intel.ListBlockedIPs()
	}
	if entries == nil {
		entries = []pkgintel.BlockedEntry{}
	}
	writeJSON(w, http.StatusOK, map[string]any{"entries": entries})
}

func (s *Server) handleBlocklistAdd(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		writeJSON(w, http.StatusMethodNotAllowed, map[string]string{"error": "POST required"})
		return
	}
	var req struct {
		IP         string `json:"ip"`
		Reason     string `json:"reason"`
		TTLSeconds int    `json:"ttl_seconds"`
	}
	if err := decodeBoundedJSON(w, r, &req); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": err.Error()})
		return
	}
	if s.isAuditMode() {
		writeJSON(w, http.StatusConflict, map[string]string{"error": "refusing to add dynamic block while in audit mode"})
		return
	}
	ip := net.ParseIP(strings.TrimSpace(req.IP))
	if ip == nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid ip"})
		return
	}
	if s.ctrl.Intel == nil {
		writeJSON(w, http.StatusServiceUnavailable, map[string]string{"error": "intel hub unavailable"})
		return
	}
	ttl := 24 * time.Hour
	if req.TTLSeconds > 0 {
		const maxBlockTTLSeconds = 30 * 86400
		if req.TTLSeconds > maxBlockTTLSeconds {
			writeJSON(w, http.StatusBadRequest, map[string]string{"error": "ttl_seconds exceeds 30 day cap"})
			return
		}
		ttl = time.Duration(req.TTLSeconds) * time.Second
	}
	reason := sanitizeShortNote(req.Reason, "manual-block")
	if err := s.ctrl.Intel.BlockIP(ip, reason, ttl); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": err.Error()})
		return
	}
	if s.ctrl.OnBlockIP != nil {
		s.ctrl.OnBlockIP(ip, ttl)
	}
	writeJSON(w, http.StatusOK, map[string]any{"status": "blocked", "ip": ip.String()})
}

func (s *Server) handleBlocklistRemove(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		writeJSON(w, http.StatusMethodNotAllowed, map[string]string{"error": "POST required"})
		return
	}
	var req struct {
		IP string `json:"ip"`
	}
	if err := decodeBoundedJSON(w, r, &req); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": err.Error()})
		return
	}
	ip := net.ParseIP(strings.TrimSpace(req.IP))
	if ip == nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid ip"})
		return
	}
	if s.ctrl.Intel == nil {
		writeJSON(w, http.StatusServiceUnavailable, map[string]string{"error": "intel hub unavailable"})
		return
	}
	removed := s.ctrl.Intel.UnblockIP(ip)
	if s.ctrl.OnUnblockIP != nil && s.ctrl.OnUnblockIP(ip) {
		removed = true
	}
	writeJSON(w, http.StatusOK, map[string]any{"status": "unblocked", "removed": removed})
}

func (s *Server) handleAutoList(w http.ResponseWriter, r *http.Request) {
	kind := strings.TrimSpace(r.URL.Query().Get("kind"))
	var entries []pkgintel.AutoListEntry
	if s.ctrl.Intel != nil {
		entries = s.ctrl.Intel.ListAutoAccessIPs(kind)
	}
	if entries == nil {
		entries = []pkgintel.AutoListEntry{}
	}
	writeJSON(w, http.StatusOK, map[string]any{"entries": entries})
}

func (s *Server) handleAutoListRemove(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		writeJSON(w, http.StatusMethodNotAllowed, map[string]string{"error": "POST required"})
		return
	}
	var req struct {
		Kind  string `json:"kind"`
		Scope string `json:"scope"`
		IP    string `json:"ip"`
	}
	if err := decodeBoundedJSON(w, r, &req); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": err.Error()})
		return
	}
	ip := net.ParseIP(strings.TrimSpace(req.IP))
	if ip == nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid ip"})
		return
	}
	if s.ctrl.Intel == nil {
		writeJSON(w, http.StatusServiceUnavailable, map[string]string{"error": "intel hub unavailable"})
		return
	}
	kind := strings.ToLower(strings.TrimSpace(req.Kind))
	if kind != "whitelist" && kind != "blacklist" {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid kind (expected whitelist|blacklist)"})
		return
	}
	scope := strings.ToLower(strings.TrimSpace(req.Scope))
	if scope != "src" && scope != "dst" {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid scope (expected src|dst)"})
		return
	}
	removed := s.ctrl.Intel.RemoveAutoAccessIP(kind, scope, ip)
	if kind == "blacklist" && s.ctrl.OnUnblockIP != nil {
		if s.ctrl.OnUnblockIP(ip) {
			removed = true
		}
	}
	writeJSON(w, http.StatusOK, map[string]any{"status": "removed", "removed": removed})
}

func (s *Server) handleClients(w http.ResponseWriter, _ *http.Request) {
	var lanIfaces []string
	if s.ctrl.LANInterfaces != nil {
		lanIfaces = s.ctrl.LANInterfaces()
	}
	clients := sysinfo.DiscoverLANClientsForInterfaces(nil, "", lanIfaces)
	if clients == nil {
		clients = []sysinfo.LANClient{}
	}
	writeJSON(w, http.StatusOK, map[string]any{"clients": clients})
}

func (s *Server) handleDoctor(w http.ResponseWriter, _ *http.Request) {
	routingEnabled := s.ctrl.Router != nil && len(s.ctrl.Router.Targets()) > 0
	rep := sysinfo.RunDoctor(sysinfo.DoctorOptions{
		Backend:        s.ctrl.Backend,
		RoutingEnabled: routingEnabled,
	})
	writeJSON(w, http.StatusOK, rep)
}

func (s *Server) handleTimeSeries(w http.ResponseWriter, r *http.Request) {
	limit, _ := strconv.Atoi(r.URL.Query().Get("limit"))
	if limit <= 0 || limit > 60 {
		limit = 30
	}
	var pts []pkgaudit.TimeSeriesPoint
	if s.ctrl.Audit != nil {
		pts = s.ctrl.Audit.TimeSeries(limit)
		if len(pts) == 0 {
			s.ctrl.Audit.SampleNow()
			pts = s.ctrl.Audit.TimeSeries(limit)
		}
	}
	if pts == nil {
		pts = []pkgaudit.TimeSeriesPoint{}
	}
	writeJSON(w, http.StatusOK, map[string]any{"points": pts})
}

func (s *Server) activeClassifier() *classifier.Engine {
	if s.ctrl.Classifier != nil {
		if c := s.ctrl.Classifier(); c != nil {
			return c
		}
	}
	return classifier.DefaultEngine()
}

func (s *Server) handleGeoStats(w http.ResponseWriter, _ *http.Request) {
	var st pkgintel.GeoStats
	if s.ctrl.Intel != nil {
		st = s.ctrl.Intel.GeoStats()
	}
	writeJSON(w, http.StatusOK, st)
}

func (s *Server) handleGeoUpdate(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		writeJSON(w, http.StatusMethodNotAllowed, map[string]string{"error": "POST required"})
		return
	}
	if s.ctrl.GeoUpdateFunc == nil {
		writeJSON(w, http.StatusOK, intel.GeoUpdateResult{Updated: false, Error: "geo updater unavailable"})
		return
	}
	rc := http.NewResponseController(w)
	_ = rc.SetWriteDeadline(time.Now().Add(150 * time.Second))
	ctx, cancel := context.WithTimeout(r.Context(), 120*time.Second)
	defer cancel()
	res := s.ctrl.GeoUpdateFunc(ctx)
	writeJSON(w, http.StatusOK, res)
}

func (s *Server) handleGeoLookup(w http.ResponseWriter, r *http.Request) {
	ipStr := strings.TrimSpace(r.URL.Query().Get("ip"))
	if ipStr == "" && r.Method == http.MethodPost {
		var req struct {
			IP string `json:"ip"`
		}
		if err := decodeBoundedJSON(w, r, &req); err != nil {
			writeJSON(w, http.StatusBadRequest, map[string]string{"error": err.Error()})
			return
		}
		ipStr = strings.TrimSpace(req.IP)
	}
	ip := net.ParseIP(ipStr)
	if ip == nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid ip"})
		return
	}
	if s.ctrl.Intel == nil {
		writeJSON(w, http.StatusServiceUnavailable, map[string]string{"error": "intel hub unavailable"})
		return
	}
	info := s.ctrl.Intel.LookupGeoIP(ip)
	writeJSON(w, http.StatusOK, info)
}

func (s *Server) handleClassifier(w http.ResponseWriter, _ *http.Request) {
	cls := s.activeClassifier()
	rules := cls.Rules()
	if rules == nil {
		rules = []config.ClassifierRuleConfig{}
	}
	analyzers := cls.RequiredAnalyzers()
	if analyzers == nil {
		analyzers = []string{}
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"rules":              rules,
		"required_analyzers": analyzers,
	})
}

// handlePolicyTest performs a zero-side-effect dry-run evaluation against the active
// compiled policy ruleset and dynamic blocklist so operators can verify rules before rollout.
func (s *Server) handlePolicyTest(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		writeJSON(w, http.StatusMethodNotAllowed, map[string]string{"error": "POST required"})
		return
	}
	var req struct {
		SrcIP    string `json:"src_ip"`
		DstIP    string `json:"dst_ip"`
		DstPort  int    `json:"dst_port"`
		Proto    string `json:"proto"`
		Domain   string `json:"domain"`
		Protocol string `json:"protocol"` // optional simulated protocol detection (e.g. reality, hysteria2, wireguard)
	}
	if err := decodeBoundedJSON(w, r, &req); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": err.Error()})
		return
	}
	if s.ctrl.Policy == nil || s.ctrl.Policy() == nil {
		writeJSON(w, http.StatusServiceUnavailable, map[string]string{"error": "policy unavailable"})
		return
	}

	srcStr := strings.TrimSpace(req.SrcIP)
	srcIP := net.ParseIP("192.168.1.100")
	if srcStr != "" {
		srcIP = net.ParseIP(srcStr)
		if srcIP == nil {
			writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid src_ip"})
			return
		}
	}
	dstStr := strings.TrimSpace(req.DstIP)
	dstIP := net.ParseIP("198.51.100.1")
	if dstStr != "" {
		dstIP = net.ParseIP(dstStr)
		if dstIP == nil {
			writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid dst_ip"})
			return
		}
	}
	port := req.DstPort
	if port <= 0 || port > 65535 {
		port = 443
	}
	trProto := protocol.ProtoTCP
	if strings.EqualFold(strings.TrimSpace(req.Proto), "udp") {
		trProto = protocol.ProtoUDP
	}

	meta := protocol.FlowMeta{
		Proto:   trProto,
		SrcIP:   srcIP,
		DstIP:   dstIP,
		SrcPort: 50000,
		DstPort: uint16(port),
	}

	pol := s.ctrl.Policy()
	resp := map[string]any{
		"mode":    pol.Mode(),
		"src_ip":  srcIP.String(),
		"dst_ip":  dstIP.String(),
		"port":    port,
		"proto":   trProto.String(),
		"domain":  strings.TrimSpace(req.Domain),
		"matched": false,
	}

	if s.ctrl.Intel != nil {
		resp["geo"] = s.ctrl.Intel.LookupGeoIP(dstIP)
		if s.ctrl.Intel.IsWhitelistedIP(srcIP, dstIP) {
			resp["matched"] = true
			resp["action"] = "allow"
			resp["rule_name"] = "global-whitelist-ip"
			resp["detected_protocol"] = "whitelist"
			writeJSON(w, http.StatusOK, resp)
			return
		}
		if s.ctrl.Intel.IsBlacklistedIP(srcIP, dstIP) {
			resp["matched"] = true
			resp["action"] = "block"
			resp["rule_name"] = "global-blacklist-ip"
			resp["detected_protocol"] = "blacklist"
			writeJSON(w, http.StatusOK, resp)
			return
		}
		if blk, reason := s.ctrl.Intel.IsBlockedIP(dstIP); blk {
			resp["matched"] = true
			resp["dynamic_blocked"] = true
			resp["action"] = "block"
			resp["rule_name"] = "dynamic-blocklist"
			resp["detail"] = reason
			writeJSON(w, http.StatusOK, resp)
			return
		}
		if blk, reason := s.ctrl.Intel.IsBlockedIP(srcIP); blk {
			resp["matched"] = true
			resp["dynamic_blocked"] = true
			resp["action"] = "block"
			resp["rule_name"] = "dynamic-blocklist"
			resp["detail"] = reason
			writeJSON(w, http.StatusOK, resp)
			return
		}
		if dom := strings.ToLower(strings.TrimSuffix(strings.TrimSpace(req.Domain), ".")); dom != "" {
			if s.ctrl.Intel.IsWhitelistedDomain(dom) {
				st, detail := pkgintel.VerifySNIForClient(s.ctrl.Intel, dom, dstIP, srcIP)
				if st == pkgintel.SNIConsistent && (detail == "dns_cache_match" || detail == "upstream_exact" || detail == "private_ip") {
					resp["matched"] = true
					resp["action"] = "allow"
					resp["rule_name"] = "global-whitelist-domain"
					resp["detected_protocol"] = "whitelist"
					resp["detail"] = "domain=" + dom
					writeJSON(w, http.StatusOK, resp)
					return
				}
				resp["whitelist_domain_unbound"] = true
			}
			if s.ctrl.Intel.IsBlacklistedDomain(dom) {
				resp["matched"] = true
				resp["action"] = "block"
				resp["rule_name"] = "global-blacklist-domain"
				resp["detected_protocol"] = "blacklist"
				resp["detail"] = "domain=" + dom
				writeJSON(w, http.StatusOK, resp)
				return
			}
		}
	}

	bag := make(protocol.PropertyBag)
	dom := strings.ToLower(strings.TrimSuffix(strings.TrimSpace(req.Domain), "."))
	if dom != "" {
		bag["tls"] = protocol.Props{"valid": true, "sni": dom, "req": protocol.Props{"sni": dom}}
		bag["quic"] = protocol.Props{"sni": dom}
		bag["http"] = protocol.Props{"valid": true, "host": dom, "req": protocol.Props{"host": dom}}
		bag["dns"] = protocol.Props{"qname": dom, "qr": false}
	}
	if pHint := strings.ToLower(strings.TrimSpace(req.Protocol)); pHint != "" {
		switch pHint {
		case "fet", "udp_fet":
			bag[pHint] = protocol.Props{"yes": true}
		case "xhttp":
			bag["http"] = protocol.Props{"valid": true, "is_xhttp": true, "host": dom}
		case "http_connect":
			bag["http"] = protocol.Props{"valid": true, "is_connect": true, "host": dom}
		case "dns_tunnel":
			zone := dom
			if zone == "" {
				zone = "tunnel.example"
			}
			bag["dns"] = protocol.Props{"qname": zone, "qr": false, "tunnel_detected": true, "tunnel_zone": zone}
		case "softether":
			bag["http"] = protocol.Props{"valid": true, "is_softether": true, "host": dom}
		case "sstp":
			bag["http"] = protocol.Props{"valid": true, "is_sstp": true, "host": dom}
		case "anyconnect":
			bag["http"] = protocol.Props{"valid": true, "is_anyconnect": true, "host": dom}
		case "tailscale":
			bag["http"] = protocol.Props{"valid": true, "is_tailscale_derp": true, "host": dom}
			bag["wireguard"] = protocol.Props{"detected": true, "variant": "tailscale_disco", "confirmed": true}
		case "zerotier":
			bag["ipsec"] = protocol.Props{"detected": true, "subproto": "zerotier"}
		case "amneziawg":
			bag["wireguard"] = protocol.Props{"detected": true, "variant": "amneziawg"}
		case "ml_proxy":
			bag["ml"] = protocol.Props{
				"status":          "classified",
				"family":          "proxy_vless",
				"prob":            0.96,
				"is_proxy_family": true,
				"shadow":          false,
				"degraded":        false,
			}
		case "ml_vpn":
			bag["ml"] = protocol.Props{
				"status":        "classified",
				"family":        "vpn_wireguard",
				"prob":          0.96,
				"is_vpn_family": true,
				"shadow":        false,
				"degraded":      false,
			}
		case "ml_novel":
			bag["ml"] = protocol.Props{
				"status":       "novel",
				"family":       "unknown",
				"osr_distance": 3.5,
				"shadow":       false,
				"degraded":     false,
			}
		default:
			bag[pHint] = protocol.Props{"detected": true, "confirmed": true, "sni": dom}
		}
	}

	if cls := s.activeClassifier().Evaluate(meta, bag, s.ctrl.Intel); cls.Detected {
		bag["classify"] = cls.ToProps()
		resp["category"] = string(cls.Category)
		resp["classifier_rule"] = cls.RuleName
		resp["classification_reason"] = cls.Reason
	}

	dec := pol.Evaluate(meta, bag)
	resp["action"] = dec.Action.String()
	resp["rule_name"] = dec.RuleName
	resp["detected_protocol"] = dec.DetectedProtocol
	if dec.Category != "" {
		resp["category"] = dec.Category
	}
	resp["route_target"] = dec.RouteTarget
	if dec.AutoList != "" {
		resp["auto_list"] = dec.AutoList
		if dec.AutoListTTL > 0 {
			resp["auto_list_ttl"] = dec.AutoListTTL.String()
		} else {
			resp["auto_list_ttl"] = "0"
		}
	}
	resp["detail"] = dec.Detail
	resp["matched"] = dec.Action != protocol.ActionMaybe || len(dec.LogMatches) > 0
	if len(dec.LogMatches) > 0 {
		resp["audit_matches"] = dec.LogMatches
	}

	if dom != "" {
		pre := pol.EvaluatePreRouteDomain(meta, dom, dstIP)
		if pre.Action == protocol.ActionRoute && pre.RouteTarget != "" {
			resp["pre_route_action"] = "preroute"
			resp["pre_route_target"] = pre.RouteTarget
			resp["pre_route_rule"] = pre.RuleName
		}
	}
	writeJSON(w, http.StatusOK, resp)
}

func isValidRouteKey(k string) bool {
	if k == "" || len(k) > 128 {
		return false
	}
	if net.ParseIP(k) != nil {
		return true
	}
	if h, p, err := net.SplitHostPort(k); err == nil {
		if net.ParseIP(h) != nil {
			if n, err := strconv.Atoi(p); err == nil && n >= 1 && n <= 65535 {
				return true
			}
		}
	}
	if a, b, ok := strings.Cut(k, ","); ok {
		return net.ParseIP(strings.TrimSpace(a)) != nil && net.ParseIP(strings.TrimSpace(b)) != nil
	}
	return false
}

func (s *Server) handleMLStatus(w http.ResponseWriter, _ *http.Request) {
	if s.ctrl.ML == nil {
		writeJSON(w, http.StatusOK, pkgml.TelemetrySnapshot{
			Mode:           pkgml.ModeOff,
			Shadow:         true,
			RequestedTier:  pkgml.TierM2,
			ActiveTier:     pkgml.TierM1,
			EscalatePolicy: "gray_only",
			BlockScope:     "flow",
			Backend:        "disabled",
			Degraded:       true,
			DegradedReason: "ml_disabled",
			SchemaHash:     "0x" + strconv.FormatUint(pkgml.ComputeSchemaHash(), 16),
		})
		return
	}
	writeJSON(w, http.StatusOK, s.ctrl.ML.Telemetry())
}

func (s *Server) handleMLConfig(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		writeJSON(w, http.StatusMethodNotAllowed, map[string]string{"error": "POST required"})
		return
	}
	if s.ctrl.ML == nil {
		writeJSON(w, http.StatusServiceUnavailable, map[string]string{"error": "ml bridge not initialized"})
		return
	}
	var req struct {
		Mode         *string  `json:"mode"`
		Shadow       *bool    `json:"shadow"`
		ActiveTier   *string  `json:"active_tier"`
		MinProb      *float64 `json:"min_prob"`
		MinMargin    *float64 `json:"min_margin"`
		OSRThreshold *float64 `json:"osr_threshold"`
	}
	if err := decodeBoundedJSON(w, r, &req); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": err.Error()})
		return
	}
	s.mlMu.Lock()
	defer s.mlMu.Unlock()

	cfg := s.ctrl.ML.Config()
	if req.Mode != nil {
		m := pkgml.Mode(strings.ToLower(strings.TrimSpace(*req.Mode)))
		if !m.Valid() {
			writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid ml mode (expected off|streaming|realtime|hybrid)"})
			return
		}
		cfg.Mode = m
	}
	if req.Shadow != nil {
		cfg.Shadow = *req.Shadow
	}
	if req.ActiveTier != nil {
		t := pkgml.Tier(*req.ActiveTier).Normalize()
		if !t.Valid() {
			writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid ml active_tier (expected auto|M1|M2|M3|M4)"})
			return
		}
		cfg.ActiveTier = t
	}
	if req.MinProb != nil {
		v := *req.MinProb
		if math.IsNaN(v) || math.IsInf(v, 0) || v < 0.5 || v > 0.999 {
			writeJSON(w, http.StatusBadRequest, map[string]string{"error": "min_prob must be in [0.5, 0.999]"})
			return
		}
		cfg.MinProb = v
	}
	if req.MinMargin != nil {
		v := *req.MinMargin
		if math.IsNaN(v) || math.IsInf(v, 0) || v < 0.01 || v > 0.9 {
			writeJSON(w, http.StatusBadRequest, map[string]string{"error": "min_margin must be in [0.01, 0.9]"})
			return
		}
		cfg.MinMargin = v
	}
	if req.OSRThreshold != nil {
		v := *req.OSRThreshold
		if math.IsNaN(v) || math.IsInf(v, 0) || v < 0.5 || v > 20.0 {
			writeJSON(w, http.StatusBadRequest, map[string]string{"error": "osr_threshold must be in [0.5, 20.0]"})
			return
		}
		cfg.OSRThreshold = v
	}
	s.ctrl.ML.UpdateConfig(cfg)
	if s.ctrl.OnMLConfigChange != nil {
		s.ctrl.OnMLConfigChange()
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"ok":        true,
		"telemetry": s.ctrl.ML.Telemetry(),
	})
}

func (s *Server) handleMLPrototypeAdd(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		writeJSON(w, http.StatusMethodNotAllowed, map[string]string{"error": "POST required"})
		return
	}
	if s.ctrl.ML == nil {
		writeJSON(w, http.StatusServiceUnavailable, map[string]string{"error": "ml bridge not initialized"})
		return
	}
	var req struct {
		SrcIP        string `json:"src_ip"`
		DstIP        string `json:"dst_ip"`
		EndpointHash string `json:"endpoint_hash"`
		Note         string `json:"note"`
	}
	if err := decodeBoundedJSON(w, r, &req); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid json"})
		return
	}
	var h uint64
	if strings.TrimSpace(req.EndpointHash) != "" {
		v, err := strconv.ParseUint(strings.TrimSpace(req.EndpointHash), 0, 64)
		if err != nil || v == 0 {
			writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid endpoint_hash"})
			return
		}
		h = v
	} else {
		src := net.ParseIP(strings.TrimSpace(req.SrcIP))
		dst := net.ParseIP(strings.TrimSpace(req.DstIP))
		if src == nil || dst == nil {
			writeJSON(w, http.StatusBadRequest, map[string]string{"error": "valid src_ip and dst_ip required"})
			return
		}
		h = ml.HashEndpoint(src, dst)
	}
	note := sanitizeShortNote(req.Note, "luci-local-benign")
	if err := s.ctrl.ML.AddLocalBenignPrototype(h, note); err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": err.Error()})
		return
	}
	tel := s.ctrl.ML.Telemetry()
	writeJSON(w, http.StatusOK, map[string]any{
		"ok":               true,
		"endpoint_hash":    "0x" + strconv.FormatUint(h, 16),
		"note":             note,
		"total_prototypes": tel.LocalBenignPrototypes,
	})
}

func writeJSON(w http.ResponseWriter, status int, body any) {
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(body)
}
