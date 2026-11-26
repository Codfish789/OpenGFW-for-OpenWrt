// SPDX-License-Identifier: GPL-3.0-or-later

package api

import (
	"context"
	"encoding/json"
	"errors"
	"log/slog"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	"github.com/Codfish789/OpenGFW-for-OpenWrt/internal/config"
	pkgaudit "github.com/Codfish789/OpenGFW-for-OpenWrt/pkg/audit"
	pkgpolicy "github.com/Codfish789/OpenGFW-for-OpenWrt/pkg/policy"
	"github.com/Codfish789/OpenGFW-for-OpenWrt/pkg/protocol"
	pkgrouting "github.com/Codfish789/OpenGFW-for-OpenWrt/pkg/routing"
)

// Controller exposes runtime lifecycle operations invoked by the local API.
type Controller struct {
	Version    string
	Backend    string
	Policy     func() pkgpolicy.Engine
	Audit      pkgaudit.Recorder
	Router     pkgrouting.PolicyRouter
	ReloadFunc func() error
}

// Server serves a lightweight JSON control API over Unix domain socket and/or loopback TCP
// for LuCI / rpcd / CLI integrations.
type Server struct {
	cfg      config.APIConfig
	ctrl     Controller
	logger   *slog.Logger
	servers  []*http.Server
	sockPath string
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
	mux.HandleFunc("/api/v1/status", s.handleStatus)
	mux.HandleFunc("/api/v1/audit", s.handleAudit)
	mux.HandleFunc("/api/v1/audit/clear", s.handleAuditClear)
	mux.HandleFunc("/api/v1/mode", s.handleMode)
	mux.HandleFunc("/api/v1/reload", s.handleReload)
	mux.HandleFunc("/api/v1/routing/targets", s.handleRoutingTargets)
	mux.HandleFunc("/api/v1/routing/active", s.handleRoutingActive)
	mux.HandleFunc("/api/v1/routing/sync", s.handleRoutingSync)
	mux.HandleFunc("/api/v1/routing/add", s.handleRoutingAdd)
	mux.HandleFunc("/api/v1/routing/remove", s.handleRoutingRemove)

	return s.authMiddleware(mux)
}

func (s *Server) authMiddleware(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if s.cfg.AuthToken != "" {
			got := strings.TrimPrefix(r.Header.Get("Authorization"), "Bearer ")
			if got != s.cfg.AuthToken {
				writeJSON(w, http.StatusUnauthorized, map[string]string{"error": "unauthorized"})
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

	if s.cfg.UnixSocket != "" {
		_ = os.MkdirAll(filepath.Dir(s.cfg.UnixSocket), 0o755)
		_ = os.Remove(s.cfg.UnixSocket)
		ln, err := net.Listen("unix", s.cfg.UnixSocket)
		if err != nil {
			return err
		}
		_ = os.Chmod(s.cfg.UnixSocket, 0o660)
		s.sockPath = s.cfg.UnixSocket
		srv := &http.Server{Handler: handler, ReadHeaderTimeout: 5 * time.Second}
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
			return err
		}
		srv := &http.Server{Handler: handler, ReadHeaderTimeout: 5 * time.Second}
		s.servers = append(s.servers, srv)
		go func() {
			if err := srv.Serve(ln); err != nil && !errors.Is(err, http.ErrServerClosed) {
				s.logger.Error("tcp api server error", slog.Any("err", err))
			}
		}()
	}
	return nil
}

// Shutdown gracefully stops all API listeners and removes the Unix socket.
func (s *Server) Shutdown(ctx context.Context) error {
	for _, srv := range s.servers {
		_ = srv.Shutdown(ctx)
	}
	if s.sockPath != "" {
		_ = os.Remove(s.sockPath)
	}
	return nil
}

func (s *Server) handleStatus(w http.ResponseWriter, _ *http.Request) {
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
	writeJSON(w, http.StatusOK, map[string]any{
		"running":             true,
		"version":             s.ctrl.Version,
		"backend":             s.ctrl.Backend,
		"mode":                mode,
		"stats":               stats,
		"wan_targets":         targets,
		"active_routes_count": activeCount,
	})
}

func (s *Server) handleAudit(w http.ResponseWriter, r *http.Request) {
	limit, _ := strconv.Atoi(r.URL.Query().Get("limit"))
	if limit <= 0 || limit > 500 {
		limit = 100
	}
	filter := pkgaudit.Filter{
		Protocol: r.URL.Query().Get("protocol"),
		Action:   r.URL.Query().Get("action"),
		Query:    r.URL.Query().Get("q"),
	}
	var events []pkgaudit.Event
	if s.ctrl.Audit != nil {
		events = s.ctrl.Audit.Recent(limit, filter)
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
	if s.ctrl.Policy == nil || s.ctrl.Policy() == nil {
		writeJSON(w, http.StatusServiceUnavailable, map[string]string{"error": "policy unavailable"})
		return
	}
	if err := s.ctrl.Policy().SetMode(req.Mode); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": err.Error()})
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"status": "ok", "mode": req.Mode})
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
	writeJSON(w, http.StatusOK, map[string]any{"targets": targets})
}

func (s *Server) handleRoutingActive(w http.ResponseWriter, _ *http.Request) {
	var routes []pkgrouting.RouteEntry
	if s.ctrl.Router != nil {
		routes = s.ctrl.Router.ActiveRoutes()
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

func (s *Server) handleRoutingAdd(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		writeJSON(w, http.StatusMethodNotAllowed, map[string]string{"error": "POST required"})
		return
	}
	var req struct {
		Target string `json:"target"`
		DstIP  string `json:"dst_ip"`
		Reason string `json:"reason"`
	}
	if err := decodeBoundedJSON(w, r, &req); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": err.Error()})
		return
	}
	ip := net.ParseIP(strings.TrimSpace(req.DstIP))
	if ip == nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid dst_ip"})
		return
	}
	if s.ctrl.Router == nil {
		writeJSON(w, http.StatusServiceUnavailable, map[string]string{"error": "routing disabled"})
		return
	}
	ruleName := req.Reason
	if ruleName == "" {
		ruleName = "manual-ui-route"
	}
	mark, _, err := s.ctrl.Router.RouteFlow(req.Target, protocol.FlowMeta{DstIP: ip}, ruleName)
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

func writeJSON(w http.ResponseWriter, status int, body any) {
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(body)
}
