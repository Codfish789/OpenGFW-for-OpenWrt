// SPDX-License-Identifier: LicenseRef-MITNC-1.0

package api

import (
	"bytes"
	"encoding/json"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/Codfish789/OpenGFW-for-OpenWrt/internal/analyzers"
	"github.com/Codfish789/OpenGFW-for-OpenWrt/internal/audit"
	"github.com/Codfish789/OpenGFW-for-OpenWrt/internal/config"
	"github.com/Codfish789/OpenGFW-for-OpenWrt/internal/intel"
	"github.com/Codfish789/OpenGFW-for-OpenWrt/internal/policy"
	"github.com/Codfish789/OpenGFW-for-OpenWrt/internal/routing"
	pkgaudit "github.com/Codfish789/OpenGFW-for-OpenWrt/pkg/audit"
	pkgpolicy "github.com/Codfish789/OpenGFW-for-OpenWrt/pkg/policy"
	"github.com/Codfish789/OpenGFW-for-OpenWrt/pkg/protocol"
)

func TestControlAPIEndpointsAndAuth(t *testing.T) {
	rec := audit.NewRingRecorder(16)
	rec.Record(pkgaudit.Event{
		SrcIP: "192.168.1.5", DstIP: "198.51.100.7",
		DetectedProtocol: "reality", Action: "block", Enforced: true,
	})
	pol, err := policy.Compile([]policy.RuleSpec{
		{Name: "r1", Action: "block", Log: true, Expr: "reality.detected == true"},
	}, analyzers.DefaultRegistry(), nil, nil, protocol.ModeSmart, nil)
	if err != nil {
		t.Fatalf("Compile failed: %v", err)
	}
	pbr := routing.NewManager(config.RoutingConfig{Enabled: true}, nil, nil)
	_ = pbr.ApplyTargets([]protocol.WANTarget{
		{Name: "wan2", Interface: "eth1", TableID: 201, Mark: 0x00030000},
	})

	hub := intel.NewHub(config.IntelConfig{EnableUpstreamVerify: false}, nil)
	reloaded := false
	srv := NewServer(config.APIConfig{AuthToken: "secret-token"}, Controller{
		Version: "0.4.0-test",
		Backend: "mock",
		Policy:  func() pkgpolicy.Engine { return pol },
		Audit:   rec,
		Intel:   hub,
		Router:  pbr,
		ReloadFunc: func() error {
			reloaded = true
			return nil
		},
	}, nil)
	h := srv.routes()

	// 1. Unauthorized request rejected.
	req := httptest.NewRequest(http.MethodGet, "/api/v1/status", nil)
	w := httptest.NewRecorder()
	h.ServeHTTP(w, req)
	if w.Code != http.StatusUnauthorized {
		t.Fatalf("expected 401 without token, got %d", w.Code)
	}

	// 2. Authorized status request succeeds.
	req = httptest.NewRequest(http.MethodGet, "/api/v1/status", nil)
	req.Header.Set("Authorization", "Bearer secret-token")
	w = httptest.NewRecorder()
	h.ServeHTTP(w, req)
	if w.Code != http.StatusOK {
		t.Fatalf("expected 200, got %d", w.Code)
	}

	// 3. Mode switch to audit.
	req = httptest.NewRequest(http.MethodPost, "/api/v1/mode", bytes.NewBufferString(`{"mode":"audit"}`))
	req.Header.Set("Authorization", "Bearer secret-token")
	w = httptest.NewRecorder()
	h.ServeHTTP(w, req)
	if w.Code != http.StatusOK || pol.Mode() != protocol.ModeAudit {
		t.Fatalf("mode switch failed: code=%d mode=%s", w.Code, pol.Mode())
	}

	// 4. Reload trigger.
	req = httptest.NewRequest(http.MethodPost, "/api/v1/reload", nil)
	req.Header.Set("Authorization", "Bearer secret-token")
	w = httptest.NewRecorder()
	h.ServeHTTP(w, req)
	if w.Code != http.StatusOK || !reloaded {
		t.Fatalf("reload failed: code=%d reloaded=%v", w.Code, reloaded)
	}

	// 5. Audit query returns recorded event.
	req = httptest.NewRequest(http.MethodGet, "/api/v1/audit?protocol=reality", nil)
	req.Header.Set("Authorization", "Bearer secret-token")
	w = httptest.NewRecorder()
	h.ServeHTTP(w, req)
	var body struct {
		Events []pkgaudit.Event `json:"events"`
	}
	_ = json.Unmarshal(w.Body.Bytes(), &body)
	if len(body.Events) != 1 || body.Events[0].DstIP != "198.51.100.7" {
		t.Fatalf("unexpected audit response: %+v", body.Events)
	}

	// 6. Prometheus /metrics endpoint check.
	req = httptest.NewRequest(http.MethodGet, "/metrics", nil)
	req.Header.Set("Authorization", "Bearer secret-token")
	w = httptest.NewRecorder()
	h.ServeHTTP(w, req)
	if w.Code != http.StatusOK || !bytes.Contains(w.Body.Bytes(), []byte("opengfw_packets_total")) {
		t.Fatalf("unexpected /metrics output: code=%d body=%s", w.Code, w.Body.String())
	}

	// 7. Reject malformed route-del key (SEC-02 regression).
	req = httptest.NewRequest(http.MethodPost, "/api/v1/routing/remove", bytes.NewBufferString(`{"target":"wan2","key":"1.1.1.1; drop"}`))
	req.Header.Set("Authorization", "Bearer secret-token")
	w = httptest.NewRecorder()
	h.ServeHTTP(w, req)
	if w.Code != http.StatusBadRequest {
		t.Fatalf("expected 400 on malformed route key, got %d", w.Code)
	}

	// 8. Dynamic 1-click blocklist add / list / remove + status telemetry check.
	// First verify audit mode rejects manual dynamic blocks (P2-9 non-interference invariant).
	req = httptest.NewRequest(http.MethodPost, "/api/v1/blocklist/add", bytes.NewBufferString(`{"ip":"203.0.113.50","reason":"audit-click"}`))
	req.Header.Set("Authorization", "Bearer secret-token")
	w = httptest.NewRecorder()
	h.ServeHTTP(w, req)
	if w.Code != http.StatusConflict {
		t.Fatalf("expected 409 on blocklist/add while in audit mode, got %d body=%s", w.Code, w.Body.String())
	}
	// Switch back to smart mode and verify blocklist/add succeeds.
	req = httptest.NewRequest(http.MethodPost, "/api/v1/mode", bytes.NewBufferString(`{"mode":"smart"}`))
	req.Header.Set("Authorization", "Bearer secret-token")
	w = httptest.NewRecorder()
	h.ServeHTTP(w, req)
	if w.Code != http.StatusOK {
		t.Fatalf("expected 200 restoring smart mode, got %d body=%s", w.Code, w.Body.String())
	}
	req = httptest.NewRequest(http.MethodPost, "/api/v1/blocklist/add", bytes.NewBufferString(`{"ip":"203.0.113.50","reason":"audit-click"}`))
	req.Header.Set("Authorization", "Bearer secret-token")
	w = httptest.NewRecorder()
	h.ServeHTTP(w, req)
	if w.Code != http.StatusOK {
		t.Fatalf("expected 200 on blocklist/add, got %d body=%s", w.Code, w.Body.String())
	}

	req = httptest.NewRequest(http.MethodGet, "/api/v1/blocklist", nil)
	req.Header.Set("Authorization", "Bearer secret-token")
	w = httptest.NewRecorder()
	h.ServeHTTP(w, req)
	if w.Code != http.StatusOK || !bytes.Contains(w.Body.Bytes(), []byte("203.0.113.50")) {
		t.Fatalf("expected 203.0.113.50 in blocklist, got code=%d body=%s", w.Code, w.Body.String())
	}

	req = httptest.NewRequest(http.MethodGet, "/api/v1/status", nil)
	req.Header.Set("Authorization", "Bearer secret-token")
	w = httptest.NewRecorder()
	h.ServeHTTP(w, req)
	if !bytes.Contains(w.Body.Bytes(), []byte(`"pid"`)) || !bytes.Contains(w.Body.Bytes(), []byte(`"heap_alloc_bytes"`)) || !bytes.Contains(w.Body.Bytes(), []byte(`"blocked_ips_count":1`)) {
		t.Fatalf("expected telemetry fields in /api/v1/status, got %s", w.Body.String())
	}

	req = httptest.NewRequest(http.MethodPost, "/api/v1/blocklist/remove", bytes.NewBufferString(`{"ip":"203.0.113.50"}`))
	req.Header.Set("Authorization", "Bearer secret-token")
	w = httptest.NewRecorder()
	h.ServeHTTP(w, req)
	if w.Code != http.StatusOK {
		t.Fatalf("expected 200 on blocklist/remove, got %d", w.Code)
	}

	// 9. Doctor diagnostics, LAN clients, and Policy Dry-Run Simulator (/api/v1/test).
	req = httptest.NewRequest(http.MethodGet, "/api/v1/doctor", nil)
	req.Header.Set("Authorization", "Bearer secret-token")
	w = httptest.NewRecorder()
	h.ServeHTTP(w, req)
	if w.Code != http.StatusOK || !bytes.Contains(w.Body.Bytes(), []byte(`"checks"`)) {
		t.Fatalf("expected 200 doctor checks, got code=%d body=%s", w.Code, w.Body.String())
	}

	req = httptest.NewRequest(http.MethodGet, "/api/v1/clients", nil)
	req.Header.Set("Authorization", "Bearer secret-token")
	w = httptest.NewRecorder()
	h.ServeHTTP(w, req)
	if w.Code != http.StatusOK || !bytes.Contains(w.Body.Bytes(), []byte(`"clients"`)) {
		t.Fatalf("expected 200 clients list, got code=%d body=%s", w.Code, w.Body.String())
	}

	req = httptest.NewRequest(http.MethodPost, "/api/v1/test", bytes.NewBufferString(`{"src_ip":"192.168.1.50","dst_ip":"198.51.100.7","dst_port":443,"proto":"tcp","domain":"www.microsoft.com","protocol":"reality"}`))
	req.Header.Set("Authorization", "Bearer secret-token")
	w = httptest.NewRecorder()
	h.ServeHTTP(w, req)
	if w.Code != http.StatusOK || !bytes.Contains(w.Body.Bytes(), []byte(`"rule_name":"r1"`)) || !bytes.Contains(w.Body.Bytes(), []byte(`"action":"block"`)) {
		t.Fatalf("expected dry-run simulator match on rule r1, got code=%d body=%s", w.Code, w.Body.String())
	}

	// 10. TimeSeries & GeoStats endpoints (v0.8.0).
	rec.IncPacket()
	rec.SampleNow()
	req = httptest.NewRequest(http.MethodGet, "/api/v1/timeseries?limit=10", nil)
	req.Header.Set("Authorization", "Bearer secret-token")
	w = httptest.NewRecorder()
	h.ServeHTTP(w, req)
	if w.Code != http.StatusOK || !bytes.Contains(w.Body.Bytes(), []byte(`"points"`)) {
		t.Fatalf("expected 200 timeseries points, got code=%d body=%s", w.Code, w.Body.String())
	}

	req = httptest.NewRequest(http.MethodGet, "/api/v1/geo", nil)
	req.Header.Set("Authorization", "Bearer secret-token")
	w = httptest.NewRecorder()
	h.ServeHTTP(w, req)
	if w.Code != http.StatusOK || !bytes.Contains(w.Body.Bytes(), []byte(`"accel_vendors_count"`)) {
		t.Fatalf("expected 200 geo stats, got code=%d body=%s", w.Code, w.Body.String())
	}

	// 11. GeoIP IP lookup & Layer-2 Classifier inspection endpoints.
	req = httptest.NewRequest(http.MethodGet, "/api/v1/geo/lookup?ip=104.16.1.1", nil)
	req.Header.Set("Authorization", "Bearer secret-token")
	w = httptest.NewRecorder()
	h.ServeHTTP(w, req)
	if w.Code != http.StatusOK || !bytes.Contains(w.Body.Bytes(), []byte(`"cloud_cdn":"cloudflare"`)) {
		t.Fatalf("expected 200 geo lookup cloudflare, got code=%d body=%s", w.Code, w.Body.String())
	}

	req = httptest.NewRequest(http.MethodGet, "/api/v1/classifier", nil)
	req.Header.Set("Authorization", "Bearer secret-token")
	w = httptest.NewRecorder()
	h.ServeHTTP(w, req)
	if w.Code != http.StatusOK || !bytes.Contains(w.Body.Bytes(), []byte(`"circumvention"`)) {
		t.Fatalf("expected 200 classifier rules, got code=%d body=%s", w.Code, w.Body.String())
	}

	// 12. Layer-3 runtime Auto-List inspect & remove endpoints.
	hub.AddAutoAccessIP("blacklist", "dst", net.ParseIP("198.51.100.88"), "L3:category-circumvention", time.Hour)
	req = httptest.NewRequest(http.MethodGet, "/api/v1/autolist?kind=all", nil)
	req.Header.Set("Authorization", "Bearer secret-token")
	w = httptest.NewRecorder()
	h.ServeHTTP(w, req)
	if w.Code != http.StatusOK || !bytes.Contains(w.Body.Bytes(), []byte(`"198.51.100.88"`)) {
		t.Fatalf("expected 198.51.100.88 in /api/v1/autolist, got code=%d body=%s", w.Code, w.Body.String())
	}
	req = httptest.NewRequest(http.MethodPost, "/api/v1/autolist/remove", bytes.NewBufferString(`{"kind":"blacklist","scope":"dst","ip":"198.51.100.88"}`))
	req.Header.Set("Authorization", "Bearer secret-token")
	w = httptest.NewRecorder()
	h.ServeHTTP(w, req)
	if w.Code != http.StatusOK || !bytes.Contains(w.Body.Bytes(), []byte(`"removed":true`)) {
		t.Fatalf("expected removed:true on /api/v1/autolist/remove, got code=%d body=%s", w.Code, w.Body.String())
	}

	// 13. Invalid autolist kind and malformed test_policy IP must return 400.
	req = httptest.NewRequest(http.MethodPost, "/api/v1/autolist/remove", bytes.NewBufferString(`{"kind":"invalid","scope":"dst","ip":"198.51.100.88"}`))
	req.Header.Set("Authorization", "Bearer secret-token")
	w = httptest.NewRecorder()
	h.ServeHTTP(w, req)
	if w.Code != http.StatusBadRequest {
		t.Fatalf("expected 400 on invalid autolist kind, got %d", w.Code)
	}
	req = httptest.NewRequest(http.MethodPost, "/api/v1/test", bytes.NewBufferString(`{"src_ip":"not-an-ip"}`))
	req.Header.Set("Authorization", "Bearer secret-token")
	w = httptest.NewRecorder()
	h.ServeHTTP(w, req)
	if w.Code != http.StatusBadRequest {
		t.Fatalf("expected 400 on malformed test_policy src_ip, got %d", w.Code)
	}

	// 14. Loopback TCP anti-CSRF & DNS-rebinding checks.
	srvNoTok := NewServer(config.APIConfig{}, Controller{Policy: func() pkgpolicy.Engine { return pol }, Audit: rec}, nil)
	tcpH := srvNoTok.tcpSecurityMiddleware(srvNoTok.routes())
	req = httptest.NewRequest(http.MethodGet, "http://evil.rebind.example/api/v1/status", nil)
	w = httptest.NewRecorder()
	tcpH.ServeHTTP(w, req)
	if w.Code != http.StatusForbidden {
		t.Fatalf("expected 403 on DNS-rebinding Host header, got %d", w.Code)
	}
	req = httptest.NewRequest(http.MethodPost, "http://127.0.0.1:8080/api/v1/mode", bytes.NewBufferString(`{"mode":"audit"}`))
	req.Header.Set("Origin", "https://evil.example")
	req.Header.Set("Content-Type", "application/json")
	w = httptest.NewRecorder()
	tcpH.ServeHTTP(w, req)
	if w.Code != http.StatusForbidden {
		t.Fatalf("expected 403 on cross-origin POST, got %d", w.Code)
	}
	req = httptest.NewRequest(http.MethodPost, "http://127.0.0.1:8080/api/v1/mode", bytes.NewBufferString(`{"mode":"audit"}`))
	req.Header.Set("Content-Type", "text/plain")
	w = httptest.NewRecorder()
	tcpH.ServeHTTP(w, req)
	if w.Code != http.StatusUnsupportedMediaType {
		t.Fatalf("expected 415 on text/plain POST CSRF, got %d", w.Code)
	}

	// 15. Prometheus /metrics HELP text must be backend-neutral (valid for both NFQUEUE and AF_PACKET).
	req = httptest.NewRequest(http.MethodGet, "/metrics", nil)
	req.Header.Set("Authorization", "Bearer secret-token")
	w = httptest.NewRecorder()
	h.ServeHTTP(w, req)
	if w.Code != http.StatusOK {
		t.Fatalf("expected 200 on /metrics, got %d", w.Code)
	}
	metricsBody := w.Body.String()
	if strings.Contains(metricsBody, "by NFQUEUE engine") || !strings.Contains(metricsBody, "Total packets inspected by the OpenGFW DPI engine.") {
		t.Fatalf("unexpected opengfw_packets_total HELP text in /metrics:\n%s", metricsBody)
	}

	// 16. /api/v1/test protocol simulator maps dns_tunnel, amneziawg, and enterprise VPN hints accurately.
	for _, tc := range []struct {
		proto   string
		wantCat string
	}{
		{"dns_tunnel", `"category":"circumvention"`},
		{"amneziawg", `"category":"circumvention"`},
		{"softether", `"category":"vpn"`},
		{"tailscale", `"category":"vpn"`},
		{"zerotier", `"category":"vpn"`},
	} {
		req = httptest.NewRequest(http.MethodPost, "/api/v1/test",
			bytes.NewBufferString(`{"src_ip":"192.168.1.50","dst_ip":"198.51.100.77","dst_port":443,"proto":"tcp","protocol":"`+tc.proto+`"}`))
		req.Header.Set("Authorization", "Bearer secret-token")
		w = httptest.NewRecorder()
		h.ServeHTTP(w, req)
		if w.Code != http.StatusOK || !bytes.Contains(w.Body.Bytes(), []byte(tc.wantCat)) {
			t.Fatalf("simulator hint %q expected %s, got code=%d body=%s", tc.proto, tc.wantCat, w.Code, w.Body.String())
		}
	}
}
