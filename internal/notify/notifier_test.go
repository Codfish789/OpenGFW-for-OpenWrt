// SPDX-License-Identifier: GPL-3.0-or-later

package notify

import (
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/Codfish789/OpenGFW-for-OpenWrt/internal/config"
	pkgaudit "github.com/Codfish789/OpenGFW-for-OpenWrt/pkg/audit"
)

func TestAsyncWebhookAndSyslogDispatcherWithCooldown(t *testing.T) {
	var webhookHits atomic.Int32
	var gotSig atomic.Value
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		webhookHits.Add(1)
		gotSig.Store(r.Header.Get("X-OpenGFW-Signature"))
		w.WriteHeader(http.StatusOK)
	}))
	defer srv.Close()

	// Spin up local UDP syslog listener.
	pc, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer pc.Close()

	syslogCh := make(chan string, 4)
	go func() {
		buf := make([]byte, 2048)
		for {
			n, _, err := pc.ReadFrom(buf)
			if err != nil {
				return
			}
			syslogCh <- string(buf[:n])
		}
	}()

	d := NewDispatcher(config.NotifyConfig{
		Enabled:       true,
		WebhookURL:    srv.URL,
		WebhookSecret: "top-secret",
		SyslogAddr:    pc.LocalAddr().String(),
		Actions:       []string{"block", "route"},
		Cooldown:      5 * time.Second,
		Timeout:       2 * time.Second,
	}, nil, nil)
	defer d.Close()

	ev := pkgaudit.Event{
		Timestamp:        time.Now(),
		Transport:        "tcp",
		SrcIP:            "192.168.1.50",
		SrcPort:          55555,
		DstIP:            "198.51.100.77",
		DstPort:          443,
		DetectedProtocol: "reality",
		RuleName:         "block-vless-reality",
		Action:           "block",
		Enforced:         true,
	}

	// Emit identical event twice within cooldown -> must deliver only once!
	d.Emit(ev)
	d.Emit(ev)
	// Non-matching action ("allow") must be ignored.
	d.Emit(pkgaudit.Event{Action: "allow", RuleName: "ok"})

	select {
	case msg := <-syslogCh:
		if !strings.Contains(msg, "opengfwd:") || !strings.Contains(msg, "block-vless-reality") {
			t.Fatalf("unexpected syslog message: %q", msg)
		}
	case <-time.After(2 * time.Second):
		t.Fatalf("timed out waiting for syslog alert")
	}

	deadline := time.Now().Add(2 * time.Second)
	for (webhookHits.Load() < 1 || d.Stats().Sent < 2) && time.Now().Before(deadline) {
		time.Sleep(20 * time.Millisecond)
	}
	if webhookHits.Load() != 1 {
		t.Fatalf("expected exactly 1 webhook hit (cooldown dedup), got %d", webhookHits.Load())
	}
	sig, _ := gotSig.Load().(string)
	if !strings.HasPrefix(sig, "sha256=") {
		t.Fatalf("expected HMAC sha256 signature header, got %q", sig)
	}
	if st := d.Stats(); !st.Enabled || st.Sent < 2 || st.Errors != 0 {
		t.Fatalf("unexpected notifier stats: %+v", st)
	}
}

func TestNotifierHotReloadAndRedirectBlocked(t *testing.T) {
	var hits1, hits2, secretHits atomic.Int32
	srv1 := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		hits1.Add(1)
		w.WriteHeader(http.StatusOK)
	}))
	defer srv1.Close()

	secretTarget := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		secretHits.Add(1)
		w.WriteHeader(http.StatusOK)
	}))
	defer secretTarget.Close()

	srvRedirect := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, secretTarget.URL, http.StatusFound)
	}))
	defer srvRedirect.Close()

	srv2 := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		hits2.Add(1)
		w.WriteHeader(http.StatusOK)
	}))
	defer srv2.Close()

	// Start disabled, hot-reload to srv1, then hot-reload to srvRedirect (must NOT follow 302!), then to srv2.
	d := NewDispatcher(config.NotifyConfig{Enabled: false}, nil, nil)
	defer d.Close()

	d.Reload(config.NotifyConfig{Enabled: true, WebhookURL: srv1.URL, Actions: []string{"block"}, Cooldown: time.Minute, Timeout: 2 * time.Second})
	ev := pkgaudit.Event{Action: "block", RuleName: "r1", SrcIP: "192.168.1.2", DstIP: "1.2.3.4"}
	d.Emit(ev)
	deadline := time.Now().Add(2 * time.Second)
	for hits1.Load() < 1 && time.Now().Before(deadline) {
		time.Sleep(15 * time.Millisecond)
	}
	if hits1.Load() != 1 {
		t.Fatalf("expected srv1 to receive 1 hit after Reload, got %d", hits1.Load())
	}

	// Reload to redirect server -> must NOT follow redirect to secretTarget!
	d.Reload(config.NotifyConfig{Enabled: true, WebhookURL: srvRedirect.URL, Actions: []string{"block"}, Cooldown: time.Minute, Timeout: 2 * time.Second})
	d.Emit(ev)
	deadline = time.Now().Add(2 * time.Second)
	for d.Stats().Errors < 1 && time.Now().Before(deadline) {
		time.Sleep(15 * time.Millisecond)
	}
	if secretHits.Load() != 0 {
		t.Fatalf("webhook client followed HTTP redirect (SSRF risk)!")
	}

	// Reload to srv2 -> must deliver to srv2 without restarting dispatcher.
	d.Reload(config.NotifyConfig{Enabled: true, WebhookURL: srv2.URL, Actions: []string{"block"}, Cooldown: time.Minute, Timeout: 2 * time.Second})
	d.Emit(ev)
	deadline = time.Now().Add(2 * time.Second)
	for hits2.Load() < 1 && time.Now().Before(deadline) {
		time.Sleep(15 * time.Millisecond)
	}
	if hits2.Load() != 1 {
		t.Fatalf("expected srv2 to receive 1 hit after second Reload, got %d", hits2.Load())
	}
}
