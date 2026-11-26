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
