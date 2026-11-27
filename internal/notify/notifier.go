// SPDX-License-Identifier: GPL-3.0-or-later

package notify

import (
	"bytes"
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/http"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/Codfish789/OpenGFW-for-OpenWrt/internal/config"
	pkgaudit "github.com/Codfish789/OpenGFW-for-OpenWrt/pkg/audit"
)

// DialFunc performs an NFQUEUE-bypassed outbound dial so webhook/syslog alerts never loop.
type DialFunc func(ctx context.Context, network, address string) (net.Conn, error)

// Stats reports lock-free async alert dispatcher telemetry.
type Stats struct {
	Enabled bool   `json:"enabled"`
	Sent    uint64 `json:"sent"`
	Dropped uint64 `json:"dropped"`
	Errors  uint64 `json:"errors"`
}

// Dispatcher asynchronously forwards high-priority audit events to configured
// Webhook (HTTP/HTTPS JSON) and/or RFC 3164 UDP Syslog endpoints using a strictly
// bounded non-blocking queue and per-flow cooldown deduplication.
type Dispatcher struct {
	mu      sync.RWMutex
	cfg     config.NotifyConfig
	logger  *slog.Logger
	dial    DialFunc
	client  *http.Client
	actions map[string]struct{}
	started bool
	closed  bool

	ch   chan pkgaudit.Event
	stop chan struct{}
	once sync.Once
	wg   sync.WaitGroup

	cdMu     sync.Mutex
	cooldown map[string]time.Time

	sent    atomic.Uint64
	dropped atomic.Uint64
	errs    atomic.Uint64
}

func normalizeNotifyConfig(cfg config.NotifyConfig) (config.NotifyConfig, map[string]struct{}) {
	if cfg.Timeout <= 0 {
		cfg.Timeout = 3 * time.Second
	}
	if cfg.Cooldown <= 0 {
		cfg.Cooldown = 60 * time.Second
	}
	cfg.WebhookURL = strings.TrimSpace(cfg.WebhookURL)
	cfg.SyslogAddr = strings.TrimSpace(cfg.SyslogAddr)
	actSet := make(map[string]struct{}, len(cfg.Actions))
	for _, a := range cfg.Actions {
		a = strings.ToLower(strings.TrimSpace(a))
		if a != "" {
			actSet[a] = struct{}{}
		}
	}
	if len(actSet) == 0 {
		actSet["block"] = struct{}{}
		actSet["route"] = struct{}{}
	}
	return cfg, actSet
}

func newWebhookClient(timeout time.Duration, dial DialFunc) *http.Client {
	tr := &http.Transport{
		MaxIdleConns:        4,
		IdleConnTimeout:     30 * time.Second,
		TLSHandshakeTimeout: timeout,
	}
	if dial != nil {
		tr.DialContext = dial
	}
	return &http.Client{
		Timeout:   timeout,
		Transport: tr,
		// Do not follow HTTP redirects on POST webhooks to prevent SSRF pivots to local admin services.
		CheckRedirect: func(_ *http.Request, _ []*http.Request) error {
			return http.ErrUseLastResponse
		},
	}
}

// NewDispatcher constructs an asynchronous bounded alert dispatcher.
func NewDispatcher(cfg config.NotifyConfig, dial DialFunc, logger *slog.Logger) *Dispatcher {
	if logger == nil {
		logger = slog.Default()
	}
	cfg, actSet := normalizeNotifyConfig(cfg)
	d := &Dispatcher{
		cfg:      cfg,
		logger:   logger,
		dial:     dial,
		client:   newWebhookClient(cfg.Timeout, dial),
		actions:  actSet,
		ch:       make(chan pkgaudit.Event, 64),
		stop:     make(chan struct{}),
		cooldown: make(map[string]time.Time, 64),
	}
	if cfg.Enabled && (cfg.WebhookURL != "" || cfg.SyslogAddr != "") {
		d.started = true
		d.wg.Add(1)
		go d.loop()
	}
	return d
}

// Reload atomically applies updated Webhook/Syslog settings without restarting the daemon.
func (d *Dispatcher) Reload(cfg config.NotifyConfig) {
	if d == nil {
		return
	}
	cfg, actSet := normalizeNotifyConfig(cfg)
	client := newWebhookClient(cfg.Timeout, d.dial)

	d.mu.Lock()
	if d.closed {
		d.mu.Unlock()
		return
	}
	d.cfg = cfg
	d.actions = actSet
	d.client = client
	if !d.started && cfg.Enabled && (cfg.WebhookURL != "" || cfg.SyslogAddr != "") {
		d.started = true
		d.wg.Add(1)
		go d.loop()
	}
	d.mu.Unlock()

	d.cdMu.Lock()
	d.cooldown = make(map[string]time.Time, 64)
	d.cdMu.Unlock()
}

// Emit enqueues an audit event without ever blocking DPI workers.
func (d *Dispatcher) Emit(ev pkgaudit.Event) {
	if d == nil {
		return
	}
	d.mu.RLock()
	enabled := d.cfg.Enabled && (d.cfg.WebhookURL != "" || d.cfg.SyslogAddr != "")
	_, ok := d.actions[strings.ToLower(ev.Action)]
	cooldownDur := d.cfg.Cooldown
	d.mu.RUnlock()
	if !enabled || !ok {
		return
	}
	if !d.allowCooldown(ev, cooldownDur) {
		return
	}
	select {
	case d.ch <- ev:
	default:
		d.dropped.Add(1)
	}
}

func (d *Dispatcher) allowCooldown(ev pkgaudit.Event, cooldownDur time.Duration) bool {
	now := time.Now()
	key := ev.RuleName + "|" + ev.SrcIP + "|" + ev.DstIP + "|" + ev.Action

	d.cdMu.Lock()
	defer d.cdMu.Unlock()
	if exp, ok := d.cooldown[key]; ok && now.Before(exp) {
		return false
	}
	if len(d.cooldown) >= 2048 {
		for k, exp := range d.cooldown {
			if now.After(exp) {
				delete(d.cooldown, k)
			}
		}
		if len(d.cooldown) >= 2048 {
			n := 0
			for k := range d.cooldown {
				delete(d.cooldown, k)
				n++
				if n >= 512 {
					break
				}
			}
		}
	}
	d.cooldown[key] = now.Add(cooldownDur)
	return true
}

func (d *Dispatcher) loop() {
	defer d.wg.Done()
	for {
		select {
		case <-d.stop:
			return
		case ev := <-d.ch:
			d.deliver(ev)
		}
	}
}

func (d *Dispatcher) deliver(ev pkgaudit.Event) {
	d.mu.RLock()
	cfg := d.cfg
	client := d.client
	d.mu.RUnlock()

	if !cfg.Enabled {
		return
	}
	if cfg.WebhookURL != "" {
		if err := d.sendWebhook(ev, cfg, client); err != nil {
			d.errs.Add(1)
			d.logger.Warn("webhook alert delivery failed", slog.Any("err", err))
		} else {
			d.sent.Add(1)
		}
	}
	if cfg.SyslogAddr != "" {
		if err := d.sendSyslog(ev, cfg); err != nil {
			d.errs.Add(1)
			d.logger.Warn("syslog alert delivery failed", slog.Any("err", err))
		} else {
			d.sent.Add(1)
		}
	}
}

func (d *Dispatcher) sendWebhook(ev pkgaudit.Event, cfg config.NotifyConfig, client *http.Client) error {
	summary := fmt.Sprintf("[OpenGFW] %s %s %s:%d -> %s:%d (rule=%s proto=%s target=%s %s)",
		strings.ToUpper(ev.Action), ev.Transport, ev.SrcIP, ev.SrcPort, ev.DstIP, ev.DstPort,
		ev.RuleName, ev.DetectedProtocol, ev.RouteTarget, ev.Detail)

	payload := map[string]any{
		"source":  "OpenGFW-for-OpenWrt",
		"msgtype": "text",
		"text":    map[string]string{"content": summary},
		"content": summary,
		"event":   ev,
	}
	raw, err := json.Marshal(payload)
	if err != nil {
		return err
	}
	req, err := http.NewRequest(http.MethodPost, cfg.WebhookURL, bytes.NewReader(raw))
	if err != nil {
		return err
	}
	req.Header.Set("Content-Type", "application/json; charset=utf-8")
	req.Header.Set("User-Agent", "OpenGFW-for-OpenWrt-Alert")
	if cfg.WebhookSecret != "" {
		mac := hmac.New(sha256.New, []byte(cfg.WebhookSecret))
		mac.Write(raw)
		req.Header.Set("X-OpenGFW-Signature", "sha256="+hex.EncodeToString(mac.Sum(nil)))
	}
	resp, err := client.Do(req)
	if err != nil {
		return err
	}
	_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 4096))
	_ = resp.Body.Close()
	if resp.StatusCode >= 300 {
		return fmt.Errorf("webhook returned HTTP %d", resp.StatusCode)
	}
	return nil
}

func (d *Dispatcher) sendSyslog(ev pkgaudit.Event, cfg config.NotifyConfig) error {
	addr := strings.TrimSpace(cfg.SyslogAddr)
	if !strings.Contains(addr, ":") {
		addr = net.JoinHostPort(addr, "514")
	}
	ctx, cancel := context.WithTimeout(context.Background(), cfg.Timeout)
	defer cancel()

	var conn net.Conn
	var err error
	if d.dial != nil {
		conn, err = d.dial(ctx, "udp", addr)
	} else {
		var dl net.Dialer
		conn, err = dl.DialContext(ctx, "udp", addr)
	}
	if err != nil {
		return err
	}
	defer conn.Close()
	_ = conn.SetWriteDeadline(time.Now().Add(cfg.Timeout))

	ts := ev.Timestamp
	if ts.IsZero() {
		ts = time.Now()
	}
	// RFC 3164 facility=local0 (16), severity=notice (5) => PRI = 16*8+5 = 133
	msg := fmt.Sprintf("<133>%s router opengfwd: action=%s enforced=%t proto=%s rule=%s src=%s:%d dst=%s:%d target=%s detail=%q\n",
		ts.Format(time.Stamp), ev.Action, ev.Enforced, ev.DetectedProtocol, ev.RuleName,
		ev.SrcIP, ev.SrcPort, ev.DstIP, ev.DstPort, ev.RouteTarget, ev.Detail)
	_, err = conn.Write([]byte(msg))
	return err
}

// Stats returns current alert delivery metrics.
func (d *Dispatcher) Stats() Stats {
	if d == nil {
		return Stats{}
	}
	d.mu.RLock()
	enabled := d.cfg.Enabled && (d.cfg.WebhookURL != "" || d.cfg.SyslogAddr != "")
	d.mu.RUnlock()
	return Stats{
		Enabled: enabled,
		Sent:    d.sent.Load(),
		Dropped: d.dropped.Load(),
		Errors:  d.errs.Load(),
	}
}

// Close shuts down the background alert worker cleanly.
func (d *Dispatcher) Close() {
	if d == nil {
		return
	}
	d.once.Do(func() {
		d.mu.Lock()
		d.closed = true
		d.mu.Unlock()
		close(d.stop)
		d.wg.Wait()
	})
}
