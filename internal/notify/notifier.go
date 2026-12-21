// SPDX-License-Identifier: LicenseRef-MITNC-1.0

package notify

import (
	"bytes"
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/url"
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

	allowLoopbackForTest bool

	ctx    context.Context
	cancel context.CancelFunc
	ch     chan pkgaudit.Event
	stop   chan struct{}
	once   sync.Once
	wg     sync.WaitGroup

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

func isLocalInterfaceIP(ip net.IP) bool {
	addrs, err := net.InterfaceAddrs()
	if err != nil {
		return false
	}
	for _, a := range addrs {
		if ipNet, ok := a.(*net.IPNet); ok && ipNet.IP != nil && ipNet.IP.Equal(ip) {
			return true
		}
	}
	return false
}

func isBlockedNotifyIP(ip net.IP, allowLoopback bool) bool {
	if ip == nil {
		return true
	}
	if ip4 := ip.To4(); ip4 != nil {
		if ip4[0] == 0 {
			return true // 0.0.0.0/8 "this network"
		}
		ip = ip4
	} else if ip16 := ip.To16(); len(ip16) == 16 {
		// Block NAT64 64:ff9b::/96, 6to4 2002::/16, Teredo 2001::/32, and IPv4-compatible ::/96.
		if ip16[0] == 0x00 && ip16[1] == 0x64 && ip16[2] == 0xff && ip16[3] == 0x9b {
			return true
		}
		if ip16[0] == 0x20 && ip16[1] == 0x02 {
			return true
		}
		if ip16[0] == 0x20 && ip16[1] == 0x01 && ip16[2] == 0x00 && ip16[3] == 0x00 {
			return true
		}
		allZero96 := true
		for i := 0; i < 12; i++ {
			if ip16[i] != 0 {
				allZero96 = false
				break
			}
		}
		if allZero96 && !allowLoopback {
			return true
		}
	}
	if ip.IsUnspecified() || ip.IsLinkLocalUnicast() || ip.IsLinkLocalMulticast() || ip.IsMulticast() {
		return true
	}
	if !allowLoopback && (ip.IsLoopback() || isLocalInterfaceIP(ip)) {
		return true
	}
	return false
}

// redactWebhookURL strips embedded userinfo, path tokens, and query secrets so alert
// delivery errors written to syslog/logd NEVER expose Slack/Discord/WeCom/DingTalk tokens.
func redactWebhookURL(raw string) string {
	u, err := url.Parse(strings.TrimSpace(raw))
	if err != nil || u.Host == "" {
		return "<invalid-url>"
	}
	return u.Scheme + "://" + u.Host + "/<redacted>"
}

func sanitizeWebhookError(rawURL string, err error) error {
	if err == nil {
		return nil
	}
	var ue *url.Error
	if errors.As(err, &ue) {
		return fmt.Errorf("%s %s: %w", ue.Op, redactWebhookURL(rawURL), ue.Err)
	}
	return fmt.Errorf("webhook %s: %s", redactWebhookURL(rawURL), strings.ReplaceAll(err.Error(), rawURL, redactWebhookURL(rawURL)))
}

func (d *Dispatcher) safeDialContext(ctx context.Context, network, address string) (net.Conn, error) {
	host, port, err := net.SplitHostPort(address)
	if err != nil {
		return nil, fmt.Errorf("invalid target address %q: %w", address, err)
	}
	allowLoopback := d != nil && d.allowLoopbackForTest
	baseDial := func(c context.Context, netw, addr string) (net.Conn, error) {
		if d != nil && d.dial != nil {
			return d.dial(c, netw, addr)
		}
		var dl net.Dialer
		return dl.DialContext(c, netw, addr)
	}
	if ip := net.ParseIP(strings.Trim(host, "[]")); ip != nil {
		if isBlockedNotifyIP(ip, allowLoopback) {
			return nil, fmt.Errorf("blocked SSRF target IP %s", ip.String())
		}
		return baseDial(ctx, network, net.JoinHostPort(ip.String(), port))
	}
	resolver := net.DefaultResolver
	if d != nil && d.dial != nil {
		resolver = &net.Resolver{
			PreferGo: true,
			Dial: func(c context.Context, netw, addr string) (net.Conn, error) {
				return d.dial(c, netw, addr)
			},
		}
	}
	ips, err := resolver.LookupIPAddr(ctx, host)
	if err != nil || len(ips) == 0 {
		return nil, fmt.Errorf("resolve %q: %w", host, err)
	}
	var lastErr error
	for _, r := range ips {
		if isBlockedNotifyIP(r.IP, allowLoopback) {
			return nil, fmt.Errorf("blocked SSRF resolved IP %s for %q", r.IP.String(), host)
		}
	}
	for _, r := range ips {
		conn, dErr := baseDial(ctx, network, net.JoinHostPort(r.IP.String(), port))
		if dErr == nil {
			return conn, nil
		}
		lastErr = dErr
	}
	return nil, lastErr
}

func (d *Dispatcher) newWebhookClient(timeout time.Duration) *http.Client {
	tr := &http.Transport{
		MaxIdleConns:        4,
		IdleConnTimeout:     30 * time.Second,
		TLSHandshakeTimeout: timeout,
		DialContext:         d.safeDialContext,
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
	ctx, cancel := context.WithCancel(context.Background())
	d := &Dispatcher{
		cfg:      cfg,
		logger:   logger,
		dial:     dial,
		actions:  actSet,
		ctx:      ctx,
		cancel:   cancel,
		ch:       make(chan pkgaudit.Event, 64),
		stop:     make(chan struct{}),
		cooldown: make(map[string]time.Time, 64),
	}
	d.client = d.newWebhookClient(cfg.Timeout)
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
	client := d.newWebhookClient(cfg.Timeout)

	d.mu.Lock()
	if d.closed {
		d.mu.Unlock()
		client.CloseIdleConnections()
		return
	}
	oldClient := d.client
	d.cfg = cfg
	d.actions = actSet
	d.client = client
	if !d.started && cfg.Enabled && (cfg.WebhookURL != "" || cfg.SyslogAddr != "") {
		d.started = true
		d.wg.Add(1)
		go d.loop()
	}
	d.mu.Unlock()

	if oldClient != nil {
		oldClient.CloseIdleConnections()
	}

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
	enabled := !d.closed && d.cfg.Enabled && (d.cfg.WebhookURL != "" || d.cfg.SyslogAddr != "")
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
	reqCtx, cancel := context.WithTimeout(d.ctx, cfg.Timeout)
	defer cancel()
	req, err := http.NewRequestWithContext(reqCtx, http.MethodPost, cfg.WebhookURL, bytes.NewReader(raw))
	if err != nil {
		return sanitizeWebhookError(cfg.WebhookURL, err)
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
		return sanitizeWebhookError(cfg.WebhookURL, err)
	}
	_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 4096))
	_ = resp.Body.Close()
	if resp.StatusCode >= 300 {
		return fmt.Errorf("webhook %s returned HTTP %d", redactWebhookURL(cfg.WebhookURL), resp.StatusCode)
	}
	return nil
}

func (d *Dispatcher) sendSyslog(ev pkgaudit.Event, cfg config.NotifyConfig) error {
	addr := strings.TrimSpace(cfg.SyslogAddr)
	if _, _, err := net.SplitHostPort(addr); err != nil {
		addr = net.JoinHostPort(strings.Trim(addr, "[]"), "514")
	}
	ctx, cancel := context.WithTimeout(d.ctx, cfg.Timeout)
	defer cancel()

	conn, err := d.safeDialContext(ctx, "udp", addr)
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
		c := d.client
		d.mu.Unlock()
		d.cancel()
		close(d.stop)
		d.wg.Wait()
		if c != nil {
			c.CloseIdleConnections()
		}
	})
}
