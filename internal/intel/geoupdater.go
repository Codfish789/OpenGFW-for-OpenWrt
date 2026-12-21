// SPDX-License-Identifier: LicenseRef-MITNC-1.0

package intel

import (
	"context"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/url"
	"os"
	posixpath "path"
	"path/filepath"
	"strings"
	"sync"
	"time"
)

const maxGeoDownloadBytes = 48 * 1024 * 1024 // 48 MB safety bound

// DefaultGeoIPMirrors lists reliable global & China-accessible mirrors for V2Ray geoip.dat
// (contains ISO country/region codes plus service categories like cloudflare/google/telegram/netflix).
var DefaultGeoIPMirrors = []string{
	"https://cdn.jsdelivr.net/gh/Loyalsoldier/v2ray-rules-dat@release/geoip.dat",
	"https://fastly.jsdelivr.net/gh/Loyalsoldier/v2ray-rules-dat@release/geoip.dat",
	"https://github.com/Loyalsoldier/v2ray-rules-dat/releases/latest/download/geoip.dat",
}

// DefaultGeoSiteMirrors lists reliable global & China-accessible mirrors for V2Ray geosite.dat.
var DefaultGeoSiteMirrors = []string{
	"https://cdn.jsdelivr.net/gh/Loyalsoldier/v2ray-rules-dat@release/geosite.dat",
	"https://fastly.jsdelivr.net/gh/Loyalsoldier/v2ray-rules-dat@release/geosite.dat",
	"https://github.com/Loyalsoldier/v2ray-rules-dat/releases/latest/download/geosite.dat",
}

// GeoUpdateResult reports the outcome of a manual or scheduled GeoIP/GeoSite update.
type GeoUpdateResult struct {
	Updated       bool   `json:"updated"`
	GeoIPPath     string `json:"geoip_path,omitempty"`
	GeoIPCodes    int    `json:"geoip_codes"`
	GeoIPBytes    int64  `json:"geoip_bytes"`
	GeoIPSource   string `json:"geoip_source,omitempty"`
	GeoSitePath   string `json:"geosite_path,omitempty"`
	GeoSiteTags   int    `json:"geosite_tags"`
	GeoSiteBytes  int64  `json:"geosite_bytes"`
	GeoSiteSource string `json:"geosite_source,omitempty"`
	UpdatedAt     string `json:"updated_at"`
	Error         string `json:"error,omitempty"`
}

// GeoUpdater downloads, cryptographically/structurally validates (protobuf decode),
// atomically swaps on disk, and hot-reloads geoip.dat and geosite.dat on schedule or on demand.
type GeoUpdater struct {
	hub                *Hub
	protectedDial      DialFunc
	logger             *slog.Logger
	allowInsecureLocal bool // test-only hook for httptest loopback servers

	mu       sync.Mutex
	updating bool
	lastErr  string
}

// NewGeoUpdater constructs a background/on-demand GeoIP & GeoSite updater.
func NewGeoUpdater(hub *Hub, protectedDial DialFunc, logger *slog.Logger) *GeoUpdater {
	if logger == nil {
		logger = slog.Default()
	}
	return &GeoUpdater{
		hub:           hub,
		protectedDial: protectedDial,
		logger:        logger,
	}
}

// Start runs the periodic auto-update scheduler in the background until ctx is cancelled.
func (u *GeoUpdater) Start(ctx context.Context) {
	if u == nil || u.hub == nil {
		return
	}
	go func() {
		// Short startup delay so dataplane & DNS settle first.
		select {
		case <-ctx.Done():
			return
		case <-time.After(8 * time.Second):
		}
		u.checkAndUpdateIfDue(ctx)

		ticker := time.NewTicker(6 * time.Hour)
		defer ticker.Stop()
		for {
			select {
			case <-ctx.Done():
				return
			case <-ticker.C:
				u.checkAndUpdateIfDue(ctx)
			}
		}
	}()
}

func (u *GeoUpdater) checkAndUpdateIfDue(ctx context.Context) {
	cfg := u.hub.GeoUpdateConfig()
	if !cfg.AutoUpdate {
		return
	}
	interval := cfg.Interval
	if interval < time.Hour {
		interval = 7 * 24 * time.Hour
	}
	geoIPPath := cfg.GeoIPPath
	if geoIPPath == "" {
		geoIPPath = "/etc/opengfw/geoip.dat"
	}
	geoSitePath := cfg.GeoSitePath
	if geoSitePath == "" {
		geoSitePath = "/etc/opengfw/geosite.dat"
	}
	if !fileNeedsRefresh(geoIPPath, interval) && !fileNeedsRefresh(geoSitePath, interval) {
		return
	}
	u.logger.Info("scheduled geoip/geosite auto-update triggered",
		slog.String("geoip_path", cfg.GeoIPPath),
		slog.String("geosite_path", cfg.GeoSitePath),
		slog.Duration("interval", interval))
	res := u.UpdateNow(ctx)
	if res.Error != "" {
		u.logger.Warn("scheduled geoip/geosite auto-update failed", slog.String("err", res.Error))
	} else {
		u.logger.Info("scheduled geoip/geosite auto-update completed",
			slog.Int("geoip_codes", res.GeoIPCodes),
			slog.Int("geosite_tags", res.GeoSiteTags))
	}
}

func fileNeedsRefresh(path string, maxAge time.Duration) bool {
	if strings.TrimSpace(path) == "" {
		return false
	}
	st, err := os.Stat(path)
	if err != nil || st.Size() < 1024 {
		return true
	}
	return time.Since(st.ModTime()) >= maxAge
}

// UpdateNow immediately downloads the latest geoip.dat (and geosite.dat if configured),
// validates protobuf integrity before replacing live files, and hot-reloads Intel Hub.
func (u *GeoUpdater) UpdateNow(ctx context.Context) GeoUpdateResult {
	res := GeoUpdateResult{UpdatedAt: time.Now().UTC().Format(time.RFC3339)}
	if u == nil || u.hub == nil {
		res.Error = "geo updater unavailable"
		return res
	}
	u.mu.Lock()
	if u.updating {
		u.mu.Unlock()
		res.Error = "update already in progress"
		return res
	}
	u.updating = true
	u.mu.Unlock()
	defer func() {
		u.mu.Lock()
		u.updating = false
		u.lastErr = res.Error
		u.mu.Unlock()
		u.hub.SetGeoLastUpdateError(res.Error)
	}()

	cfg := u.hub.GeoUpdateConfig()
	geoIPPath := cfg.GeoIPPath
	if geoIPPath == "" {
		geoIPPath = "/etc/opengfw/geoip.dat"
	}
	geoSitePath := cfg.GeoSitePath
	if geoSitePath == "" {
		geoSitePath = "/etc/opengfw/geosite.dat"
	}
	if err := validateGeoPathInternal(geoIPPath, u.allowInsecureLocal); err != nil {
		res.Error = fmt.Sprintf("unsafe geoip_file path: %v", err)
		return res
	}
	if err := validateGeoPathInternal(geoSitePath, u.allowInsecureLocal); err != nil {
		res.Error = fmt.Sprintf("unsafe geosite_file path: %v", err)
		return res
	}

	geoIPURLs := buildMirrorList(cfg.GeoIPURL, DefaultGeoIPMirrors)
	geoSiteURLs := buildMirrorList(cfg.GeoSiteURL, DefaultGeoSiteMirrors)

	ipBytes, ipSrc, err := u.downloadAndValidate(ctx, geoIPURLs, func(b []byte) (int, error) {
		if len(b) < 16 {
			return 0, fmt.Errorf("geoip.dat too small (%d bytes)", len(b))
		}
		db, err := ParseGeoIPData(b)
		if err != nil {
			return 0, err
		}
		if err := db.ValidateContent(); err != nil {
			return 0, err
		}
		return db.CodesCount(), nil
	})
	if err != nil {
		res.Error = fmt.Sprintf("geoip update failed: %v", err)
		return res
	}
	if err := atomicWriteFile(geoIPPath, ipBytes, u.allowInsecureLocal); err != nil {
		res.Error = fmt.Sprintf("write geoip.dat: %v", err)
		return res
	}
	res.GeoIPPath = geoIPPath
	res.GeoIPBytes = int64(len(ipBytes))
	res.GeoIPSource = ipSrc
	ipBytes = nil // release buffer before downloading geosite.dat on RAM-constrained routers

	// Download geosite.dat best-effort alongside geoip.dat.
	siteBytes, siteSrc, siteErr := u.downloadAndValidate(ctx, geoSiteURLs, func(b []byte) (int, error) {
		if len(b) < 16 {
			return 0, fmt.Errorf("geosite.dat too small (%d bytes)", len(b))
		}
		db, err := ParseGeoSiteData(b)
		if err != nil {
			return 0, err
		}
		if err := db.ValidateContent(); err != nil {
			return 0, err
		}
		return db.TagsCount(), nil
	})
	if siteErr == nil {
		if err := atomicWriteFile(geoSitePath, siteBytes, u.allowInsecureLocal); err != nil {
			res.Error = fmt.Sprintf("write geosite.dat: %v", err)
			return res
		}
		res.GeoSitePath = geoSitePath
		res.GeoSiteBytes = int64(len(siteBytes))
		res.GeoSiteSource = siteSrc
		siteBytes = nil
	} else {
		// Retain any existing geosite.dat if present, and surface the partial error so
		// operators know geosite.dat failed rather than reporting silent total success.
		res.Error = fmt.Sprintf("geosite update failed (geoip updated): %v", siteErr)
		if _, stErr := os.Stat(geoSitePath); stErr != nil {
			geoSitePath = ""
		}
	}

	if err := u.hub.ReloadGeoData(geoIPPath, geoSitePath); err != nil {
		res.Error = fmt.Sprintf("reload geo data: %v", err)
		return res
	}
	st := u.hub.GeoStats()
	res.Updated = true
	res.GeoIPCodes = st.GeoIPCodes
	res.GeoSiteTags = st.GeoSiteTags
	res.UpdatedAt = time.Now().UTC().Format(time.RFC3339)
	return res
}

func buildMirrorList(custom string, defaults []string) []string {
	if c := strings.TrimSpace(custom); c != "" {
		// Respect explicit custom/private mirror configuration without silently falling back
		// to external public CDNs on error.
		return []string{c}
	}
	urls := make([]string, 0, len(defaults))
	seen := make(map[string]struct{}, len(defaults))
	for _, d := range defaults {
		if _, ok := seen[d]; !ok {
			urls = append(urls, d)
			seen[d] = struct{}{}
		}
	}
	return urls
}

func redactGeoURL(raw string) string {
	u, err := url.Parse(strings.TrimSpace(raw))
	if err != nil || u.Host == "" {
		return "<invalid-url>"
	}
	base := posixpath.Base(u.Path)
	if base == "" || base == "." || base == "/" {
		return u.Scheme + "://" + u.Host + "/<redacted>"
	}
	return u.Scheme + "://" + u.Host + "/.../" + base
}

// ValidateGeoPath ensures GeoIP/GeoSite output paths stay strictly within allowed
// router data directories (/etc/opengfw/*.dat or /var/etc/opengfw/*.dat, excluding /etc/opengfw/models/)
// and cannot traverse or follow symlinks outside them.
func ValidateGeoPath(rawPath string) error {
	return validateGeoPathInternal(rawPath, false)
}

func resolveDeepestAncestor(path string) (string, error) {
	cur := path
	var tail []string
	for {
		resolved, err := filepath.EvalSymlinks(cur)
		if err == nil {
			for i := len(tail) - 1; i >= 0; i-- {
				resolved = filepath.Join(resolved, tail[i])
			}
			return resolved, nil
		}
		parent := filepath.Dir(cur)
		if parent == cur {
			return "", err
		}
		tail = append(tail, filepath.Base(cur))
		cur = parent
	}
}

func validateGeoPathInternal(rawPath string, allowTemp bool) error {
	rawPath = strings.TrimSpace(rawPath)
	if rawPath == "" {
		return fmt.Errorf("empty path")
	}
	if strings.Contains(rawPath, "\x00") {
		return fmt.Errorf("null byte in path")
	}
	for _, seg := range strings.FieldsFunc(rawPath, func(r rune) bool { return r == '/' || r == '\\' }) {
		if seg == ".." {
			return fmt.Errorf("path traversal '..' is not allowed")
		}
	}
	if !strings.HasSuffix(strings.ToLower(rawPath), ".dat") {
		return fmt.Errorf("geo file must have .dat extension: %q", rawPath)
	}
	if fi, err := os.Lstat(rawPath); err == nil && (fi.Mode()&os.ModeSymlink) != 0 {
		return fmt.Errorf("symlink target is not allowed: %q", rawPath)
	}
	// Handle POSIX router paths consistently across Linux and Windows test hosts.
	if strings.HasPrefix(rawPath, "/") {
		p := posixpath.Clean(rawPath)
		if strings.HasPrefix(p, "/etc/opengfw/models/") {
			return fmt.Errorf("path %q must not target /etc/opengfw/models/", rawPath)
		}
		allowedPosix := []string{"/etc/opengfw/", "/var/etc/opengfw/"}
		if allowTemp {
			allowedPosix = append(allowedPosix, "/tmp/")
		}
		inAllowed := false
		for _, prefix := range allowedPosix {
			if strings.HasPrefix(p, prefix) && len(p) > len(prefix) {
				inAllowed = true
				break
			}
		}
		if !inAllowed {
			return fmt.Errorf("path %q outside allowed directories (/etc/opengfw, /var/etc/opengfw)", rawPath)
		}
		if resolvedDir, err := resolveDeepestAncestor(filepath.Dir(p)); err == nil {
			resolved := filepath.ToSlash(filepath.Join(resolvedDir, filepath.Base(p)))
			if strings.HasPrefix(resolved, "/etc/opengfw/models/") {
				return fmt.Errorf("resolved path %q must not target /etc/opengfw/models/", resolved)
			}
			okResolved := false
			for _, prefix := range allowedPosix {
				root := strings.TrimSuffix(prefix, "/")
				if rr, err := resolveDeepestAncestor(root); err == nil {
					root = filepath.ToSlash(rr)
				}
				if strings.HasPrefix(resolved, root+"/") {
					okResolved = true
					break
				}
			}
			if !okResolved {
				return fmt.Errorf("resolved path %q escapes allowed directories", resolved)
			}
		}
		return nil
	}

	clean := filepath.Clean(rawPath)
	if !filepath.IsAbs(clean) {
		return fmt.Errorf("path must be absolute: %q", rawPath)
	}
	if allowTemp {
		if resolvedDir, err := resolveDeepestAncestor(filepath.Dir(clean)); err == nil {
			clean = filepath.Join(resolvedDir, filepath.Base(clean))
		}
		tempRoot := filepath.Clean(os.TempDir())
		if resolvedRoot, err := filepath.EvalSymlinks(tempRoot); err == nil {
			tempRoot = resolvedRoot
		}
		if pathWithinDir(clean, tempRoot) {
			return nil
		}
	}
	return fmt.Errorf("path %q outside allowed directories (/etc/opengfw, /var/etc/opengfw)", rawPath)
}

func pathWithinDir(target, dir string) bool {
	rel, err := filepath.Rel(dir, target)
	if err != nil {
		return false
	}
	return rel != "." && rel != ".." && !strings.HasPrefix(rel, ".."+string(filepath.Separator))
}

func isBlockedSSRFIP(ip net.IP) bool {
	if ip == nil {
		return true
	}
	if ip.IsLoopback() || ip.IsPrivate() || ip.IsLinkLocalUnicast() || ip.IsLinkLocalMulticast() || ip.IsMulticast() || ip.IsUnspecified() {
		return true
	}
	if ip4 := ip.To4(); ip4 != nil {
		if ip4[0] == 100 && ip4[1] >= 64 && ip4[1] <= 127 {
			return true // CGNAT 100.64.0.0/10
		}
		if ip4[0] == 0 || ip4[0] >= 240 {
			return true // 0.0.0.0/8 and 240.0.0.0/4 reserved
		}
		if ip4[0] == 198 && (ip4[1] == 18 || ip4[1] == 19) {
			return true // 198.18.0.0/15 benchmark
		}
		if ip4[0] == 192 && ip4[1] == 0 && (ip4[2] == 0 || ip4[2] == 2) {
			return true // IETF protocol / TEST-NET-1
		}
		if (ip4[0] == 198 && ip4[1] == 51 && ip4[2] == 100) || (ip4[0] == 203 && ip4[1] == 0 && ip4[2] == 113) {
			return true // TEST-NET-2 / TEST-NET-3
		}
		return false
	}
	ip16 := ip.To16()
	if len(ip16) == 16 {
		// NAT64 64:ff9b::/96 (can encapsulate private IPv4), 6to4 2002::/16, Teredo 2001::/32,
		// doc 2001:db8::/32, and deprecated IPv4-compatible IPv6 ::/96.
		if ip16[0] == 0x00 && ip16[1] == 0x64 && ip16[2] == 0xff && ip16[3] == 0x9b {
			return true
		}
		if ip16[0] == 0x20 && ip16[1] == 0x02 {
			return true
		}
		if ip16[0] == 0x20 && ip16[1] == 0x01 && ip16[2] == 0x00 && ip16[3] == 0x00 {
			return true
		}
		if ip16[0] == 0x20 && ip16[1] == 0x01 && ip16[2] == 0x0d && ip16[3] == 0xb8 {
			return true
		}
		allZero96 := true
		for i := 0; i < 12; i++ {
			if ip16[i] != 0 {
				allZero96 = false
				break
			}
		}
		if allZero96 {
			return true
		}
	}
	return false
}

func (u *GeoUpdater) validateDownloadURL(rawURL string) (*url.URL, error) {
	parsed, err := url.Parse(strings.TrimSpace(rawURL))
	if err != nil {
		return nil, err
	}
	scheme := strings.ToLower(parsed.Scheme)
	if !u.allowInsecureLocal {
		if scheme != "https" {
			return nil, fmt.Errorf("refusing non-HTTPS geo URL %q", rawURL)
		}
	} else if scheme != "https" && scheme != "http" {
		return nil, fmt.Errorf("unsupported URL scheme %q", scheme)
	}
	host := parsed.Hostname()
	if host == "" {
		return nil, fmt.Errorf("empty host in URL %q", rawURL)
	}
	if !u.allowInsecureLocal {
		if strings.EqualFold(host, "localhost") || strings.HasSuffix(strings.ToLower(host), ".localhost") {
			return nil, fmt.Errorf("refusing loopback geo host %q", host)
		}
		if ip := net.ParseIP(host); ip != nil && isBlockedSSRFIP(ip) {
			return nil, fmt.Errorf("refusing private/loopback geo IP %q", host)
		}
	}
	return parsed, nil
}

func (u *GeoUpdater) safeDialContext(ctx context.Context, network, address string) (net.Conn, error) {
	baseDial := u.protectedDial
	if baseDial == nil {
		d := &net.Dialer{Timeout: 10 * time.Second, KeepAlive: 30 * time.Second}
		baseDial = d.DialContext
	}
	if u.allowInsecureLocal {
		return baseDial(ctx, network, address)
	}
	host, port, err := net.SplitHostPort(address)
	if err != nil {
		return nil, err
	}
	if ip := net.ParseIP(host); ip != nil {
		if isBlockedSSRFIP(ip) {
			return nil, fmt.Errorf("blocked SSRF dial to private/loopback IP %s", ip.String())
		}
		return baseDial(ctx, network, net.JoinHostPort(ip.String(), port))
	}
	resolver := &net.Resolver{
		PreferGo: true,
		Dial: func(dctx context.Context, dnet, daddr string) (net.Conn, error) {
			return baseDial(dctx, dnet, daddr)
		},
	}
	ips, err := resolver.LookupIPAddr(ctx, host)
	if err != nil {
		return nil, err
	}
	var lastErr error
	for _, ipa := range ips {
		if isBlockedSSRFIP(ipa.IP) {
			lastErr = fmt.Errorf("blocked SSRF dial to resolved private/loopback IP %s for %s", ipa.IP.String(), host)
			continue
		}
		conn, dialErr := baseDial(ctx, network, net.JoinHostPort(ipa.IP.String(), port))
		if dialErr == nil {
			return conn, nil
		}
		lastErr = dialErr
	}
	if lastErr == nil {
		lastErr = fmt.Errorf("no public IP resolved for %s", host)
	}
	return nil, lastErr
}

func (u *GeoUpdater) downloadAndValidate(ctx context.Context, urls []string, validate func([]byte) (int, error)) ([]byte, string, error) {
	tr := &http.Transport{
		Proxy:                 nil, // Never honor ambient HTTP(S)_PROXY env vars (prevents SSRF proxy bypass).
		TLSHandshakeTimeout:   10 * time.Second,
		ResponseHeaderTimeout: 15 * time.Second,
		DialContext:           u.safeDialContext,
	}
	defer tr.CloseIdleConnections()
	client := &http.Client{
		Transport: tr,
		Timeout:   60 * time.Second,
		CheckRedirect: func(req *http.Request, via []*http.Request) error {
			if len(via) >= 5 {
				return fmt.Errorf("stopped after 5 redirects")
			}
			if _, err := u.validateDownloadURL(req.URL.String()); err != nil {
				return fmt.Errorf("blocked redirect target: %w", err)
			}
			return nil
		},
	}

	var lastErr error
	for _, rawURL := range urls {
		safeLabel := redactGeoURL(rawURL)
		if _, err := u.validateDownloadURL(rawURL); err != nil {
			lastErr = fmt.Errorf("invalid geo URL %s: %v", safeLabel, err)
			continue
		}
		req, err := http.NewRequestWithContext(ctx, http.MethodGet, rawURL, nil)
		if err != nil {
			lastErr = fmt.Errorf("build request for %s", safeLabel)
			continue
		}
		req.Header.Set("User-Agent", "OpenGFW-for-OpenWrt/GeoUpdater")
		resp, err := client.Do(req)
		if err != nil {
			lastErr = fmt.Errorf("fetch %s: %s", safeLabel, strings.ReplaceAll(err.Error(), rawURL, safeLabel))
			continue
		}
		if resp.StatusCode != http.StatusOK {
			_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 4096))
			_ = resp.Body.Close()
			lastErr = fmt.Errorf("HTTP %d from %s", resp.StatusCode, safeLabel)
			continue
		}
		if resp.ContentLength > maxGeoDownloadBytes {
			_ = resp.Body.Close()
			lastErr = fmt.Errorf("file content-length %d exceeds %d byte cap from %s", resp.ContentLength, maxGeoDownloadBytes, safeLabel)
			continue
		}
		data, readErr := io.ReadAll(io.LimitReader(resp.Body, maxGeoDownloadBytes+1))
		_ = resp.Body.Close()
		if readErr != nil {
			lastErr = fmt.Errorf("read %s: %w", safeLabel, readErr)
			continue
		}
		if len(data) > maxGeoDownloadBytes {
			lastErr = fmt.Errorf("file exceeds %d byte cap from %s", maxGeoDownloadBytes, safeLabel)
			continue
		}
		if _, valErr := validate(data); valErr != nil {
			lastErr = fmt.Errorf("invalid payload from %s: %w", safeLabel, valErr)
			continue
		}
		return data, safeLabel, nil
	}
	if lastErr == nil {
		lastErr = fmt.Errorf("no valid download URLs configured")
	}
	return nil, "", lastErr
}

func atomicWriteFile(path string, data []byte, allowTemp bool) error {
	if err := validateGeoPathInternal(path, allowTemp); err != nil {
		return err
	}
	dir := filepath.Dir(path)
	if err := os.MkdirAll(dir, 0o755); err != nil {
		return err
	}
	f, err := os.CreateTemp(dir, ".opengfw-geo-*.tmp")
	if err != nil {
		return err
	}
	tmp := f.Name()
	if _, err := f.Write(data); err != nil {
		_ = f.Close()
		_ = os.Remove(tmp)
		return err
	}
	if err := f.Chmod(0o644); err != nil {
		_ = f.Close()
		_ = os.Remove(tmp)
		return err
	}
	if err := f.Close(); err != nil {
		_ = os.Remove(tmp)
		return err
	}
	if err := os.Rename(tmp, path); err != nil {
		_ = os.Remove(tmp)
		return err
	}
	return nil
}
