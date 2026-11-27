// SPDX-License-Identifier: GPL-3.0-or-later

package intel

import (
	"context"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"os"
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
	hub           *Hub
	protectedDial DialFunc
	logger        *slog.Logger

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
	if !fileNeedsRefresh(cfg.GeoIPPath, interval) && (cfg.GeoSitePath == "" || !fileNeedsRefresh(cfg.GeoSitePath, interval)) {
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
		if db.CodesCount() < 1 {
			return 0, fmt.Errorf("geoip.dat contains no country/category entries")
		}
		return db.CodesCount(), nil
	})
	if err != nil {
		res.Error = fmt.Sprintf("geoip update failed: %v", err)
		return res
	}
	if err := atomicWriteFile(geoIPPath, ipBytes); err != nil {
		res.Error = fmt.Sprintf("write geoip.dat: %v", err)
		return res
	}
	res.GeoIPPath = geoIPPath
	res.GeoIPBytes = int64(len(ipBytes))
	res.GeoIPSource = ipSrc

	// Download geosite.dat best-effort alongside geoip.dat.
	siteBytes, siteSrc, siteErr := u.downloadAndValidate(ctx, geoSiteURLs, func(b []byte) (int, error) {
		if len(b) < 16 {
			return 0, fmt.Errorf("geosite.dat too small (%d bytes)", len(b))
		}
		db, err := ParseGeoSiteData(b)
		if err != nil {
			return 0, err
		}
		if db.TagsCount() < 1 {
			return 0, fmt.Errorf("geosite.dat contains no domain tag entries")
		}
		return db.TagsCount(), nil
	})
	if siteErr == nil {
		if err := atomicWriteFile(geoSitePath, siteBytes); err == nil {
			res.GeoSitePath = geoSitePath
			res.GeoSiteBytes = int64(len(siteBytes))
			res.GeoSiteSource = siteSrc
		}
	} else {
		// Retain any existing geosite.dat if present.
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
	var urls []string
	seen := make(map[string]struct{})
	if c := strings.TrimSpace(custom); c != "" {
		urls = append(urls, c)
		seen[c] = struct{}{}
	}
	for _, d := range defaults {
		if _, ok := seen[d]; !ok {
			urls = append(urls, d)
			seen[d] = struct{}{}
		}
	}
	return urls
}

func (u *GeoUpdater) downloadAndValidate(ctx context.Context, urls []string, validate func([]byte) (int, error)) ([]byte, string, error) {
	tr := &http.Transport{
		Proxy:                 http.ProxyFromEnvironment,
		TLSHandshakeTimeout:   10 * time.Second,
		ResponseHeaderTimeout: 15 * time.Second,
	}
	if u.protectedDial != nil {
		tr.DialContext = u.protectedDial
	}
	client := &http.Client{
		Transport: tr,
		Timeout:   60 * time.Second,
	}

	var lastErr error
	for _, rawURL := range urls {
		if !strings.HasPrefix(rawURL, "https://") && !strings.HasPrefix(rawURL, "http://") {
			continue
		}
		req, err := http.NewRequestWithContext(ctx, http.MethodGet, rawURL, nil)
		if err != nil {
			lastErr = err
			continue
		}
		req.Header.Set("User-Agent", "OpenGFW-for-OpenWrt/GeoUpdater")
		resp, err := client.Do(req)
		if err != nil {
			lastErr = err
			continue
		}
		data, readErr := io.ReadAll(io.LimitReader(resp.Body, maxGeoDownloadBytes+1))
		_ = resp.Body.Close()
		if readErr != nil {
			lastErr = readErr
			continue
		}
		if resp.StatusCode != http.StatusOK {
			lastErr = fmt.Errorf("HTTP %d from %s", resp.StatusCode, rawURL)
			continue
		}
		if len(data) > maxGeoDownloadBytes {
			lastErr = fmt.Errorf("file exceeds %d byte cap from %s", maxGeoDownloadBytes, rawURL)
			continue
		}
		if _, valErr := validate(data); valErr != nil {
			lastErr = fmt.Errorf("invalid payload from %s: %w", rawURL, valErr)
			continue
		}
		return data, rawURL, nil
	}
	if lastErr == nil {
		lastErr = fmt.Errorf("no valid download URLs configured")
	}
	return nil, "", lastErr
}

func atomicWriteFile(path string, data []byte) error {
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		return err
	}
	tmp := path + ".tmp"
	if err := os.WriteFile(tmp, data, 0o644); err != nil {
		return err
	}
	if err := os.Rename(tmp, path); err != nil {
		_ = os.Remove(tmp)
		return err
	}
	return nil
}
