// SPDX-License-Identifier: LicenseRef-MITNC-1.0

package main

import (
	"bytes"
	"context"
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/url"
	"os"
	"os/exec"
	"os/signal"
	"runtime"
	"strings"
	"sync"
	"syscall"
	"time"

	"github.com/Codfish789/OpenGFW-for-OpenWrt/internal/analyzers"
	"github.com/Codfish789/OpenGFW-for-OpenWrt/internal/api"
	"github.com/Codfish789/OpenGFW-for-OpenWrt/internal/audit"
	"github.com/Codfish789/OpenGFW-for-OpenWrt/internal/classifier"
	"github.com/Codfish789/OpenGFW-for-OpenWrt/internal/config"
	"github.com/Codfish789/OpenGFW-for-OpenWrt/internal/dataplane"
	"github.com/Codfish789/OpenGFW-for-OpenWrt/internal/engine"
	"github.com/Codfish789/OpenGFW-for-OpenWrt/internal/i18n"
	"github.com/Codfish789/OpenGFW-for-OpenWrt/internal/intel"
	"github.com/Codfish789/OpenGFW-for-OpenWrt/internal/ml"
	"github.com/Codfish789/OpenGFW-for-OpenWrt/internal/modifiers"
	"github.com/Codfish789/OpenGFW-for-OpenWrt/internal/notify"
	"github.com/Codfish789/OpenGFW-for-OpenWrt/internal/policy"
	"github.com/Codfish789/OpenGFW-for-OpenWrt/internal/routing"
	pkgml "github.com/Codfish789/OpenGFW-for-OpenWrt/pkg/ml"
	pkgmod "github.com/Codfish789/OpenGFW-for-OpenWrt/pkg/modifier"
	pkgpolicy "github.com/Codfish789/OpenGFW-for-OpenWrt/pkg/policy"
	"github.com/Codfish789/OpenGFW-for-OpenWrt/pkg/protocol"
)

var (
	Version   = "0.8.0"
	GitCommit = "dev"
	BuildDate = "unknown"
)

func main() {
	if len(os.Args) < 2 {
		usage()
		os.Exit(2)
	}

	sub := os.Args[1]
	args := os.Args[2:]
	var err error
	switch sub {
	case "run":
		err = cmdRun(args)
	case "validate":
		err = cmdValidate(args)
	case "ctl":
		err = cmdCtl(args)
	case "ml-activate":
		err = cmdMLActivate(args)
	case "version", "-v", "--version":
		fmt.Printf("opengfwd %s (commit=%s built=%s go=%s %s/%s)\n",
			Version, GitCommit, BuildDate, runtime.Version(), runtime.GOOS, runtime.GOARCH)
		return
	case "help", "-h", "--help":
		usage()
		return
	default:
		fmt.Fprintf(os.Stderr, "%s\n\n", i18n.T(i18n.Detect(), "cli.unknown", sub))
		usage()
		os.Exit(2)
	}
	if err != nil {
		fmt.Fprintf(os.Stderr, "error: %v\n", err)
		os.Exit(1)
	}
}

func cmdMLActivate(args []string) error {
	fs := flag.NewFlagSet("ml-activate", flag.ContinueOnError)
	bundlePath := fs.String("bundle", "/etc/opengfw/models/opengfw_model.ogml2", "Path to signed .ogml2 bundle")
	pubKeyPath := fs.String("pubkey", "/etc/opengfw/models/opengfw_ml_pub.pem", "Path to Ed25519 public key PEM")
	activeDir := fs.String("active-dir", "/var/run/opengfw-ml/active", "Target active runtime directory")
	allowUnsigned := fs.Bool("allow-unsigned", false, "Allow activating unsigned .ogml2 bundle (dev only)")
	if err := fs.Parse(args); err != nil {
		return err
	}
	act, err := pkgml.VerifyAndActivateBundle(*bundlePath, *pubKeyPath, *activeDir, !*allowUnsigned)
	if err != nil {
		return err
	}
	out, _ := json.MarshalIndent(act, "", "  ")
	fmt.Println(string(out))
	return nil
}

func usage() {
	loc := i18n.Detect()
	fmt.Fprintf(os.Stderr, `%s

%s
  opengfwd run         -c <config.yaml> [-r <rules.yaml>]
  opengfwd validate    -c <config.yaml> [-r <rules.yaml>]
  opengfwd ml-activate --bundle <model.ogml2> [--pubkey <pub.pem>] [--active-dir <dir>] [--allow-unsigned]
  opengfwd ctl         [-s /var/run/opengfw.sock] <status|metrics|timeseries|geo|geo-update|geo-lookup <ip>|classifier|doctor|clients|audit|clear-audit|reload|sync-wan|routes|targets|blocklist|autolist [kind]|autolist-del <kind> <scope> <ip>|mode <smart|audit|strict>|ml-status|ml-config <mode> <shadow> [tier]|ml-proto-add <src_ip> <dst_ip> [note]|route-add <target> <dst_ip>|route-del <target> <key>|block-add <ip> [reason]|block-del <ip>|test>
  opengfwd version

%s
`, i18n.T(loc, "cli.title", Version), i18n.T(loc, "cli.usage"), i18n.T(loc, "cli.lang_tip"))
}

func newLogger(cfg config.AuditConfig) *slog.Logger {
	var lvl slog.Level
	switch strings.ToLower(cfg.LogLevel) {
	case "debug":
		lvl = slog.LevelDebug
	case "warn", "warning":
		lvl = slog.LevelWarn
	case "error":
		lvl = slog.LevelError
	default:
		lvl = slog.LevelInfo
	}
	opts := &slog.HandlerOptions{Level: lvl}
	if cfg.JSONLogs {
		return slog.New(slog.NewJSONHandler(os.Stderr, opts))
	}
	return slog.New(slog.NewTextHandler(os.Stderr, opts))
}

func loadAndCompilePolicy(
	cfg *config.Config,
	rulesPath string,
	intelHub *intel.Hub,
	clsEng *classifier.Engine,
	logger *slog.Logger,
	compileOpts ...policy.CompileOptions,
) (*policy.ExprEngine, error) {
	if rulesPath == "" {
		rulesPath = cfg.RulesFile
	}
	specs, err := policy.LoadRulesYAML(rulesPath)
	if err != nil {
		return nil, err
	}

	// Cross-check that every rule referencing route_target maps to a defined WAN target.
	validTargets := make(map[string]struct{}, len(cfg.Routing.Targets))
	for _, t := range cfg.Routing.Targets {
		validTargets[t.Name] = struct{}{}
	}
	for _, r := range specs {
		if r.Enabled != nil && !*r.Enabled {
			continue
		}
		if strings.EqualFold(r.Action, "route") {
			if _, ok := validTargets[strings.TrimSpace(r.RouteTarget)]; !ok {
				return nil, fmt.Errorf("rule %q references undefined route_target %q", r.Name, r.RouteTarget)
			}
		}
	}

	mods := []pkgmod.Modifier{&modifiers.DNSRewriteModifier{}}
	var opts policy.CompileOptions
	if len(compileOpts) > 0 {
		opts = compileOpts[0]
	}
	if opts.MLMode == nil {
		mlMode := cfg.ML.Mode
		opts.MLMode = &mlMode
	}
	return policy.CompileWithOptions(specs, analyzers.DefaultRegistry(), mods, intelHub, clsEng, cfg.Mode, logger, opts)
}

func syncActivatedBundleMetadata(mlBridge *ml.Bridge, path string) {
	if mlBridge == nil || path == "" {
		return
	}
	if rawAct, err := os.ReadFile(path); err == nil {
		var act pkgml.ActivatedBundle
		if json.Unmarshal(rawAct, &act) == nil && act.BundleSHA256 != "" {
			mlBridge.SetBundleMetadata(act.BundleSHA256, act.Version)
		}
	}
}

// runtimeController serializes configuration reloads and ML config recompiles so
// candidate snapshots are fully validated BEFORE any live subsystem is mutated, and
// runtime mode switches (e.g. switching to audit mode) are never reverted accidentally.
type runtimeController struct {
	reloadMu      sync.Mutex
	polMu         sync.RWMutex
	cfgPath       string
	rulesPath     string
	activatedPath string

	curCfg        *config.Config
	diskMode      protocol.Mode
	curClassifier *classifier.Engine
	curPolicy     pkgpolicy.Engine

	pktIO        dataplane.PacketIO
	hub          *intel.Hub
	pbr          *routing.Manager
	auditRec     *audit.RingRecorder
	mlBridge     *ml.Bridge
	notifier     *notify.Dispatcher
	eng          *engine.Engine
	onModeChange func(protocol.Mode) error
	logger       *slog.Logger
}

func (rc *runtimeController) LANInterfaces() []string {
	rc.polMu.RLock()
	defer rc.polMu.RUnlock()
	if rc.curCfg == nil || len(rc.curCfg.IO.LANInterfaces) == 0 {
		return nil
	}
	return append([]string(nil), rc.curCfg.IO.LANInterfaces...)
}

func (rc *runtimeController) Policy() pkgpolicy.Engine {
	rc.polMu.RLock()
	defer rc.polMu.RUnlock()
	return rc.curPolicy
}

func (rc *runtimeController) Classifier() *classifier.Engine {
	rc.polMu.RLock()
	defer rc.polMu.RUnlock()
	return rc.curClassifier
}

// SetMode serializes runtime mode switches with Reload and OnMLConfigChange so concurrent
// policy recompiles never lose or overwrite a live mode switch.
func (rc *runtimeController) SetMode(mode protocol.Mode) (uint64, error) {
	rc.reloadMu.Lock()
	defer rc.reloadMu.Unlock()

	if rc.eng == nil {
		if pol := rc.Policy(); pol != nil {
			return 0, pol.SetMode(mode)
		}
		return 0, fmt.Errorf("policy engine unavailable")
	}
	epoch, err := rc.eng.SetMode(mode)
	// Always synchronize curCfg.Mode with the live engine policy mode even if post-switch
	// audit flushing returned a non-fatal warning (e.g. missing nf_conntrack_netlink).
	liveMode := mode
	if pol := rc.Policy(); pol != nil {
		liveMode = pol.Mode()
	}
	rc.polMu.Lock()
	if rc.curCfg != nil {
		cfgCopy := *rc.curCfg
		cfgCopy.Mode = liveMode
		rc.curCfg = &cfgCopy
	}
	rc.polMu.Unlock()
	if err != nil {
		return epoch, err
	}
	return epoch, nil
}

// Reload prepares and validates the entire candidate configuration, offline lists,
// Geo databases, Layer-2 classifier, PBR targets, and policy ruleset BEFORE committing
// any mutation to live subsystems.
func (rc *runtimeController) Reload() error {
	rc.reloadMu.Lock()
	defer rc.reloadMu.Unlock()

	newCfg, err := config.Load(rc.cfgPath)
	if err != nil {
		return err
	}
	// Preserve a live runtime mode override (e.g. switched via LuCI / API) across reloads
	// such as hotplug/list refreshes when the on-disk config mode did not change.
	rc.polMu.RLock()
	prevDiskMode := rc.diskMode
	var liveMode protocol.Mode
	if rc.curPolicy != nil {
		liveMode = rc.curPolicy.Mode()
	} else if rc.curCfg != nil {
		liveMode = rc.curCfg.Mode
	}
	rc.polMu.RUnlock()
	loadedDiskMode := newCfg.Mode
	if prevDiskMode != "" && liveMode != "" && loadedDiskMode == prevDiskMode && liveMode != prevDiskMode {
		newCfg.Mode = liveMode
	}

	if newCfg.Routing.Enabled {
		if err := routing.ValidateTargetsWithConfig(newCfg.Routing.Targets, newCfg.Routing.MarkMask, newCfg.Routing.AcceptMark, newCfg.Routing.DropMark); err != nil {
			return fmt.Errorf("validate routing targets: %w", err)
		}
	}

	var intelSnap *intel.ReloadSnapshot
	if rc.hub != nil {
		intelSnap, err = rc.hub.PrepareConfigReload(newCfg.Intel)
		if err != nil {
			return fmt.Errorf("prepare intel lists/geo snapshot: %w", err)
		}
	}
	newCls, err := classifier.NewEngine(newCfg.Classifier)
	if err != nil {
		return fmt.Errorf("reload layer-2 classifier: %w", err)
	}
	// Compile full policy BEFORE mutating live hub, pbr, mlBridge, or notifier,
	// passing candidate domain-list & ML-mode flags so analyzer activation matches the candidate snapshot!
	var cOpts policy.CompileOptions
	if intelSnap != nil {
		hasDom := intelSnap.HasDomainAccessLists()
		cOpts.HasDomainAccessLists = &hasDom
	}
	mlMode := newCfg.ML.Mode
	cOpts.MLMode = &mlMode
	newPol, err := loadAndCompilePolicy(newCfg, rc.rulesPath, rc.hub, newCls, rc.logger, cOpts)
	if err != nil {
		return fmt.Errorf("compile policy: %w", err)
	}

	// Candidate snapshot is 100% valid — apply kernel PBR and NFQUEUE route-mark table first.
	if rc.pbr != nil {
		if err := rc.pbr.ApplyConfig(newCfg.Routing); err != nil {
			return fmt.Errorf("apply routing config: %w", err)
		}
	}
	if syncer, ok := rc.pktIO.(dataplane.RouteMarkSyncer); ok {
		if err := syncer.SyncRouteMarks(newCfg.IO.RouteMarks); err != nil && rc.logger != nil {
			rc.logger.Warn("failed to sync NFQUEUE nftables route marks after reload", slog.Any("err", err))
		}
	}

	// Commit remaining in-memory subsystems atomically.
	if rc.hub != nil && intelSnap != nil {
		rc.hub.CommitConfigReload(intelSnap)
		wl := rc.hub.SnapshotWhitelistIPs()
		if wlSync, ok := rc.pktIO.(dataplane.WhitelistSyncer); ok {
			if err := wlSync.SyncWhitelist(wl.SrcV4, wl.SrcV6, wl.DstV4, wl.DstV6); err != nil && rc.logger != nil {
				rc.logger.Warn("failed to sync NFQUEUE kernel whitelist sets after reload", slog.Any("err", err))
			}
		}
		if macSync, ok := rc.pktIO.(dataplane.WhitelistMACSyncer); ok {
			if err := macSync.SyncWhitelistMACs(wl.SrcMACs); err != nil && rc.logger != nil {
				rc.logger.Warn("failed to sync dataplane MAC whitelist after reload", slog.Any("err", err))
			}
		}
	}
	if rc.mlBridge != nil {
		rc.mlBridge.UpdateConfig(newCfg.ML)
		syncActivatedBundleMetadata(rc.mlBridge, rc.activatedPath)
	}
	if rc.notifier != nil {
		rc.notifier.Reload(newCfg.Notify)
	}
	if rc.auditRec != nil {
		rc.auditRec.ConfigureEnforcedBlockLog(rc.logger, newCfg.Audit.LogEnforcedBlocks, newCfg.Audit.BlockLogInterval)
	}

	rc.polMu.Lock()
	rc.curCfg = newCfg
	rc.diskMode = loadedDiskMode
	rc.curClassifier = newCls
	rc.curPolicy = newPol
	rc.polMu.Unlock()

	if rc.eng != nil {
		oldMode, newMode, flushErr := rc.eng.SyncPolicyAndMode(newPol, newCls)
		if flushErr != nil && rc.logger != nil {
			rc.logger.Warn("reload audit state flush returned error", slog.Any("err", flushErr))
		}
		if newMode != oldMode && rc.onModeChange != nil {
			if mErr := rc.onModeChange(newMode); mErr != nil && rc.logger != nil {
				rc.logger.Warn("reload firewall mode sync failed", slog.String("mode", string(newMode)), slog.Any("err", mErr))
			}
		}
	}
	if rc.logger != nil {
		rc.logger.Info("configuration and ruleset hot-reloaded", slog.String("mode", string(newPol.Mode())))
	}
	return nil
}

// OnMLConfigChange recompiles the policy ruleset (activating/deactivating the ml analyzer)
// while strictly preserving the live runtime mode (e.g., if the user switched to audit mode)
// and using the latest reloaded configuration snapshot instead of stale startup config.
func (rc *runtimeController) OnMLConfigChange() {
	rc.reloadMu.Lock()
	defer rc.reloadMu.Unlock()

	rc.polMu.RLock()
	baseCfg := rc.curCfg
	cls := rc.curClassifier
	activePol := rc.curPolicy
	rc.polMu.RUnlock()

	if baseCfg == nil {
		return
	}
	cfgCopy := *baseCfg
	activeMode := cfgCopy.Mode
	if activePol != nil {
		activeMode = activePol.Mode()
	}
	cfgCopy.Mode = activeMode
	if rc.mlBridge != nil {
		syncActivatedBundleMetadata(rc.mlBridge, rc.activatedPath)
		cfgCopy.ML = rc.mlBridge.Config()
	}

	newPol, err := loadAndCompilePolicy(&cfgCopy, rc.rulesPath, rc.hub, cls, rc.logger)
	if err != nil {
		if rc.logger != nil {
			rc.logger.Warn("failed to recompile policy after ML config update", slog.Any("err", err))
		}
		return
	}
	newPol.SetMode(activeMode)

	rc.polMu.Lock()
	rc.curCfg = &cfgCopy
	rc.curPolicy = newPol
	rc.polMu.Unlock()
	if rc.eng != nil {
		rc.eng.UpdatePolicy(newPol)
	}
}

func cmdValidate(args []string) error {
	fs := flag.NewFlagSet("validate", flag.ExitOnError)
	cfgPath := fs.String("c", "/etc/opengfw/config.yaml", "path to config YAML")
	rulesPath := fs.String("r", "", "override rules YAML path")
	_ = fs.Parse(args)

	cfg, err := config.Load(*cfgPath)
	if err != nil {
		return err
	}
	logger := newLogger(cfg.Audit)
	hub := intel.NewHubDeferred(cfg.Intel, nil)
	if err := hub.ReloadLists(cfg.Intel.IPLists, cfg.Intel.DomainLists); err != nil {
		return fmt.Errorf("validate offline IP/domain lists: %w", err)
	}
	if err := hub.ReloadAccessLists(cfg.Intel.WhitelistEntries, cfg.Intel.BlacklistEntries, cfg.Intel.WhitelistFile, cfg.Intel.BlacklistFile); err != nil {
		return fmt.Errorf("validate global whitelist/blacklist: %w", err)
	}
	if err := hub.ReloadGeoData(cfg.Intel.GeoIPFile, cfg.Intel.GeoSiteFile); err != nil {
		return fmt.Errorf("validate geoip/geosite databases: %w", err)
	}
	clsEng, err := classifier.NewEngine(cfg.Classifier)
	if err != nil {
		return fmt.Errorf("validate layer-2 classifier rules: %w", err)
	}
	pol, err := loadAndCompilePolicy(cfg, *rulesPath, hub, clsEng, logger)
	if err != nil {
		return err
	}

	names := make([]string, 0, len(pol.ActiveAnalyzers()))
	for _, a := range pol.ActiveAnalyzers() {
		names = append(names, a.Name())
	}
	gs := hub.GeoStats()
	fmt.Println(i18n.T(i18n.Detect(), "cli.val_ok",
		pol.Mode(), len(cfg.Routing.Targets), gs.WhitelistIPs+gs.WhitelistDomains, gs.BlacklistIPs+gs.BlacklistDomains, names))
	return nil
}

func cmdRun(args []string) error {
	fs := flag.NewFlagSet("run", flag.ExitOnError)
	cfgPath := fs.String("c", "/etc/opengfw/config.yaml", "path to config YAML")
	rulesPath := fs.String("r", "", "override rules YAML path")
	_ = fs.Parse(args)

	cfg, err := config.Load(*cfgPath)
	if err != nil {
		return err
	}
	logger := newLogger(cfg.Audit)

	pktIO, err := dataplane.NewPacketIO(cfg.IO, logger)
	if err != nil {
		return fmt.Errorf("initialize dataplane: %w", err)
	}

	hub := intel.NewHubDeferred(cfg.Intel, pktIO.ProtectedDialContext)
	if err := hub.ReloadLists(cfg.Intel.IPLists, cfg.Intel.DomainLists); err != nil {
		_ = pktIO.Close()
		return fmt.Errorf("load offline IP/domain lists: %w", err)
	}
	if err := hub.ReloadAccessLists(cfg.Intel.WhitelistEntries, cfg.Intel.BlacklistEntries, cfg.Intel.WhitelistFile, cfg.Intel.BlacklistFile); err != nil {
		_ = pktIO.Close()
		return fmt.Errorf("load global whitelist/blacklist: %w", err)
	}
	wl := hub.SnapshotWhitelistIPs()
	if wlSync, ok := pktIO.(dataplane.WhitelistSyncer); ok {
		if err := wlSync.SyncWhitelist(wl.SrcV4, wl.SrcV6, wl.DstV4, wl.DstV6); err != nil {
			logger.Warn("failed to initialize dataplane kernel whitelist", slog.Any("err", err))
		}
	}
	if macSync, ok := pktIO.(dataplane.WhitelistMACSyncer); ok {
		if err := macSync.SyncWhitelistMACs(wl.SrcMACs); err != nil {
			logger.Warn("failed to initialize dataplane MAC whitelist", slog.Any("err", err))
		}
	}
	if err := hub.ReloadGeoData(cfg.Intel.GeoIPFile, cfg.Intel.GeoSiteFile); err != nil {
		_ = pktIO.Close()
		return fmt.Errorf("load geoip/geosite databases: %w", err)
	}
	auditRec := audit.NewRingRecorder(cfg.Audit.RingSize)
	auditRec.ConfigureEnforcedBlockLog(logger, cfg.Audit.LogEnforcedBlocks, cfg.Audit.BlockLogInterval)
	// Register defers in reverse shutdown order (LIFO):
	// runCancel -> apiSrv.Shutdown -> pktIO.Close -> mlBridge.Close -> pbr.Close -> notifier.Close.
	notifier := notify.NewDispatcher(cfg.Notify, pktIO.ProtectedDialContext, logger)
	defer notifier.Close()

	pbr := routing.NewManager(cfg.Routing, logger, nil)
	defer func() {
		if err := pbr.Close(); err != nil {
			logger.Warn("error tearing down multi-WAN PBR", slog.Any("err", err))
		}
	}()
	if cfg.Routing.Enabled {
		if err := pbr.ApplyTargets(cfg.Routing.Targets); err != nil {
			_ = pktIO.Close()
			return fmt.Errorf("initialize multi-WAN policy router: %w", err)
		}
	}

	mlBridge := ml.NewBridge(cfg.ML, logger)
	const activatedBundlePath = "/var/run/opengfw-ml/active/activated.json"
	syncActivatedBundleMetadata(mlBridge, activatedBundlePath)
	ml.SetDefaultBridge(mlBridge)
	defer mlBridge.Close()

	var closePktOnce sync.Once
	closePktIO := func() {
		closePktOnce.Do(func() {
			if err := pktIO.Close(); err != nil {
				logger.Warn("error closing dataplane", slog.Any("err", err))
			}
		})
	}
	defer closePktIO()

	curClassifier, err := classifier.NewEngine(cfg.Classifier)
	if err != nil {
		return fmt.Errorf("compile layer-2 classifier: %w", err)
	}
	curPolicy, err := loadAndCompilePolicy(cfg, *rulesPath, hub, curClassifier, logger)
	if err != nil {
		return fmt.Errorf("compile policy: %w", err)
	}

	geoUpdater := intel.NewGeoUpdater(hub, pktIO.ProtectedDialContext, logger)

	eng, err := engine.New(engine.Options{
		WorkersCfg: cfg.Workers,
		IO:         pktIO,
		Policy:     curPolicy,
		Classifier: curClassifier,
		Intel:      hub,
		Router:     pbr,
		Audit:      auditRec,
		Notifier:   notifier,
		MLBridge:   mlBridge,
		Logger:     logger,
	})
	if err != nil {
		return err
	}

	onModeChange := func(m protocol.Mode) error {
		if runtime.GOOS != "linux" {
			return nil
		}
		const fwHelper = "/usr/libexec/opengfw/fw-helper.sh"
		if st, err := os.Stat(fwHelper); err != nil || st.IsDir() {
			return nil
		}
		// Run synchronously BEFORE returning 200 OK so guard rules, block sets, and
		// service-owned conntrack marks finish switching before the caller sees success.
		cctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		cmd := exec.CommandContext(cctx, fwHelper, "apply")
		cmd.Env = append(os.Environ(), "OPENGFW_MODE_OVERRIDE="+string(m))
		if out, err := cmd.CombinedOutput(); err != nil {
			logger.Warn("failed to sync firewall guard mode", slog.String("mode", string(m)), slog.Any("err", err), slog.String("out", strings.TrimSpace(string(out))))
			return fmt.Errorf("sync firewall guard mode %s: %w", m, err)
		}
		return nil
	}

	rtCtrl := &runtimeController{
		cfgPath:       *cfgPath,
		rulesPath:     *rulesPath,
		activatedPath: activatedBundlePath,
		curCfg:        cfg,
		diskMode:      cfg.Mode,
		curClassifier: curClassifier,
		curPolicy:     curPolicy,
		pktIO:         pktIO,
		hub:           hub,
		pbr:           pbr,
		auditRec:      auditRec,
		mlBridge:      mlBridge,
		notifier:      notifier,
		eng:           eng,
		onModeChange:  onModeChange,
		logger:        logger,
	}
	reloadFn := rtCtrl.Reload

	var onBlockIP func(net.IP, time.Duration)
	var onUnblockIP func(net.IP) bool
	if bn, ok := pktIO.(interface {
		SetBlockNotifier(func(net.IP, time.Duration))
	}); ok {
		bn.SetBlockNotifier(func(ip net.IP, ttl time.Duration) {
			_ = hub.BlockIP(ip, "dpi_auto_block", ttl)
		})
	}
	if bl, ok := pktIO.(interface {
		BlockIPNow(net.IP, time.Duration)
	}); ok {
		onBlockIP = bl.BlockIPNow
	}
	if ub, ok := pktIO.(interface {
		UnblockIPNow(net.IP) bool
	}); ok {
		onUnblockIP = ub.UnblockIPNow
	}

	apiSrv := api.NewServer(cfg.API, api.Controller{
		Version:          Version,
		Backend:          pktIO.BackendName(),
		Policy:           rtCtrl.Policy,
		Classifier:       rtCtrl.Classifier,
		Audit:            auditRec,
		Intel:            hub,
		Router:           pbr,
		Notifier:         notifier,
		ML:               mlBridge,
		ReloadFunc:       reloadFn,
		OnMLConfigChange: rtCtrl.OnMLConfigChange,
		GeoUpdateFunc:    geoUpdater.UpdateNow,
		OnBlockIP:        onBlockIP,
		OnUnblockIP:      onUnblockIP,
		SetModeFunc:      rtCtrl.SetMode,
		OnModeChange:     onModeChange,
		LANInterfaces:    rtCtrl.LANInterfaces,
	}, logger)
	if err := apiSrv.Start(); err != nil {
		return fmt.Errorf("start control API: %w", err)
	}
	defer func() {
		shutCtx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
		defer cancel()
		_ = apiSrv.Shutdown(shutCtx)
	}()

	sigCtx, stop := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer stop()
	ctx, cancelRun := context.WithCancel(sigCtx)
	defer cancelRun()

	mlBridge.Start(ctx)
	geoUpdater.Start(ctx)
	hub.StartCleanup(ctx)

	var bgWG sync.WaitGroup
	if wlSync, ok := pktIO.(dataplane.WhitelistSyncer); ok {
		wlNotifyCh := make(chan struct{}, 1)
		hub.SetOnWhitelistChange(func() {
			select {
			case wlNotifyCh <- struct{}{}:
			default:
			}
		})
		bgWG.Add(1)
		go func() {
			defer bgWG.Done()
			for {
				select {
				case <-ctx.Done():
					return
				case <-wlNotifyCh:
					wl := hub.SnapshotWhitelistIPs()
					if err := wlSync.SyncWhitelist(wl.SrcV4, wl.SrcV6, wl.DstV4, wl.DstV6); err != nil {
						logger.Warn("failed to sync runtime kernel whitelist sets", slog.Any("err", err))
					}
				}
			}
		}()
	}

	// Sample 10-second telemetry deltas into in-memory ring buffer for LuCI trend graphs (zero flash wear).
	bgWG.Add(1)
	go func() {
		defer bgWG.Done()
		ticker := time.NewTicker(10 * time.Second)
		defer ticker.Stop()
		auditRec.SampleNow()
		for {
			select {
			case <-ctx.Done():
				return
			case <-ticker.C:
				auditRec.SampleNow()
			}
		}
	}()

	watchReloadSignal(ctx, func() {
		if err := reloadFn(); err != nil {
			logger.Error("SIGHUP hot-reload failed; retaining previous active policy", slog.Any("err", err))
		}
	})

	logger.Info("opengfwd started",
		slog.String("version", Version),
		slog.String("backend", pktIO.BackendName()),
		slog.String("mode", string(curPolicy.Mode())),
		slog.Int("wan_targets", len(cfg.Routing.Targets)))

	runErr := eng.Run(ctx)
	// Stop background whitelist/telemetry workers before detaching kernel hooks so no
	// concurrent SyncWhitelist runs while pktIO.Close() tears down nftables/netlink.
	cancelRun()
	bgWG.Wait()
	// Detach kernel NFQUEUE/AF_PACKET hooks immediately when workers exit so active router
	// flows are never blackholed while the control API drains during graceful shutdown.
	closePktIO()
	return runErr
}

// reorderCtlArgs allows ctl flags to appear either before or after the subcommand
// (e.g., both `opengfwd ctl -limit 50 audit` and `opengfwd ctl audit -limit 50`).
func reorderCtlArgs(args []string) []string {
	var flags, pos []string
	sawEnd := false
	for i := 0; i < len(args); i++ {
		a := args[i]
		if a == "--" {
			sawEnd = true
			pos = append(pos, args[i+1:]...)
			break
		}
		if strings.HasPrefix(a, "-") && len(a) > 1 {
			flags = append(flags, a)
			// Help flags are boolean and do not consume a following argument.
			if a == "-h" || a == "-help" || a == "--help" {
				continue
			}
			// All other ctl flags take a value unless specified in -flag=val form.
			if !strings.Contains(a, "=") && i+1 < len(args) {
				i++
				flags = append(flags, args[i])
			}
		} else {
			pos = append(pos, a)
		}
	}
	needSep := sawEnd
	for _, p := range pos {
		if strings.HasPrefix(p, "-") {
			needSep = true
			break
		}
	}
	if needSep && len(pos) > 0 {
		return append(append(flags, "--"), pos...)
	}
	return append(flags, pos...)
}

func cmdCtl(args []string) error {
	fs := flag.NewFlagSet("ctl", flag.ExitOnError)
	sock := fs.String("s", "/var/run/opengfw.sock", "control Unix socket path")
	token := fs.String("t", "", "optional bearer token")
	limit := fs.Int("limit", 100, "audit query limit")
	protoF := fs.String("protocol", "", "audit protocol filter or test protocol hint")
	catF := fs.String("category", "", "audit Layer-2 category filter (accelerator|circumvention|vpn|other)")
	actionF := fs.String("action", "", "audit action filter")
	queryF := fs.String("q", "", "audit search query")
	srcF := fs.String("src", "", "test source IP")
	dstF := fs.String("dst", "", "test destination IP")
	portF := fs.Int("port", 443, "test destination port")
	trF := fs.String("proto", "tcp", "test transport (tcp|udp)")
	domF := fs.String("domain", "", "test domain/SNI")
	_ = fs.Parse(reorderCtlArgs(args))

	rem := fs.Args()
	if len(rem) == 0 {
		return fmt.Errorf("ctl requires a command (status|audit|clear-audit|reload|sync-wan|routes|targets|mode|route-add|route-del)")
	}

	client := &http.Client{
		Timeout: 5 * time.Second,
		Transport: &http.Transport{
			DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
				var d net.Dialer
				return d.DialContext(ctx, "unix", *sock)
			},
		},
	}

	method := http.MethodGet
	endpoint := ""
	var body any

	switch rem[0] {
	case "status":
		endpoint = "/api/v1/status"
	case "dashboard":
		endpoint = fmt.Sprintf("/api/v1/dashboard?limit=%d", *limit)
	case "metrics":
		endpoint = "/api/v1/metrics"
	case "timeseries":
		endpoint = fmt.Sprintf("/api/v1/timeseries?limit=%d", *limit)
	case "geo":
		endpoint = "/api/v1/geo"
	case "geo-update":
		method = http.MethodPost
		endpoint = "/api/v1/geo/update"
		client.Timeout = 130 * time.Second
	case "geo-lookup":
		ipArg := strings.TrimSpace(*dstF)
		if ipArg == "" && len(rem) >= 2 {
			ipArg = strings.TrimSpace(rem[1])
		}
		if ipArg == "" {
			return fmt.Errorf("geo-lookup requires -dst <ip> or <ip>")
		}
		endpoint = "/api/v1/geo/lookup?ip=" + url.QueryEscape(ipArg)
	case "classifier":
		endpoint = "/api/v1/classifier"
	case "doctor":
		endpoint = "/api/v1/doctor"
		client.Timeout = 30 * time.Second
	case "clients":
		endpoint = "/api/v1/clients"
	case "test":
		method = http.MethodPost
		endpoint = "/api/v1/test"
		body = map[string]any{
			"src_ip":   *srcF,
			"dst_ip":   *dstF,
			"dst_port": *portF,
			"proto":    *trF,
			"domain":   *domF,
			"protocol": *protoF,
		}
	case "audit":
		q := url.Values{}
		q.Set("limit", fmt.Sprintf("%d", *limit))
		q.Set("protocol", *protoF)
		q.Set("category", *catF)
		q.Set("action", *actionF)
		q.Set("q", *queryF)
		endpoint = "/api/v1/audit?" + q.Encode()
	case "clear-audit":
		method = http.MethodPost
		endpoint = "/api/v1/audit/clear"
	case "reload":
		method = http.MethodPost
		endpoint = "/api/v1/reload"
		client.Timeout = 30 * time.Second
	case "sync-wan":
		method = http.MethodPost
		endpoint = "/api/v1/routing/sync"
		client.Timeout = 30 * time.Second
	case "routes":
		endpoint = "/api/v1/routing/active"
	case "targets":
		endpoint = "/api/v1/routing/targets"
	case "mode":
		if len(rem) < 2 {
			return fmt.Errorf("mode requires argument: smart|audit|strict")
		}
		method = http.MethodPost
		endpoint = "/api/v1/mode"
		body = map[string]string{"mode": string(protocol.Mode(rem[1]))}
	case "route-add":
		if len(rem) < 3 {
			return fmt.Errorf("route-add requires <target> <dst_ip> [src_ip]")
		}
		method = http.MethodPost
		endpoint = "/api/v1/routing/add"
		payload := map[string]any{"target": rem[1], "dst_ip": rem[2]}
		srcIP := strings.TrimSpace(*srcF)
		if srcIP == "" && len(rem) >= 4 {
			srcIP = strings.TrimSpace(rem[3])
		}
		if srcIP != "" {
			payload["src_ip"] = srcIP
		}
		if *portF > 0 && *portF <= 65535 {
			payload["dst_port"] = *portF
		}
		body = payload
	case "route-del":
		if len(rem) < 3 {
			return fmt.Errorf("route-del requires <target> <key>")
		}
		method = http.MethodPost
		endpoint = "/api/v1/routing/remove"
		body = map[string]string{"target": rem[1], "key": rem[2]}
	case "blocklist":
		endpoint = "/api/v1/blocklist"
	case "autolist":
		kind := "all"
		if len(rem) >= 2 && strings.TrimSpace(rem[1]) != "" {
			kind = strings.TrimSpace(rem[1])
		}
		endpoint = "/api/v1/autolist?kind=" + url.QueryEscape(kind)
	case "autolist-del":
		if len(rem) < 4 {
			return fmt.Errorf("autolist-del requires <whitelist|blacklist> <src|dst> <ip>")
		}
		method = http.MethodPost
		endpoint = "/api/v1/autolist/remove"
		body = map[string]string{"kind": rem[1], "scope": rem[2], "ip": rem[3]}
	case "block-add":
		if len(rem) < 2 {
			return fmt.Errorf("block-add requires <ip> [reason]")
		}
		reason := "cli-block"
		if len(rem) >= 3 {
			reason = strings.Join(rem[2:], " ")
		}
		method = http.MethodPost
		endpoint = "/api/v1/blocklist/add"
		body = map[string]string{"ip": rem[1], "reason": reason}
	case "block-del":
		if len(rem) < 2 {
			return fmt.Errorf("block-del requires <ip>")
		}
		method = http.MethodPost
		endpoint = "/api/v1/blocklist/remove"
		body = map[string]string{"ip": rem[1]}
	case "ml-status":
		endpoint = "/api/v1/ml/status"
	case "ml-config":
		if len(rem) < 3 {
			return fmt.Errorf("ml-config requires <off|streaming|realtime|hybrid> <true|false> [m1|m2|m3|m4]")
		}
		method = http.MethodPost
		endpoint = "/api/v1/ml/config"
		shadowVal := strings.EqualFold(rem[2], "true") || rem[2] == "1"
		payload := map[string]any{
			"mode":   rem[1],
			"shadow": shadowVal,
		}
		if len(rem) >= 4 && strings.TrimSpace(rem[3]) != "" {
			payload["active_tier"] = rem[3]
		}
		body = payload
	case "ml-proto-add":
		if len(rem) < 3 {
			return fmt.Errorf("ml-proto-add requires <src_ip> <dst_ip> [note]")
		}
		note := "cli-local-benign"
		if len(rem) >= 4 {
			note = strings.Join(rem[3:], " ")
		}
		method = http.MethodPost
		endpoint = "/api/v1/ml/prototype/add"
		body = map[string]string{"src_ip": rem[1], "dst_ip": rem[2], "note": note}
	default:
		return fmt.Errorf("unknown ctl command %q", rem[0])
	}

	var reqBody io.Reader
	if body != nil {
		b, _ := json.Marshal(body)
		reqBody = bytes.NewReader(b)
	}
	req, err := http.NewRequest(method, "http://opengfw.local"+endpoint, reqBody)
	if err != nil {
		return err
	}
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	if *token != "" {
		req.Header.Set("Authorization", "Bearer "+*token)
	}
	resp, err := client.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()

	raw, err := io.ReadAll(resp.Body)
	if err != nil {
		return err
	}
	fmt.Println(strings.TrimSpace(string(raw)))
	if resp.StatusCode >= 400 {
		return fmt.Errorf("api returned HTTP %d", resp.StatusCode)
	}
	return nil
}
