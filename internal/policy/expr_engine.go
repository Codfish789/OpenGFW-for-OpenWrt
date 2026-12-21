// SPDX-License-Identifier: LicenseRef-MITNC-1.0

package policy

import (
	"fmt"
	"io"
	"log/slog"
	"net"
	"os"
	"sort"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/Codfish789/OpenGFW-for-OpenWrt/internal/classifier"
	"github.com/Codfish789/OpenGFW-for-OpenWrt/internal/ml"
	pkganalyzer "github.com/Codfish789/OpenGFW-for-OpenWrt/pkg/analyzer"
	pkgintel "github.com/Codfish789/OpenGFW-for-OpenWrt/pkg/intel"
	pkgml "github.com/Codfish789/OpenGFW-for-OpenWrt/pkg/ml"
	pkgmod "github.com/Codfish789/OpenGFW-for-OpenWrt/pkg/modifier"
	pkgpolicy "github.com/Codfish789/OpenGFW-for-OpenWrt/pkg/policy"
	"github.com/Codfish789/OpenGFW-for-OpenWrt/pkg/protocol"
	"github.com/expr-lang/expr"
	"github.com/expr-lang/expr/ast"
	"github.com/expr-lang/expr/vm"
	"gopkg.in/yaml.v3"
)

// RuleSpec defines a declarative YAML DPI policy rule.
type RuleSpec struct {
	Name        string        `yaml:"name" json:"name"`
	Enabled     *bool         `yaml:"enabled,omitempty" json:"enabled,omitempty"`
	ProtocolTag string        `yaml:"protocol,omitempty" json:"protocol,omitempty"`
	Action      string        `yaml:"action" json:"action"`
	RouteTarget string        `yaml:"route_target,omitempty" json:"route_target,omitempty"`
	AutoList    string        `yaml:"auto_list,omitempty" json:"auto_list,omitempty"`
	AutoListTTL string        `yaml:"auto_list_ttl,omitempty" json:"auto_list_ttl,omitempty"`
	StrictOnly  bool          `yaml:"strict_only,omitempty" json:"strict_only,omitempty"`
	Log         bool          `yaml:"log" json:"log"`
	Modifier    *ModifierSpec `yaml:"modifier,omitempty" json:"modifier,omitempty"`
	Expr        string        `yaml:"expr" json:"expr"`
}

// ModifierSpec selects and configures a UDP payload modifier plugin.
type ModifierSpec struct {
	Name string         `yaml:"name" json:"name"`
	Args map[string]any `yaml:"args,omitempty" json:"args,omitempty"`
}

const maxRulesYAMLBytes = 1 * 1024 * 1024 // 1 MiB safety bound

// LoadRulesYAML parses a bounded YAML rule list from disk.
func LoadRulesYAML(path string) ([]RuleSpec, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, fmt.Errorf("read rules %q: %w", path, err)
	}
	defer f.Close()
	if fi, err := f.Stat(); err == nil && fi.Size() > maxRulesYAMLBytes {
		return nil, fmt.Errorf("read rules %q: exceeds %d byte cap", path, maxRulesYAMLBytes)
	}
	raw, err := io.ReadAll(io.LimitReader(f, maxRulesYAMLBytes+1))
	if err != nil {
		return nil, fmt.Errorf("read rules %q: %w", path, err)
	}
	if len(raw) > maxRulesYAMLBytes {
		return nil, fmt.Errorf("read rules %q: exceeds %d byte cap", path, maxRulesYAMLBytes)
	}
	var rules []RuleSpec
	if err := yaml.Unmarshal(raw, &rules); err != nil {
		return nil, fmt.Errorf("parse rules %q: %w", path, err)
	}
	return rules, nil
}

type compiledRule struct {
	name             string
	protocolTag      string
	action           protocol.Action
	hasAction        bool
	routeTarget      string
	autoList         string
	autoListTTL      time.Duration
	strictOnly       bool
	log              bool
	preRouteEligible bool
	modifier         pkgmod.UDPModifier
	program          *vm.Program
}

// ExprEngine implements pkg/policy.Engine using compiled expr-lang bytecode.
type ExprEngine struct {
	rules       []compiledRule
	hasPreRoute bool
	analyzers   []pkganalyzer.Analyzer
	intel       pkgintel.Hub
	logger      *slog.Logger
	mode        atomic.Value // stores protocol.Mode
	nowFunc     func() time.Time
}

// SetNowFunc overrides the wall clock used by time_between()/weekday() for deterministic tests.
func (e *ExprEngine) SetNowFunc(fn func() time.Time) {
	if fn != nil {
		e.nowFunc = fn
	}
}

var _ pkgpolicy.Engine = (*ExprEngine)(nil)

// Compile validates and compiles YAML RuleSpecs into an immutable ExprEngine.
// For selective Layer-1 analyzer pruning based on Layer-2 classifier rules, use CompileWithClassifier.
func Compile(
	specs []RuleSpec,
	availAnalyzers []pkganalyzer.Analyzer,
	availModifiers []pkgmod.Modifier,
	intelHub pkgintel.Hub,
	initialMode protocol.Mode,
	logger *slog.Logger,
) (*ExprEngine, error) {
	return CompileWithClassifier(specs, availAnalyzers, availModifiers, intelHub, nil, initialMode, logger)
}

// CompileOptions carries optional candidate runtime state overrides during compile-before-commit
// hot-reloads (before candidate intel lists or ML config have been committed to live singletons).
type CompileOptions struct {
	HasDomainAccessLists *bool
	MLMode               *pkgml.Mode
}

// CompileWithClassifier compiles YAML RuleSpecs into an immutable ExprEngine and activates
// only the Layer-1 analyzers actually referenced by policy rules and enabled Layer-2 classifier rules.
func CompileWithClassifier(
	specs []RuleSpec,
	availAnalyzers []pkganalyzer.Analyzer,
	availModifiers []pkgmod.Modifier,
	intelHub pkgintel.Hub,
	clsEng *classifier.Engine,
	initialMode protocol.Mode,
	logger *slog.Logger,
) (*ExprEngine, error) {
	return CompileWithOptions(specs, availAnalyzers, availModifiers, intelHub, clsEng, initialMode, logger, CompileOptions{})
}

// CompileWithOptions compiles YAML RuleSpecs using explicit candidate state overrides.
func CompileWithOptions(
	specs []RuleSpec,
	availAnalyzers []pkganalyzer.Analyzer,
	availModifiers []pkgmod.Modifier,
	intelHub pkgintel.Hub,
	clsEng *classifier.Engine,
	initialMode protocol.Mode,
	logger *slog.Logger,
	opts CompileOptions,
) (*ExprEngine, error) {
	if logger == nil {
		logger = slog.Default()
	}
	if !initialMode.Valid() {
		initialMode = protocol.ModeSmart
	}

	anMap := make(map[string]pkganalyzer.Analyzer, len(availAnalyzers))
	for _, a := range availAnalyzers {
		anMap[a.Name()] = a
	}
	modMap := make(map[string]pkgmod.Modifier, len(availModifiers))
	for _, m := range availModifiers {
		modMap[m.Name()] = m
	}

	eng := &ExprEngine{
		intel:   intelHub,
		logger:  logger,
		nowFunc: time.Now,
	}

	cidrCache := newBoundedExprCache[*net.IPNet](1024)
	portCache := newBoundedExprCache[[]portRange](1024)
	builtinOpts := []expr.Option{
		expr.AsBool(),
		expr.Function("cidr", func(params ...any) (any, error) {
			ipStr, ok1 := params[0].(string)
			cidrStr, ok2 := params[1].(string)
			if !ok1 || !ok2 {
				return false, nil
			}
			return matchCIDRCached(cidrCache, ipStr, cidrStr), nil
		}, new(func(string, string) bool)),
		expr.Function("domain_match", func(params ...any) (any, error) {
			host, ok1 := params[0].(string)
			pattern, ok2 := params[1].(string)
			if !ok1 || !ok2 {
				return false, nil
			}
			return matchDomain(host, pattern), nil
		}, new(func(string, string) bool)),
		expr.Function("is_private", func(params ...any) (any, error) {
			ipStr, ok := params[0].(string)
			if !ok || intelHub == nil {
				return false, nil
			}
			return intelHub.IsPrivateOrLocal(net.ParseIP(ipStr)), nil
		}, new(func(string) bool)),
		expr.Function("ip_in_list", func(params ...any) (any, error) {
			ipStr, ok1 := params[0].(string)
			listName, ok2 := params[1].(string)
			if !ok1 || !ok2 || intelHub == nil {
				return false, nil
			}
			return intelHub.IPInList(net.ParseIP(ipStr), listName), nil
		}, new(func(string, string) bool)),
		expr.Function("domain_in_list", func(params ...any) (any, error) {
			dom, ok1 := params[0].(string)
			listName, ok2 := params[1].(string)
			if !ok1 || !ok2 || intelHub == nil {
				return false, nil
			}
			return intelHub.DomainInList(dom, listName), nil
		}, new(func(string, string) bool)),
		expr.Function("geoip", func(params ...any) (any, error) {
			ipStr, ok1 := params[0].(string)
			code, ok2 := params[1].(string)
			if !ok1 || !ok2 || intelHub == nil {
				return false, nil
			}
			return intelHub.MatchGeoIP(net.ParseIP(ipStr), code), nil
		}, new(func(string, string) bool)),
		expr.Function("geosite", func(params ...any) (any, error) {
			dom, ok1 := params[0].(string)
			tag, ok2 := params[1].(string)
			if !ok1 || !ok2 || intelHub == nil {
				return false, nil
			}
			return intelHub.MatchGeoSite(dom, tag), nil
		}, new(func(string, string) bool)),
		expr.Function("lookup", func(params ...any) (any, error) {
			if len(params) < 1 || intelHub == nil {
				return []string{}, nil
			}
			dom, ok := params[0].(string)
			if !ok {
				return []string{}, nil
			}
			server := ""
			if len(params) >= 2 {
				if s, ok := params[1].(string); ok {
					server = s
				}
			}
			res := intelHub.LookupDNS(dom, server)
			if res == nil {
				return []string{}, nil
			}
			return res, nil
		}, new(func(string) []string), new(func(string, string) []string)),
		expr.Function("port_in", func(params ...any) (any, error) {
			portVal, ok1 := toIntPort(params[0])
			spec, ok2 := params[1].(string)
			if !ok1 || !ok2 {
				return false, nil
			}
			return matchPortSpecCached(portCache, portVal, spec), nil
		}, new(func(int, string) bool)),
		expr.Function("time_between", func(params ...any) (any, error) {
			startStr, ok1 := params[0].(string)
			endStr, ok2 := params[1].(string)
			if !ok1 || !ok2 {
				return false, nil
			}
			return isTimeBetween(eng.nowFunc(), startStr, endStr), nil
		}, new(func(string, string) bool)),
		expr.Function("weekday", func(_ ...any) (any, error) {
			return int(eng.nowFunc().Weekday()), nil
		}, new(func() int)),
		expr.Function("weekday_in", func(params ...any) (any, error) {
			spec, ok := params[0].(string)
			if !ok {
				return false, nil
			}
			return matchWeekdaySpec(eng.nowFunc().Weekday(), spec), nil
		}, new(func(string) bool)),
		expr.Function("is_game_accel", func(params ...any) (any, error) {
			if intelHub == nil || len(params) < 1 {
				return false, nil
			}
			ipStr, ok := params[0].(string)
			if !ok {
				return false, nil
			}
			dom := ""
			if len(params) >= 2 {
				if d, ok := params[1].(string); ok {
					dom = d
				}
			}
			matched, _ := intelHub.ClassifyGameAccelerator(net.ParseIP(ipStr), dom)
			return matched, nil
		}, new(func(string) bool), new(func(string, string) bool)),
	}

	neededAnalyzers := make(map[string]pkganalyzer.Analyzer)
	compiled := make([]compiledRule, 0, len(specs))
	hasPreRoute := false

	for i, sp := range specs {
		if sp.Enabled != nil && !*sp.Enabled {
			continue
		}
		if strings.TrimSpace(sp.Name) == "" {
			return nil, fmt.Errorf("rules[%d]: name must not be empty", i)
		}
		if strings.TrimSpace(sp.Expr) == "" {
			return nil, fmt.Errorf("rule %q: expr must not be empty", sp.Name)
		}
		if sp.Action == "" && !sp.Log {
			return nil, fmt.Errorf("rule %q: must specify action or log=true", sp.Name)
		}

		cr := compiledRule{
			name:        sp.Name,
			protocolTag: sp.ProtocolTag,
			routeTarget: strings.TrimSpace(sp.RouteTarget),
			strictOnly:  sp.StrictOnly,
			log:         sp.Log,
		}
		if al := strings.ToLower(strings.TrimSpace(sp.AutoList)); al != "" && al != "none" {
			switch al {
			case "whitelist_src", "whitelist_dst", "blacklist_src", "blacklist_dst":
				cr.autoList = al
			default:
				return nil, fmt.Errorf("rule %q: invalid auto_list %q (expected none|whitelist_src|whitelist_dst|blacklist_src|blacklist_dst)", sp.Name, sp.AutoList)
			}
			ttlStr := strings.TrimSpace(sp.AutoListTTL)
			if ttlStr == "" {
				cr.autoListTTL = 24 * time.Hour
			} else if ttlStr == "0" || ttlStr == "0s" {
				cr.autoListTTL = 0
			} else {
				d, err := time.ParseDuration(ttlStr)
				if err != nil || d < 0 {
					return nil, fmt.Errorf("rule %q: invalid auto_list_ttl %q", sp.Name, sp.AutoListTTL)
				}
				cr.autoListTTL = d
			}
		}

		if sp.Action != "" {
			act, err := protocol.ParseAction(sp.Action)
			if err != nil {
				return nil, fmt.Errorf("rule %q: %w", sp.Name, err)
			}
			cr.action = act
			cr.hasAction = true
			if act == protocol.ActionRoute && cr.routeTarget == "" {
				return nil, fmt.Errorf("rule %q: action=route requires route_target", sp.Name)
			}
			if act == protocol.ActionModify {
				if sp.Modifier == nil || sp.Modifier.Name == "" {
					return nil, fmt.Errorf("rule %q: action=modify requires modifier", sp.Name)
				}
				mf, ok := modMap[sp.Modifier.Name]
				if !ok {
					return nil, fmt.Errorf("rule %q: unknown modifier %q", sp.Name, sp.Modifier.Name)
				}
				inst, err := mf.Compile(sp.Modifier.Args)
				if err != nil {
					return nil, fmt.Errorf("rule %q: compile modifier %q: %w", sp.Name, sp.Modifier.Name, err)
				}
				cr.modifier = inst
			}
		}

		visitor := &identCollector{
			ids:     make(map[string]struct{}),
			members: make(map[string]struct{}),
		}
		opts := append([]expr.Option{expr.Patch(visitor)}, builtinOpts...)
		prog, err := expr.Compile(sp.Expr, opts...)
		if err != nil {
			return nil, fmt.Errorf("rule %q: invalid expr %q: %w", sp.Name, sp.Expr, err)
		}
		cr.program = prog

		sortedIDs := make([]string, 0, len(visitor.ids))
		for id := range visitor.ids {
			sortedIDs = append(sortedIDs, id)
		}
		sort.Strings(sortedIDs)
		for _, id := range sortedIDs {
			if id == "classify" {
				// Activate only the Layer-1 analyzers required by enabled Layer-2 classifier rules.
				if clsEng != nil {
					for _, reqName := range clsEng.RequiredAnalyzers() {
						if a, ok := anMap[reqName]; ok {
							neededAnalyzers[reqName] = a
						}
					}
				} else {
					for _, a := range availAnalyzers {
						neededAnalyzers[a.Name()] = a
					}
				}
				if cr.protocolTag == "" {
					cr.protocolTag = "classify"
				}
				continue
			}
			if a, ok := anMap[id]; ok {
				neededAnalyzers[id] = a
				if cr.protocolTag == "" {
					cr.protocolTag = id
				}
			}
		}

		if cr.hasAction && (cr.action == protocol.ActionRoute || cr.action == protocol.ActionAllow || cr.action == protocol.ActionBlock || cr.action == protocol.ActionDrop) {
			if isPreRouteEligible(visitor.ids, visitor.members) {
				cr.preRouteEligible = true
				if cr.action == protocol.ActionRoute {
					hasPreRoute = true
				}
			}
		}

		compiled = append(compiled, cr)
	}

	// Cross-layer guarantee:
	//  1. Whenever Stage-2 TLS detectors (reality, vless, trojan, anytls, obfs, tor, mtproto, game_accel)
	//     or Layer-0 domain whitelist/blacklist are active, activate Stage-1 `tls` parser ONCE so
	//     SharedFlowState.TLS is populated and Layer-0 domain rules ALWAYS work on HTTPS!
	//  2. Whenever Stage-2 QUIC detectors (hysteria2, tuic, vless) or Layer-0 domain lists are active,
	//     activate Stage-1 `quic` parser ONCE so SharedFlowState.QUIC is populated and Layer-0 domain rules work on HTTP/3!
	//  3. Whenever DNS-SNI correlation, dns_tunnel, or Pre-Route is active, activate `dns`.
	hasDomainAccessLists := false
	if opts.HasDomainAccessLists != nil {
		hasDomainAccessLists = *opts.HasDomainAccessLists
	} else if intelHub != nil {
		gs := intelHub.GeoStats()
		hasDomainAccessLists = gs.WhitelistDomains > 0 || gs.BlacklistDomains > 0
	}
	needTLS := hasDomainAccessLists
	for _, dep := range []string{"reality", "vless", "trojan", "anytls", "obfs", "tor", "mtproto", "game_accel"} {
		if _, ok := neededAnalyzers[dep]; ok {
			needTLS = true
			break
		}
	}
	if needTLS {
		if a, ok := anMap["tls"]; ok {
			neededAnalyzers["tls"] = a
		}
	}
	needQUIC := hasDomainAccessLists
	for _, dep := range []string{"hysteria2", "tuic", "vless"} {
		if _, ok := neededAnalyzers[dep]; ok {
			needQUIC = true
			break
		}
	}
	if needQUIC {
		if a, ok := anMap["quic"]; ok {
			neededAnalyzers["quic"] = a
		}
	}
	if hasDomainAccessLists {
		if a, ok := anMap["http"]; ok {
			neededAnalyzers["http"] = a
		}
		if a, ok := anMap["dns"]; ok {
			neededAnalyzers["dns"] = a
		}
	}
	needDNS := hasPreRoute
	for _, dep := range []string{"reality", "vless", "hysteria2", "tuic", "anytls", "game_accel", "mtproto", "mieru"} {
		if _, ok := neededAnalyzers[dep]; ok {
			needDNS = true
			break
		}
	}
	if needDNS {
		if dnsA, ok := anMap["dns"]; ok {
			neededAnalyzers["dns"] = dnsA
		}
	}
	// Stage-2.5 ML analyzer: activate automatically whenever ML mode is active
	// (including streaming shadow observation), and suppress it when ML mode is explicitly Off.
	var effectiveMLMode pkgml.Mode
	hasExplicitMLMode := false
	if opts.MLMode != nil {
		effectiveMLMode = *opts.MLMode
		hasExplicitMLMode = true
	} else if b := ml.DefaultBridge(); b != nil {
		effectiveMLMode = b.Config().Mode
		hasExplicitMLMode = true
	}
	if hasExplicitMLMode {
		if effectiveMLMode != pkgml.ModeOff {
			if mlA, ok := anMap["ml"]; ok {
				neededAnalyzers["ml"] = mlA
			}
		} else {
			delete(neededAnalyzers, "ml")
		}
	}
	if _, needML := neededAnalyzers["ml"]; needML {
		for _, dep := range []string{"dns", "tls", "quic", "http"} {
			if a, ok := anMap[dep]; ok {
				neededAnalyzers[dep] = a
			}
		}
	}

	// Order activeList with Stage-1 shared parsers FIRST (`dns`, `tls`, `quic`, `http`),
	// Stage-2 deterministic detectors next, and Stage-2.5 `ml` strictly LAST so forward
	// iteration ALWAYS populates SharedFlowState before ML feature extraction runs!
	stage1Order := []string{"dns", "tls", "quic", "http"}
	added := make(map[string]struct{}, len(neededAnalyzers))
	activeList := make([]pkganalyzer.Analyzer, 0, len(neededAnalyzers))
	for _, name := range stage1Order {
		if a, ok := neededAnalyzers[name]; ok {
			activeList = append(activeList, a)
			added[name] = struct{}{}
		}
	}
	for _, a := range availAnalyzers {
		if a.Name() == "ml" {
			continue
		}
		if _, ok := neededAnalyzers[a.Name()]; ok {
			if _, dup := added[a.Name()]; !dup {
				activeList = append(activeList, a)
				added[a.Name()] = struct{}{}
			}
		}
	}
	if mlA, ok := neededAnalyzers["ml"]; ok {
		if _, dup := added["ml"]; !dup {
			activeList = append(activeList, mlA)
			added["ml"] = struct{}{}
		}
	}

	eng.rules = compiled
	eng.hasPreRoute = hasPreRoute
	eng.analyzers = activeList
	eng.mode.Store(initialMode)
	return eng, nil
}

func (e *ExprEngine) ActiveAnalyzers() []pkganalyzer.Analyzer {
	return e.analyzers
}

func (e *ExprEngine) Mode() protocol.Mode {
	return e.mode.Load().(protocol.Mode)
}

func (e *ExprEngine) SetMode(mode protocol.Mode) error {
	if !mode.Valid() {
		return fmt.Errorf("invalid mode %q", mode)
	}
	e.mode.Store(mode)
	return nil
}

func (e *ExprEngine) Evaluate(meta protocol.FlowMeta, bag protocol.PropertyBag) pkgpolicy.Decision {
	// Highest-priority global Whitelist & Blacklist evaluation.
	// Order is security-critical:
	//   1. Explicit IP whitelist
	//   2. Explicit IP blacklist (NEVER bypassed by client-spoofed SNI / Host headers!)
	//   3. DNS-bound domain whitelist (non-DNS flows must prove DNS->IP binding for this client/trusted resolver)
	//   4. Domain blacklist (matches even spoofed/unbound SNI or Host)
	if e.intel != nil {
		isPort53 := meta.SrcPort == 53 || meta.DstPort == 53
		if !isPort53 && e.intel.IsWhitelistedIP(meta.SrcIP, meta.DstIP) {
			return pkgpolicy.Decision{
				Action:           protocol.ActionAllow,
				RuleName:         "global-whitelist-ip",
				DetectedProtocol: "whitelist",
				Log:              false,
			}
		}
		if e.intel.IsBlacklistedIP(meta.SrcIP, meta.DstIP) {
			return pkgpolicy.Decision{
				Action:           protocol.ActionBlock,
				RuleName:         "global-blacklist-ip",
				DetectedProtocol: "blacklist",
				Detail:           "dst=" + meta.DstIP.String(),
				Log:              true,
			}
		}
		dom := extractObservedDomain(bag)
		if !isPort53 && dom != "" && e.intel.IsWhitelistedDomain(dom) && e.isWhitelistedDomainBound(meta, bag, dom) {
			return pkgpolicy.Decision{
				Action:           protocol.ActionAllow,
				RuleName:         "global-whitelist-domain",
				DetectedProtocol: "whitelist",
				Detail:           "domain=" + dom,
				Log:              false,
			}
		}
		if dom != "" && e.intel.IsBlacklistedDomain(dom) {
			return pkgpolicy.Decision{
				Action:           protocol.ActionBlock,
				RuleName:         "global-blacklist-domain",
				DetectedProtocol: "blacklist",
				Detail:           "domain=" + dom,
				Log:              true,
			}
		}
	}

	mode := e.Mode()
	env := buildEvalEnv(meta, bag)
	var logMatches []pkgpolicy.LogMatch
	clsCat := ""
	clsProto := ""
	if c := bag["classify"]; c != nil && c.Bool("detected") {
		clsCat = c.String("category")
		clsProto = c.String("protocol")
	}

	for _, r := range e.rules {
		if r.strictOnly && mode != protocol.ModeStrict {
			continue
		}
		out, err := vm.Run(r.program, env)
		if err != nil {
			// Nil-dereference on missing analyzer map is expected before an analyzer emits properties.
			continue
		}
		matched, ok := out.(bool)
		if !ok || !matched {
			continue
		}
		detProto := r.protocolTag
		if (detProto == "" || detProto == "classify" || detProto == "category" || detProto == "device") && clsProto != "" {
			detProto = clsProto
		}
		if r.hasAction {
			return pkgpolicy.Decision{
				Action:           r.action,
				RuleName:         r.name,
				DetectedProtocol: detProto,
				Category:         clsCat,
				RouteTarget:      r.routeTarget,
				AutoList:         r.autoList,
				AutoListTTL:      r.autoListTTL,
				Detail:           summarizeDetail(detProto, bag),
				Log:              r.log,
				Modifier:         r.modifier,
				LogMatches:       logMatches,
			}
		}
		if r.log || r.autoList != "" {
			logMatches = append(logMatches, pkgpolicy.LogMatch{
				RuleName:         r.name,
				DetectedProtocol: detProto,
				Category:         clsCat,
				Detail:           summarizeDetail(detProto, bag),
				AutoList:         r.autoList,
				AutoListTTL:      r.autoListTTL,
			})
		}
	}
	return pkgpolicy.Decision{Action: protocol.ActionMaybe, LogMatches: logMatches}
}

// EvaluatePreRouteDomain checks whether a newly resolved DNS domain + IP matches
// a domain/geo-scoped multi-WAN route rule so kernel PBR sets can be pre-warmed
// before the client sends TCP SYN #1. Respects Layer-0 blacklists and higher-priority
// block/allow stoppers so pre-routing can never override higher-priority policy rules.
func (e *ExprEngine) EvaluatePreRouteDomain(meta protocol.FlowMeta, domain string, resolvedIP net.IP) pkgpolicy.Decision {
	if !e.hasPreRoute || domain == "" || resolvedIP == nil {
		return pkgpolicy.Decision{Action: protocol.ActionMaybe}
	}
	dom := strings.ToLower(strings.TrimSuffix(strings.TrimSpace(domain), "."))
	if dom == "" {
		return pkgpolicy.Decision{Action: protocol.ActionMaybe}
	}
	// Never pre-route domains or IPs controlled by Layer-0 global whitelists, blacklists, or dynamic blocklists.
	if e.intel != nil {
		if e.intel.IsWhitelistedIP(meta.SrcIP, resolvedIP) || e.intel.IsWhitelistedDomain(dom) {
			return pkgpolicy.Decision{Action: protocol.ActionAllow, RuleName: "global-whitelist"}
		}
		if e.intel.IsBlacklistedIP(meta.SrcIP, resolvedIP) || e.intel.IsBlacklistedDomain(dom) {
			return pkgpolicy.Decision{Action: protocol.ActionMaybe}
		}
		if blocked, _ := e.intel.IsBlockedIP(resolvedIP); blocked {
			return pkgpolicy.Decision{Action: protocol.ActionMaybe}
		}
	}
	mode := e.Mode()
	probeMeta := meta
	probeMeta.DstIP = resolvedIP
	bag := protocol.PropertyBag{
		"dns":  protocol.Props{"qname": dom, "qr": true},
		"tls":  protocol.Props{"sni": dom, "req": protocol.Props{"sni": dom}},
		"quic": protocol.Props{"sni": dom, "req": protocol.Props{"sni": dom}},
		"http": protocol.Props{"host": dom, "req": protocol.Props{"host": dom}},
	}
	env := buildEvalEnv(probeMeta, bag)

	for _, r := range e.rules {
		if r.strictOnly && mode != protocol.ModeStrict {
			continue
		}
		if !r.hasAction {
			continue
		}
		// Higher-priority block/drop/allow rules that can be evaluated from IP/domain/geo
		// must stop lower-priority pre-route rules from overriding them.
		if r.action != protocol.ActionRoute {
			if !r.preRouteEligible {
				continue
			}
			out, err := vm.Run(r.program, env)
			if err == nil {
				if matched, ok := out.(bool); ok && matched {
					return pkgpolicy.Decision{
						Action:           r.action,
						RuleName:         r.name,
						DetectedProtocol: r.protocolTag,
						Detail:           "preroute_stopped_by=" + r.name,
						Log:              r.log,
					}
				}
			}
			continue
		}
		if !r.preRouteEligible {
			continue
		}
		out, err := vm.Run(r.program, env)
		if err != nil {
			continue
		}
		matched, ok := out.(bool)
		if !ok || !matched {
			continue
		}
		return pkgpolicy.Decision{
			Action:           r.action,
			RuleName:         r.name,
			DetectedProtocol: r.protocolTag,
			RouteTarget:      r.routeTarget,
			Detail:           "dns_preroute qname=" + dom,
			Log:              r.log,
		}
	}
	return pkgpolicy.Decision{Action: protocol.ActionMaybe}
}

// isWhitelistedDomainBound prevents SNI/Host spoofing bypass of Layer-0 domain whitelists:
//   - Genuine DNS flows (port 53) to/from a trusted resolver querying a whitelisted qname are allowed.
//   - TLS / QUIC / HTTP flows must verify via TRUSTED local DNS cache or upstream DNS verification
//     that meta.DstIP genuinely resolves to dom (never trusting shared CDN pool alone or
//     untrusted external resolver caches for Layer-0 global bypass).
func (e *ExprEngine) isWhitelistedDomainBound(meta protocol.FlowMeta, bag protocol.PropertyBag, dom string) bool {
	if e.intel == nil {
		return false
	}
	if (meta.DstPort == 53 || meta.SrcPort == 53) && bag["dns"] != nil && strings.EqualFold(bag["dns"].String("qname"), dom) {
		type trustedResolverChecker interface {
			IsTrustedDNSResolver(net.IP) bool
		}
		if meta.DstPort == 53 {
			return true
		}
		// Never trust an arbitrary remote attacker using SrcPort==53 unless it is a trusted resolver!
		if trc, ok := e.intel.(trustedResolverChecker); ok {
			return trc.IsTrustedDNSResolver(meta.SrcIP)
		}
		return false
	}
	if meta.DstIP == nil {
		return false
	}
	st, reason := pkgintel.VerifySNIForClient(e.intel, dom, meta.DstIP, meta.SrcIP)
	if st != pkgintel.SNIConsistent {
		return false
	}
	// Layer-0 global whitelist bypass requires an EXACT trusted DNS binding (local trusted
	// resolver cache or exact upstream A/AAAA IP match). Never trust shared CDN pools,
	// untrusted external resolver caches, /24 prefixes, or cloud-provider equivalence!
	return reason == "dns_cache_match" || reason == "upstream_exact" || reason == "private_ip"
}

func extractObservedDomain(bag protocol.PropertyBag) string {
	if bag == nil {
		return ""
	}
	for _, key := range []string{"tls", "quic", "reality", "hysteria2", "tuic", "anytls", "vless", "obfs", "mtproto"} {
		if p := bag[key]; p != nil {
			if s := p.String("sni"); s != "" {
				return s
			}
			if key == "vless" {
				if t := p.String("target_addr"); t != "" && net.ParseIP(t) == nil {
					return t
				}
			}
		}
	}
	if p := bag["socks"]; p != nil {
		if t := p.String("dst_host"); t != "" && net.ParseIP(t) == nil {
			return t
		}
		if t := p.String("target"); t != "" && net.ParseIP(t) == nil {
			return t
		}
	}
	if p := bag["http"]; p != nil {
		if s := p.String("host"); s != "" {
			return s
		}
	}
	if p := bag["dns"]; p != nil {
		if s := p.String("qname"); s != "" {
			return s
		}
	}
	return ""
}

func buildEvalEnv(meta protocol.FlowMeta, bag protocol.PropertyBag) map[string]any {
	srcIP := ""
	if meta.SrcIP != nil {
		srcIP = meta.SrcIP.String()
	}
	dstIP := ""
	if meta.DstIP != nil {
		dstIP = meta.DstIP.String()
	}
	env := map[string]any{
		"id":    meta.StreamID,
		"proto": meta.Proto.String(),
		"ip": map[string]string{
			"src": srcIP,
			"dst": dstIP,
		},
		"port": map[string]int{
			"src": int(meta.SrcPort),
			"dst": int(meta.DstPort),
		},
	}
	for name, props := range bag {
		if len(props) == 0 {
			continue
		}
		// Defense-in-depth: shadow ML predictions are strictly audit-only and must
		// never be exposed to policy expressions where custom rules could block/route.
		if name == "ml" && props.Bool("shadow") {
			continue
		}
		env[name] = map[string]any(props)
	}
	return env
}

func sanitizeAuditText(s string) string {
	if s == "" {
		return ""
	}
	var b strings.Builder
	b.Grow(min(len(s), 256))
	n := 0
	for _, r := range s {
		if n >= 256 {
			break
		}
		if r < 0x20 || r == 0x7f || r == '<' || r == '>' {
			continue
		}
		b.WriteRune(r)
		n++
	}
	return b.String()
}

func summarizeDetail(protoTag string, bag protocol.PropertyBag) string {
	p := bag[protoTag]
	if p == nil {
		p = bag["classify"]
	}
	if p == nil {
		return ""
	}
	var parts []string
	if sni := sanitizeAuditText(p.String("sni")); sni != "" {
		parts = append(parts, "sni="+sni)
	}
	if host := sanitizeAuditText(p.String("host")); host != "" {
		parts = append(parts, "host="+host)
	}
	if qname := sanitizeAuditText(p.String("qname")); qname != "" {
		parts = append(parts, "qname="+qname)
	}
	if vendor := sanitizeAuditText(p.String("vendor")); vendor != "" {
		parts = append(parts, "vendor="+vendor)
	}
	if reason := sanitizeAuditText(p.String("reason")); reason != "" && reason != "normal" {
		parts = append(parts, "reason="+reason)
	}
	if sniDetail := sanitizeAuditText(p.String("sni_consistency_detail")); sniDetail != "" &&
		strings.Contains(sniDetail, "upstream=") && !strings.Contains(p.String("reason"), "upstream=") {
		parts = append(parts, "dns_verify="+sniDetail)
	}
	if mode := sanitizeAuditText(p.String("mode")); mode != "" && mode != "none" {
		parts = append(parts, "mode="+mode)
	}
	if mlProps := bag["ml"]; mlProps != nil {
		if st := sanitizeAuditText(mlProps.String("status")); st != "" {
			parts = append(parts, fmt.Sprintf("ml=%s:%s(%.2f)", st, sanitizeAuditText(mlProps.String("family")), mlProps.Float64("prob")))
		}
	}
	return strings.Join(parts, " ")
}

type identCollector struct {
	ids     map[string]struct{}
	members map[string]struct{}
}

func (c *identCollector) Visit(node *ast.Node) {
	switch n := (*node).(type) {
	case *ast.IdentifierNode:
		c.ids[n.Value] = struct{}{}
	case *ast.BuiltinNode:
		c.ids[n.Name] = struct{}{}
	case *ast.MemberNode:
		if s, ok := n.Property.(*ast.StringNode); ok {
			c.members[s.Value] = struct{}{}
		}
	}
}

var preRouteAllowedIDs = map[string]struct{}{
	"ip": {}, "dns": {}, "tls": {}, "quic": {}, "http": {},
	"domain_match": {}, "domain_in_list": {}, "geosite": {}, "geoip": {},
	"ip_in_list": {}, "cidr": {}, "is_private": {}, "is_game_accel": {},
	"lower": {}, "upper": {}, "trim": {}, "hasPrefix": {}, "hasSuffix": {}, "contains": {}, "len": {},
}

var preRouteAllowedMembers = map[string]struct{}{
	"src": {}, "dst": {}, "qname": {}, "qr": {}, "sni": {}, "host": {}, "req": {},
}

func isPreRouteEligible(ids, members map[string]struct{}) bool {
	for id := range ids {
		if _, ok := preRouteAllowedIDs[id]; !ok {
			return false
		}
	}
	for m := range members {
		if _, ok := preRouteAllowedMembers[m]; !ok {
			return false
		}
	}
	// Require at least one domain or destination geo/IP selector.
	for _, fn := range []string{"domain_match", "domain_in_list", "geosite", "geoip", "ip_in_list", "cidr"} {
		if _, ok := ids[fn]; ok {
			return true
		}
	}
	for _, m := range []string{"sni", "host", "qname"} {
		if _, ok := members[m]; ok {
			return true
		}
	}
	return false
}

type boundedExprCache[V any] struct {
	mu    sync.RWMutex
	max   int
	items map[string]V
}

func newBoundedExprCache[V any](maxEntries int) *boundedExprCache[V] {
	return &boundedExprCache[V]{
		max:   maxEntries,
		items: make(map[string]V, 32),
	}
}

func (c *boundedExprCache[V]) get(k string) (V, bool) {
	c.mu.RLock()
	v, ok := c.items[k]
	c.mu.RUnlock()
	return v, ok
}

func (c *boundedExprCache[V]) put(k string, v V) {
	c.mu.Lock()
	if len(c.items) >= c.max {
		clear(c.items)
	}
	c.items[k] = v
	c.mu.Unlock()
}

func matchCIDRCached(cache *boundedExprCache[*net.IPNet], ipStr, cidrStr string) bool {
	ip := net.ParseIP(ipStr)
	if ip == nil {
		return false
	}
	if ipNet, ok := cache.get(cidrStr); ok {
		return ipNet.Contains(ip)
	}
	_, ipNet, err := net.ParseCIDR(cidrStr)
	if err != nil {
		return false
	}
	cache.put(cidrStr, ipNet)
	return ipNet.Contains(ip)
}

func matchDomain(host, pattern string) bool {
	h := strings.ToLower(strings.TrimSuffix(strings.TrimSpace(host), "."))
	p := strings.ToLower(strings.TrimSuffix(strings.TrimSpace(pattern), "."))
	if h == "" || p == "" {
		return false
	}
	if strings.HasPrefix(p, "*.") {
		base := p[2:]
		return h == base || strings.HasSuffix(h, "."+base)
	}
	return h == p
}

type portRange struct {
	min int
	max int
}

func toIntPort(v any) (int, bool) {
	switch p := v.(type) {
	case int:
		return p, p >= 0 && p <= 65535
	case uint16:
		return int(p), true
	case int64:
		return int(p), p >= 0 && p <= 65535
	default:
		return 0, false
	}
}

func matchPortSpecCached(cache *boundedExprCache[[]portRange], port int, spec string) bool {
	if port < 0 || port > 65535 {
		return false
	}
	ranges, ok := cache.get(spec)
	if !ok {
		ranges = parsePortSpec(spec)
		if len(ranges) > 0 {
			cache.put(spec, ranges)
		}
	}
	for _, r := range ranges {
		if port >= r.min && port <= r.max {
			return true
		}
	}
	return false
}

// parsePortSpec parses comma-separated ports and inclusive ranges (e.g. "80,443,20000-30000").
func parsePortSpec(spec string) []portRange {
	parts := strings.Split(spec, ",")
	out := make([]portRange, 0, len(parts))
	for _, raw := range parts {
		tok := strings.TrimSpace(raw)
		if tok == "" {
			continue
		}
		if loStr, hiStr, ok := strings.Cut(tok, "-"); ok {
			lo, err1 := strconv.Atoi(strings.TrimSpace(loStr))
			hi, err2 := strconv.Atoi(strings.TrimSpace(hiStr))
			if err1 == nil && err2 == nil && lo >= 1 && hi <= 65535 && lo <= hi {
				out = append(out, portRange{min: lo, max: hi})
			}
			continue
		}
		p, err := strconv.Atoi(tok)
		if err == nil && p >= 1 && p <= 65535 {
			out = append(out, portRange{min: p, max: p})
		}
	}
	return out
}

func parseHHMM(s string) (int, bool) {
	hStr, mStr, ok := strings.Cut(strings.TrimSpace(s), ":")
	if !ok {
		return 0, false
	}
	h, err1 := strconv.Atoi(hStr)
	m, err2 := strconv.Atoi(mStr)
	if err1 != nil || err2 != nil || h < 0 || h > 23 || m < 0 || m > 59 {
		return 0, false
	}
	return h*60 + m, true
}

// isTimeBetween reports whether now's local HH:MM falls inside [start, end),
// cleanly supporting overnight windows such as "22:00" to "07:00".
func isTimeBetween(now time.Time, startStr, endStr string) bool {
	startMin, ok1 := parseHHMM(startStr)
	endMin, ok2 := parseHHMM(endStr)
	if !ok1 || !ok2 {
		return false
	}
	cur := now.Hour()*60 + now.Minute()
	if startMin == endMin {
		return true
	}
	if startMin < endMin {
		return cur >= startMin && cur < endMin
	}
	// Overnight wrap-around window (e.g., 22:00 -> 07:00)
	return cur >= startMin || cur < endMin
}

var weekdayAliases = map[string]int{
	"0": 0, "sun": 0, "sunday": 0, "7": 0,
	"1": 1, "mon": 1, "monday": 1,
	"2": 2, "tue": 2, "tuesday": 2,
	"3": 3, "wed": 3, "wednesday": 3,
	"4": 4, "thu": 4, "thursday": 4,
	"5": 5, "fri": 5, "friday": 5,
	"6": 6, "sat": 6, "saturday": 6,
}

func matchWeekdaySpec(w time.Weekday, spec string) bool {
	cur := int(w)
	for _, tok := range strings.Split(strings.ToLower(spec), ",") {
		tok = strings.TrimSpace(tok)
		if tok == "" {
			continue
		}
		if loStr, hiStr, ok := strings.Cut(tok, "-"); ok {
			lo, ok1 := weekdayAliases[strings.TrimSpace(loStr)]
			hi, ok2 := weekdayAliases[strings.TrimSpace(hiStr)]
			if ok1 && ok2 {
				if lo <= hi && cur >= lo && cur <= hi {
					return true
				}
				if lo > hi && (cur >= lo || cur <= hi) {
					return true
				}
			}
			continue
		}
		if d, ok := weekdayAliases[tok]; ok && d == cur {
			return true
		}
	}
	return false
}
