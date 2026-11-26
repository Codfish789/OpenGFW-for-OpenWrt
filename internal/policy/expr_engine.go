// SPDX-License-Identifier: GPL-3.0-or-later

package policy

import (
	"fmt"
	"log/slog"
	"net"
	"os"
	"strings"
	"sync"
	"sync/atomic"

	pkganalyzer "github.com/Codfish789/OpenGFW-for-OpenWrt/pkg/analyzer"
	pkgintel "github.com/Codfish789/OpenGFW-for-OpenWrt/pkg/intel"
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

// LoadRulesYAML parses a YAML rule list from disk.
func LoadRulesYAML(path string) ([]RuleSpec, error) {
	raw, err := os.ReadFile(path)
	if err != nil {
		return nil, fmt.Errorf("read rules %q: %w", path, err)
	}
	var rules []RuleSpec
	if err := yaml.Unmarshal(raw, &rules); err != nil {
		return nil, fmt.Errorf("parse rules %q: %w", path, err)
	}
	return rules, nil
}

type compiledRule struct {
	name        string
	protocolTag string
	action      protocol.Action
	hasAction   bool
	routeTarget string
	strictOnly  bool
	log         bool
	modifier    pkgmod.UDPModifier
	program     *vm.Program
}

// ExprEngine implements pkg/policy.Engine using compiled expr-lang bytecode.
type ExprEngine struct {
	rules     []compiledRule
	analyzers []pkganalyzer.Analyzer
	intel     pkgintel.Hub
	logger    *slog.Logger
	mode      atomic.Value // stores protocol.Mode
}

var _ pkgpolicy.Engine = (*ExprEngine)(nil)

// Compile validates and compiles YAML RuleSpecs into an immutable ExprEngine.
func Compile(
	specs []RuleSpec,
	availAnalyzers []pkganalyzer.Analyzer,
	availModifiers []pkgmod.Modifier,
	intelHub pkgintel.Hub,
	initialMode protocol.Mode,
	logger *slog.Logger,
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

	cidrCache := &sync.Map{}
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
	}

	neededAnalyzers := make(map[string]pkganalyzer.Analyzer)
	compiled := make([]compiledRule, 0, len(specs))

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

		visitor := &identCollector{ids: make(map[string]struct{})}
		opts := append([]expr.Option{expr.Patch(visitor)}, builtinOpts...)
		prog, err := expr.Compile(sp.Expr, opts...)
		if err != nil {
			return nil, fmt.Errorf("rule %q: invalid expr %q: %w", sp.Name, sp.Expr, err)
		}
		cr.program = prog

		for id := range visitor.ids {
			if a, ok := anMap[id]; ok {
				neededAnalyzers[id] = a
				if cr.protocolTag == "" {
					cr.protocolTag = id
				}
			}
		}
		compiled = append(compiled, cr)
	}

	// Cross-layer guarantee: whenever REALITY or Hysteria 2 detection is active,
	// always activate the DNS analyzer so live DNS answers populate intel.Hub.
	if _, needR := neededAnalyzers["reality"]; needR {
		if dnsA, ok := anMap["dns"]; ok {
			neededAnalyzers["dns"] = dnsA
		}
	}
	if _, needH := neededAnalyzers["hysteria2"]; needH {
		if dnsA, ok := anMap["dns"]; ok {
			neededAnalyzers["dns"] = dnsA
		}
	}

	activeList := make([]pkganalyzer.Analyzer, 0, len(neededAnalyzers))
	for _, a := range availAnalyzers {
		if _, ok := neededAnalyzers[a.Name()]; ok {
			activeList = append(activeList, a)
		}
	}

	eng := &ExprEngine{
		rules:     compiled,
		analyzers: activeList,
		intel:     intelHub,
		logger:    logger,
	}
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
	mode := e.Mode()
	env := buildEvalEnv(meta, bag)
	var logMatches []pkgpolicy.LogMatch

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
		if r.hasAction {
			return pkgpolicy.Decision{
				Action:           r.action,
				RuleName:         r.name,
				DetectedProtocol: r.protocolTag,
				RouteTarget:      r.routeTarget,
				Detail:           summarizeDetail(r.protocolTag, bag),
				Log:              r.log,
				Modifier:         r.modifier,
				LogMatches:       logMatches,
			}
		}
		if r.log {
			logMatches = append(logMatches, pkgpolicy.LogMatch{
				RuleName:         r.name,
				DetectedProtocol: r.protocolTag,
				Detail:           summarizeDetail(r.protocolTag, bag),
			})
		}
	}
	return pkgpolicy.Decision{Action: protocol.ActionMaybe, LogMatches: logMatches}
}

func buildEvalEnv(meta protocol.FlowMeta, bag protocol.PropertyBag) map[string]any {
	env := map[string]any{
		"id":    meta.StreamID,
		"proto": meta.Proto.String(),
		"ip": map[string]string{
			"src": meta.SrcIP.String(),
			"dst": meta.DstIP.String(),
		},
		"port": map[string]int{
			"src": int(meta.SrcPort),
			"dst": int(meta.DstPort),
		},
	}
	for name, props := range bag {
		if len(props) > 0 {
			env[name] = map[string]any(props)
		}
	}
	return env
}

func summarizeDetail(protoTag string, bag protocol.PropertyBag) string {
	p := bag[protoTag]
	if p == nil {
		return ""
	}
	var parts []string
	if sni := p.String("sni"); sni != "" {
		parts = append(parts, "sni="+sni)
	}
	if host := p.String("host"); host != "" {
		parts = append(parts, "host="+host)
	}
	if qname := p.String("qname"); qname != "" {
		parts = append(parts, "qname="+qname)
	}
	if reason := p.String("reason"); reason != "" && reason != "normal" {
		parts = append(parts, "reason="+reason)
	}
	if mode := p.String("mode"); mode != "" && mode != "none" {
		parts = append(parts, "mode="+mode)
	}
	return strings.Join(parts, " ")
}

type identCollector struct {
	ids map[string]struct{}
}

func (c *identCollector) Visit(node *ast.Node) {
	if id, ok := (*node).(*ast.IdentifierNode); ok {
		c.ids[id.Value] = struct{}{}
	}
}

func matchCIDRCached(cache *sync.Map, ipStr, cidrStr string) bool {
	ip := net.ParseIP(ipStr)
	if ip == nil {
		return false
	}
	if v, ok := cache.Load(cidrStr); ok {
		return v.(*net.IPNet).Contains(ip)
	}
	_, ipNet, err := net.ParseCIDR(cidrStr)
	if err != nil {
		return false
	}
	cache.Store(cidrStr, ipNet)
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
