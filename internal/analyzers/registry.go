// SPDX-License-Identifier: LicenseRef-MITNC-1.0

package analyzers

import (
	"github.com/Codfish789/OpenGFW-for-OpenWrt/internal/analyzers/anytls"
	"github.com/Codfish789/OpenGFW-for-OpenWrt/internal/analyzers/classic"
	"github.com/Codfish789/OpenGFW-for-OpenWrt/internal/analyzers/fet"
	"github.com/Codfish789/OpenGFW-for-OpenWrt/internal/analyzers/gameaccel"
	"github.com/Codfish789/OpenGFW-for-OpenWrt/internal/analyzers/hysteria2"
	"github.com/Codfish789/OpenGFW-for-OpenWrt/internal/analyzers/mieru"
	"github.com/Codfish789/OpenGFW-for-OpenWrt/internal/analyzers/mlscore"
	"github.com/Codfish789/OpenGFW-for-OpenWrt/internal/analyzers/proxyext"
	"github.com/Codfish789/OpenGFW-for-OpenWrt/internal/analyzers/quic"
	"github.com/Codfish789/OpenGFW-for-OpenWrt/internal/analyzers/reality"
	tlsanalyzer "github.com/Codfish789/OpenGFW-for-OpenWrt/internal/analyzers/tls"
	"github.com/Codfish789/OpenGFW-for-OpenWrt/internal/analyzers/trojan"
	"github.com/Codfish789/OpenGFW-for-OpenWrt/internal/analyzers/tuic"
	"github.com/Codfish789/OpenGFW-for-OpenWrt/internal/analyzers/vless"
	"github.com/Codfish789/OpenGFW-for-OpenWrt/internal/analyzers/vpn"
	pkganalyzer "github.com/Codfish789/OpenGFW-for-OpenWrt/pkg/analyzer"
)

// DefaultRegistry returns the complete set of built-in protocol analyzers.
// Stage-1 shared parsers (dns, http, tls, quic) are ordered first so downstream
// Stage-2 detectors can consume ctx.Shared without redundant parsing.
func DefaultRegistry() []pkganalyzer.Analyzer {
	return []pkganalyzer.Analyzer{
		&classic.DNSAnalyzer{},
		&classic.HTTPAnalyzer{},
		&tlsanalyzer.Analyzer{},
		&quic.Analyzer{},
		&classic.SSHAnalyzer{},
		&classic.SOCKSAnalyzer{},
		&gameaccel.Analyzer{},
		&vless.Analyzer{},
		&reality.Analyzer{},
		&anytls.Analyzer{},
		&hysteria2.Analyzer{},
		&tuic.Analyzer{},
		&mieru.Analyzer{},
		&proxyext.ObfsAnalyzer{},
		&proxyext.TorAnalyzer{},
		&proxyext.MTProtoAnalyzer{},
		&fet.TCPAnalyzer{},
		&fet.UDPAnalyzer{},
		&trojan.Analyzer{},
		&vpn.WireGuardAnalyzer{},
		&vpn.OpenVPNAnalyzer{},
		&vpn.IPsecAnalyzer{},
		// Stage-2.5 ML protocol recognition (strictly last so it reads Stage-1 SharedFlowState).
		&mlscore.Analyzer{},
	}
}
