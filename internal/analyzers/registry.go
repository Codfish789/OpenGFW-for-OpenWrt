// SPDX-License-Identifier: GPL-3.0-or-later

package analyzers

import (
	"github.com/Codfish789/OpenGFW-for-OpenWrt/internal/analyzers/anytls"
	"github.com/Codfish789/OpenGFW-for-OpenWrt/internal/analyzers/classic"
	"github.com/Codfish789/OpenGFW-for-OpenWrt/internal/analyzers/fet"
	"github.com/Codfish789/OpenGFW-for-OpenWrt/internal/analyzers/gameaccel"
	"github.com/Codfish789/OpenGFW-for-OpenWrt/internal/analyzers/hysteria2"
	"github.com/Codfish789/OpenGFW-for-OpenWrt/internal/analyzers/mieru"
	"github.com/Codfish789/OpenGFW-for-OpenWrt/internal/analyzers/quic"
	"github.com/Codfish789/OpenGFW-for-OpenWrt/internal/analyzers/reality"
	tlsanalyzer "github.com/Codfish789/OpenGFW-for-OpenWrt/internal/analyzers/tls"
	"github.com/Codfish789/OpenGFW-for-OpenWrt/internal/analyzers/trojan"
	"github.com/Codfish789/OpenGFW-for-OpenWrt/internal/analyzers/tuic"
	"github.com/Codfish789/OpenGFW-for-OpenWrt/internal/analyzers/vpn"
	pkganalyzer "github.com/Codfish789/OpenGFW-for-OpenWrt/pkg/analyzer"
)

// DefaultRegistry returns the complete set of built-in protocol analyzers.
func DefaultRegistry() []pkganalyzer.Analyzer {
	return []pkganalyzer.Analyzer{
		&classic.DNSAnalyzer{},
		&classic.HTTPAnalyzer{},
		&classic.SSHAnalyzer{},
		&classic.SOCKSAnalyzer{},
		&tlsanalyzer.Analyzer{},
		&gameaccel.Analyzer{},
		&reality.Analyzer{},
		&anytls.Analyzer{},
		&quic.Analyzer{},
		&hysteria2.Analyzer{},
		&tuic.Analyzer{},
		&mieru.Analyzer{},
		&fet.TCPAnalyzer{},
		&fet.UDPAnalyzer{},
		&trojan.Analyzer{},
		&vpn.WireGuardAnalyzer{},
		&vpn.OpenVPNAnalyzer{},
		&vpn.IPsecAnalyzer{},
	}
}
