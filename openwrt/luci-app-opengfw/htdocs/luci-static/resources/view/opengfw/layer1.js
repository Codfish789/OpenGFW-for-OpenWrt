'use strict';
'require view';
'require form';
'require uci';

function getShields() {
	return [
		['game_accel',   _('Game Accelerators (Anti-FP)'),     _('UU / Leigod / Qiyou / XunYou / Biubiu / GearUP / ExitLag / KCP / RakNet (Exempt or Route to Gaming WAN)'), false, true],
		['reality',      _('VLESS + REALITY'),                 _('DNS-SNI-IP consistency + TLS 1.3 SessionID entropy'), true, false],
		['hysteria2',    _('Hysteria 2 (QUIC / Salamander)'),  _('QUIC Initial decryption + Port-Hopping + MTU-aware Salamander UDP-FET'), true, false],
		['tuic',         _('TUIC v4 / v5 (QUIC Proxy)'),       _('QUIC Initial ALPN + DNS-SNI consistency + non-443 correlation'), true, false],
		['anytls',       _('AnyTLS / ShadowTLS v3'),           _('Padded TLS 1.3 multi-record burst + SNI-IP anomaly (CDN-safe)'), true, false],
		['xhttp',        _('XHTTP / SplitHTTP / NaiveProxy'),  _('Xray XHTTP x-padding/UUID streaming & NaiveProxy CONNECT padding'), false, false],
		['mieru',        _('Mieru (TCP / UDP Proxy)'),         _('Bidirectional XChaCha20-Poly1305 handshake & UDP port-hopping'), true, false],
		['fet',          _('TCP Fully Encrypted (FET)'),       _('Shadowsocks, SS-2022, raw VMess, raw VLESS, Mieru-TCP'), false, false],
		['udp_fet',      _('UDP Fully Encrypted'),             _('AmneziaWG, Salamander, Shadowsocks-UDP (Game-tick exempted)'), true, false],
		['trojan',       _('Trojan / TLS-in-TLS'),             _('Post-handshake TLS-in-TLS burst sequence detection'), false, false],
		['wireguard',    _('WireGuard / AmneziaWG VPN'),       _('Noise_IKpsk2 & AmneziaWG obfuscated handshake index correlation'), false, false],
		['openvpn',      _('OpenVPN (TCP & UDP)'),             _('Control Hard-Reset handshake state machine'), false, false],
		['ipsec',        _('IPsec / L2TP / PPTP'),             _('IKEv1/IKEv2, NAT-T (4500), L2TP (1701), PPTP (1723)'), false, false],
		['socks',        _('SOCKS4 / SOCKS5 Proxy'),           _('Full SOCKS4/4a/5 state machine (addr/port/user)'), false, false],
		['http_connect', _('HTTP CONNECT Tunnel'),             _('HTTP proxy CONNECT tunnel detection'), false, false],
		['ssh',          _('Outbound SSH Tunnel'),             _('Bidirectional RFC 4253 SSH version banner detection'), false, false]
	];
}

return view.extend({
	load: function() {
		return uci.load('opengfw');
	},

	render: function() {
		var wanTargets = [];
		uci.sections('opengfw', 'wan_target', function(s) {
			var nm = s.name || s['.name'];
			var lbl = nm;
			if (s.gateway) lbl += ' (IP: ' + s.gateway + ')';
			else if (s.interface) lbl += ' (WAN: ' + s.interface + ')';
			wanTargets.push([nm, lbl]);
		});
		if (wanTargets.length === 0) wanTargets.push(['wan2', 'wan2']);

		var m = new form.Map('opengfw', _('Layer 1: Protocol Detection & Direct Overrides'),
			_('Layer 1 inspects TCP/UDP flows for 16 proxy, VPN, and accelerator protocols and feeds detections into the Layer 2 Classifier. Leave direct override actions set to "Delegate to Layer 2 (Recommended)" for clean 3-layer operation, or set a direct action to bypass Layer 2 for an individual protocol.'));

		getShields().forEach(function(item) {
			var id = item[0], title = item[1], desc = item[2], hasStrict = item[3], allowOption = item[4];
			var ps = m.section(form.NamedSection, id, 'shield', title, desc);
			ps.anonymous = false;

			var act = ps.option(form.ListValue, 'action', _('Direct Override Action'));
			act.value('off', _('Delegate to Layer 2 (Recommended)'));
			act.value('audit', _('Audit Only'));
			act.value('allow', allowOption ? _('Exempt / Allow (Anti-FP)') : _('Allow / Bypass'));
			act.value('block', _('Block Connection'));
			act.value('route', _('Route to WAN / Gateway IP'));
			act.default = 'off';

			var tgt = ps.option(form.ListValue, 'route_target', _('Target Route (WAN / Next-Hop IP)'));
			tgt.depends('action', 'route');
			wanTargets.forEach(function(t) { tgt.value(t[0], t[1]); });

			if (hasStrict) {
				var st = ps.option(form.Flag, 'strict_suspect', _('Enable Suspect Heuristic in Strict Mode'));
				st.default = '1';
			}
		});

		return m.render();
	}
});
