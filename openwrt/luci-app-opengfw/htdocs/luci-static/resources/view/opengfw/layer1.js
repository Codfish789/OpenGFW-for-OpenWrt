// SPDX-License-Identifier: LicenseRef-MITNC-1.0
'use strict';
'require view';
'require form';
'require uci';

function getShields() {
	return [
		['game_accel',   _('Game Accelerators (Anti-FP)'),             _('UU / Leigod / Qiyou / XunYou / Biubiu / GearUP / ExitLag / KCP / RakNet (Exempt or Route to Gaming WAN)'), false, true],
		['vless',        _('VLESS / XUDP / XTLS-Vision'),              _('Raw VLESS+XUDP wire parser, TLS Vision/XUDP multiplexed streams, encrypted XHTTP, and mKCP'), true, false],
		['reality',      _('VLESS + REALITY'),                         _('DNS-SNI-IP consistency, TLS 1.3 SessionID entropy & forged Ed25519 cert flight (ECH-safe)'), true, false],
		['hysteria2',    _('Hysteria 2 (QUIC / Salamander)'),          _('QUIC Initial decryption + Port-Hopping + MTU-aware Salamander UDP-FET'), true, false],
		['tuic',         _('TUIC v4 / v5 / Juicity / MASQUE'),         _('QUIC Initial ALPN, RFC 9221 DATAGRAM transport parameters & SNI-IP correlation'), true, false],
		['anytls',       _('AnyTLS / ShadowTLS v3'),                   _('Padded TLS 1.3 multi-record burst + SNI-IP anomaly (CDN-safe)'), true, false],
		['xhttp',        _('XHTTP / SplitHTTP / NaiveProxy'),          _('Xray XHTTP x-padding/UUID streaming & NaiveProxy CONNECT padding'), false, false],
		['mieru',        _('Mieru (TCP / UDP Proxy)'),                 _('Bidirectional XChaCha20-Poly1305 handshake & UDP port-hopping'), true, false],
		['obfs',         _('simple-obfs / Snell'),                     _('Shadowsocks/Snell simple-obfs HTTP & forged SessionTicket TLS masquerading'), false, false],
		['tor',          _('Tor (ORPort / Bridge TLS)'),               _('514-byte Tor cell periodicity over TLS ApplicationData with constant AEAD overhead'), false, false],
		['mtproto',      _('Telegram MTProto Proxy'),                  _('MTProto FakeTLS (ee secret) 64-byte Obfuscated2-in-TLS detection'), false, false],
		['dns_tunnel',   _('DNS Tunneling (iodine / dnstt)'),          _('High-entropy long-label DNS TXT/NULL/CNAME burst & subdomain tunneling detection'), true, false],
		['fet',          _('TCP Fully Encrypted (FET)'),               _('Shadowsocks, SS-2022, raw VMess, raw VLESS, Mieru-TCP'), false, false],
		['udp_fet',      _('UDP Fully Encrypted'),                     _('AmneziaWG, Salamander, Shadowsocks-UDP (Game-tick exempted)'), true, false],
		['trojan',       _('Trojan / TLS-in-TLS'),                     _('Post-handshake TLS-in-TLS burst sequence detection'), false, false],
		['wireguard',    _('WireGuard / AmneziaWG / WARP / Tailscale'), _('Noise_IKpsk2, AmneziaWG S1/S2/Jc padding, Cloudflare WARP & Tailscale Disco'), false, false],
		['openvpn',      _('OpenVPN (Classic / tls-crypt-v2)'),        _('TCP & UDP Hard-Reset handshake including tls-crypt-v2 WKC packets'), false, false],
		['ipsec',        _('IPsec / L2TP / PPTP / ZeroTier / ESP / GRE'), _('IKEv1/IKEv2, NAT-T (4500), L2TP (1701), PPTP (1723), ZeroTier VL1, ESP & GRE'), false, false],
		['socks',        _('SOCKS4 / SOCKS5 Proxy'),                   _('Full SOCKS4/4a/5 state machine (addr/port/user)'), false, false],
		['http_connect', _('HTTP CONNECT Tunnel'),                     _('HTTP proxy CONNECT tunnel detection'), false, false],
		['ssh',          _('Outbound SSH Tunnel'),                     _('Bidirectional RFC 4253 SSH version banner detection'), false, false]
	];
}

function renderLayerStepper(active) {
	var steps = [
		['lists', _('Layer 0 · Access Lists'), '#2e7d32'],
		['layer1', _('Layer 1 · Protocol Detection'), '#1976d2'],
		['classifier', _('Layer 2 · Classifier & GeoIP'), '#7b1fa2'],
		['routing', _('Layer 3 · Routing & Policies'), '#ed6c02']
	];
	var items = [];
	steps.forEach(function(s, idx) {
		var isAct = s[0] === active;
		items.push(E('a', {
			'href': L.url('admin', 'services', 'opengfw', s[0]),
			'style': 'display:inline-block;padding:4px 10px;border-radius:14px;text-decoration:none;font-size:12px;font-weight:' + (isAct ? '700' : '500') + ';' +
				(isAct ? ('background:' + s[2] + ';color:#fff;') : 'background:rgba(128,128,128,0.14);color:inherit;border:1px solid rgba(128,128,128,0.3);')
		}, s[1]));
		if (idx < steps.length - 1) {
			items.push(E('span', { 'style': 'opacity:0.55;font-weight:700;' }, '→'));
		}
	});
	return E('div', { 'style': 'display:flex; flex-wrap:wrap; align-items:center; gap:6px; margin-bottom:12px;' }, items);
}

return view.extend({
	load: function() {
		return uci.load('opengfw');
	},

	render: function() {
		function safeOptLabel(s) {
			return String(s || '').replace(/[<>&"']/g, '');
		}
		var wanTargets = [];
		uci.sections('opengfw', 'wan_target', function(s) {
			var nm = safeOptLabel(s.name || s['.name']);
			var lbl = nm;
			if (s.gateway) lbl += ' (IP: ' + safeOptLabel(s.gateway) + ')';
			else if (s.interface) lbl += ' (WAN: ' + safeOptLabel(s.interface) + ')';
			wanTargets.push([nm, lbl]);
		});
		if (wanTargets.length === 0) wanTargets.push(['wan2', 'wan2']);

		var header = E('div', {}, [
			E('h2', {}, _('Layer 1: Protocol Detection & Direct Overrides')),
			E('div', { 'class': 'cbi-map-descr', 'style': 'margin-bottom:8px;' },
				_('Layer 1 runs after Layer 0 Access Lists, inspecting TCP/UDP/ESP/GRE flows across 21 detector modules covering 30+ proxy, VPN, and accelerator protocols before passing detections to Layer 2. Leave direct override actions set to "Delegate to Layer 2 (Recommended)" for clean layered operation.')),
			renderLayerStepper('layer1')
		]);

		var m = new form.Map('opengfw');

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
			act.rmempty = false;

			var tgt = ps.option(form.ListValue, 'route_target', _('Target Route (WAN / Next-Hop IP)'));
			tgt.depends('action', 'route');
			wanTargets.forEach(function(t) { tgt.value(t[0], t[1]); });

			if (hasStrict) {
				var st = ps.option(form.Flag, 'strict_suspect', _('Enable Suspect Heuristic in Strict Mode'));
				st.default = '0';
				st.rmempty = false;
			}
		});

		return m.render().then(function(mapEl) {
			return E('div', {}, [header, mapEl]);
		});
	}
});
