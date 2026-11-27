'use strict';
'require view';
'require form';
'require rpc';
'require poll';
'require uci';
'require ui';

var callStatus = rpc.declare({
	object: 'opengfw',
	method: 'status',
	expect: {}
});

var callServiceAction = rpc.declare({
	object: 'opengfw',
	method: 'service_action',
	params: ['cmd'],
	expect: {}
});

var callSetMode = rpc.declare({
	object: 'opengfw',
	method: 'set_mode',
	params: ['mode'],
	expect: {}
});

var callDoctor = rpc.declare({
	object: 'opengfw',
	method: 'doctor',
	expect: {}
});

var callTimeSeries = rpc.declare({
	object: 'opengfw',
	method: 'timeseries',
	params: ['limit'],
	expect: { points: [] }
});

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

function modeLabel(mode) {
	if (mode === 'smart') return _('Smart');
	if (mode === 'audit') return _('Audit Only');
	if (mode === 'strict') return _('Strict');
	if (mode === 'stopped') return _('STOPPED');
	return (mode || '-').toUpperCase();
}

function formatBytesMB(b) {
	if (!b || b <= 0) return '0.0 MB';
	return (b / (1024 * 1024)).toFixed(1) + ' MB';
}

function renderStatusCard(st) {
	var running = !!st.running;
	var stats = st.stats || {};
	var badgeColor = running ? '#2e7d32' : '#c62828';
	var badgeText = running ? _('RUNNING') : _('STOPPED');
	var procMeta = running && st.pid
		? ('PID ' + st.pid + ' · ' + formatBytesMB(st.heap_alloc_bytes) + ' (' + (st.goroutines || 0) + ' gr)')
		: '';

	return E('div', { 'class': 'cbi-section', 'style': 'padding: 12px 16px;' }, [
		E('div', { 'style': 'display:flex; flex-wrap:wrap; align-items:center; justify-content:space-between; gap:12px;' }, [
			E('div', {}, [
				E('span', {
					'style': 'display:inline-block;padding:3px 10px;border-radius:4px;color:#fff;font-weight:bold;background:' + badgeColor + ';'
				}, badgeText),
				E('span', { 'style': 'margin-left:10px;font-weight:600;' },
					'OpenGFW-for-OpenWrt ' + (st.version || '')),
				st.backend ? E('span', { 'style': 'margin-left:8px;opacity:0.78;' }, '[' + st.backend + ']') : '',
				procMeta ? E('span', { 'style': 'margin-left:10px;opacity:0.78;font-size:12px;' }, procMeta) : '',
				st.in_warmup ? E('span', { 'style': 'margin-left:8px;padding:2px 6px;border-radius:4px;background:#fff3cd;color:#856404;font-size:11px;' }, _('DNS Warmup')) : ''
			]),
			E('div', { 'style': 'display:flex; gap:6px; flex-wrap:wrap;' }, [
				E('button', {
					'class': 'cbi-button ' + (st.mode === 'smart' ? 'cbi-button-positive' : 'cbi-button-neutral'),
					'click': function() { return callSetMode('smart'); }
				}, _('Smart')),
				E('button', {
					'class': 'cbi-button ' + (st.mode === 'audit' ? 'cbi-button-positive' : 'cbi-button-neutral'),
					'click': function() { return callSetMode('audit'); }
				}, _('Audit Only')),
				E('button', {
					'class': 'cbi-button ' + (st.mode === 'strict' ? 'cbi-button-positive' : 'cbi-button-neutral'),
					'click': function() { return callSetMode('strict'); }
				}, _('Strict')),
				E('button', {
					'class': 'cbi-button cbi-button-apply',
					'click': function() {
						return callServiceAction('reload').then(function() {
							ui.addNotification(null, E('p', _('Configuration reloaded without interrupting LAN.')));
						});
					}
				}, _('Hot Reload')),
				E('button', {
					'class': 'cbi-button cbi-button-action',
					'click': function() { return callServiceAction('restart'); }
				}, _('Restart')),
				E('button', {
					'class': 'cbi-button cbi-button-reset',
					'click': function() { return callServiceAction('stop'); }
				}, _('Stop')),
				E('button', {
					'class': 'cbi-button cbi-button-neutral',
					'click': function() {
						return callDoctor().then(function(rep) {
							var box = document.getElementById('opengfw-doctor-box');
							if (!box) return;
							box.style.display = 'block';
							box.innerHTML = '';
							box.appendChild(renderDoctorBox(rep));
						});
					}
				}, _('Environment Doctor'))
			])
		]),
		E('div', { 'style': 'display:grid; grid-template-columns:repeat(auto-fit, minmax(120px, 1fr)); gap:10px; margin-top:12px;' }, [
			statBox(_('Mode'), modeLabel(st.mode)),
			statBox(_('Packets'), stats.packets_total || 0),
			statBox(_('Streams'), stats.streams_total || 0),
			statBox(_('Blocked'), stats.blocked_total || 0),
			statBox(_('WAN Routed'), stats.routed_total || 0),
			statBox(_('Audit Only'), stats.audit_only_total || 0),
			statBox(_('Active PBR'), st.active_routes_count || 0),
			statBox(_('DNS Cache'), st.dns_cache_entries || 0),
			statBox(_('Dyn Blocklist'), st.blocked_ips_count || 0),
			statBox(_('Whitelist'), ((st.geo && ((st.geo.whitelist_ips || 0) + (st.geo.whitelist_domains || 0))) || 0)),
			statBox(_('Blacklist'), ((st.geo && ((st.geo.blacklist_ips || 0) + (st.geo.blacklist_domains || 0))) || 0))
		]),
		renderCategoryHits(stats.category_hits || {}),
		renderProtocolHits(stats.protocol_hits || {})
	]);
}

function categoryBadgeMeta(cat) {
	if (cat === 'accelerator') return { label: _('Accelerator'), bg: 'rgba(46,125,50,0.18)', border: '#2e7d32', color: '#2e7d32' };
	if (cat === 'circumvention') return { label: _('Circumvention / Proxy'), bg: 'rgba(198,40,40,0.18)', border: '#c62828', color: '#c62828' };
	if (cat === 'other') return { label: _('Other Tunnel'), bg: 'rgba(237,108,2,0.18)', border: '#ed6c02', color: '#ed6c02' };
	return { label: cat, bg: 'rgba(128,128,128,0.18)', border: 'rgba(128,128,128,0.35)', color: 'inherit' };
}

function renderCategoryHits(hits) {
	var order = ['accelerator', 'circumvention', 'other'];
	var chips = [];
	order.forEach(function(k) {
		if (!hits[k]) return;
		var m = categoryBadgeMeta(k);
		chips.push(E('span', {
			'style': 'display:inline-block;padding:2px 9px;margin:2px 6px 2px 0;border-radius:12px;background:' + m.bg + ';border:1px solid ' + m.border + ';color:' + m.color + ';font-size:12px;font-weight:700;'
		}, m.label + ': ' + hits[k]));
	});
	if (chips.length === 0) return '';
	return E('div', { 'style': 'margin-top:10px; font-size:12px;' }, [
		E('strong', { 'style': 'margin-right:8px; opacity:0.85;' }, _('Category Hit Breakdown') + ':')
	].concat(chips));
}

function renderProtocolHits(hits) {
	var keys = Object.keys(hits).sort(function(a, b) { return hits[b] - hits[a]; });
	if (keys.length === 0) return '';
	var chips = keys.slice(0, 8).map(function(k) {
		return E('span', {
			'style': 'display:inline-block;padding:2px 8px;margin:2px 6px 2px 0;border-radius:12px;background:rgba(128,128,128,0.18);border:1px solid rgba(128,128,128,0.32);font-size:12px;font-weight:600;'
		}, k + ': ' + hits[k]);
	});
	return E('div', { 'style': 'margin-top:10px; font-size:12px;' }, [
		E('strong', { 'style': 'margin-right:8px; opacity:0.85;' }, _('Protocol Hit Breakdown') + ':')
	].concat(chips));
}

function statBox(label, val) {
	return E('div', { 'style': 'border:1px solid rgba(128,128,128,0.35); border-radius:6px; padding:8px 10px; background:rgba(128,128,128,0.06);' }, [
		E('div', { 'style': 'font-size:12px; opacity:0.75;' }, label),
		E('div', { 'style': 'font-size:18px; font-weight:700; margin-top:2px;' }, String(val))
	]);
}

function renderDoctorBox(rep) {
	var checks = (rep && rep.checks) || [];
	var colorMap = { ok: '#2e7d32', warn: '#ed6c02', error: '#c62828' };
	var rows = checks.map(function(c) {
		var col = colorMap[c.status] || '#555';
		return E('div', { 'style': 'margin:4px 0; font-size:13px;' }, [
			E('span', {
				'style': 'display:inline-block;min-width:52px;text-align:center;padding:1px 6px;border-radius:3px;color:#fff;font-weight:600;margin-right:8px;background:' + col + ';'
			}, (c.status || '?').toUpperCase()),
			E('strong', { 'style': 'margin-right:6px;' }, c.name + ':'),
			E('span', {}, c.detail || '')
		]);
	});
	return E('div', { 'class': 'cbi-section', 'style': 'padding:10px 14px; border-left:4px solid ' + (rep && rep.healthy ? '#2e7d32' : '#c62828') + ';' }, [
		E('div', { 'style': 'font-weight:700; margin-bottom:6px;' },
			_('Environment Diagnostics') + ' (' + (rep.backend || '-') + ' · ' + (rep.os || '') + '/' + (rep.arch || '') + ')')
	].concat(rows));
}

function renderTrendSVG(points) {
	var pts = Array.isArray(points) ? points : [];
	if (pts.length === 0) {
		return E('div', { 'style': 'margin-top:10px; font-size:12px; color:#777;' }, _('Collecting live traffic telemetry...'));
	}
	var w = 520, h = 92, pad = 6;
	var maxPkt = 1, maxEnf = 1;
	pts.forEach(function(p) {
		if ((p.packets || 0) > maxPkt) maxPkt = p.packets;
		var enf = (p.blocked || 0) + (p.routed || 0);
		if (enf > maxEnf) maxEnf = enf;
	});
	var step = pts.length > 1 ? (w - pad * 2) / (pts.length - 1) : 0;
	var pktCoords = [];
	var enfBars = [];
	pts.forEach(function(p, idx) {
		var x = pad + idx * step;
		var yP = h - pad - ((p.packets || 0) / maxPkt) * (h - pad * 2);
		pktCoords.push(x.toFixed(1) + ',' + yP.toFixed(1));
		var enf = (p.blocked || 0) + (p.routed || 0);
		if (enf > 0) {
			var bh = Math.max(3, (enf / maxEnf) * (h - pad * 2) * 0.7);
			enfBars.push('<rect x="' + (x - 3).toFixed(1) + '" y="' + (h - pad - bh).toFixed(1) + '" width="6" height="' + bh.toFixed(1) + '" fill="#d32f2f" opacity="0.65"><title>Blocked:' + (p.blocked || 0) + ' Routed:' + (p.routed || 0) + '</title></rect>');
		}
	});
	var svg = '<svg viewBox="0 0 ' + w + ' ' + h + '" style="width:100%;max-width:680px;height:96px;background:rgba(128,128,128,0.08);border:1px solid rgba(128,128,128,0.35);border-radius:6px;">' +
		enfBars.join('') +
		'<polyline fill="none" stroke="#42a5f5" stroke-width="2" points="' + pktCoords.join(' ') + '"/>' +
		'</svg>';
	var wrap = E('div', { 'style': 'margin-top:10px;' }, [
		E('div', { 'style': 'font-size:12px; margin-bottom:4px;' }, [
			E('strong', { 'style': 'opacity:0.9;' }, _('Live Traffic & Enforcement Trend (10s buckets)')),
			E('span', { 'style': 'margin-left:10px; color:#42a5f5;' }, '— ' + _('Packets')),
			E('span', { 'style': 'margin-left:8px; color:#ef5350;' }, '■ ' + _('Blocked / WAN Routed'))
		])
	]);
	var holder = document.createElement('div');
	holder.innerHTML = svg;
	wrap.appendChild(holder.firstChild);
	return wrap;
}

return view.extend({
	load: function() {
		return Promise.all([
			callStatus(),
			uci.load('opengfw'),
			callTimeSeries(30).catch(function() { return []; })
		]);
	},

	render: function(data) {
		var statusBox = E('div', { 'id': 'opengfw-status-box' }, [
			renderStatusCard(data[0]),
			E('div', { 'class': 'cbi-section', 'style': 'padding:8px 16px;' }, renderTrendSVG(data[2]))
		]);

		poll.add(function() {
			return Promise.all([
				callStatus(),
				callTimeSeries(30).catch(function() { return []; })
			]).then(function(res) {
				var el = document.getElementById('opengfw-status-box');
				if (el) {
					el.innerHTML = '';
					el.appendChild(renderStatusCard(res[0]));
					el.appendChild(E('div', { 'class': 'cbi-section', 'style': 'padding:8px 16px;' }, renderTrendSVG(res[1])));
				}
			});
		}, 5);

		var wanTargets = [];
		uci.sections('opengfw', 'wan_target', function(s) {
			var nm = s.name || s['.name'];
			var lbl = nm;
			if (s.gateway) lbl += ' (IP: ' + s.gateway + ')';
			else if (s.interface) lbl += ' (WAN: ' + s.interface + ')';
			wanTargets.push([nm, lbl]);
		});
		if (wanTargets.length === 0) wanTargets.push(['wan2', 'wan2']);

		var m = new form.Map('opengfw', _('OpenGFW-for-OpenWrt'),
			_('Enterprise DPI & Multi-WAN Policy-Based Routing firewall. Detected protocols can be audited, blocked, or dynamically steered to an alternate WAN interface.'));

		var s = m.section(form.NamedSection, 'main', 'global', _('Core Service Settings'));
		s.anonymous = true;

		var o = s.option(form.Flag, 'enabled', _('Enable OpenGFW'));
		o.rmempty = false;

		o = s.option(form.ListValue, 'mode', _('Enforcement Mode'));
		o.value('smart', _('Smart Filtering (Enforce confirmed rules)'));
		o.value('audit', _('Bypass Observation (Audit only, never block or reroute)'));
		o.value('strict', _('Strict Defense (Enable high-sensitivity heuristic rules)'));
		o.default = 'smart';

		o = s.option(form.ListValue, 'hook_mode', _('Netfilter Hook Mode'));
		o.value('prerouting', _('PREROUTING (Recommended: Full DPI + Multi-WAN PBR)'));
		o.value('forward', _('FORWARD (Forwarding inspection only)'));
		o.default = 'prerouting';

		o = s.option(form.ListValue, 'firewall_backend', _('Firewall Backend'));
		o.value('auto', _('Auto Detect (nftables fw4 / iptables fw3)'));
		o.value('nftables', _('nftables (fw4)'));
		o.value('iptables', _('iptables (fw3)'));
		o.default = 'auto';

		o = s.option(form.Flag, 'rst', _('Send TCP RST on Block / Reroute'),
			_('Immediately resets matched TCP sessions so clients fail fast or reconnect cleanly onto the target WAN.'));
		o.default = '1';

		o = s.option(form.Flag, 'enable_dns_snoop', _('DNS Response Snooping'),
			_('Required for high-accuracy VLESS+REALITY and Hysteria 2 DNS-SNI-IP correlation.'));
		o.default = '1';

		// Layer 2 Classification -> Layer 3 Default Routing / Disposition
		var catDefs = [
			['accelerator',   _('Game Accelerators (Category: accelerator)'),            _('Commercial boosters (UU / Leigod / Qiyou / XunYou / Biubiu / GearUP / ExitLag) & native KCP / RakNet gaming tunnels.'), 'allow'],
			['circumvention', _('Circumvention / Proxy (Category: circumvention)'),      _('Overseas circumvention proxies & VPN tunnels (VLESS+REALITY, Hysteria 2, TUIC, AnyTLS, XHTTP, Trojan, Mieru, overseas SS/VMess/WireGuard/OpenVPN).'), 'block'],
			['other',         _('Other Tunnels & Domestic Encrypted (Category: other)'), _('Enterprise VPNs (IPsec / L2TP / PPTP), outbound SSH tunnels, and domestic non-accelerator encrypted traffic.'), 'audit']
		];
		catDefs.forEach(function(item) {
			var cid = item[0], ctitle = item[1], cdesc = item[2], cdef = item[3];
			var cs = m.section(form.NamedSection, cid, 'category_policy', ctitle, cdesc);
			cs.anonymous = false;

			var cact = cs.option(form.ListValue, 'action', _('Disposition'));
			cact.value('allow', _('Allow / Bypass'));
			cact.value('audit', _('Audit & Allow (Log Only)'));
			cact.value('block', _('Block Connection'));
			cact.value('route', _('Route to WAN / Gateway IP'));
			cact.value('off', _('Delegate to Per-Protocol Shields'));
			cact.default = cdef;

			var ctgt = cs.option(form.ListValue, 'route_target', _('Target Route (WAN / Next-Hop IP)'));
			ctgt.depends('action', 'route');
			wanTargets.forEach(function(t) { ctgt.value(t[0], t[1]); });
		});

		// Layer 1 Protocol Shield Matrix (fine-grained overrides & Strict-mode toggles)
		getShields().forEach(function(item) {
			var id = item[0], title = item[1], desc = item[2], hasStrict = item[3], allowOption = item[4];
			var ps = m.section(form.NamedSection, id, 'shield', title, desc);
			ps.anonymous = false;

			var act = ps.option(form.ListValue, 'action', _('Disposition'));
			act.value('off', _('Disabled'));
			act.value('audit', _('Audit Only'));
			act.value('allow', allowOption ? _('Exempt / Allow (Anti-FP)') : _('Allow / Bypass'));
			act.value('block', _('Block Connection'));
			act.value('route', _('Route to WAN / Gateway IP'));
			act.default = allowOption ? 'allow' : 'block';

			var tgt = ps.option(form.ListValue, 'route_target', _('Target Route (WAN / Next-Hop IP)'));
			tgt.depends('action', 'route');
			wanTargets.forEach(function(t) { tgt.value(t[0], t[1]); });

			if (hasStrict) {
				var st = ps.option(form.Flag, 'strict_suspect', _('Enable Suspect Heuristic in Strict Mode'));
				st.default = '1';
			}
		});

		return m.render().then(function(mapEl) {
			var doctorBox = E('div', { 'id': 'opengfw-doctor-box', 'style': 'display:none;' });
			return E('div', {}, [statusBox, doctorBox, mapEl]);
		});
	}
});
