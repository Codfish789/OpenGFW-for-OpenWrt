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

var callDashboard = rpc.declare({
	object: 'opengfw',
	method: 'dashboard',
	params: ['limit'],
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

var callMLSetConfig = rpc.declare({
	object: 'opengfw',
	method: 'ml_set_config',
	params: ['mode', 'shadow', 'active_tier'],
	expect: {}
});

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

function renderMLPanel(st) {
	var ml = (st && st.ml) || { mode: 'off', shadow: true, active_tier: 'm1', sidecar_connected: false };
	var mode = ml.mode || 'off';
	var shadow = ml.shadow !== false;
	var tier = ml.active_tier || 'm1';
	var dropPct = ((ml.window_drop_rate || 0) * 100).toFixed(2) + '%';
	var connBadge = ml.sidecar_connected ? _('Sidecar Connected') : _('M1 Built-in Fallback');
	var connColor = ml.sidecar_connected ? '#2e7d32' : '#757575';
	var shadowColor = shadow ? '#ed6c02' : '#1976d2';
	var shadowLabel = shadow ? _('Shadow Audit') : _('Policy Enforcing');

	function setML(nextMode, nextShadow) {
		return callMLSetConfig(nextMode, nextShadow ? 1 : 0, tier).then(function() {
			ui.addNotification(null, E('p', _('ML detection mode updated.')));
		});
	}

	return E('div', { 'class': 'cbi-section', 'style': 'padding: 12px 16px;' }, [
		E('div', { 'style': 'display:flex; flex-wrap:wrap; align-items:center; justify-content:space-between; gap:10px;' }, [
			E('div', {}, [
				E('strong', { 'style': 'font-size:14px;' }, _('ML Encrypted Traffic Recognition')),
				E('span', {
					'style': 'margin-left:8px;padding:2px 8px;border-radius:10px;color:#fff;font-size:11px;font-weight:700;background:' + connColor + ';'
				}, connBadge),
				E('span', {
					'style': 'margin-left:6px;padding:2px 8px;border-radius:10px;color:#fff;font-size:11px;font-weight:700;background:' + shadowColor + ';'
				}, shadowLabel),
				E('span', { 'style': 'margin-left:8px;opacity:0.78;font-size:12px;' },
					_('Tier') + ': ' + tier.toUpperCase() + (ml.model_version ? (' · ' + ml.model_version) : ''))
			]),
			E('div', { 'style': 'display:flex; gap:6px; flex-wrap:wrap;' }, [
				E('button', {
					'class': 'cbi-button ' + (mode === 'off' ? 'cbi-button-positive' : 'cbi-button-neutral'),
					'click': function() { return setML('off', shadow); }
				}, _('ML Off')),
				E('button', {
					'class': 'cbi-button ' + (mode === 'streaming' ? 'cbi-button-positive' : 'cbi-button-neutral'),
					'click': function() { return setML('streaming', shadow); }
				}, _('Streaming')),
				E('button', {
					'class': 'cbi-button ' + (mode === 'hybrid' ? 'cbi-button-positive' : 'cbi-button-neutral'),
					'click': function() { return setML('hybrid', shadow); }
				}, _('Hybrid (Experimental)')),
				E('button', {
					'class': 'cbi-button ' + (shadow ? 'cbi-button-action' : 'cbi-button-negative'),
					'click': function() { return setML(mode, !shadow); }
				}, shadow ? _('Shadow: ON') : _('Shadow: OFF'))
			])
		]),
		E('div', { 'style': 'display:grid; grid-template-columns:repeat(auto-fit, minmax(130px, 1fr)); gap:8px; margin-top:10px;' }, [
			statBox(_('Classified / Abstain'), (ml.classified_count || 0) + ' / ' + (ml.abstain_count || 0)),
			statBox(_('Novel (Audit-Only)'), ml.novel_count || 0),
			statBox(_('Window Drop Rate'), dropPct),
			statBox(_('Inference P50 / P99'), ((ml.inference_us_p50 || 0) / 1000).toFixed(2) + ' / ' + ((ml.inference_us_p99 || 0) / 1000).toFixed(2) + ' ms'),
			statBox(_('Bytes Before Verdict P95'), formatBytesMB(ml.bytes_before_verdict_p95 || 0)),
			statBox(_('Holdout / Late Flips'), (ml.holdout_probed_flows || 0) + ' / ' + (ml.holdout_late_flips || 0)),
			statBox(_('Local Benign Prototypes'), ml.local_benign_prototypes || 0)
		])
	]);
}

function renderStatusCard(st) {
	var running = !!st.running;
	var stats = st.stats || {};
	var geo = st.geo || {};
	var badgeColor = running ? '#2e7d32' : '#c62828';
	var badgeText = running ? _('RUNNING') : _('STOPPED');
	var procMeta = running && st.pid
		? ('PID ' + st.pid + ' · ' + formatBytesMB(st.heap_alloc_bytes) + ' (' + (st.goroutines || 0) + ' gr)')
		: '';
	var clsSummary = (st.classifier_enabled_count || 0) + ' / ' + (st.classifier_rules_count || 0);
	var geoSummary = geo.geoip_loaded ? (geo.geoip_codes + ' ' + _('codes')) : _('Not loaded');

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
			statBox(_('Layer 2 Rules'), clsSummary),
			statBox(_('GeoIP DB'), geoSummary),
			statBox(_('DNS Cache'), st.dns_cache_entries || 0),
			statBox(_('Whitelist'), ((geo.whitelist_ips || 0) + (geo.whitelist_domains || 0))),
			statBox(_('Blacklist'), ((geo.blacklist_ips || 0) + (geo.blacklist_domains || 0)))
		]),
		renderCategoryHits(stats.category_hits || {}),
		renderProtocolHits(stats.protocol_hits || {})
	]);
}

function categoryBadgeMeta(cat) {
	if (cat === 'accelerator') return { label: _('Accelerator'), bg: 'rgba(46,125,50,0.18)', border: '#2e7d32', color: '#2e7d32' };
	if (cat === 'circumvention') return { label: _('Circumvention / Proxy'), bg: 'rgba(198,40,40,0.18)', border: '#c62828', color: '#c62828' };
	if (cat === 'other') return { label: _('Other Tunnel'), bg: 'rgba(237,108,2,0.18)', border: '#ed6c02', color: '#ed6c02' };
	return { label: cat, bg: 'rgba(25,118,210,0.16)', border: '#1976d2', color: '#1976d2' };
}

function renderCategoryHits(hits) {
	var keys = Object.keys(hits).filter(function(k) { return hits[k] > 0; })
		.sort(function(a, b) { return hits[b] - hits[a]; });
	if (keys.length === 0) return '';
	var chips = keys.map(function(k) {
		var m = categoryBadgeMeta(k);
		return E('span', {
			'style': 'display:inline-block;padding:2px 9px;margin:2px 6px 2px 0;border-radius:12px;background:' + m.bg + ';border:1px solid ' + m.border + ';color:' + m.color + ';font-size:12px;font-weight:700;'
		}, m.label + ': ' + hits[k]);
	});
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
		E('div', { 'style': 'font-size:17px; font-weight:700; margin-top:2px;' }, String(val))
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

function pipelineCard(title, metric, desc, accent, routePath) {
	return E('a', {
		'href': L.url('admin', 'services', 'opengfw', routePath),
		'style': 'display:block; text-decoration:none; color:inherit; border:1px solid rgba(128,128,128,0.35); border-top:3px solid ' + accent + '; border-radius:6px; padding:10px 12px; background:rgba(128,128,128,0.06);'
	}, [
		E('div', { 'style': 'font-size:13px; font-weight:700; color:' + accent + ';' }, title),
		E('div', { 'style': 'font-size:15px; font-weight:700; margin-top:4px;' }, metric),
		E('div', { 'style': 'font-size:11px; opacity:0.78; margin-top:3px;' }, desc)
	]);
}

function renderPipelineStrip(st) {
	var geo = (st && st.geo) || {};
	var wl = (geo.whitelist_ips || 0) + (geo.whitelist_domains || 0);
	var bl = (geo.blacklist_ips || 0) + (geo.blacklist_domains || 0);
	var clsSummary = ((st && st.classifier_enabled_count) || 0) + ' / ' + ((st && st.classifier_rules_count) || 0);
	var geoSummary = geo.geoip_loaded ? (geo.geoip_codes + ' ' + _('codes')) : _('Not loaded');
	var targetCnt = Array.isArray(st && st.wan_targets) ? st.wan_targets.length : 0;
	var activeRoutes = (st && st.active_routes_count) || 0;

	return E('div', { 'class': 'cbi-section', 'style': 'padding:10px 16px;' }, [
		E('div', { 'style': 'display:grid; grid-template-columns:repeat(auto-fit, minmax(190px, 1fr)); gap:10px;' }, [
			pipelineCard(
				_('Layer 0 · Access Lists'),
				_('Whitelist') + ': ' + wl + ' · ' + _('Blacklist') + ': ' + bl,
				_('Highest-priority global allow / block'),
				'#2e7d32',
				'lists'
			),
			pipelineCard(
				_('Layer 1 · Protocol Detection'),
				'30+ ' + _('protocols'),
				_('On-demand DPI analyzers & direct overrides'),
				'#1976d2',
				'layer1'
			),
			pipelineCard(
				_('Layer 2 · Classifier & GeoIP'),
				clsSummary + ' · ' + geoSummary,
				_('Programmable categories & GeoIP lookup'),
				'#7b1fa2',
				'classifier'
			),
			pipelineCard(
				_('Layer 3 · Routing & Policies'),
				targetCnt + ' ' + _('targets') + ' · ' + activeRoutes + ' ' + _('active'),
				_('Block, Multi-WAN / Gateway IP, Auto-List'),
				'#ed6c02',
				'routing'
			)
		])
	]);
}

function fetchDashboard(limit) {
	return callDashboard(limit).then(function(d) {
		if (d && d.status) {
			return [d.status, Array.isArray(d.timeseries) ? d.timeseries : []];
		}
		return Promise.all([
			callStatus(),
			callTimeSeries(limit).catch(function() { return []; })
		]);
	}).catch(function() {
		return Promise.all([
			callStatus(),
			callTimeSeries(limit).catch(function() { return []; })
		]);
	});
}

return view.extend({
	load: function() {
		return Promise.all([
			fetchDashboard(30),
			uci.load('opengfw')
		]).then(function(res) {
			return [res[0][0], res[1], res[0][1]];
		});
	},

	render: function(data) {
		var header = E('div', {}, [
			E('h2', {}, _('OpenGFW-for-OpenWrt')),
			E('div', { 'class': 'cbi-map-descr', 'style': 'margin-bottom:10px;' },
				_('4-Layer DPI Pipeline: Layer 0 Access Lists, Layer 1 Protocol Detection, Layer 2 Classifier & GeoIP, and Layer 3 Policy Routing.'))
		]);

		var statusBox = E('div', { 'id': 'opengfw-status-box' }, [
			renderPipelineStrip(data[0]),
			renderStatusCard(data[0]),
			renderMLPanel(data[0]),
			E('div', { 'class': 'cbi-section', 'style': 'padding:8px 16px;' }, renderTrendSVG(data[2]))
		]);

		poll.add(function() {
			return fetchDashboard(30).then(function(res) {
				var el = document.getElementById('opengfw-status-box');
				if (el) {
					el.innerHTML = '';
					el.appendChild(renderPipelineStrip(res[0]));
					el.appendChild(renderStatusCard(res[0]));
					el.appendChild(renderMLPanel(res[0]));
					el.appendChild(E('div', { 'class': 'cbi-section', 'style': 'padding:8px 16px;' }, renderTrendSVG(res[1])));
				}
			});
		}, 5);

		var m = new form.Map('opengfw');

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

		var ms = m.section(form.NamedSection, 'ml', 'ml', _('ML Encrypted Traffic Recognition Settings'),
			_('Decoupled Stage-2.5 ML recognition (IPQ9570+ / 2 GB RAM). Outputs protocol families, abstain, and audit-only novelty; Layer 2 / Layer 3 policies decide allow, route, or block.'));
		ms.anonymous = false;

		var mo = ms.option(form.ListValue, 'mode', _('ML Detection Mode'));
		mo.value('off', _('ML Off'));
		mo.value('streaming', _('Streaming (Recommended: Zero Forwarding Latency)'));
		mo.value('realtime', _('Realtime (Bounded Timeout Fail-Open)'));
		mo.value('hybrid', _('Hybrid (Experimental: Validate IPQ9570 Benchmark First)'));
		mo.default = 'off';

		mo = ms.option(form.Flag, 'shadow', _('Orthogonal Shadow Mode (Audit-Only)'),
			_('Independent switch: observe ML detections without blocking or rerouting in both Streaming and Hybrid modes.'));
		mo.default = '1';

		mo = ms.option(form.ListValue, 'active_tier', _('Model Ablation Tier'));
		mo.value('m1', _('M1: LightGBM + 5-min Endpoint Stats'));
		mo.value('m2', _('M2: + Length / IAT / RTT Sequence Model'));
		mo.value('m3', _('M3: + 6x256B Raw-Byte NetMamba'));
		mo.value('m4', _('M4: + Endpoint Flow-GAT Graph'));
		mo.default = 'm1';

		mo = ms.option(form.Flag, 'early_release', _('Early-Release Dormant Stub'),
			_('Release active buffers after two consecutive low-score windows while keeping a 32-byte burst wake-up stub.'));
		mo.default = '1';

		mo = ms.option(form.Value, 'early_release_holdout_rate', _('Shadow Holdout Probe Rate'),
			_('Fraction of early-released flows kept in full observation during Shadow mode to measure late-activation recall (default 0.05).'));
		mo.default = '0.05';

		mo = ms.option(form.Value, 'min_prob', _('Abstain Min Probability'));
		mo.default = '0.90';

		mo = ms.option(form.Value, 'min_margin', _('Abstain Min Margin (Top1 - Top2)'));
		mo.default = '0.25';

		mo = ms.option(form.Value, 'osr_threshold', _('Open-Set Novelty Threshold'));
		mo.default = '3.50';

		return m.render().then(function(mapEl) {
			var doctorBox = E('div', { 'id': 'opengfw-doctor-box', 'style': 'display:none;' });
			return E('div', {}, [header, statusBox, doctorBox, mapEl]);
		});
	}
});
