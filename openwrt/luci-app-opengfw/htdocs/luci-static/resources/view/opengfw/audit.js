// SPDX-License-Identifier: LicenseRef-MITNC-1.0
'use strict';
'require view';
'require rpc';
'require poll';
'require uci';
'require ui';

var callAudit = rpc.declare({
	object: 'opengfw',
	method: 'audit',
	params: ['limit', 'protocol', 'category', 'action', 'query'],
	expect: { events: [] }
});

var callClearAudit = rpc.declare({
	object: 'opengfw',
	method: 'clear_audit',
	expect: {}
});

var callRouteAdd = rpc.declare({
	object: 'opengfw',
	method: 'route_add',
	params: ['target', 'dst_ip'],
	expect: {}
});

var callBlocklist = rpc.declare({
	object: 'opengfw',
	method: 'blocklist',
	expect: { entries: [] }
});

var callBlockAdd = rpc.declare({
	object: 'opengfw',
	method: 'block_add',
	params: ['ip', 'reason'],
	expect: {}
});

var callBlockDel = rpc.declare({
	object: 'opengfw',
	method: 'block_del',
	params: ['ip'],
	expect: {}
});

var callAddAccessEntry = rpc.declare({
	object: 'opengfw',
	method: 'add_access_entry',
	params: ['kind', 'entry', 'scope', 'note'],
	expect: {}
});

var callServiceAction = rpc.declare({
	object: 'opengfw',
	method: 'service_action',
	params: ['cmd'],
	expect: {}
});

var callMLAddPrototype = rpc.declare({
	object: 'opengfw',
	method: 'ml_add_prototype',
	params: ['src_ip', 'dst_ip', 'note'],
	expect: {}
});

return view.extend({
	load: function() {
		return Promise.all([
			uci.load('opengfw'),
			callAudit(100, '', '', '', ''),
			callBlocklist()
		]);
	},

	render: function(data) {
		var defaultTarget = '';
		uci.sections('opengfw', 'wan_target', function(s) {
			if (s.enabled === '1' && !defaultTarget) defaultTarget = s.name || s['.name'];
		});

		var state = { protocol: '', category: '', action: '', query: '' };

		function renderCategoryBadge(cat) {
			if (!cat) return '-';
			var col = '#1976d2', lbl = cat;
			if (cat === 'accelerator') { col = '#2e7d32'; lbl = _('Accelerator'); }
			else if (cat === 'circumvention') { col = '#c62828'; lbl = _('Circumvention'); }
			else if (cat === 'vpn') { col = '#1976d2'; lbl = _('VPN'); }
			else if (cat === 'other') { col = '#ed6c02'; lbl = _('Other'); }
			return E('span', {
				'style': 'display:inline-block;padding:1px 7px;border-radius:10px;color:#fff;font-size:11px;font-weight:600;background:' + col + ';'
			}, [ String(lbl) ]);
		}

		function renderGeoBadge(ev) {
			var items = [];
			if (ev.geo_country) {
				var bg = ev.geo_country === 'CN' ? '#2e7d32' : (ev.geo_country === 'LAN' ? '#616161' : '#1976d2');
				items.push(E('span', {
					'style': 'display:inline-block;padding:1px 6px;margin-right:4px;border-radius:4px;color:#fff;font-size:11px;font-weight:700;background:' + bg + ';'
				}, [ String(ev.geo_country) ]));
			}
			if (Array.isArray(ev.geo_tags)) {
				ev.geo_tags.slice(0, 2).forEach(function(tag) {
					items.push(E('span', {
						'style': 'display:inline-block;padding:1px 5px;margin-right:3px;border-radius:4px;background:rgba(128,128,128,0.18);border:1px solid rgba(128,128,128,0.35);font-size:10px;font-weight:600;'
					}, [ String(tag) ]));
				});
			}
			return items.length > 0 ? E('div', { 'style': 'white-space:nowrap;' }, items) : [ '-' ];
		}

		function isPrivateOrLocalDst(ev) {
			if (!ev) return true;
			if (ev.geo_country === 'LAN') return true;
			var ip = String(ev.dst_ip || '').trim().toLowerCase();
			if (!ip) return true;
			if (ip === '::1' || ip === '::' || ip.indexOf('fe80:') === 0 || ip.indexOf('fc') === 0 || ip.indexOf('fd') === 0 || ip.indexOf('ff') === 0)
				return true;
			var m = ip.match(/^(\d+)\.(\d+)\.(\d+)\.(\d+)$/);
			if (!m) return false;
			var a = Number(m[1]), b = Number(m[2]);
			if (a === 10 || a === 127 || a === 0) return true;
			if (a === 192 && b === 168) return true;
			if (a === 172 && b >= 16 && b <= 31) return true;
			if (a === 169 && b === 254) return true;
			if (a === 100 && b >= 64 && b <= 127) return true;
			if (a >= 224) return true;
			return false;
		}

		function renderTable(events) {
			var rows = [
				E('tr', { 'class': 'tr table-titles' }, [
					E('th', { 'class': 'th' }, _('Time')),
					E('th', { 'class': 'th' }, _('Source')),
					E('th', { 'class': 'th' }, _('Destination')),
					E('th', { 'class': 'th' }, _('Region / GeoIP')),
					E('th', { 'class': 'th' }, _('Protocol')),
					E('th', { 'class': 'th' }, _('Category')),
					E('th', { 'class': 'th' }, _('Rule')),
					E('th', { 'class': 'th' }, _('Action')),
					E('th', { 'class': 'th' }, _('Detail')),
					E('th', { 'class': 'th' }, _('Quick Action'))
				])
			];
			if (!events || events.length === 0) {
				rows.push(E('tr', { 'class': 'tr placeholder' }, [
					E('td', { 'class': 'td', 'colspan': '10' }, _('No audited events in memory ring buffer.'))
				]));
			} else {
				events.forEach(function(ev) {
					var actLabel = String(ev.action || '') + (ev.route_target ? ' -> ' + String(ev.route_target) : '') + (ev.enforced ? '' : ' (' + _('audit') + ')');
					var privateDst = isPrivateOrLocalDst(ev);
					var quickBtns = [];
					if (!privateDst) {
						quickBtns.push(
							E('button', {
								'class': 'cbi-button cbi-button-negative',
								'style': 'margin-right:4px;',
								'click': function() {
									return callBlockAdd(ev.dst_ip, 'audit-' + (ev.detected_protocol || 'ip')).then(function(res) {
										if (res && res.error) {
											ui.addNotification(null, E('p', {}, [ String(res.error) ]), 'error');
										} else {
											ui.addNotification(null, E('p', {}, [ _('Instantly blocked %s in runtime dynamic blocklist.').format(String(ev.dst_ip || '')) ]));
											refresh();
										}
									});
								}
							}, [ '- ' + _('Block') ]),
							E('button', {
								'class': 'cbi-button cbi-button-reset',
								'style': 'margin-right:4px;',
								'click': function() {
									return callAddAccessEntry('blacklist', ev.dst_ip, 'dst', 'audit-' + (ev.detected_protocol || 'ip')).then(function(res) {
										if (res && res.error) {
											ui.addNotification(null, E('p', {}, [ String(res.error) ]), 'error');
										} else {
											ui.addNotification(null, E('p', {}, [ _('Added %s to persistent Blacklist and reloaded.').format(String(ev.dst_ip || '')) ]));
											refresh();
										}
									});
								}
							}, [ '- ' + _('Blacklist') ])
						);
						if (defaultTarget) {
							quickBtns.push(
								E('button', {
									'class': 'cbi-button cbi-button-action',
									'style': 'margin-right:4px;',
									'click': function() {
										return callRouteAdd(defaultTarget, ev.dst_ip).then(function(res) {
											if (res && res.error) {
												ui.addNotification(null, E('p', {}, [ String(res.error) ]), 'error');
											} else {
												ui.addNotification(null, E('p', {}, [ _('Diverted %s to WAN target %s').format(String(ev.dst_ip || ''), String(defaultTarget)) ]));
											}
										});
									}
								}, [ _('Route -> ') + String(defaultTarget) ])
							);
						}
					}
					quickBtns.push(
						E('button', {
							'class': 'cbi-button cbi-button-positive',
							'style': 'margin-right:4px;',
							'click': function() {
								return callAddAccessEntry('whitelist', ev.src_ip, 'src', 'audit-whitelist').then(function(res) {
									if (res && res.error) {
										ui.addNotification(null, E('p', {}, [ String(res.error) ]), 'error');
									} else {
										ui.addNotification(null, E('p', {}, [ _('Whitelisted %s and hot-reloaded policy.').format(String(ev.src_ip || '')) ]));
										refresh();
									}
								});
							}
						}, [ '+ ' + _('Whitelist') ]),
						E('button', {
							'class': 'cbi-button cbi-button-neutral',
							'click': function() {
								return callMLAddPrototype(ev.src_ip, ev.dst_ip, 'audit-' + (ev.detected_protocol || 'ml')).then(function(res) {
									if (res && res.error) {
										ui.addNotification(null, E('p', {}, [ String(res.error) ]), 'error');
									} else {
										ui.addNotification(null, E('p', {}, [ _('Registered %s -> %s as Local Benign ML Prototype.').format(String(ev.src_ip || ''), String(ev.dst_ip || '')) ]));
									}
								});
							}
						}, [ _('Mark Benign') ])
					);
					rows.push(E('tr', { 'class': 'tr' }, [
						E('td', { 'class': 'td' }, [ ev.timestamp ? new Date(ev.timestamp).toLocaleTimeString() : '-' ]),
						E('td', { 'class': 'td' }, [ String(ev.src_ip || '') + (ev.src_port ? ':' + String(ev.src_port) : '') ]),
						E('td', { 'class': 'td' }, [ String(ev.dst_ip || '') + (ev.dst_port ? ':' + String(ev.dst_port) : '') ]),
						E('td', { 'class': 'td' }, renderGeoBadge(ev)),
						E('td', { 'class': 'td' }, ev.detected_protocol === 'ml_novel'
							? [ E('span', { 'style': 'display:inline-block;padding:1px 7px;border-radius:10px;color:#fff;font-size:11px;font-weight:700;background:#7b1fa2;' }, [ _('Novel Audit') ]) ]
							: [ String(ev.detected_protocol || ev.transport || '-') ]),
						E('td', { 'class': 'td' }, renderCategoryBadge(ev.category)),
						E('td', { 'class': 'td' }, [ String(ev.rule_name || '-') ]),
						E('td', { 'class': 'td' }, [ actLabel ]),
						E('td', { 'class': 'td' }, [ String(ev.detail || '-') ]),
						E('td', { 'class': 'td', 'style': 'white-space:nowrap;' }, quickBtns)
					]));
				});
			}
			return E('table', { 'class': 'table' }, rows);
		}

		function renderBlocklist(entries) {
			var rows = [
				E('tr', { 'class': 'tr table-titles' }, [
					E('th', { 'class': 'th' }, _('Blocked IP')),
					E('th', { 'class': 'th' }, _('Reason')),
					E('th', { 'class': 'th' }, _('Expires')),
					E('th', { 'class': 'th' }, _('Action'))
				])
			];
			if (!entries || entries.length === 0) {
				rows.push(E('tr', { 'class': 'tr placeholder' }, [
					E('td', { 'class': 'td', 'colspan': '4' }, _('No active IPs in dynamic blocklist.'))
				]));
			} else {
				entries.forEach(function(item) {
					rows.push(E('tr', { 'class': 'tr' }, [
						E('td', { 'class': 'td' }, [ String(item.ip || '') ]),
						E('td', { 'class': 'td' }, [ String(item.reason || '-') ]),
						E('td', { 'class': 'td' }, [ item.expires_at ? new Date(item.expires_at).toLocaleString() : '-' ]),
						E('td', { 'class': 'td' }, [
							E('button', {
								'class': 'cbi-button cbi-button-reset',
								'click': function() {
									return callBlockDel(item.ip).then(refresh);
								}
							}, [ _('Unblock') ])
						])
					]));
				});
			}
			return E('table', { 'class': 'table' }, rows);
		}

		var refreshSeq = 0;
		function refresh() {
			var seq = ++refreshSeq;
			return Promise.all([
				callAudit(100, state.protocol, state.category, state.action, state.query),
				callBlocklist()
			]).then(function(res) {
				if (seq !== refreshSeq) return;
				var el = document.getElementById('opengfw-audit-table');
				if (el) {
					el.innerHTML = '';
					el.appendChild(renderTable(res[0]));
				}
				var bl = document.getElementById('opengfw-blocklist-table');
				if (bl) {
					bl.innerHTML = '';
					bl.appendChild(renderBlocklist(res[1]));
				}
			}).catch(function() {});
		}

		var searchTimer = null;
		poll.add(refresh, 4);

		return E('div', {}, [
			E('h2', {}, _('Live Memory Audit Stream')),
			E('p', {}, _('Events are stored exclusively in an in-memory circular buffer with zero flash write wear.')),
			E('div', { 'style': 'display:flex; gap:8px; flex-wrap:wrap; margin-bottom:12px;' }, [
				E('select', {
					'class': 'cbi-input-select',
					'change': function(ev) { state.protocol = ev.target.value; refresh(); }
				}, [
					E('option', { 'value': '' }, _('All Protocols')),
					E('option', { 'value': 'game_accel' }, _('Game Accelerator')),
					E('option', { 'value': 'vless' }, 'VLESS / XUDP'),
					E('option', { 'value': 'reality' }, 'VLESS+REALITY'),
					E('option', { 'value': 'hysteria2' }, 'Hysteria 2'),
					E('option', { 'value': 'tuic' }, 'TUIC / Juicity / MASQUE'),
					E('option', { 'value': 'anytls' }, 'AnyTLS / ShadowTLS'),
					E('option', { 'value': 'xhttp' }, 'XHTTP / NaiveProxy'),
					E('option', { 'value': 'mieru' }, 'Mieru'),
					E('option', { 'value': 'obfs' }, 'simple-obfs / Snell'),
					E('option', { 'value': 'tor' }, 'Tor'),
					E('option', { 'value': 'mtproto' }, 'MTProto Proxy'),
					E('option', { 'value': 'dns_tunnel' }, 'DNS Tunnel'),
					E('option', { 'value': 'fet' }, 'TCP FET'),
					E('option', { 'value': 'udp_fet' }, 'UDP FET'),
					E('option', { 'value': 'trojan' }, 'Trojan'),
					E('option', { 'value': 'amneziawg' }, 'AmneziaWG'),
					E('option', { 'value': 'wireguard' }, 'WireGuard / WARP'),
					E('option', { 'value': 'openvpn' }, 'OpenVPN'),
					E('option', { 'value': 'softether' }, 'SoftEther'),
					E('option', { 'value': 'sstp' }, 'SSTP'),
					E('option', { 'value': 'anyconnect' }, 'AnyConnect'),
					E('option', { 'value': 'tailscale' }, 'Tailscale'),
					E('option', { 'value': 'zerotier' }, 'ZeroTier'),
					E('option', { 'value': 'ipsec' }, 'IPsec / L2TP / ESP / GRE'),
					E('option', { 'value': 'socks' }, 'SOCKS'),
					E('option', { 'value': 'http_connect' }, 'HTTP CONNECT'),
					E('option', { 'value': 'ssh' }, 'SSH'),
					E('option', { 'value': 'ml_proxy' }, _('ML Proxy')),
					E('option', { 'value': 'ml_vpn' }, _('ML Enterprise VPN')),
					E('option', { 'value': 'ml_novel' }, _('ML Novel (Audit-Only)')),
					E('option', { 'value': 'dns_preroute' }, _('DNS Pre-Route')),
					E('option', { 'value': 'whitelist' }, _('Whitelist')),
					E('option', { 'value': 'blacklist' }, _('Blacklist')),
					E('option', { 'value': 'blocklist' }, _('Dynamic Blocklist'))
				]),
				E('select', {
					'class': 'cbi-input-select',
					'change': function(ev) { state.category = ev.target.value; refresh(); }
				}, (function() {
					var opts = [
						E('option', { 'value': '' }, _('All Categories')),
						E('option', { 'value': 'circumvention' }, _('Circumvention')),
						E('option', { 'value': 'accelerator' }, _('Accelerator')),
						E('option', { 'value': 'vpn' }, _('VPN')),
						E('option', { 'value': 'other' }, _('Other'))
					];
					var seen = { circumvention: true, accelerator: true, vpn: true, other: true };
					uci.sections('opengfw', 'classifier_rule', function(s) {
						var c = (s.category || '').trim();
						if (c && !seen[c]) {
							seen[c] = true;
							opts.push(E('option', { 'value': c }, [ c ]));
						}
					});
					return opts;
				})()),
				E('select', {
					'class': 'cbi-input-select',
					'change': function(ev) { state.action = ev.target.value; refresh(); }
				}, [
					E('option', { 'value': '' }, _('All Actions')),
					E('option', { 'value': 'block' }, _('Block')),
					E('option', { 'value': 'route' }, _('Route WAN')),
					E('option', { 'value': 'preroute' }, _('DNS Pre-Route')),
					E('option', { 'value': 'modify' }, _('Modify')),
					E('option', { 'value': 'shadow' }, _('ML Shadow')),
					E('option', { 'value': 'allow' }, _('Allow'))
				]),
				E('input', {
					'type': 'text',
					'class': 'cbi-input-text',
					'placeholder': _('Search IP / SNI / Rule...'),
					'input': function(ev) {
						state.query = ev.target.value;
						if (searchTimer) clearTimeout(searchTimer);
						searchTimer = setTimeout(refresh, 300);
					}
				}),
				E('button', {
					'class': 'cbi-button cbi-button-reset',
					'click': function() {
						return callClearAudit().then(refresh);
					}
				}, _('Clear Buffer'))
			]),
			E('div', { 'id': 'opengfw-audit-table' }, renderTable(data[1])),
			E('h3', { 'style': 'margin-top:20px;' }, _('Active Runtime Dynamic Blocklist')),
			E('div', { 'id': 'opengfw-blocklist-table' }, renderBlocklist(data[2]))
		]);
	}
});
