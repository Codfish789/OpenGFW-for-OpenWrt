// SPDX-License-Identifier: LicenseRef-MITNC-1.0
'use strict';
'require view';
'require form';
'require fs';
'require rpc';
'require poll';
'require uci';
'require ui';

var WHITELIST_PATH = '/etc/opengfw/whitelist.txt';
var BLACKLIST_PATH = '/etc/opengfw/blacklist.txt';

var callClients = rpc.declare({
	object: 'opengfw',
	method: 'clients',
	expect: { clients: [] }
});

var callGeoStatus = rpc.declare({
	object: 'opengfw',
	method: 'geo_status',
	expect: {}
});

var callBlocklist = rpc.declare({
	object: 'opengfw',
	method: 'blocklist',
	expect: { entries: [] }
});

var callBlockDel = rpc.declare({
	object: 'opengfw',
	method: 'block_del',
	params: ['ip'],
	expect: {}
});

var callAutoList = rpc.declare({
	object: 'opengfw',
	method: 'autolist',
	params: ['kind'],
	expect: { entries: [] }
});

var callAutoListDel = rpc.declare({
	object: 'opengfw',
	method: 'autolist_del',
	params: ['kind', 'scope', 'ip'],
	expect: {}
});

var callSaveAccessList = rpc.declare({
	object: 'opengfw',
	method: 'save_access_list',
	params: ['kind', 'content'],
	expect: {}
});

var callAddAccessEntry = rpc.declare({
	object: 'opengfw',
	method: 'add_access_entry',
	params: ['kind', 'entry', 'scope', 'note'],
	expect: {}
});

function statCard(label, value, accent) {
	return E('div', {
		'style': 'border:1px solid rgba(128,128,128,0.35); border-left:4px solid ' + accent + '; border-radius:6px; padding:8px 12px; background:rgba(128,128,128,0.06);'
	}, [
		E('div', { 'style': 'font-size:12px; opacity:0.78;' }, [ String(label) ]),
		E('div', { 'style': 'font-size:18px; font-weight:700; margin-top:2px;' }, [ String(value) ])
	]);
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

function renderSummary(geo, dynEntries, autoEntries) {
	var wlTotal = (geo.whitelist_ips || 0) + (geo.whitelist_macs || 0) + (geo.whitelist_domains || 0);
	var blTotal = (geo.blacklist_ips || 0) + (geo.blacklist_macs || 0) + (geo.blacklist_domains || 0);
	var autoTotal = Array.isArray(autoEntries) ? autoEntries.length : ((geo.auto_whitelist_ips || 0) + (geo.auto_blacklist_ips || 0));
	var dynTotal = Array.isArray(dynEntries) ? dynEntries.length : 0;
	var wlSub = (geo.whitelist_ips || 0) + ' ' + _('IP') +
		((geo.whitelist_macs || 0) > 0 ? (' / ' + (geo.whitelist_macs || 0) + ' MAC') : '') +
		' / ' + (geo.whitelist_domains || 0) + ' ' + _('Domain');
	var blSub = (geo.blacklist_ips || 0) + ' ' + _('IP') +
		((geo.blacklist_macs || 0) > 0 ? (' / ' + (geo.blacklist_macs || 0) + ' MAC') : '') +
		' / ' + (geo.blacklist_domains || 0) + ' ' + _('Domain');
	return E('div', { 'style': 'display:grid; grid-template-columns:repeat(auto-fit, minmax(150px, 1fr)); gap:10px;' }, [
		statCard(_('Whitelist Total'), wlTotal + ' (' + wlSub + ')', '#2e7d32'),
		statCard(_('Blacklist Total'), blTotal + ' (' + blSub + ')', '#c62828'),
		statCard(_('Layer 3 Auto-Added (Runtime)'), autoTotal, '#1976d2'),
		statCard(_('Runtime Dynamic Blocklist'), dynTotal, '#ed6c02')
	]);
}

return view.extend({
	load: function() {
		function readFileSafe(path) {
			return fs.read_direct(path).then(function(txt) {
				return { ok: true, text: txt || '', err: '' };
			}).catch(function(err) {
				var msg = String((err && err.message) || err || '');
				if (/not found|ENOENT|No such file/i.test(msg)) {
					return { ok: true, text: '', err: '' };
				}
				return { ok: false, text: '', err: msg || _('Failed to read file') };
			});
		}
		return Promise.all([
			uci.load('opengfw'),
			readFileSafe(WHITELIST_PATH),
			readFileSafe(BLACKLIST_PATH),
			callClients().catch(function() { return []; }),
			callGeoStatus().catch(function() { return {}; }),
			callBlocklist().catch(function() { return []; }),
			callAutoList('all').catch(function() { return []; })
		]);
	},

	render: function(data) {
		var wlFile = data[1] || { ok: true, text: '', err: '' };
		var blFile = data[2] || { ok: true, text: '', err: '' };
		var wlText = wlFile.text || '';
		var blText = blFile.text || '';
		var clients = Array.isArray(data[3]) ? data[3] : [];
		var geoStats = data[4] || {};
		var dynEntries = Array.isArray(data[5]) ? data[5] : [];
		var autoEntries = Array.isArray(data[6]) ? data[6] : [];

		function reloadUCICache() {
			if (Object.keys(uci.changes()).length > 0) {
				return Promise.resolve();
			}
			uci.unload('opengfw');
			return uci.load('opengfw').catch(function() {});
		}

		function renderAutoTable(entries) {
			var rows = [
				E('tr', { 'class': 'tr table-titles' }, [
					E('th', { 'class': 'th' }, _('List')),
					E('th', { 'class': 'th' }, _('IP')),
					E('th', { 'class': 'th' }, _('Scope')),
					E('th', { 'class': 'th' }, _('Reason')),
					E('th', { 'class': 'th' }, _('Expires')),
					E('th', { 'class': 'th' }, _('Action'))
				])
			];
			if (!entries || entries.length === 0) {
				rows.push(E('tr', { 'class': 'tr placeholder' }, [
					E('td', { 'class': 'td', 'colspan': '6' }, _('No active Layer-3 auto-added IPs.'))
				]));
			} else {
				entries.forEach(function(item) {
					var isWL = item.kind === 'whitelist';
					var expStr = (item.expires_at && !String(item.expires_at).startsWith('0001-'))
						? new Date(item.expires_at).toLocaleString()
						: _('Until Restart');
					rows.push(E('tr', { 'class': 'tr' }, [
						E('td', { 'class': 'td' }, [ E('span', {
							'style': 'display:inline-block;padding:1px 7px;border-radius:10px;color:#fff;font-size:11px;font-weight:700;background:' + (isWL ? '#2e7d32' : '#c62828') + ';'
						}, [ isWL ? _('Whitelist') : _('Blacklist') ]) ]),
						E('td', { 'class': 'td' }, [ String(item.ip || '') ]),
						E('td', { 'class': 'td' }, [ item.scope === 'src' ? _('Source IP') : _('Destination IP') ]),
						E('td', { 'class': 'td' }, [ String(item.reason || '-') ]),
						E('td', { 'class': 'td' }, [ String(expStr) ]),
						E('td', { 'class': 'td', 'style': 'white-space:nowrap;' }, [
							E('button', {
								'class': 'cbi-button ' + (isWL ? 'cbi-button-positive' : 'cbi-button-negative'),
								'style': 'margin-right:6px;',
								'click': function() {
									return callAddAccessEntry(item.kind, item.ip, item.scope || 'dst', 'promoted-' + (item.reason || 'auto')).then(function(res) {
										if (res && res.error) {
											ui.addNotification(null, E('p', {}, [ String(res.error) ]), 'error');
										} else {
											var msg = isWL
												? _('Added %s to persistent Whitelist and reloaded.').format(String(item.ip || ''))
												: _('Added %s to persistent Blacklist and reloaded.').format(String(item.ip || ''));
											ui.addNotification(null, E('p', {}, [ msg ]));
											reloadUCICache();
											refreshLive();
										}
									});
								}
							}, [ _('Promote to Permanent') ]),
							E('button', {
								'class': 'cbi-button cbi-button-reset',
								'click': function() {
									return callAutoListDel(item.kind, item.scope || 'dst', item.ip).then(function(res) {
										if (res && res.error) {
											ui.addNotification(null, E('p', {}, [ String(res.error) ]), 'error');
											return;
										}
										ui.addNotification(null, E('p', {}, [ _('Removed %s from runtime auto-list.').format(String(item.ip || '')) ]));
										refreshLive();
									}).catch(function(err) {
										ui.addNotification(null, E('p', {}, [ String((err && err.message) || err) ]), 'error');
									});
								}
							}, [ _('Remove') ])
						])
					]));
				});
			}
			return E('table', { 'class': 'table' }, rows);
		}

		function renderDynTable(entries) {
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
						E('td', { 'class': 'td', 'style': 'white-space:nowrap;' }, [
							E('button', {
								'class': 'cbi-button cbi-button-negative',
								'style': 'margin-right:6px;',
								'click': function() {
									return callAddAccessEntry('blacklist', item.ip, 'dst', 'promoted-' + (item.reason || 'dynamic')).then(function(res) {
										if (res && res.error) {
											ui.addNotification(null, E('p', {}, [ String(res.error) ]), 'error');
										} else {
											ui.addNotification(null, E('p', {}, [ _('Added %s to persistent Blacklist and reloaded.').format(String(item.ip || '')) ]));
											reloadUCICache();
											refreshLive();
										}
									});
								}
							}, [ _('Promote to Blacklist') ]),
							E('button', {
								'class': 'cbi-button cbi-button-reset',
								'click': function() {
									return callBlockDel(item.ip).then(refreshLive);
								}
							}, [ _('Unblock') ])
						])
					]));
				});
			}
			return E('table', { 'class': 'table' }, rows);
		}

		function refreshLive() {
			return Promise.all([
				callGeoStatus().catch(function() { return {}; }),
				callBlocklist().catch(function() { return []; }),
				callAutoList('all').catch(function() { return []; })
			]).then(function(res) {
				var sumEl = document.getElementById('opengfw-lists-summary');
				if (sumEl) {
					sumEl.innerHTML = '';
					sumEl.appendChild(renderSummary(res[0], res[1], res[2]));
				}
				var autoEl = document.getElementById('opengfw-lists-auto');
				if (autoEl) {
					autoEl.innerHTML = '';
					autoEl.appendChild(renderAutoTable(res[2]));
				}
				var dynEl = document.getElementById('opengfw-lists-dyn');
				if (dynEl) {
					dynEl.innerHTML = '';
					dynEl.appendChild(renderDynTable(res[1]));
				}
			});
		}

		poll.add(refreshLive, 6);

		// Page Header & Layer 0 Pipeline Indicator
		var header = E('div', {}, [
			E('h2', {}, _('Layer 0: Global Whitelist & Blacklist')),
			E('div', { 'class': 'cbi-map-descr', 'style': 'margin-bottom:8px;' },
				_('Layer 0 executes FIRST before Layer 1 DPI detection, Layer 2 classification, and Layer 3 routing. Whitelisted traffic bypasses all inspection immediately; blacklisted traffic is dropped immediately.')),
			renderLayerStepper('lists')
		]);

		// Quick Add Bar
		var quickBox = E('div', { 'class': 'cbi-section', 'style': 'padding:12px 16px;' }, [
			E('div', { 'id': 'opengfw-lists-summary', 'style': 'margin-bottom:12px;' }, renderSummary(geoStats, dynEntries, autoEntries)),
			E('h3', { 'style': 'margin-top:4px;' }, _('Quick Add to Whitelist or Blacklist')),
			E('p', { 'style': 'opacity:0.85;' }, _('Whitelist always has the highest priority and overrides Blacklist, dynamic blocklist, and all DPI protocol shields.')),
			E('div', { 'style': 'display:flex; gap:8px; flex-wrap:wrap; align-items:center;' }, [
				E('input', {
					'id': 'qa-entry',
					'class': 'cbi-input-text',
					'style': 'min-width:250px;',
					'placeholder': _('IP, CIDR, MAC (aa:bb:cc:dd:ee:ff), or Domain')
				}),
				E('select', { 'id': 'qa-scope', 'class': 'cbi-input-select', 'style': 'width:185px;' }, [
					E('option', { 'value': 'auto' }, _('Auto Detect')),
					E('option', { 'value': 'src' }, _('Source IP / CIDR')),
					E('option', { 'value': 'dst' }, _('Destination IP / CIDR')),
					E('option', { 'value': 'mac' }, _('MAC Address (Dual-Stack)')),
					E('option', { 'value': 'domain' }, _('Domain / Wildcard'))
				]),
				E('input', {
					'id': 'qa-note',
					'class': 'cbi-input-text',
					'style': 'width:180px;',
					'placeholder': _('Note (Optional)')
				}),
				E('button', {
					'class': 'cbi-button cbi-button-positive',
					'click': function() {
						var entry = (document.getElementById('qa-entry').value || '').trim();
						var scope = document.getElementById('qa-scope').value || 'auto';
						var note = (document.getElementById('qa-note').value || '').trim();
						if (!entry) return;
						return callAddAccessEntry('whitelist', entry, scope, note).then(function(res) {
							if (res && res.error) {
								ui.addNotification(null, E('p', {}, [ String(res.error) ]), 'error');
							} else {
								document.getElementById('qa-entry').value = '';
								document.getElementById('qa-note').value = '';
								ui.addNotification(null, E('p', {}, [ _('Added %s to persistent Whitelist and reloaded.').format(entry) ]));
								reloadUCICache();
								refreshLive();
							}
						});
					}
				}, '+ ' + _('Add to Whitelist')),
				E('button', {
					'class': 'cbi-button cbi-button-negative',
					'click': function() {
						var entry = (document.getElementById('qa-entry').value || '').trim();
						var scope = document.getElementById('qa-scope').value || 'auto';
						var note = (document.getElementById('qa-note').value || '').trim();
						if (!entry) return;
						return callAddAccessEntry('blacklist', entry, scope, note).then(function(res) {
							if (res && res.error) {
								ui.addNotification(null, E('p', {}, [ String(res.error) ]), 'error');
							} else {
								document.getElementById('qa-entry').value = '';
								document.getElementById('qa-note').value = '';
								ui.addNotification(null, E('p', {}, [ _('Added %s to persistent Blacklist and reloaded.').format(entry) ]));
								reloadUCICache();
								refreshLive();
							}
						});
					}
				}, '- ' + _('Add to Blacklist'))
			])
		]);

		// Structured UCI Whitelist & Blacklist Tables
		var m = new form.Map('opengfw');

		function addAccessGrid(secType, title, desc, withClients) {
			var s = m.section(form.GridSection, secType, title, desc);
			s.addremove = true;
			s.anonymous = true;

			var o = s.option(form.Flag, 'enabled', _('Enabled'));
			o.default = '1';
			o.editable = true;

			o = s.option(form.Value, 'entry', _('IP / CIDR / MAC / Domain'));
			o.placeholder = '192.168.1.50 / mac:aa:bb:cc:dd:ee:ff / *.example.com';
			o.rmempty = false;
			if (withClients) {
				var seenMAC = {};
				clients.forEach(function(c) {
					var safeHost = String(c.hostname || '').replace(/[<>&"']/g, '');
					var macStr = String(c.mac || '').toLowerCase();
					if (/^[0-9a-f]{2}(:[0-9a-f]{2}){5}$/.test(macStr) && !seenMAC[macStr]) {
						seenMAC[macStr] = true;
						var macLbl = 'mac:' + macStr + (safeHost ? ' (' + safeHost + ')' : '') + ' [' + _('Dual-Stack IPv4+IPv6') + ']';
						o.value('mac:' + macStr, macLbl);
					}
					var lbl = String(c.ip || '') + (safeHost ? ' (' + safeHost + ')' : '') + (c.online ? ' [' + _('Online') + ']' : '');
					o.value(c.ip, lbl);
				});
			}

			o = s.option(form.ListValue, 'scope', _('Match Scope'));
			o.value('auto', _('Auto Detect'));
			o.value('src', _('Source IP / CIDR'));
			o.value('dst', _('Destination IP / CIDR'));
			o.value('mac', _('MAC Address (Dual-Stack)'));
			o.value('domain', _('Domain / Wildcard'));
			o.default = 'auto';

			o = s.option(form.Value, 'note', _('Note'));
			o.placeholder = _('Optional description');
		}

		addAccessGrid('whitelist', _('Global Whitelist (Always Allow)'),
			_('Matched LAN devices, destination IPs/CIDRs, or domains always bypass blocking and DPI shields.'), true);
		addAccessGrid('blacklist', _('Global Blacklist (Always Block)'),
			_('Matched IPs/CIDRs or domains are blocked immediately across TCP, UDP, TLS SNI, QUIC, HTTP, and DNS.'), false);

		// Bulk File Editors (whitelist.txt & blacklist.txt)
		var bulkBox = E('div', { 'class': 'cbi-section', 'style': 'padding:12px 16px;' }, [
			E('h3', {}, _('Bulk Whitelist & Blacklist Files')),
			E('p', { 'style': 'opacity:0.85;' }, _('Edit one IP, CIDR, MAC, or domain per line. Prefix with src:, dst:, mac:, or full: for exact matching. Invalid syntax triggers automatic rollback.')),
			E('div', { 'style': 'display:grid; grid-template-columns:repeat(auto-fit, minmax(320px, 1fr)); gap:16px;' }, [
				E('div', {}, [
					E('h4', { 'style': 'margin:4px 0 6px; color:#2e7d32;' }, _('Whitelist File') + ' (' + WHITELIST_PATH + ')'),
					!wlFile.ok ? E('div', { 'style': 'color:#c62828; font-size:12px; margin-bottom:6px;' }, [ _('Failed to load file (save disabled to prevent data loss): ') + String(wlFile.err) ]) : '',
					E('textarea', {
						'id': 'opengfw-whitelist-txt',
						'rows': '10',
						'disabled': !wlFile.ok ? 'disabled' : null,
						'style': 'width:100%; font-family:monospace; font-size:13px;'
					}, [ String(wlText || '') ]),
					E('div', { 'style': 'margin-top:6px;' }, [
						E('button', {
							'class': 'cbi-button cbi-button-positive',
							'disabled': !wlFile.ok ? 'disabled' : null,
							'click': function() {
								if (!wlFile.ok) return;
								var content = document.getElementById('opengfw-whitelist-txt').value;
								return callSaveAccessList('whitelist', content).then(function(res) {
									if (res && res.error) {
										ui.addNotification(null, E('p', {}, [ String(res.error) ]), 'error');
									} else {
										ui.addNotification(null, E('p', {}, [ _('Validated, saved, and hot-reloaded Whitelist file.') ]));
										refreshLive();
									}
								});
							}
						}, [ _('Save & Hot Reload Whitelist') ])
					])
				]),
				E('div', {}, [
					E('h4', { 'style': 'margin:4px 0 6px; color:#c62828;' }, [ _('Blacklist File') + ' (' + BLACKLIST_PATH + ')' ]),
					!blFile.ok ? E('div', { 'style': 'color:#c62828; font-size:12px; margin-bottom:6px;' }, [ _('Failed to load file (save disabled to prevent data loss): ') + String(blFile.err) ]) : '',
					E('textarea', {
						'id': 'opengfw-blacklist-txt',
						'rows': '10',
						'disabled': !blFile.ok ? 'disabled' : null,
						'style': 'width:100%; font-family:monospace; font-size:13px;'
					}, [ String(blText || '') ]),
					E('div', { 'style': 'margin-top:6px;' }, [
						E('button', {
							'class': 'cbi-button cbi-button-negative',
							'disabled': !blFile.ok ? 'disabled' : null,
							'click': function() {
								if (!blFile.ok) return;
								var content = document.getElementById('opengfw-blacklist-txt').value;
								return callSaveAccessList('blacklist', content).then(function(res) {
									if (res && res.error) {
										ui.addNotification(null, E('p', {}, [ String(res.error) ]), 'error');
									} else {
										ui.addNotification(null, E('p', {}, [ _('Validated, saved, and hot-reloaded Blacklist file.') ]));
										refreshLive();
									}
								});
							}
						}, [ _('Save & Hot Reload Blacklist') ])
					])
				])
			])
		]);

		var autoBox = E('div', { 'class': 'cbi-section', 'style': 'padding:12px 16px;' }, [
			E('h3', {}, _('Layer 3 Auto-Added Whitelist & Blacklist (Runtime)')),
			E('p', { 'style': 'opacity:0.85;' }, _('IPs automatically added by Layer-3 policies take immediate effect in Layer 0 with zero flash wear. Promote any entry to save permanently.')),
			E('div', { 'id': 'opengfw-lists-auto' }, renderAutoTable(autoEntries))
		]);

		var dynBox = E('div', { 'class': 'cbi-section', 'style': 'padding:12px 16px;' }, [
			E('h3', {}, _('Active Runtime Dynamic Blocklist')),
			E('div', { 'id': 'opengfw-lists-dyn' }, renderDynTable(dynEntries))
		]);

		return m.render().then(function(mapEl) {
			return E('div', {}, [header, quickBox, mapEl, autoBox, bulkBox, dynBox]);
		});
	}
});
