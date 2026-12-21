// SPDX-License-Identifier: LicenseRef-MITNC-1.0
'use strict';
'require view';
'require form';
'require rpc';
'require poll';
'require uci';
'require ui';

var callRoutes = rpc.declare({
	object: 'opengfw',
	method: 'routes',
	expect: { routes: [] }
});

var callSyncWAN = rpc.declare({
	object: 'opengfw',
	method: 'sync_wan',
	expect: {}
});

var callRouteDel = rpc.declare({
	object: 'opengfw',
	method: 'route_del',
	params: ['target', 'key'],
	expect: {}
});

function buildRoutesTable(routes) {
	var rows = [
		E('tr', { 'class': 'tr table-titles' }, [
			E('th', { 'class': 'th' }, _('WAN Target')),
			E('th', { 'class': 'th' }, _('Matched Key / IP')),
			E('th', { 'class': 'th' }, _('Rule')),
			E('th', { 'class': 'th' }, _('Mark')),
			E('th', { 'class': 'th' }, _('Expires')),
			E('th', { 'class': 'th' }, _('Action'))
		])
	];

	if (!routes || routes.length === 0) {
		rows.push(E('tr', { 'class': 'tr placeholder' }, [
			E('td', { 'class': 'td', 'colspan': '6' }, _('No active dynamic policy routes.'))
		]));
	} else {
		routes.forEach(function(r) {
			rows.push(E('tr', { 'class': 'tr' }, [
				E('td', { 'class': 'td' }, [ String(r.target || '') ]),
				E('td', { 'class': 'td' }, [ String(r.key || '') ]),
				E('td', { 'class': 'td' }, [ String(r.rule_name || '-') ]),
				E('td', { 'class': 'td' }, [ '0x' + Number(r.mark || 0).toString(16) ]),
				E('td', { 'class': 'td' }, [ r.expires_at ? new Date(r.expires_at).toLocaleTimeString() : '-' ]),
				E('td', { 'class': 'td' }, [
					E('button', {
						'class': 'cbi-button cbi-button-remove',
						'click': function() {
							return callRouteDel(r.target, r.key).then(function(res) {
								if (res && res.error) {
									ui.addNotification(null, E('p', {}, [ String(res.error) ]), 'error');
									return;
								}
								ui.addNotification(null, E('p', {}, [ _('Removed dynamic route %s').format(String(r.key || '')) ]));
								return callRoutes().then(function(fresh) {
									var el = document.getElementById('opengfw-active-routes');
									if (el) {
										el.innerHTML = '';
										el.appendChild(buildRoutesTable(fresh));
									}
								}).catch(function() {});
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
		return Promise.all([
			uci.load('opengfw'),
			callRoutes().catch(function() { return []; })
		]);
	},

	render: function(data) {
		var initialRoutes = data[1] || [];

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

		var categories = [
			['circumvention', _('Circumvention (circumvention)')],
			['accelerator', _('Game Accelerator (accelerator)')],
			['vpn', _('Enterprise / Mesh VPN (vpn)')],
			['other', _('Other Tunnel (other)')]
		];
		var seenCats = { circumvention: true, accelerator: true, vpn: true, other: true };
		uci.sections('opengfw', 'classifier_rule', function(s) {
			var c = safeOptLabel((s.category || '').trim());
			if (c && !seenCats[c]) {
				seenCats[c] = true;
				categories.push([c, c]);
			}
		});

		var header = E('div', {}, [
			E('h2', {}, _('Layer 3: Category Policies & Multi-WAN / Gateway IP Routing')),
			E('div', { 'class': 'cbi-map-descr', 'style': 'margin-bottom:8px;' },
				_('Assign default actions (Block, Route to WAN or Next-Hop Gateway IP, Allow, or Audit) to every Layer-2 traffic category, optionally feed matched IPs back to Layer 0 Access Lists, and manage WAN/side-router targets with automatic anti-loop protection.')),
			renderLayerStepper('routing')
		]);

		var m = new form.Map('opengfw');

		var g = m.section(form.NamedSection, 'main', 'global', _('Global Routing Options'));
		g.anonymous = true;

		var o = g.option(form.Flag, 'routing_enabled', _('Enable Multi-WAN Policy Routing'));
		o.default = '1';

		o = g.option(form.Flag, 'loose_rp_filter', _('Enable Loose Reverse Path Filtering (rp_filter=2)'),
			_('Required by Linux for multi-WAN return packets to be accepted without asymmetric drop.'));
		o.default = '1';

		// Layer 3 Category Policies (supports default + user-defined Layer 2 categories)
		var cp = m.section(form.GridSection, 'category_policy', _('Layer 3 Category Dispositions (From Layer 2 Classifier)'),
			_('Configure how each classified traffic category is handled: Block, Route to a WAN interface or Next-Hop Gateway IP, Allow, Audit, or Off.'));
		cp.addremove = true;
		cp.anonymous = false;

		o = cp.option(form.Value, 'category', _('Layer 2 Category'));
		categories.forEach(function(c) { o.value(c[0], c[1]); });
		o.rmempty = false;
		o.placeholder = 'circumvention / accelerator / other';

		o = cp.option(form.ListValue, 'action', _('Disposition'));
		o.value('block', _('Block Connection'));
		o.value('route', _('Route to WAN / Gateway IP'));
		o.value('allow', _('Allow / Bypass'));
		o.value('audit', _('Audit & Allow (Log Only)'));
		o.value('off', _('Disabled (Off)'));
		o.default = 'block';
		o.rmempty = false;

		o = cp.option(form.ListValue, 'route_target', _('Target Route (WAN / Next-Hop IP)'));
		o.depends('action', 'route');
		wanTargets.forEach(function(t) { o.value(t[0], t[1]); });

		o = cp.option(form.ListValue, 'auto_list', _('Auto Add to List'));
		o.value('none', _('Do Not Add'));
		o.value('blacklist_dst', _('Add Dest IP to Blacklist'));
		o.value('blacklist_src', _('Add Source IP to Blacklist'));
		o.value('whitelist_dst', _('Add Dest IP to Whitelist'));
		o.value('whitelist_src', _('Add Source IP to Whitelist'));
		o.default = 'none';

		o = cp.option(form.ListValue, 'auto_list_ttl', _('Auto List Expiry'));
		o.value('1h', _('1 Hour'));
		o.value('6h', _('6 Hours'));
		o.value('24h', _('24 Hours (Default)'));
		o.value('168h', _('7 Days (168h)'));
		o.value('0', _('Until Restart'));
		o.default = '24h';
		o.depends('auto_list', 'blacklist_dst');
		o.depends('auto_list', 'blacklist_src');
		o.depends('auto_list', 'whitelist_dst');
		o.depends('auto_list', 'whitelist_src');

		// Route Targets (WAN Interface OR Next-Hop Gateway IP)
		var s = m.section(form.GridSection, 'wan_target', _('Route Targets (WAN Interface / Next-Hop Gateway IP)'));
		s.addremove = true;
		s.anonymous = false;

		o = s.option(form.Flag, 'enabled', _('Enabled'));
		o.default = '0';
		o.rmempty = false;
		o.editable = true;

		o = s.option(form.Value, 'name', _('Profile Name'));
		o.rmempty = false;
		o.placeholder = 'wan2 / proxy_gw';

		o = s.option(form.ListValue, 'target_type', _('Target Type'));
		o.value('wan', _('WAN / Tunnel Interface'));
		o.value('gateway_ip', _('Next-Hop Gateway IP (Side-Router)'));
		o.default = 'wan';

		o = s.option(form.Value, 'interface', _('Linux Interface (Optional for Gateway IP)'));
		o.rmempty = true;
		o.placeholder = _('Auto via gateway / eth1 / wan2 / wg0');

		o = s.option(form.Value, 'gateway', _('Next-Hop Gateway IP (Side-Router / WAN GW)'));
		o.placeholder = _('192.168.1.2 (Side-Router) or Auto');

		o = s.option(form.Value, 'gateway6', _('Next-Hop IPv6 Gateway (Optional)'));
		o.placeholder = _('fe80::1 / 2001:db8::1 (Optional)');
		o.modalonly = true;

		o = s.option(form.Value, 'table_id', _('Routing Table ID (1-252)'));
		o.datatype = 'range(1,252)';
		o.placeholder = _('Auto (201+)');

		o = s.option(form.Value, 'mark', _('FWMark (Hex)'));
		o.placeholder = _('Auto (0x00030000+)');

		o = s.option(form.Value, 'ttl', _('Dynamic Route TTL'));
		o.default = '30m';

		o = s.option(form.Flag, 'reset_tcp', _('TCP RST on Reroute'));
		o.default = '1';

		o = s.option(form.ListValue, 'granularity', _('Granularity'));
		o.value('dst_ip', _('Destination IP'));
		o.value('dst_endpoint', _('Destination IP:Port'));
		o.value('src_dst_ip', _('Source + Destination IP'));
		o.default = 'dst_ip';

		var liveBox = E('div', { 'class': 'cbi-section' }, [
			E('div', { 'style': 'display:flex; justify-content:space-between; align-items:center; margin-bottom:8px;' }, [
				E('h3', {}, _('Active Dynamic Policy Routes')),
				E('button', {
					'class': 'cbi-button cbi-button-action',
					'click': function() {
						return callSyncWAN().then(function(res) {
							if (res && res.error) {
								ui.addNotification(null, E('p', {}, [ String(res.error) ]), 'error');
								return;
							}
							ui.addNotification(null, E('p', _('Synchronized WAN gateways and routing tables.')));
						}).catch(function(err) {
							ui.addNotification(null, E('p', {}, [ String((err && err.message) || err) ]), 'error');
						});
					}
				}, _('Sync WAN Gateways'))
			]),
			E('div', { 'id': 'opengfw-active-routes' }, buildRoutesTable(initialRoutes))
		]);

		poll.add(function() {
			return callRoutes().then(function(routes) {
				var el = document.getElementById('opengfw-active-routes');
				if (el) {
					el.innerHTML = '';
					el.appendChild(buildRoutesTable(routes));
				}
			});
		}, 5);

		return m.render().then(function(mapEl) {
			return E('div', {}, [header, mapEl, liveBox]);
		});
	}
});
