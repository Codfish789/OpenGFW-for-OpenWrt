'use strict';
'require view';
'require form';
'require rpc';
'require poll';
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
				E('td', { 'class': 'td' }, r.target),
				E('td', { 'class': 'td' }, r.key),
				E('td', { 'class': 'td' }, r.rule_name || '-'),
				E('td', { 'class': 'td' }, '0x' + Number(r.mark || 0).toString(16)),
				E('td', { 'class': 'td' }, r.expires_at ? new Date(r.expires_at).toLocaleTimeString() : '-'),
				E('td', { 'class': 'td' }, [
					E('button', {
						'class': 'cbi-button cbi-button-remove',
						'click': function() {
							return callRouteDel(r.target, r.key).then(function() {
								ui.addNotification(null, E('p', _('Removed dynamic route %s').format(r.key)));
							});
						}
					}, _('Remove'))
				])
			]));
		});
	}
	return E('table', { 'class': 'table' }, rows);
}

return view.extend({
	load: function() {
		return callRoutes();
	},

	render: function(initialRoutes) {
		var m = new form.Map('opengfw', _('Multi-WAN Policy-Based Routing'),
			_('Define alternate WAN or tunnel interfaces. When a DPI rule uses action "Route to Alternate WAN", matched endpoints are inserted into kernel policy sets and steered cleanly out the target WAN.'));

		var g = m.section(form.NamedSection, 'main', 'global', _('Global Routing Options'));
		g.anonymous = true;

		var o = g.option(form.Flag, 'routing_enabled', _('Enable Multi-WAN Policy Routing'));
		o.default = '1';

		o = g.option(form.Flag, 'loose_rp_filter', _('Enable Loose Reverse Path Filtering (rp_filter=2)'),
			_('Required by Linux for multi-WAN return packets to be accepted without asymmetric drop.'));
		o.default = '1';

		var s = m.section(form.GridSection, 'wan_target', _('Alternate WAN / Tunnel Targets'));
		s.addremove = true;
		s.anonymous = false;

		o = s.option(form.Flag, 'enabled', _('Enabled'));
		o.default = '1';
		o.editable = true;

		o = s.option(form.Value, 'name', _('Profile Name'));
		o.rmempty = false;
		o.placeholder = 'wan2';

		o = s.option(form.Value, 'interface', _('Linux Interface (dev)'));
		o.rmempty = false;
		o.placeholder = 'eth1 / wan2 / wg0 / wwan0';

		o = s.option(form.Value, 'gateway', _('IPv4 Gateway (Optional)'));
		o.placeholder = _('Auto-detect');

		o = s.option(form.Value, 'table_id', _('Routing Table ID (1-252)'));
		o.datatype = 'range(1,252)';
		o.default = '201';

		o = s.option(form.Value, 'mark', _('FWMark (Hex)'));
		o.default = '0x00030000';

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
						return callSyncWAN().then(function() {
							ui.addNotification(null, E('p', _('Synchronized WAN gateways and routing tables.')));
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
			return E('div', {}, [mapEl, liveBox]);
		});
	}
});
