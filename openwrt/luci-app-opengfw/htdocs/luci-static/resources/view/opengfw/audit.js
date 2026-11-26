'use strict';
'require view';
'require rpc';
'require poll';
'require uci';
'require ui';

var callAudit = rpc.declare({
	object: 'opengfw',
	method: 'audit',
	params: ['limit', 'protocol', 'action', 'query'],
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

return view.extend({
	load: function() {
		return Promise.all([
			uci.load('opengfw'),
			callAudit(100, '', '', '')
		]);
	},

	render: function(data) {
		var defaultTarget = 'wan2';
		uci.sections('opengfw', 'wan_target', function(s) {
			if (s.enabled === '1') defaultTarget = s.name || s['.name'];
		});

		var state = { protocol: '', action: '', query: '' };

		function renderTable(events) {
			var rows = [
				E('tr', { 'class': 'tr table-titles' }, [
					E('th', { 'class': 'th' }, _('Time')),
					E('th', { 'class': 'th' }, _('Source')),
					E('th', { 'class': 'th' }, _('Destination')),
					E('th', { 'class': 'th' }, _('Protocol')),
					E('th', { 'class': 'th' }, _('Rule')),
					E('th', { 'class': 'th' }, _('Action')),
					E('th', { 'class': 'th' }, _('Detail')),
					E('th', { 'class': 'th' }, _('Quick Action'))
				])
			];
			if (!events || events.length === 0) {
				rows.push(E('tr', { 'class': 'tr placeholder' }, [
					E('td', { 'class': 'td', 'colspan': '8' }, _('No audited events in memory ring buffer.'))
				]));
			} else {
				events.forEach(function(ev) {
					var actLabel = ev.action + (ev.route_target ? ' -> ' + ev.route_target : '') + (ev.enforced ? '' : ' (audit)');
					rows.push(E('tr', { 'class': 'tr' }, [
						E('td', { 'class': 'td' }, ev.timestamp ? new Date(ev.timestamp).toLocaleTimeString() : '-'),
						E('td', { 'class': 'td' }, ev.src_ip + ':' + ev.src_port),
						E('td', { 'class': 'td' }, ev.dst_ip + ':' + ev.dst_port),
						E('td', { 'class': 'td' }, (ev.detected_protocol || ev.transport || '-')),
						E('td', { 'class': 'td' }, ev.rule_name || '-'),
						E('td', { 'class': 'td' }, actLabel),
						E('td', { 'class': 'td' }, ev.detail || '-'),
						E('td', { 'class': 'td', 'style': 'white-space:nowrap;' }, [
							E('button', {
								'class': 'cbi-button cbi-button-action',
								'style': 'margin-right:4px;',
								'click': function() {
									return callRouteAdd(defaultTarget, ev.dst_ip).then(function() {
										ui.addNotification(null, E('p', _('Diverted %s to WAN target %s').format(ev.dst_ip, defaultTarget)));
									});
								}
							}, _('Route -> ') + defaultTarget),
							E('button', {
								'class': 'cbi-button cbi-button-positive',
								'click': function() {
									var sid = uci.add('opengfw', 'device_policy');
									uci.set('opengfw', sid, 'enabled', '1');
									uci.set('opengfw', sid, 'src', ev.src_ip);
									uci.set('opengfw', sid, 'action', 'allow');
									return uci.save().then(function() {
										ui.addNotification(null, E('p', _('Added whitelist rule for %s (click Save & Apply or Hot Reload).').format(ev.src_ip)));
									});
								}
							}, '+ ' + _('Allow'))
						])
					]));
				});
			}
			return E('table', { 'class': 'table' }, rows);
		}

		function refresh() {
			return callAudit(100, state.protocol, state.action, state.query).then(function(ev) {
				var el = document.getElementById('opengfw-audit-table');
				if (el) {
					el.innerHTML = '';
					el.appendChild(renderTable(ev));
				}
			});
		}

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
					E('option', { 'value': 'reality' }, 'VLESS+REALITY'),
					E('option', { 'value': 'hysteria2' }, 'Hysteria 2'),
					E('option', { 'value': 'fet' }, 'TCP FET'),
					E('option', { 'value': 'udp_fet' }, 'UDP FET'),
					E('option', { 'value': 'trojan' }, 'Trojan'),
					E('option', { 'value': 'wireguard' }, 'WireGuard'),
					E('option', { 'value': 'openvpn' }, 'OpenVPN'),
					E('option', { 'value': 'ipsec' }, 'IPsec/L2TP'),
					E('option', { 'value': 'socks' }, 'SOCKS'),
					E('option', { 'value': 'ssh' }, 'SSH')
				]),
				E('select', {
					'class': 'cbi-input-select',
					'change': function(ev) { state.action = ev.target.value; refresh(); }
				}, [
					E('option', { 'value': '' }, _('All Actions')),
					E('option', { 'value': 'block' }, _('Block')),
					E('option', { 'value': 'route' }, _('Route WAN')),
					E('option', { 'value': 'modify' }, _('Modify')),
					E('option', { 'value': 'allow' }, _('Allow'))
				]),
				E('input', {
					'type': 'text',
					'class': 'cbi-input-text',
					'placeholder': _('Search IP / SNI / Rule...'),
					'input': function(ev) { state.query = ev.target.value; refresh(); }
				}),
				E('button', {
					'class': 'cbi-button cbi-button-reset',
					'click': function() {
						return callClearAudit().then(refresh);
					}
				}, _('Clear Buffer'))
			]),
			E('div', { 'id': 'opengfw-audit-table' }, renderTable(data[1]))
		]);
	}
});
