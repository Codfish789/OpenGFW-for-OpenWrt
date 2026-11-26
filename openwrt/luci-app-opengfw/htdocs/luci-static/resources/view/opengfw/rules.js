'use strict';
'require view';
'require form';
'require fs';
'require rpc';
'require uci';
'require ui';

var CUSTOM_RULES_PATH = '/etc/opengfw/custom-rules.yaml';

var callClients = rpc.declare({
	object: 'opengfw',
	method: 'clients',
	expect: { clients: [] }
});

var callTestPolicy = rpc.declare({
	object: 'opengfw',
	method: 'test_policy',
	params: ['src_ip', 'dst_ip', 'dst_port', 'proto', 'domain', 'protocol'],
	expect: {}
});

return view.extend({
	load: function() {
		return Promise.all([
			uci.load('opengfw'),
			fs.read(CUSTOM_RULES_PATH).catch(function() { return ''; }),
			callClients().catch(function() { return []; })
		]);
	},

	render: function(data) {
		var customYaml = data[1] || '';
		var clients = Array.isArray(data[2]) ? data[2] : [];
		var wanTargets = [];
		uci.sections('opengfw', 'wan_target', function(s) {
			wanTargets.push(s.name || s['.name']);
		});
		if (wanTargets.length === 0) wanTargets.push('wan2');

		var m = new form.Map('opengfw', _('Rules & Gateway Hardening'),
			_('Configure DNS enforcement, per-device scheduled rules, per-domain/GeoSite rules, dry-run simulation, and custom expr-lang YAML policies.'));

		var g = m.section(form.NamedSection, 'main', 'global', _('Gateway DNS & QUIC Hardening'));
		g.anonymous = true;

		var o = g.option(form.Flag, 'force_local_dns', _('Force LAN DNS to Router'),
			_('Redirects LAN UDP/TCP port 53 to router DNS so DNS-SNI-IP consistency verification sees all resolutions.'));
		o.default = '1';

		o = g.option(form.Flag, 'block_dot_doq', _('Block External DoT / DoQ (Port 853)'),
			_('Prevents clients from bypassing local DNS visibility via DNS-over-TLS or DNS-over-QUIC.'));
		o.default = '1';

		o = g.option(form.Flag, 'block_quic_fallback', _('Force QUIC/HTTP3 Fallback to TCP (Block UDP 443)'),
			_('Optional aggressive control: browsers transparently fall back to TCP 443 while neutralizing QUIC proxies.'));
		o.default = '0';

		o = g.option(form.Flag, 'enable_upstream_verify', _('Enable Protected Upstream DNS Verification'),
			_('Asynchronously cross-checks mismatched TLS/QUIC SNIs via a protected socket to eliminate CDN false positives.'));
		o.default = '1';

		o = g.option(form.Value, 'upstream_dns', _('Verification DNS Server'));
		o.default = '127.0.0.1:53';

		o = g.option(form.Value, 'port_hop_threshold', _('UDP Port-Hopping Threshold (Distinct Ports / 60s)'));
		o.datatype = 'range(2,32)';
		o.default = '4';

		o = g.option(form.Value, 'bypass_ports', _('Global Port / Range Whitelist'),
			_('Comma-separated ports or ranges to bypass DPI (e.g. 123,500,20000-30000).'));
		o.placeholder = '123,5060,20000-25000';

		o = g.option(form.Value, 'geoip_file', _('V2Ray GeoIP Database (geoip.dat)'),
			_('Optional path to V2Ray geoip.dat for geoip(ip.dst, "cn") rules.'));
		o.placeholder = '/etc/opengfw/geoip.dat';

		o = g.option(form.Value, 'geosite_file', _('V2Ray GeoSite Database (geosite.dat)'),
			_('Optional path to V2Ray geosite.dat for geosite(tls.sni, "google@cn") and geosite: domain rules.'));
		o.placeholder = '/etc/opengfw/geosite.dat';

		o = g.option(form.Value, 'accelerator_domains', _('Custom Game Accelerator Domains (Anti-FP)'),
			_('Comma-separated extra game booster domains automatically exempted from proxy rules (in addition to built-in UU/Leigod/Qiyou/XunYou/Biubiu/GearUP/ExitLag).'));
		o.placeholder = 'booster.example.com, relay.game.net';

		o = g.option(form.Value, 'accelerator_cidrs', _('Custom Game Accelerator CIDRs (Anti-FP)'),
			_('Comma-separated IP/CIDR blocks for custom game accelerator relay servers.'));
		o.placeholder = '203.0.113.0/24, 198.51.100.10/32';

		// Per-device policies with auto-discovered LAN client dropdown + schedule
		var dev = m.section(form.GridSection, 'device_policy', _('LAN Device / Subnet Policies'));
		dev.addremove = true;
		dev.anonymous = true;

		o = dev.option(form.Flag, 'enabled', _('Enabled'));
		o.default = '1';
		o.editable = true;

		o = dev.option(form.Value, 'src', _('Client IP or CIDR'));
		o.placeholder = '192.168.1.50 or 192.168.1.0/24';
		o.rmempty = false;
		clients.forEach(function(c) {
			var lbl = c.ip + (c.hostname ? ' (' + c.hostname + ')' : '') + (c.online ? ' [online]' : '');
			o.value(c.ip, lbl);
		});

		o = dev.option(form.ListValue, 'proto', _('Transport'));
		o.value('all', _('All'));
		o.value('tcp', 'TCP');
		o.value('udp', 'UDP');
		o.default = 'all';

		o = dev.option(form.Value, 'ports', _('Destination Ports (Optional)'));
		o.placeholder = '80,443,20000-30000';

		o = dev.option(form.Value, 'schedule', _('Active Time Window'));
		o.placeholder = '22:00-07:00';

		o = dev.option(form.Value, 'weekdays', _('Weekdays'));
		o.placeholder = 'mon-fri';

		o = dev.option(form.ListValue, 'action', _('Action'));
		o.value('allow', _('Bypass / Whitelist'));
		o.value('block', _('Block'));
		o.value('route', _('Route to WAN'));
		o.default = 'allow';

		o = dev.option(form.ListValue, 'route_target', _('Target WAN'));
		o.depends('action', 'route');
		wanTargets.forEach(function(t) { o.value(t, t); });

		// Per-domain policies
		var dom = m.section(form.GridSection, 'domain_rule', _('Domain Policies (SNI / QUIC / HTTP / DNS)'));
		dom.addremove = true;
		dom.anonymous = true;

		o = dom.option(form.Flag, 'enabled', _('Enabled'));
		o.default = '1';
		o.editable = true;

		o = dom.option(form.Value, 'domain', _('Domain / Wildcard / GeoSite'));
		o.placeholder = '*.example.com or geosite:openai';
		o.rmempty = false;

		o = dom.option(form.ListValue, 'action', _('Action'));
		o.value('allow', _('Allow'));
		o.value('block', _('Block'));
		o.value('route', _('Route to WAN'));
		o.value('dns_sinkhole', _('DNS Sinkhole Rewrite'));
		o.default = 'block';

		o = dom.option(form.ListValue, 'route_target', _('Target WAN'));
		o.depends('action', 'route');
		wanTargets.forEach(function(t) { o.value(t, t); });

		o = dom.option(form.Value, 'sinkhole_ip', _('Sinkhole IPv4'));
		o.depends('action', 'dns_sinkhole');
		o.default = '0.0.0.0';

		// Interactive Zero-Side-Effect Policy Dry-Run Simulator
		var simResult = E('pre', {
			'id': 'opengfw-sim-result',
			'style': 'margin-top:10px; padding:10px; background:#f6f8fa; border:1px solid #d0d7de; border-radius:6px; font-size:12px; display:none; white-space:pre-wrap;'
		});

		var simBox = E('div', { 'class': 'cbi-section', 'style': 'padding:12px 16px;' }, [
			E('h3', {}, _('Policy Dry-Run Simulator')),
			E('p', {}, _('Test how active rules and Pre-Route DNS-to-PBR evaluate a flow without modifying kernel sets or live traffic.')),
			E('div', { 'style': 'display:flex; gap:8px; flex-wrap:wrap; align-items:center;' }, [
				E('input', { 'id': 'sim-src', 'class': 'cbi-input-text', 'placeholder': _('Source IP (192.168.1.100)'), 'style': 'width:155px;' }),
				E('input', { 'id': 'sim-dst', 'class': 'cbi-input-text', 'placeholder': _('Dest IP (198.51.100.1)'), 'style': 'width:155px;' }),
				E('input', { 'id': 'sim-port', 'class': 'cbi-input-text', 'value': '443', 'placeholder': _('Port'), 'style': 'width:70px;' }),
				E('select', { 'id': 'sim-proto', 'class': 'cbi-input-select', 'style': 'width:80px;' }, [
					E('option', { 'value': 'tcp' }, 'TCP'),
					E('option', { 'value': 'udp' }, 'UDP')
				]),
				E('input', { 'id': 'sim-domain', 'class': 'cbi-input-text', 'placeholder': _('Domain / SNI (e.g. api.openai.com)'), 'style': 'width:210px;' }),
				E('select', { 'id': 'sim-hint', 'class': 'cbi-input-select', 'style': 'width:140px;' }, [
					E('option', { 'value': '' }, _('No Proto Hint')),
					E('option', { 'value': 'game_accel' }, _('Game Accelerator')),
					E('option', { 'value': 'reality' }, 'VLESS+REALITY'),
					E('option', { 'value': 'hysteria2' }, 'Hysteria 2'),
					E('option', { 'value': 'tuic' }, 'TUIC v5'),
					E('option', { 'value': 'anytls' }, 'AnyTLS'),
					E('option', { 'value': 'mieru' }, 'Mieru'),
					E('option', { 'value': 'fet' }, 'TCP FET'),
					E('option', { 'value': 'wireguard' }, 'WireGuard'),
					E('option', { 'value': 'socks' }, 'SOCKS'),
					E('option', { 'value': 'ssh' }, 'SSH')
				]),
				E('button', {
					'class': 'cbi-button cbi-button-apply',
					'click': function() {
						var src = document.getElementById('sim-src').value || '192.168.1.100';
						var dst = document.getElementById('sim-dst').value || '198.51.100.1';
						var port = parseInt(document.getElementById('sim-port').value, 10) || 443;
						var proto = document.getElementById('sim-proto').value || 'tcp';
						var domain = document.getElementById('sim-domain').value || '';
						var hint = document.getElementById('sim-hint').value || '';
						return callTestPolicy(src, dst, port, proto, domain, hint).then(function(res) {
							simResult.style.display = 'block';
							simResult.textContent = JSON.stringify(res, null, 2);
						});
					}
				}, _('Run Simulation'))
			]),
			simResult
		]);

		// Custom YAML section
		var yamlArea = E('textarea', {
			'id': 'opengfw-custom-yaml',
			'rows': '12',
			'style': 'width:100%; font-family:monospace; font-size:13px;'
		}, customYaml);

		var yamlBox = E('div', { 'class': 'cbi-section' }, [
			E('h3', {}, _('Custom YAML Rules') + ' (' + CUSTOM_RULES_PATH + ')'),
			yamlArea,
			E('div', { 'style': 'margin-top:8px;' }, [
				E('button', {
					'class': 'cbi-button cbi-button-save',
					'click': function() {
						var text = document.getElementById('opengfw-custom-yaml').value;
						return fs.write(CUSTOM_RULES_PATH, text).then(function() {
							ui.addNotification(null, E('p', _('Saved custom YAML rules. Click Hot Reload on Overview to apply.')));
						});
					}
				}, _('Save Custom YAML'))
			])
		]);

		return m.render().then(function(mapEl) {
			return E('div', {}, [mapEl, simBox, yamlBox]);
		});
	}
});
