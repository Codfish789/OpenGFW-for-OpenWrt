'use strict';
'require view';
'require form';
'require fs';
'require uci';
'require ui';

var CUSTOM_RULES_PATH = '/etc/opengfw/custom-rules.yaml';

return view.extend({
	load: function() {
		return Promise.all([
			uci.load('opengfw'),
			fs.read(CUSTOM_RULES_PATH).catch(function() { return ''; })
		]);
	},

	render: function(data) {
		var customYaml = data[1] || '';
		var wanTargets = [];
		uci.sections('opengfw', 'wan_target', function(s) {
			wanTargets.push(s.name || s['.name']);
		});
		if (wanTargets.length === 0) wanTargets.push('wan2');

		var m = new form.Map('opengfw', _('Rules & Gateway Hardening'),
			_('Configure DNS enforcement, per-device rules, per-domain rules, and custom expr-lang YAML policies.'));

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

		// Per-device policies
		var dev = m.section(form.GridSection, 'device_policy', _('LAN Device / Subnet Policies'));
		dev.addremove = true;
		dev.anonymous = true;

		o = dev.option(form.Flag, 'enabled', _('Enabled'));
		o.default = '1';
		o.editable = true;

		o = dev.option(form.Value, 'src', _('Client IP or CIDR'));
		o.placeholder = '192.168.1.50 or 192.168.1.0/24';
		o.rmempty = false;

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

		o = dom.option(form.Value, 'domain', _('Domain / Wildcard'));
		o.placeholder = '*.example.com';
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
			return E('div', {}, [mapEl, yamlBox]);
		});
	}
});
