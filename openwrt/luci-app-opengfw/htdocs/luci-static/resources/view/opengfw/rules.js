// SPDX-License-Identifier: LicenseRef-MITNC-1.0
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

var callGeoStatus = rpc.declare({
	object: 'opengfw',
	method: 'geo_status',
	expect: {}
});

var callExportBundle = rpc.declare({
	object: 'opengfw',
	method: 'export_bundle',
	expect: {}
});

var callWebhookSecretStatus = rpc.declare({
	object: 'opengfw',
	method: 'webhook_secret_status',
	expect: { configured: false, url_configured: false }
});

var callSetWebhookSecret = rpc.declare({
	object: 'opengfw',
	method: 'set_webhook_secret',
	params: ['secret'],
	expect: {}
});

var callSetWebhookUrl = rpc.declare({
	object: 'opengfw',
	method: 'set_webhook_url',
	params: ['url'],
	expect: {}
});

var callImportCustomRules = rpc.declare({
	object: 'opengfw',
	method: 'import_custom_rules',
	params: ['content'],
	expect: {}
});

var callRollbackCustomRules = rpc.declare({
	object: 'opengfw',
	method: 'rollback_custom_rules',
	expect: {}
});

var callServiceAction = rpc.declare({
	object: 'opengfw',
	method: 'service_action',
	params: ['cmd'],
	expect: {}
});

return view.extend({
	load: function() {
		function readCustomRulesSafe() {
			return fs.read_direct(CUSTOM_RULES_PATH).then(function(txt) {
				return { ok: true, text: txt || '', err: '' };
			}).catch(function(err) {
				var msg = String((err && err.message) || err || '');
				if (/not found|ENOENT|No such file/i.test(msg)) {
					return { ok: true, text: '', err: '' };
				}
				return { ok: false, text: '', err: msg || _('Failed to read custom rules file') };
			});
		}
		return Promise.all([
			uci.load('opengfw'),
			readCustomRulesSafe(),
			callClients().catch(function() { return []; }),
			callGeoStatus().catch(function() { return {}; }),
			callWebhookSecretStatus().catch(function() { return { configured: false }; })
		]);
	},

	render: function(data) {
		var customFile = data[1] || { ok: true, text: '', err: '' };
		var customYaml = customFile.text || '';
		var clients = Array.isArray(data[2]) ? data[2] : [];
		var geoStats = data[3] || {};
		var webhookSecretConfigured = !!(data[4] && data[4].configured);
		var webhookUrlConfigured = !!(data[4] && data[4].url_configured);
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
			E('h2', {}, _('Fine Rules & Hardening')),
			E('div', { 'class': 'cbi-map-descr', 'style': 'margin-bottom:10px;' },
				_('Configure DNS enforcement, per-device scheduled rules, per-domain/GeoSite rules, dry-run simulation, and custom expr-lang YAML policies.'))
		]);

		var m = new form.Map('opengfw');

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

		// Async Webhook & Syslog Alerting (SIEM)
		o = g.option(form.Flag, 'notify_enabled', _('Enable Async Webhook / Syslog Alerts'),
			_('Asynchronously forwards block/route alerts over a bounded non-blocking queue (never stalls packet forwarding).'));
		o.default = '0';

		o = g.option(form.Value, '_webhook_url_writeonly', _('Webhook URL (HTTP/HTTPS JSON)'),
			_('Stored strictly in root-only /etc/opengfw/webhook.url (0600), never exposed via UCI or read-only exports. Leave blank to keep current URL.'));
		o.depends('notify_enabled', '1');
		o.placeholder = webhookUrlConfigured ? _('(configured — leave blank to keep)') : 'https://hooks.example.com/opengfw';
		o.cfgvalue = function() { return ''; };
		o.write = function(section_id, val) {
			if (val && val.length > 0) {
				return callSetWebhookUrl(val).then(function(res) {
					if (res && res.error) {
						ui.addNotification(null, E('p', {}, [ String(res.error) ]), 'error');
						throw new Error(String(res.error));
					}
					if (res && res.warning) {
						ui.addNotification(null, E('p', {}, [ String(res.warning) ]), 'warning');
					}
				});
			}
		};
		o.remove = function() {};

		if (webhookUrlConfigured) {
			var clrUrl = g.option(form.Button, '_clear_webhook_url', _('Clear Saved Webhook URL'));
			clrUrl.depends('notify_enabled', '1');
			clrUrl.inputstyle = 'reset';
			clrUrl.inputtitle = _('Clear Webhook URL');
			clrUrl.onclick = function() {
				return callSetWebhookUrl('').then(function(res) {
					if (res && res.error) {
						ui.addNotification(null, E('p', {}, [ String(res.error) ]), 'error');
					} else {
						ui.addNotification(null, E('p', {}, [ _('Cleared saved Webhook URL.') ]));
					}
				});
			};
		}

		o = g.option(form.Value, '_webhook_secret_writeonly', _('Webhook HMAC-SHA256 Secret (Optional)'),
			_('Stored strictly in root-only /etc/opengfw/webhook.secret (0600), never exposed via UCI or read-only exports. Leave blank to keep current secret.'));
		o.depends('notify_enabled', '1');
		o.password = true;
		o.placeholder = webhookSecretConfigured ? _('(configured — leave blank to keep)') : _('Enter new HMAC secret');
		o.cfgvalue = function() { return ''; };
		o.write = function(section_id, val) {
			if (val && val.length > 0) {
				return callSetWebhookSecret(val).then(function(res) {
					if (res && res.error) {
						ui.addNotification(null, E('p', {}, [ String(res.error) ]), 'error');
						throw new Error(String(res.error));
					}
					if (res && res.warning) {
						ui.addNotification(null, E('p', {}, [ String(res.warning) ]), 'warning');
					}
				});
			}
		};
		o.remove = function() {};

		if (webhookSecretConfigured) {
			var clrSec = g.option(form.Button, '_clear_webhook_secret', _('Clear Saved Webhook Secret'));
			clrSec.depends('notify_enabled', '1');
			clrSec.inputstyle = 'reset';
			clrSec.inputtitle = _('Clear Webhook Secret');
			clrSec.onclick = function() {
				return callSetWebhookSecret('').then(function(res) {
					if (res && res.error) {
						ui.addNotification(null, E('p', {}, [ String(res.error) ]), 'error');
					} else {
						ui.addNotification(null, E('p', {}, [ _('Cleared saved Webhook Secret.') ]));
					}
				});
			};
		}

		o = g.option(form.Value, 'syslog_addr', _('Remote Syslog SIEM Server (UDP host:514)'));
		o.depends('notify_enabled', '1');
		o.placeholder = '192.168.1.20:514';

		// Detection-aware ordered policy rules: Detect -> Match Rule -> Route / Allow / Block / Audit
		var dev = m.section(form.GridSection, 'device_policy', _('Detection & Device Policy Rules'),
			_('Match detected DPI protocols and/or LAN clients/subnets in order to Allow, Block, Route to a target WAN, or Audit before global Protocol Shields.'));
		dev.addremove = true;
		dev.anonymous = true;

		o = dev.option(form.Flag, 'enabled', _('Enabled'));
		o.default = '1';
		o.editable = true;

		o = dev.option(form.Value, 'src', _('Client IP or CIDR'));
		o.value('any', _('Any LAN Client (All)'));
		o.default = 'any';
		o.placeholder = 'any, 192.168.1.50 or 192.168.1.0/24';
		clients.forEach(function(c) {
			var safeHost = safeOptLabel(c.hostname);
			var lbl = String(c.ip || '') + (safeHost ? ' (' + safeHost + ')' : '') + (c.online ? ' [' + _('Online') + ']' : '');
			o.value(c.ip, lbl);
		});

		o = dev.option(form.Value, 'category', _('Traffic Category (Layer 2)'));
		o.value('all', _('All Categories'));
		o.value('circumvention', _('Circumvention / Proxy (circumvention)'));
		o.value('accelerator', _('Game Accelerator (accelerator)'));
		o.value('vpn', _('Enterprise / Mesh VPN (vpn)'));
		o.value('other', _('Other Tunnel (other)'));
		var seenCats = { all: true, circumvention: true, accelerator: true, vpn: true, other: true };
		uci.sections('opengfw', 'classifier_rule', function(s) {
			var c = safeOptLabel((s.category || '').trim());
			if (c && !seenCats[c]) {
				seenCats[c] = true;
				o.value(c, c);
			}
		});
		o.default = 'all';

		o = dev.option(form.ListValue, 'detected_protocol', _('Detected Protocol'));
		o.value('all', _('Any / Transport Only'));
		o.value('game_accel', _('Game Accelerator'));
		o.value('vless', 'VLESS / XUDP / Vision');
		o.value('reality', 'VLESS + REALITY');
		o.value('hysteria2', 'Hysteria 2');
		o.value('tuic', 'TUIC / Juicity / MASQUE');
		o.value('anytls', 'AnyTLS / ShadowTLS');
		o.value('xhttp', 'XHTTP / NaiveProxy');
		o.value('mieru', 'Mieru');
		o.value('obfs', 'simple-obfs / Snell');
		o.value('tor', 'Tor');
		o.value('mtproto', 'MTProto Proxy');
		o.value('dns_tunnel', 'DNS Tunnel');
		o.value('fet', 'TCP FET (SS / VMess)');
		o.value('udp_fet', 'UDP FET');
		o.value('trojan', 'Trojan');
		o.value('amneziawg', 'AmneziaWG');
		o.value('wireguard', 'WireGuard / WARP');
		o.value('openvpn', 'OpenVPN');
		o.value('softether', 'SoftEther VPN');
		o.value('sstp', 'SSTP VPN');
		o.value('anyconnect', 'AnyConnect / OpenConnect');
		o.value('tailscale', 'Tailscale');
		o.value('zerotier', 'ZeroTier');
		o.value('ipsec', 'IPsec / L2TP / PPTP / ESP / GRE');
		o.value('socks', 'SOCKS4 / SOCKS5');
		o.value('http_connect', 'HTTP CONNECT');
		o.value('ssh', 'SSH');
		o.default = 'all';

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
		o.value('allow', _('Allow / Bypass'));
		o.value('block', _('Block'));
		o.value('route', _('Route to WAN / Gateway IP'));
		o.value('audit', _('Audit Only'));
		o.default = 'allow';

		o = dev.option(form.ListValue, 'route_target', _('Target Route'));
		o.depends('action', 'route');
		wanTargets.forEach(function(t) { o.value(t[0], t[1]); });

		o = dev.option(form.ListValue, 'auto_list', _('Auto Add to List'));
		o.value('none', _('Do Not Add'));
		o.value('blacklist_dst', _('Add Dest IP to Blacklist'));
		o.value('blacklist_src', _('Add Source IP to Blacklist'));
		o.value('whitelist_dst', _('Add Dest IP to Whitelist'));
		o.value('whitelist_src', _('Add Source IP to Whitelist'));
		o.default = 'none';
		o.modalonly = true;

		o = dev.option(form.ListValue, 'auto_list_ttl', _('Auto List Expiry'));
		o.value('1h', _('1 Hour'));
		o.value('6h', _('6 Hours'));
		o.value('24h', _('24 Hours (Default)'));
		o.value('168h', _('7 Days (168h)'));
		o.value('0', _('Until Restart'));
		o.default = '24h';
		o.modalonly = true;
		o.depends('auto_list', 'blacklist_dst');
		o.depends('auto_list', 'blacklist_src');
		o.depends('auto_list', 'whitelist_dst');
		o.depends('auto_list', 'whitelist_src');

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

		o = dom.option(form.ListValue, 'route_target', _('Target Route'));
		o.depends('action', 'route');
		wanTargets.forEach(function(t) { o.value(t[0], t[1]); });

		o = dom.option(form.Value, 'sinkhole_ip', _('Sinkhole IPv4'));
		o.depends('action', 'dns_sinkhole');
		o.default = '0.0.0.0';

		o = dom.option(form.ListValue, 'auto_list', _('Auto Add to List'));
		o.value('none', _('Do Not Add'));
		o.value('blacklist_dst', _('Add Dest IP to Blacklist'));
		o.value('blacklist_src', _('Add Source IP to Blacklist'));
		o.value('whitelist_dst', _('Add Dest IP to Whitelist'));
		o.value('whitelist_src', _('Add Source IP to Whitelist'));
		o.default = 'none';
		o.modalonly = true;

		o = dom.option(form.ListValue, 'auto_list_ttl', _('Auto List Expiry'));
		o.value('1h', _('1 Hour'));
		o.value('6h', _('6 Hours'));
		o.value('24h', _('24 Hours (Default)'));
		o.value('168h', _('7 Days (168h)'));
		o.value('0', _('Until Restart'));
		o.default = '24h';
		o.modalonly = true;
		o.depends('auto_list', 'blacklist_dst');
		o.depends('auto_list', 'blacklist_src');
		o.depends('auto_list', 'whitelist_dst');
		o.depends('auto_list', 'whitelist_src');

		// Interactive Zero-Side-Effect Policy Dry-Run Simulator
		var simResult = E('pre', {
			'id': 'opengfw-sim-result',
			'style': 'margin-top:10px; padding:10px; background:rgba(128,128,128,0.12); border:1px solid rgba(128,128,128,0.35); border-radius:6px; font-size:12px; display:none; white-space:pre-wrap;'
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
				E('select', { 'id': 'sim-hint', 'class': 'cbi-input-select', 'style': 'width:155px;' }, [
					E('option', { 'value': '' }, _('No Proto Hint')),
					E('option', { 'value': 'game_accel' }, _('Game Accelerator')),
					E('option', { 'value': 'vless' }, 'VLESS / XUDP / Vision'),
					E('option', { 'value': 'reality' }, 'VLESS+REALITY'),
					E('option', { 'value': 'hysteria2' }, 'Hysteria 2'),
					E('option', { 'value': 'tuic' }, 'TUIC v5'),
					E('option', { 'value': 'anytls' }, 'AnyTLS'),
					E('option', { 'value': 'xhttp' }, 'XHTTP'),
					E('option', { 'value': 'mieru' }, 'Mieru'),
					E('option', { 'value': 'obfs' }, 'simple-obfs / Snell'),
					E('option', { 'value': 'tor' }, 'Tor'),
					E('option', { 'value': 'mtproto' }, 'MTProto Proxy'),
					E('option', { 'value': 'dns_tunnel' }, 'DNS Tunnel'),
					E('option', { 'value': 'fet' }, 'TCP FET'),
					E('option', { 'value': 'udp_fet' }, 'UDP FET'),
					E('option', { 'value': 'trojan' }, 'Trojan'),
					E('option', { 'value': 'amneziawg' }, 'AmneziaWG'),
					E('option', { 'value': 'wireguard' }, 'WireGuard'),
					E('option', { 'value': 'openvpn' }, 'OpenVPN'),
					E('option', { 'value': 'softether' }, 'SoftEther'),
					E('option', { 'value': 'sstp' }, 'SSTP'),
					E('option', { 'value': 'anyconnect' }, 'AnyConnect'),
					E('option', { 'value': 'tailscale' }, 'Tailscale'),
					E('option', { 'value': 'zerotier' }, 'ZeroTier'),
					E('option', { 'value': 'ipsec' }, 'IPsec'),
					E('option', { 'value': 'socks' }, 'SOCKS'),
					E('option', { 'value': 'http_connect' }, 'HTTP CONNECT'),
					E('option', { 'value': 'ssh' }, 'SSH'),
					E('option', { 'value': 'ml_proxy' }, 'ML Proxy'),
					E('option', { 'value': 'ml_vpn' }, 'ML VPN'),
					E('option', { 'value': 'ml_novel' }, 'ML Novel')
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

		// GeoIP / GeoSite & Intelligence Database Status Card
		var geoBox = E('div', { 'class': 'cbi-section', 'style': 'padding:12px 16px;' }, [
			E('div', { 'style': 'display:flex; justify-content:space-between; align-items:center; flex-wrap:wrap; gap:8px;' }, [
				E('h3', { 'style': 'margin:0;' }, _('GeoIP / GeoSite & Intelligence Databases')),
				E('div', { 'style': 'display:flex; gap:6px; flex-wrap:wrap;' }, [
					E('button', {
						'class': 'cbi-button cbi-button-apply',
						'click': function() {
							return callServiceAction('reload').then(function(res) {
								if (res && res.error) {
									ui.addNotification(null, E('p', {}, [ String(res.error) ]), 'error');
									return;
								}
								ui.addNotification(null, E('p', _('Databases and rules hot-reloaded.')));
							}).catch(function(err) {
								ui.addNotification(null, E('p', {}, [ String((err && err.message) || err) ]), 'error');
							});
						}
					}, _('Hot Reload Databases')),
					E('button', {
						'class': 'cbi-button cbi-button-neutral',
						'click': function() {
							return callExportBundle().then(function(bundle) {
								var blob = new Blob([JSON.stringify(bundle, null, 2)], { type: 'application/json' });
								var url = URL.createObjectURL(blob);
								var a = document.createElement('a');
								a.href = url;
								a.download = 'opengfw-backup-' + new Date().toISOString().slice(0, 10) + '.json';
								a.click();
								setTimeout(function() { URL.revokeObjectURL(url); }, 1000);
							}).catch(function(err) {
								ui.addNotification(null, E('p', {}, [ String((err && err.message) || err) ]), 'error');
							});
						}
					}, _('Export Config Backup'))
				])
			]),
			E('div', { 'style': 'margin-top:8px; font-size:13px; opacity:0.88; display:flex; gap:16px; flex-wrap:wrap;' }, [
				E('span', {}, 'GeoIP: ' + (geoStats.geoip_loaded ? (geoStats.geoip_codes + ' ' + _('codes')) : _('Not loaded'))),
				E('span', {}, 'GeoSite: ' + (geoStats.geosite_loaded ? (geoStats.geosite_tags + ' ' + _('tags')) : _('Not loaded'))),
				E('span', {}, _('Offline Lists') + ': ' + (geoStats.ip_lists_count || 0) + ' ' + _('IP') + ' / ' + (geoStats.domain_lists_count || 0) + ' ' + _('Domain')),
				E('span', {}, _('Whitelist') + ': ' + ((geoStats.whitelist_ips || 0) + (geoStats.whitelist_macs || 0) + (geoStats.whitelist_domains || 0)) + ' · ' + _('Blacklist') + ': ' + ((geoStats.blacklist_ips || 0) + (geoStats.blacklist_macs || 0) + (geoStats.blacklist_domains || 0))),
				E('span', {}, _('Game Accelerators') + ': ' + (geoStats.accel_vendors_count || 14) + ' ' + _('built-in') + ' + ' + ((geoStats.accel_custom_domains || 0) + (geoStats.accel_custom_cidrs || 0)) + ' ' + _('custom'))
			])
		]);

		// Custom YAML section with Validate-Before-Import & Automatic Rollback
		var yamlArea = E('textarea', {
			'id': 'opengfw-custom-yaml',
			'rows': '12',
			'disabled': !customFile.ok ? 'disabled' : null,
			'style': 'width:100%; font-family:monospace; font-size:13px;'
		}, [ String(customYaml || '') ]);

		var yamlBox = E('div', { 'class': 'cbi-section' }, [
			E('h3', {}, [ _('Custom YAML Rules') + ' (' + CUSTOM_RULES_PATH + ')' ]),
			!customFile.ok ? E('div', { 'style': 'color:#c62828; font-size:12px; margin-bottom:6px;' }, [ _('Failed to load custom rules (save disabled to prevent data loss): ') + String(customFile.err) ]) : '',
			yamlArea,
			E('div', { 'style': 'margin-top:8px; display:flex; gap:8px; flex-wrap:wrap;' }, [
				E('button', {
					'class': 'cbi-button cbi-button-save',
					'disabled': !customFile.ok ? 'disabled' : null,
					'click': function() {
						if (!customFile.ok) return;
						var text = document.getElementById('opengfw-custom-yaml').value;
						return callImportCustomRules(text).then(function(res) {
							if (res && res.error) {
								ui.addNotification(null, E('p', { 'style': 'color:#c62828;' }, [ String(res.error) ]), 'error');
							} else {
								ui.addNotification(null, E('p', {}, [ _('Validated, saved, and hot-reloaded custom YAML rules.') ]));
							}
						});
					}
				}, [ _('Validate, Save & Hot Reload') ]),
				E('button', {
					'class': 'cbi-button cbi-button-reset',
					'click': function() {
						return callRollbackCustomRules().then(function(res) {
							if (res && res.error) {
								ui.addNotification(null, E('p', {}, [ String(res.error) ]), 'warning');
							} else {
								ui.addNotification(null, E('p', {}, [ _('Rolled back to last known-good custom rules and reloaded.') ]));
								return fs.read_direct(CUSTOM_RULES_PATH).then(function(freshYaml) {
									var ta = document.getElementById('opengfw-custom-yaml');
									if (ta) ta.value = freshYaml || '';
								}).catch(function() {});
							}
						}).catch(function(err) {
							ui.addNotification(null, E('p', {}, [ String((err && err.message) || err) ]), 'error');
						});
					}
				}, [ _('Rollback Last Good Rules') ])
			])
		]);

		return m.render().then(function(mapEl) {
			return E('div', {}, [header, geoBox, mapEl, simBox, yamlBox]);
		});
	}
});
