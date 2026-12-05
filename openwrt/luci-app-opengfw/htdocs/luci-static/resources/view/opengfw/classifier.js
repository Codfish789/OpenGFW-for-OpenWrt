// SPDX-License-Identifier: GPL-3.0-or-later
'use strict';
'require view';
'require form';
'require rpc';
'require uci';
'require ui';

var callGeoStatus = rpc.declare({
	object: 'opengfw',
	method: 'geo_status',
	expect: {}
});

var callGeoUpdate = rpc.declare({
	object: 'opengfw',
	method: 'geo_update',
	expect: {}
});

var callGeoLookup = rpc.declare({
	object: 'opengfw',
	method: 'geo_lookup',
	params: ['ip'],
	expect: {}
});

var callClassifier = rpc.declare({
	object: 'opengfw',
	method: 'classifier',
	expect: { rules: [], required_analyzers: [] }
});

function formatSizeMB(bytes) {
	if (!bytes || bytes <= 0) return '-';
	return (bytes / (1024 * 1024)).toFixed(2) + ' MB';
}

function regionGroupLabel(rg) {
	if (rg === 'domestic_cn') return _('Domestic China (CN)');
	if (rg === 'overseas') return _('Overseas');
	if (rg === 'private') return _('Private / LAN');
	return rg || '-';
}

function renderGeoCard(geo, onUpdate) {
	var ipLoaded = !!(geo && geo.geoip_loaded);
	var siteLoaded = !!(geo && geo.geosite_loaded);
	var autoOn = !!(geo && geo.geo_auto_update);

	var items = [
		E('div', { 'style': 'border:1px solid rgba(128,128,128,0.35); border-left:4px solid ' + (ipLoaded ? '#2e7d32' : '#ed6c02') + '; border-radius:6px; padding:8px 12px; background:rgba(128,128,128,0.06);' }, [
			E('div', { 'style': 'font-size:12px; opacity:0.78;' }, _('GeoIP Database (geoip.dat)')),
			E('div', { 'style': 'font-size:16px; font-weight:700; margin-top:2px;' }, [
				ipLoaded ? (String(geo.geoip_codes) + ' ' + _('codes') + ' · ' + formatSizeMB(geo.geoip_size_bytes)) : _('Not loaded')
			]),
			geo && geo.geoip_updated_at ? E('div', { 'style': 'font-size:11px; opacity:0.75; margin-top:2px;' }, [ _('Updated') + ': ' + new Date(geo.geoip_updated_at).toLocaleString() ]) : ''
		]),
		E('div', { 'style': 'border:1px solid rgba(128,128,128,0.35); border-left:4px solid ' + (siteLoaded ? '#2e7d32' : '#ed6c02') + '; border-radius:6px; padding:8px 12px; background:rgba(128,128,128,0.06);' }, [
			E('div', { 'style': 'font-size:12px; opacity:0.78;' }, _('GeoSite Database (geosite.dat)')),
			E('div', { 'style': 'font-size:16px; font-weight:700; margin-top:2px;' }, [
				siteLoaded ? (String(geo.geosite_tags) + ' ' + _('tags') + ' · ' + formatSizeMB(geo.geosite_size_bytes)) : _('Not loaded')
			]),
			geo && geo.geosite_updated_at ? E('div', { 'style': 'font-size:11px; opacity:0.75; margin-top:2px;' }, [ _('Updated') + ': ' + new Date(geo.geosite_updated_at).toLocaleString() ]) : ''
		]),
		E('div', { 'style': 'border:1px solid rgba(128,128,128,0.35); border-left:4px solid ' + (autoOn ? '#1976d2' : '#757575') + '; border-radius:6px; padding:8px 12px; background:rgba(128,128,128,0.06);' }, [
			E('div', { 'style': 'font-size:12px; opacity:0.78;' }, _('Scheduled Auto-Update')),
			E('div', { 'style': 'font-size:16px; font-weight:700; margin-top:2px;' }, [
				autoOn ? (_('Enabled') + ' (' + String(geo.geo_update_interval || '168h') + ')') : _('Disabled')
			]),
			geo && geo.geo_last_update_error ? E('div', { 'style': 'font-size:11px; color:#c62828; margin-top:2px;' }, [ String(geo.geo_last_update_error) ]) : ''
		])
	];

	var btn = E('button', {
		'id': 'opengfw-geo-update-btn',
		'class': 'cbi-button cbi-button-apply',
		'click': onUpdate
	}, _('Update GeoIP & GeoSite Now'));

	return E('div', { 'class': 'cbi-section', 'style': 'padding:12px 16px;' }, [
		E('div', { 'style': 'display:flex; justify-content:space-between; align-items:center; flex-wrap:wrap; gap:8px; margin-bottom:10px;' }, [
			E('div', {}, [
				E('h3', { 'style': 'margin:0;' }, _('GeoIP / GeoSite Intelligence & Auto-Update')),
				E('div', { 'style': 'font-size:12px; opacity:0.8; margin-top:2px;' },
					_('Downloads latest V2Ray geoip.dat & geosite.dat (ISO countries + service categories like Cloudflare/Google/Telegram) via China-accessible mirrors with integrity verification.'))
			]),
			btn
		]),
		E('div', { 'style': 'display:grid; grid-template-columns:repeat(auto-fit, minmax(220px, 1fr)); gap:10px;' }, items)
	]);
}

function renderLookupResult(info) {
	if (!info || info.error) {
		return E('div', { 'style': 'color:#c62828; margin-top:8px; font-size:13px;' }, [ String((info && info.error) || _('Lookup failed.')) ]);
	}
	var badges = [];
	if (info.country) {
		badges.push(E('span', { 'style': 'display:inline-block;padding:2px 8px;margin-right:6px;border-radius:10px;background:#1976d2;color:#fff;font-weight:700;font-size:12px;' }, [ String(info.country) ]));
	}
	badges.push(E('span', { 'style': 'display:inline-block;padding:2px 8px;margin-right:6px;border-radius:10px;background:' + (info.domestic_cn ? '#2e7d32' : (info.private ? '#616161' : '#ed6c02')) + ';color:#fff;font-weight:600;font-size:12px;' }, [ String(regionGroupLabel(info.region_group)) ]));
	if (info.cloud_cdn) {
		badges.push(E('span', { 'style': 'display:inline-block;padding:2px 8px;margin-right:6px;border-radius:10px;background:rgba(25,118,210,0.16);border:1px solid #1976d2;font-size:12px;font-weight:600;' }, [ 'CDN/Cloud: ' + String(info.cloud_cdn) ]));
	}
	if (info.accelerator) {
		badges.push(E('span', { 'style': 'display:inline-block;padding:2px 8px;margin-right:6px;border-radius:10px;background:rgba(46,125,50,0.16);border:1px solid #2e7d32;font-size:12px;font-weight:600;' }, [ _('Accelerator') + ': ' + String(info.accelerator) ]));
	}
	(info.categories || []).forEach(function(tag) {
		badges.push(E('span', { 'style': 'display:inline-block;padding:2px 8px;margin-right:6px;border-radius:10px;background:rgba(128,128,128,0.18);border:1px solid rgba(128,128,128,0.35);font-size:12px;font-weight:600;' }, [ String(tag) ]));
	});

	return E('div', { 'style': 'margin-top:10px; padding:10px 12px; border:1px solid rgba(128,128,128,0.35); border-radius:6px; background:rgba(128,128,128,0.06);' }, [
		E('div', { 'style': 'font-weight:700; margin-bottom:6px;' }, [ String(info.ip || '-') ]),
		E('div', { 'style': 'display:flex; flex-wrap:wrap; gap:4px; align-items:center;' }, badges)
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

return view.extend({
	load: function() {
		return Promise.all([
			uci.load('opengfw'),
			callGeoStatus().catch(function() { return {}; }),
			callClassifier().catch(function() { return { rules: [], required_analyzers: [] }; })
		]);
	},

	render: function(data) {
		var geoStats = data[1] || {};
		var geoHolder = E('div', { 'id': 'opengfw-geo-card' });

		function triggerGeoUpdate() {
			var btn = document.getElementById('opengfw-geo-update-btn');
			if (btn) {
				btn.disabled = true;
				btn.textContent = _('Downloading & Verifying...');
			}
			return callGeoUpdate().then(function(res) {
				if (res && res.updated) {
					ui.addNotification(null, E('p', _('GeoIP & GeoSite updated: %d GeoIP codes, %d GeoSite tags.').format(res.geoip_codes || 0, res.geosite_tags || 0)));
				} else {
					ui.addNotification(null, E('p', {}, [ String((res && res.error) || _('GeoIP update failed.')) ]), 'error');
				}
				return callGeoStatus().catch(function() { return {}; });
			}).catch(function(err) {
				ui.addNotification(null, E('p', {}, [ String((err && err.message) || err || _('GeoIP update failed.')) ]), 'error');
				return callGeoStatus().catch(function() { return geoStats; });
			}).then(function(freshGeo) {
				geoStats = freshGeo || geoStats;
				geoHolder.innerHTML = '';
				geoHolder.appendChild(renderGeoCard(geoStats, triggerGeoUpdate));
			});
		}

		geoHolder.appendChild(renderGeoCard(geoStats, triggerGeoUpdate));

		// Interactive IP Region & Category Lookup Card
		var lookupOut = E('div', { 'id': 'opengfw-geo-lookup-out' });
		var lookupBox = E('div', { 'class': 'cbi-section', 'style': 'padding:12px 16px;' }, [
			E('h3', { 'style': 'margin-top:0;' }, _('IP Region & Category Lookup')),
			E('p', { 'style': 'opacity:0.85;' }, _('Inspect how OpenGFW classifies any IPv4/IPv6 address by country, domestic/overseas region, GeoIP service categories, Cloud/CDN, and game accelerator database.')),
			E('div', { 'style': 'display:flex; gap:8px; flex-wrap:wrap; align-items:center;' }, [
				E('input', {
					'id': 'opengfw-geo-lookup-ip',
					'class': 'cbi-input-text',
					'style': 'width:220px;',
					'placeholder': '1.1.1.1 / 114.114.114.114 / 8.8.8.8'
				}),
				E('button', {
					'class': 'cbi-button cbi-button-apply',
					'click': function() {
						var ip = (document.getElementById('opengfw-geo-lookup-ip').value || '').trim();
						if (!ip) return;
						return callGeoLookup(ip).then(function(info) {
							lookupOut.innerHTML = '';
							lookupOut.appendChild(renderLookupResult(info));
						});
					}
				}, _('Lookup IP'))
			]),
			lookupOut
		]);

		var header = E('div', {}, [
			E('h2', {}, _('Layer 2: Programmable Traffic Classifier & GeoIP')),
			E('div', { 'class': 'cbi-map-descr', 'style': 'margin-bottom:8px;' },
				_('Layer 2 classifies Layer-1 detected protocols together with GeoIP region/category, GeoSite, domain, and CIDR rules into categories (default: circumvention, accelerator, other). Enable, disable, edit, reorder, or add custom categories freely.')),
			renderLayerStepper('classifier')
		]);

		// Form Map: GeoIP Auto-Update Settings + Layer 2 Classifier Rules
		var m = new form.Map('opengfw');

		var cs = m.section(form.GridSection, 'classifier_rule', _('Layer 2 Classification Rules (Evaluated in Order)'),
			_('By default, "circumvention" matches mainstream proxy/circumvention protocols (VLESS/XUDP, REALITY, Hysteria 2, TUIC/Juicity/MASQUE, AnyTLS, XHTTP, Mieru, Trojan, simple-obfs, Tor, MTProto, DNS Tunnel, FET, UDP-FET, WireGuard/AmneziaWG/WARP) and whitelists domestic CN IPs via GeoIP Exclude = cn. Enterprise/mesh VPNs (IPsec/ESP/GRE, OpenVPN, SoftEther, SSTP, AnyConnect, Tailscale, ZeroTier, SOCKS, HTTP CONNECT, SSH) are placed in "other".'));
		cs.addremove = true;
		cs.anonymous = false;
		cs.sortable = true;

		var o = cs.option(form.Flag, 'enabled', _('Enabled'));
		o.default = '1';
		o.editable = true;

		o = cs.option(form.Value, 'name', _('Rule Name'));
		o.rmempty = false;
		o.placeholder = 'circumvention';

		o = cs.option(form.Value, 'category', _('Category'));
		o.value('circumvention', _('Circumvention (circumvention)'));
		o.value('accelerator', _('Game Accelerator (accelerator)'));
		o.value('vpn', _('Enterprise / Mesh VPN (vpn)'));
		o.value('other', _('Other Tunnel (other)'));
		o.rmempty = false;
		o.placeholder = 'circumvention / accelerator / vpn / other / custom';

		o = cs.option(form.Value, 'protocols', _('Layer 1 Protocols (CSV)'));
		o.placeholder = 'vless,reality,hysteria2,tuic,anytls,xhttp,mieru,trojan,obfs,tor,mtproto,dns_tunnel,fet,udp_fet,wireguard';

		o = cs.option(form.Value, 'geoip_exclude', _('GeoIP Exclude (Whitelist)'));
		o.placeholder = 'cn';

		o = cs.option(form.Value, 'geoip_include', _('GeoIP Include (Region/Cat)'));
		o.placeholder = 'us,jp,cloudflare,telegram';

		o = cs.option(form.Flag, 'match_accel_vendor', _('Match Game Accelerator DB'));
		o.default = '0';
		o.modalonly = true;

		o = cs.option(form.Value, 'geosite_include', _('GeoSite Include Tags (CSV)'));
		o.placeholder = 'google,openai,netflix';
		o.modalonly = true;

		o = cs.option(form.Value, 'geosite_exclude', _('GeoSite Exclude Tags (CSV)'));
		o.placeholder = 'cn,private';
		o.modalonly = true;

		o = cs.option(form.Value, 'domains', _('Custom Domains / Wildcards (CSV)'));
		o.placeholder = '*.example.com';
		o.modalonly = true;

		o = cs.option(form.Value, 'cidrs', _('Custom Destination CIDRs (CSV)'));
		o.placeholder = '203.0.113.0/24';
		o.modalonly = true;

		var gs = m.section(form.NamedSection, 'main', 'global', _('GeoIP & GeoSite Auto-Update Configuration'));
		gs.anonymous = true;

		o = gs.option(form.Flag, 'geo_auto_update', _('Enable Automatic GeoIP / GeoSite Updates'),
			_('Automatically downloads and hot-reloads the latest geoip.dat and geosite.dat in the background on schedule.'));
		o.default = '1';

		o = gs.option(form.ListValue, 'geo_update_interval', _('Auto-Update Interval'));
		o.value('24h', _('Daily (24h)'));
		o.value('72h', _('Every 3 Days (72h)'));
		o.value('168h', _('Weekly (168h - Recommended)'));
		o.value('720h', _('Monthly (720h)'));
		o.default = '168h';

		o = gs.option(form.Value, 'geoip_file', _('GeoIP Database File Path'));
		o.default = '/etc/opengfw/geoip.dat';
		o.placeholder = '/etc/opengfw/geoip.dat';

		o = gs.option(form.Value, 'geosite_file', _('GeoSite Database File Path'));
		o.default = '/etc/opengfw/geosite.dat';
		o.placeholder = '/etc/opengfw/geosite.dat';

		o = gs.option(form.Value, 'geoip_url', _('Custom GeoIP Download URL (Optional)'),
			_('Leave blank to use built-in jsDelivr + GitHub fallback mirrors automatically.'));
		o.placeholder = 'https://cdn.jsdelivr.net/gh/Loyalsoldier/v2ray-rules-dat@release/geoip.dat';

		o = gs.option(form.Value, 'geosite_url', _('Custom GeoSite Download URL (Optional)'),
			_('Leave blank to use built-in jsDelivr + GitHub fallback mirrors automatically.'));
		o.placeholder = 'https://cdn.jsdelivr.net/gh/Loyalsoldier/v2ray-rules-dat@release/geosite.dat';

		return m.render().then(function(mapEl) {
			return E('div', {}, [header, geoHolder, lookupBox, mapEl]);
		});
	}
});
