/* SPDX-License-Identifier: GPL-2.0-only */
'use strict';
'require view';
'require rpc';
'require form';
'require uci';
'require poll';
'require dom';
'require ui';

var callStatus = rpc.declare({ object: 'luci.suricata', method: 'status', expect: { '': {} } });
var callEvents = rpc.declare({ object: 'luci.suricata', method: 'events', expect: { '': {} } });
var callUpdate = rpc.declare({ object: 'luci.suricata', method: 'update', expect: { '': {} } });

// Event strings are untrusted network data. Always create text nodes explicitly.
function text(value) {
	return document.createTextNode(value == null ? '' : String(value));
}

function number(value) {
	return typeof value === 'number' && isFinite(value) && value >= 0 ? value : null;
}

function count(value) {
	var n = number(value);
	return n == null ? '\u2014' : Math.floor(n).toLocaleString();
}

function memory(value) {
	var n = number(value);
	return n == null ? '\u2014' : (n / 1024).toFixed(1) + ' MiB';
}

function identifier(value) {
	var n = number(value);
	return n == null ? '\u2014' : String(Math.floor(n));
}

function timestamp(value) {
	if (!value)
		return _('Not yet recorded');
	var date = new Date(typeof value === 'number' ? value * 1000 : value);
	return isNaN(date.getTime()) ? _('Unknown') : date.toLocaleString();
}

function protection(status) {
	if (!status || status.unavailable || status.health === 'unavailable' || typeof status.enabled !== 'boolean')
		return { state: 'error', title: _('Status unavailable'), detail: _('Protection could not be verified. Refresh the page or check the service.') };
	if (!status.enabled)
		return { state: 'stopped', title: _('Protection disabled'), detail: _('Suricata IPS is disabled in the saved configuration.') };
	if (status.inspection_active === true && status.scope?.mode === 'ids' && status.rules_fresh === true)
		return { state: 'active', title: _('Detection active'), detail: _('Matching traffic generates alerts. Signatures do not block traffic.') };
	if (status.inspection_active === true && status.selected_protection_active === true && status.rules_fresh === true)
		return { state: 'active', title: _('Selected-rule protection active'), detail: _('The current policy is inspecting traffic and can block its reviewed threat signatures.') };
	if (status.inspection_active === true && status.rules_fresh !== true)
		return { state: 'warning', title: _('Signature freshness is unconfirmed'), detail: _('Inspection is running, but signature freshness is not verified. Check the update status.') };
	if (/^memory_/.test(status.health))
		return { state: 'warning', title: _('Traffic may pass without inspection'), detail: _('The memory safeguard paused inspection. Reduce router load and check again.') };
	var reasons = {
		health_stale: _('The service is not reporting fresh health information.'),
		engine_unavailable: _('The inspection process is not available.'),
		listener_unavailable: _('The packet inspection listener is not available.'),
		queue_backlog: _('Inspection is bypassed because packets are waiting too long.'),
		offload_conflict: _('Flow acceleration conflicts with complete inspection of the configured traffic.'),
		table_conflict: _('The inspection firewall rules conflict with the expected configuration.'),
		queue_install_failed: _('The service could not install its packet inspection rules.'),
		stopped: _('The inspection service is stopped.')
	};
	var help = status.health === 'queue_backlog'
		? _('Reduce traffic and check again after the next refresh.')
		: _('If this continues, check the system log for Suricata errors.');
	return { state: 'warning', title: _('Traffic may pass without inspection'),
		detail: (reasons[status.health] || _('Inspection is stopped, starting or bypassed. An enabled setting alone does not confirm protection.')) + ' ' + help };
}

function zoneStats(status) {
	const zones = status.scope?.zones?.trim();
	if (!zones || !queueSample(status)) return E('span');
	const rows = status.zone_stats;
	if (!Array.isArray(rows) || rows.map(r => r?.zone).join(' ') != zones ||
	    rows.some(r => !Number.isSafeInteger(r.packets) || r.packets < 0 ||
	        !Number.isSafeInteger(r.bytes) || r.bytes < 0))
		return E('p', {}, [text(_('Zone statistics unavailable.'))]);
	return E('div', {}, [
		...rows.map(r => E('p', {}, [
			E('strong', {}, [text(r.zone)]),
			text(' · ' + _('Packets') + ' ' + count(r.packets) + ' · ' + _('Bytes') + ' ' + count(r.bytes))
		])),
		E('p', { 'class': 'cbi-value-description' }, [text(_('Both directions since the queue rules were installed. Counts traffic sent for inspection, including packets that may be dropped in the queue.'))])
	]);
}

function queueSample(status) {
	var q = status.queue;
	if (!status.enabled || status.inspection_active !== true || status.unavailable || status.health === 'unavailable' || !q)
		return null;
	if (![q.listener, q.depth, q.drops].every(function(n) { return Number.isInteger(n) && n >= 0 && n <= 4294967295; }) || !q.listener)
		return null;
	return q;
}

function eventAction(event) {
	if (event.action === 'blocked') return 'blocked';
	if (event.action === 'allowed' || event.action === 'alerted') return 'alerted';
	return 'unknown';
}

function updateError(code) {
	var messages = {
		memory_low: _('Update deferred: the router needs more free memory.'),
		retry_cooldown: _('Another update attempt is temporarily rate-limited.'),
		cooldown: _('Another update attempt is temporarily rate-limited.'),
		update_busy: _('A signature update is already running.'),
		busy: _('A signature update is already running.'),
		checking: _('Checking and validating signatures.'),
		download_failed: _('Signature download failed. The previous rules are retained.'),
		disabled: _('Signature updates are disabled.'),
		unavailable: _('The update service is unavailable.'),
		failed: _('The update request could not be started.')
	};
	return messages[code] || (code ? _('Update needs attention') + ': ' + String(code) : _('No update error reported'));
}

function card(label, value, detail) {
	return E('div', { 'class': 'suricata-card' }, [
		E('div', { 'class': 'suricata-label' }, [text(label)]),
		E('div', { 'class': 'suricata-value' }, [text(value)]),
		E('div', { 'class': 'suricata-detail' }, [text(detail)])
	]);
}

return view.extend({
	load: function() {
		return Promise.all([
			uci.load('suricata_ips'),
			callStatus().catch(function() { return { unavailable: true }; }),
			callEvents().catch(function() { return { events: [], error: 'unavailable' }; })
		]);
	},

	refreshStatus: function() {
		return callStatus().catch(function() { return { unavailable: true }; }).then(this.paintStatus.bind(this));
	},

	paintStatus: function(status) {
		var previous = queueSample(this.status || {});
		this.status = status || {};
		var summary = protection(this.status), updates = this.status.update || {};
		var loaded = number(this.status.rules_loaded), blocks = number(this.status.blocking_rules);
		var activeAlerts = loaded != null && blocks != null && loaded >= blocks ? loaded - blocks : null;
		var q = queueSample(this.status);
		var lines = [E('strong', {}, [text(summary.title)]), E('div', {}, [text(summary.detail)])];
		if (q) {
			lines.push(E('div', {}, [text(_('Packets waiting') + ': ' + count(q.depth) + ' · ' +
				_('Queue drops since listener start') + ': ' + count(q.drops))]));
			if (previous && previous.listener === q.listener && q.drops > previous.drops) {
				summary.state = 'warning';
				lines.push(E('strong', {}, [text(_('New queue drops since last check: %s. If this continues, reduce traffic.').format(count(q.drops - previous.drops)))]));
			}
			lines.push(E('div', { 'class': 'suricata-muted' }, [text(_('Queue drops can indicate congestion. Threat blocks are listed separately in recent events.'))]));
		} else if (summary.state !== 'error' && this.status.inspection_active === true) {
			lines.push(E('div', {}, [text(_('Queue statistics unavailable.'))]));
		}
		this.statusNode.setAttribute('data-state', summary.state);
		dom.content(this.statusNode, lines);
		dom.content(this.cardsNode, [
			card(_('Loaded signatures'), count(loaded), _('Configured') + ': ' + count(this.status.policy_rule_count)),
			card(_('Blocking signatures'), count(blocks), _('Alert-only loaded') + ': ' + count(activeAlerts)),
			card(_('Suricata memory'), memory(this.status.resident_memory_kib), _('Router available') + ': ' + memory(this.status.memory_available_kib)),
			card(_('Last successful update'), timestamp(this.status.last_successful_rule_update), updates.running === true ? _('Update in progress') : updates.running === false ? updateError(this.status.update_error || updates.error) : _('Update activity is unavailable'))
		]);
		var scope = this.status.scope || {};
		var scopeText = !this.status.coverage || this.status.unavailable
			? _('Coverage is unavailable while the service status cannot be read.')
			: this.status.inspection_active !== true
				? _('Current inspection coverage is unconfirmed.')
				: scope.inspect_router_dns
					? _('Configured routed LAN traffic and DNS requests to this router are inspected.')
					: _('Inspection covers the configured routes between LAN and Internet interfaces.');
		dom.content(this.scopeNode, [
			scope.zones && this.status.inspection_active === true
				? E('p', {}, [text(_('Active zones') + ': ' + scope.zones)]) : E('span'),
			zoneStats(this.status),
			E('p', {}, [text(scopeText)]),
			E('p', {}, [text(_('LAN interfaces') + ': ' + (scope.lan || '\u2014') + ' \u00b7 ' + _('Internet interfaces') + ': ' + (scope.uplinks || '\u2014'))]),
			scope.client_ipv4 ? E('p', {}, [text(_('Restricted to IPv4 client') + ': ' + scope.client_ipv4 + '. ' + _('Other clients and IPv6 are outside this inspection scope.'))]) : E('span'),
			E('p', {}, [text(_('Encrypted application contents are not decrypted. Traffic between devices on the same LAN may be outside routed inspection.'))]),
			E('p', {}, [text(_('Updates refresh the selected signatures. The installed policy determines which signatures are included.'))])
		]);
		var retry = number(updates.retry_after) || 0;
		this.updateButton.disabled = !this.canWrite || this.updateRequested || updates.running !== false || retry > 0 || this.status.unavailable === true || this.status.health === 'unavailable' || typeof this.status.enabled !== 'boolean';
		this.updateButton.title = retry > 0 ? _('Try again in about %d minutes.').format(Math.ceil(retry / 60)) : '';
		dom.content(this.updateStateNode, [text(updates.running ? _('Updating signatures. Current rules remain available.') :
			retry > 0 ? this.updateButton.title :
			this.status.enabled === false && this.status.health !== 'unavailable' && this.canWrite
				? _('You can download signatures before enabling IPS. Updating leaves protection off.') : '')]);
	},

	paintEvents: function(result) {
		result = result || { error: 'unavailable' };
		var events = Array.isArray(result.events) ? result.events.slice(0, 100) : [];
		this.recent = result;
		var selected = this.filter.value;
		var shown = events.filter(function(event) { return !selected || eventAction(event) === selected; });
		var labels = [_('Time'), _('Threat signature'), _('Severity'), _('Source'), _('Destination'), _('Protocol'), _('Action')];
		var heading = E('tr', {}, labels.map(function(label) {
			return E('th', { 'scope': 'col' }, [text(label)]);
		}));
		function cell(index, attrs, children) {
			attrs['data-label'] = labels[index];
			return E('td',attrs, [E('div', {}, children)]);
		}
		var body = shown.map(function(event) {
			var severity = { 1: _('High'), 2: _('Medium'), 3: _('Low') }[event.severity] || _('Unknown');
			var blocked = eventAction(event) === 'blocked';
			var action = blocked ? _('Blocked') : eventAction(event) === 'alerted' ? _('Alerted') : _('Unknown');
			function address(ip, port) { return String(ip || '\u2014') + (number(port) == null ? '' : ' (' + identifier(port) + ')'); }
			return E('tr', {}, [
				cell(0, {}, [text(timestamp(event.timestamp))]),
				cell(1, { 'class': 'suricata-signature' }, [text(event.signature || _('Unnamed signature')), E('div', { 'class': 'suricata-muted' }, [text('SID ' + identifier(event.signature_id))])]),
				cell(2, {}, [text(severity)]),
				cell(3, { 'class': 'suricata-address' }, [text(address(event.src_ip, event.src_port))]),
				cell(4, { 'class': 'suricata-address' }, [text(address(event.dest_ip, event.dest_port))]),
				cell(5, {}, [text(event.proto || '\u2014')]),
				cell(6, { 'class': blocked ? 'suricata-blocked' : '' }, [text(action)])
			]);
		});
		if (!body.length) {
			var stopped = result.error === 'event_log_unavailable' && this.status.enabled === false && this.status.health !== 'unavailable';
			var message = events.length ? _('No recent events match this filter.') :
				result.error && !stopped ? _('Recent events could not be read.') : _('No alerts in the recent event window.');
			body.push(E('tr', {}, [E('td', { 'colspan': 7 }, [text(message)])]));
		}
		dom.content(this.eventsNode, [E('table', { 'class': 'suricata-events' }, [E('thead', {}, [heading]), E('tbody', {}, body)])]);
		dom.content(this.eventsSummaryNode, [text(_('Recent events shown: %s.').format(count(shown.length)) + ' ' + _('Only recent events are kept in memory. Rebooting clears them.'))]);
		if (result.error && events.length)
			this.eventsSummaryNode.appendChild(text(' ' + _('Some events could not be read.')));
	},

	refreshEvents: function() {
		this.eventsButton.disabled = true;
		return callEvents().catch(function() { return { events: [], error: 'unavailable' }; }).then(this.paintEvents.bind(this)).finally(function() {
			this.eventsButton.disabled = false;
		}.bind(this));
	},

	requestUpdate: function() {
		if (!this.canWrite || this.updateButton.disabled)
			return Promise.resolve();
		this.updateRequested = true;
		this.updateButton.disabled = true;
		return callUpdate().then(function(result) {
			ui.addNotification(null, E('p', {}, [text(result.accepted === true ? _('Update requested. Its progress and last successful update will appear above.') : updateError(result.reason || 'failed'))]), result.accepted === true ? 'info' : 'warning');
		}).catch(function() {
			ui.addNotification(null, E('p', {}, [text(_('The update request could not be confirmed. Check its status before retrying.'))]), 'error');
		}).finally(function() {
			this.updateRequested = false;
			return this.refreshStatus();
		}.bind(this));
	},

	render: function(data) {
		this.canWrite = L.hasViewPermission();
		this.updateRequested = false;
		this.statusNode = E('div', { 'class': 'suricata-status', 'role': 'status', 'aria-live': 'polite' });
		this.cardsNode = E('div', { 'class': 'suricata-cards' });
		this.scopeNode = E('div');
		this.eventsNode = E('div', { 'class': 'suricata-scroll', 'tabindex': 0, 'role': 'region', 'aria-label': _('Recent security events') });
		this.eventsSummaryNode = E('p', { 'class': 'suricata-muted', 'role': 'status' });
		this.updateStateNode = E('span', { 'class': 'suricata-muted', 'role': 'status' });
		this.updateButton = E('button', { 'type': 'button', 'class': 'cbi-button cbi-button-action', 'click': this.requestUpdate.bind(this) }, [text(_('Update signatures'))]);
		this.eventsButton = E('button', { 'type': 'button', 'class': 'cbi-button', 'click': this.refreshEvents.bind(this) }, [text(_('Refresh events'))]);
		this.filter = E('select', {
			'class': 'cbi-input-select', 'aria-label': _('Filter by action'),
			'change': function() { this.paintEvents(this.recent); }.bind(this)
		}, [
			E('option', { value: '' }, [text(_('All actions'))]),
			E('option', { value: 'blocked' }, [text(_('Blocked'))]),
			E('option', { value: 'alerted' }, [text(_('Alerted'))])
		]);
		this.paintStatus(data[1]);
		this.paintEvents(data[2]);

		var map = new form.Map('suricata_ips', _('Protection settings'), _('Uses the policy installed on this router. Applying settings can briefly pause inspection.'));
		map.readonly = !this.canWrite;
		var section = map.section(form.NamedSection, 'main', 'ips');
		section.addremove = false;
		var option = section.option(form.Flag, 'enabled', _('Enable inspection'));
		option.default = '0';
		option.rmempty = false;
		option = section.option(form.ListValue, 'inspection_mode', _('Inspection mode'));
		option.value('ips', _('IPS (block selected threats)'));
		option.value('ids', _('IDS (alert only)'));
		option.default = 'ips';
		option.rmempty = false;

		var saved = L.toArray(uci.get('suricata_ips', 'main', 'lan_zone'));
		var existing = L.toArray(uci.get('suricata_ips', 'main', 'lan_interface'));
		var zones = Array.isArray(data[1]?.available_zones) ? data[1].available_zones : [];
		var names = { lan: _('Main LAN'), ln_iot: _('IoT'), ln_ai: _('AI'), ln_guest: _('Guest'), ln_work: _('Work') };
		option = section.option(form.MultiValue, 'lan_zone', _('LAN zones'),
			_('Only traffic between selected zones and the configured Internet interfaces is inspected. Other zones bypass Suricata. Firewall rules still apply.'));
		option.rmempty = false;
		option.create = false;
		if (!saved.length && existing.length)
			option.value('@existing', _('Current interfaces') + ' (' + existing.join(', ') + ')');
		for (var zone of new Set(zones.concat(saved))) {
			if (/^[A-Za-z0-9_-]+$/.test(zone))
				option.value(zone, (Object.hasOwn(names, zone) ? names[zone] + ' (' + zone + ')' : zone) +
					(zones.includes(zone) ? '' : ' (' + _('Unavailable') + ')'));
		}
		option.cfgvalue = function() {
			return saved.length ? saved : (existing.length ? ['@existing'] : []);
		};
		option.validate = function(sid, value) {
			var items = L.toArray(value);
			if (!items.length)
				return _('Select at least one zone.');
			if (items.includes('@existing'))
				return items.length === 1 && existing.length > 0 || _('Deselect current interfaces before selecting zones.');
			return items.every(z => zones.includes(z)) || _('Review unavailable zones before applying changes.');
		};
		option.write = function(sid, value) {
			var items = L.toArray(value);
			if (!items.includes('@existing'))
				uci.set('suricata_ips', sid, 'lan_zone', items);
		};
		option = section.option(form.Flag, 'auto_update', _('Automatic signature updates'), _('Check for updated ET Open signatures approximately every 24 hours. Failed updates retain the previous rules.'));
		option.default = '1';
		option.rmempty = false;
		option = section.option(form.Flag, 'inspect_router_dns', _('Inspect LAN DNS to this router'), _('Also inspect ordinary UDP and TCP DNS requests from the configured LAN interfaces and the router\'s replies.'));
		option.default = '0';
		option.rmempty = false;
		return map.render().then(function(settings) {
			poll.add(this.refreshStatus.bind(this), 15);
			return E('div', { 'class': 'suricata-dashboard' }, [
				E('link', { 'rel': 'stylesheet', 'href': L.resource('suricata/ips.css') }),
				E('h2', {}, [text(_('Suricata IPS'))]),
				E('p', {}, [text(_('Selected-rule protection \u00b7 Emerging Threats Open'))]),
				this.statusNode,
				this.cardsNode,
				E('div', { 'class': 'suricata-actions' }, [this.updateButton, this.updateStateNode]),
				E('details', {}, [E('summary', {}, [text(_('Inspection coverage'))]), this.scopeNode]),
				E('section', { 'class': 'cbi-section' }, [
					E('div', { 'class': 'suricata-heading' }, [E('h3', {}, [text(_('Recent security events'))]), E('div', { 'class': 'suricata-actions' }, [this.filter, this.eventsButton])]),
					this.eventsSummaryNode,
					this.eventsNode
				]),
				settings
			]);
		}.bind(this));
	}
});
