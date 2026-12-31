// SPDX-License-Identifier: GPL-2.0-only
// Run with node. Set UCODE to the OpenWrt host ucode if it is outside PATH.
'use strict';

const assert = require('node:assert/strict');
const { readFileSync } = require('node:fs');
const { execFileSync } = require('node:child_process');
const read = path => readFileSync(__dirname + '/../luci-app-suricata/' + path, 'utf8');
const rpc = read('root/usr/share/rpcd/ucode/luci.suricata');
const parse = rpc.slice(rpc.indexOf('function queue_sample'), rpc.indexOf('function status()'));
const row = ' 4242 1234 41 2 65535 7381 100 480055 1\n';
const samples = [null, '', ' 42 1 0 2 0 0 0 0 1\n' + row, row.replace('7381', '4294967296'),
	row.replace('7381', 'unknown'), row.replace('1234', '0'), row.slice(0, -4)];
const result = execFileSync(process.env.UCODE || 'ucode', ['-e', parse +
	'print(map(' + JSON.stringify(samples) + ', queue_sample));']);
const queue = { listener: 1234, depth: 41, drops: 7381 };
assert.deepEqual(JSON.parse(result), [null, null, queue, null, null, null, null]);

const js = read('htdocs/luci-static/resources/view/suricata/overview.js');
const dom = { content: (node, list) => { node.text = list.join(' '); } };
const element = (name, attrs, children) => (children || []).join(' ');
String.prototype.format = function(n) { return this.replace('%s', n); };
const view = new Function('view', 'rpc', 'document', 'dom', 'E', '_', js)(
	{ extend: x => x }, { declare: () => null }, { createTextNode: String }, dom, element, x => x);
for (const key of ['cardsNode', 'scopeNode', 'updateButton', 'updateStateNode', 'eventsNode', 'eventsSummaryNode'])
	view[key] = {};
view.statusNode = { setAttribute(name, value) { this[name] = value; } };
const active = { enabled: true, health: 'active', inspection_active: true,
	selected_protection_active: true, rules_fresh: true, queue };
function paint(status, state) {
	view.paintStatus(status);
	assert.equal(view.statusNode['data-state'], state);
	return view.statusNode.text;
}
assert.doesNotMatch(paint(active, 'active'), /New queue drops/);
assert.match(paint({ ...active, queue: { ...queue, drops: 7400 } }, 'warning'), /New queue drops since last check: 19\./);
assert.doesNotMatch(paint(active, 'active'), /New queue drops/);
assert.doesNotMatch(paint({ ...active, queue: { ...queue, listener: 456, drops: 8000 } }, 'active'), /New queue drops/);
assert.match(paint({ ...active, queue: null }, 'active'), /Queue statistics unavailable/);
assert.match(paint({ enabled: true, health: 'queue_backlog' }, 'warning'), /without inspection.*Reduce traffic/);
assert.doesNotMatch(paint({ unavailable: true }, 'error'), /Packets waiting/);
const events = [{ action: 'blocked', signature: 'Block test' }, { action: 'allowed', signature: 'Alert test' }];
for (const [value, yes, no] of [['blocked', /Block test/, /Alert test/], ['alerted', /Alert test/, /Block test/]]) {
	view.filter = { value };
	view.paintEvents({ events });
	assert.match(view.eventsNode.text, yes);
	assert.doesNotMatch(view.eventsNode.text, no);
}
view.paintEvents({ events: events.slice(0, 1) });
assert.match(view.eventsNode.text, /match this filter/);
view.paintEvents({ error: 'unavailable' });
assert.match(view.eventsNode.text, /could not be read/);
console.log('Queue parser, drop deltas, listener changes, unavailable status and recent event filters passed');

const inet = { family:'inet',table:'suricata_ips',name:'zone_ln_iot',packets:998,bytes:410 };
const ai = {...inet,name:'zone_ln_ai',packets:0,bytes:0};
const records = [null, [], [inet], [inet, ai], [inet, inet, ai], [inet,{...ai,bytes:-1}],
	[ai,{...inet,table:'other'}], [{...inet,packets:'0'},ai]];
const stats = JSON.parse(execFileSync(process.env.UCODE || 'ucode', ['-e', parse +
	'print(map(' + JSON.stringify(records.map(a => ({nftables:a?.map(counter=>({counter}))}))) +
	', (s) => zone_sample(s, "ln_iot ln_ai")));']));
assert.deepEqual(stats[3],[{zone:'ln_iot',packets:998,bytes:410},{zone:'ln_ai',packets:0,bytes:0}]);
assert(stats.every((r,i)=>i==3 || r===null));
const live = {...active,scope:{zones:'ln_iot ln_ai'},zone_stats:stats[3]};
paint(live, 'active');
assert.match(view.scopeNode.text, /ln_iot.*Packets 998.*Bytes 410.*ln_ai.*Packets 0/);
paint({...live,zone_stats:null}, 'active');
assert.match(view.scopeNode.text,/Zone statistics unavailable/);
paint({...live,inspection_active:false}, 'warning');
assert.doesNotMatch(view.scopeNode.text,/Packets 998/);
