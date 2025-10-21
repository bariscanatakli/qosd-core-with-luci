'use strict';
'require view';
'require dom';
'require rpc';
'require poll';

// Robust ubus caller: unwraps both { hosts: [...] } and JSON-RPC style { result: [0, { hosts: [...] }] }
function unwrapHosts(res) {
	// Typical case
	if (res && Array.isArray(res.hosts))
		return { hosts: res.hosts };
	// JSON-RPC result wrapper
	if (res && res.result && Array.isArray(res.result) && res.result[1] && Array.isArray(res.result[1].hosts))
		return { hosts: res.result[1].hosts };
	// Rare array/batch wrapper
	if (Array.isArray(res) && res[0] && res[0].result && Array.isArray(res[0].result) && res[0].result[1] && Array.isArray(res[0].result[1].hosts))
		return { hosts: res[0].result[1].hosts };
	return { hosts: [] };
}

var __qosd_http_only = false;
try { __qosd_http_only = (localStorage.getItem('qosd_http_only') === '1'); } catch(e) {}

function httpFallback(limit) {
	try {
		var url = (typeof L !== 'undefined' && L.url) ? L.url('admin', 'status', 'qosd', 'api', 'live') : '/cgi-bin/luci/admin/status/qosd/api/live';
		// ignore limit on fallback; controller uses its own default
		return fetch(url, { cache: 'no-store' })
			.then(function(r) { return r.ok ? r.json() : { hosts: [] }; })
			.then(function(json) { return unwrapHosts(json); })
			.catch(function() { return { hosts: [] }; });
	} catch (e) {
		return Promise.resolve({ hosts: [] });
	}
}

const ubusCallLive = rpc.declare({
	object: 'qosd',
	method: 'live',
	params: ['limit']
});

const callLive = function(limit) {
	if (__qosd_http_only)
		return httpFallback(limit);

	return ubusCallLive({ limit: limit }).then(function(res) {
		// If ubus returned a JSON-RPC error, bail out to fallback
		if ((res && res.error) || (Array.isArray(res) && res[0] && res[0].error))
			throw new Error((res.error && res.error.message) || (res[0] && res[0].error && res[0].error.message) || 'ubus error');
		return unwrapHosts(res);
	}).catch(function() {
		// If ubus JSON-RPC parser chokes, try HTTP controller fallback
		__qosd_http_only = true;
		try { localStorage.setItem('qosd_http_only', '1'); } catch(e) {}
		return httpFallback(limit);
	});
};

const fmtBps = function(value) {
	if (!value)
		return '0';
	if (value >= 1e9)
		return (value / 1e9).toFixed(2) + ' Gbps';
	if (value >= 1e6)
		return (value / 1e6).toFixed(1) + ' Mbps';
	if (value >= 1e3)
		return (value / 1e3).toFixed(0) + ' Kbps';
	return String(value) + ' bps';
};

const fmtBytes = function(value) {
	if (!value)
		return '0 B';
	if (value >= (1 << 30))
		return (value / (1 << 30)).toFixed(2) + ' GiB';
	if (value >= (1 << 20))
		return (value / (1 << 20)).toFixed(1) + ' MiB';
	if (value >= (1 << 10))
		return (value / (1 << 10)).toFixed(1) + ' KiB';
	return value + ' B';
};

const personaPalette = {
	streaming: '#4caf50',
	gaming: '#3f51b5',
	voip: '#8e24aa',
	work: '#009688',
	bulk: '#ff9800',
	iot: '#795548',
	latency: '#2196f3',
	other: '#607d8b'
};

const badge = function(value, palette) {
	if (!value)
		return E('span', {}, '-');
	const key = String(value).toLowerCase();
	const color = palette[key] || '#607d8b';
	return E('span', {
		'class': 'qosd-badge',
		style: 'display:inline-block;padding:2px 8px;border-radius:12px;' +
			'background:' + color + ';color:#fff;font-size:90%;text-transform:capitalize;'
	}, value);
};

function updateTable(container, hosts) {
	const rows = (hosts || []).map(function(h) {
		return E('tr', {}, [
			E('td', {}, h.hostname || h.ip || '-'),
			E('td', {}, h.ip || '-'),
			E('td', {}, badge(h.persona || h.category, personaPalette)),
			E('td', {}, h.priority || '-'),
			E('td', {}, h.policy_action || '-'),
			E('td', {}, h.dscp || '-'),
			E('td', {}, (h.confidence != null) ? (h.confidence + ' %') : '-'),
			E('td', { style: 'text-align:right' }, fmtBytes(h.rx_bytes || 0) + ' / ' + fmtBytes(h.tx_bytes || 0)),
			E('td', { style: 'text-align:right' }, fmtBps(h.rx_bps || 0) + ' / ' + fmtBps(h.tx_bps || 0)),
			E('td', {}, (h.latency_ms != null) ? (h.latency_ms + ' ms') : '-'),
			E('td', {}, h.last_seen ? new Date(h.last_seen * 1000).toLocaleTimeString() : '-')
		]);
	});

	const tableRows = [
		E('tr', {}, [
			E('th', {}, _('Host')),
			E('th', {}, _('IP')),
			E('th', {}, _('Persona')),
			E('th', {}, _('Priority')),
			E('th', {}, _('Policy')),
			E('th', {}, _('DSCP')),
			E('th', {}, _('Confidence')),
			E('th', {}, _('Bytes (RX/TX)')),
			E('th', {}, _('Throughput (RX/TX)')),
			E('th', {}, _('Latency')),
			E('th', {}, _('Last Seen'))
		])
	];

	if (rows.length)
		tableRows.push(...rows);
	else
		tableRows.push(E('tr', {}, [E('td', { colspan: 11, style: 'text-align:center' }, _('No active clients'))]));

	const table = E('table', { 'class': 'table cbi-section-table' }, tableRows);

	dom.content(container, table);
}

return view.extend({
	load: function() {
		return callLive(25);
	},

	render: function(data) {
		const root = E('div', { 'class': 'cbi-map' }, [
			E('h2', {}, _('QoS Dashboard - Live Traffic')),
			E('p', {}, _('Polling ubus every second for persona updates.')),
			E('div', { id: 'qosd-live-table' }, _('Loading...'))
		]);

		const container = root.querySelector('#qosd-live-table');
		updateTable(container, (data && data.hosts) || []);

		const update = function() {
			callLive(25).then(function(res) {
				updateTable(container, (res && res.hosts) || []);
			}).catch(function(err) {
				dom.content(container, E('div', { 'class': 'alert-message warning' },
					_('QoSD live error: ') + (err && err.message ? err.message : String(err))));
			});
		};

		poll.add(update, 1);
		return root;
	}
});
