'use strict';
// lcc-bridge: reports WLAN clients and counted firewall drops over MQTT.
// Configuration: /etc/lcc/bridge.json, written by LibreControlCenter.

import * as ubus from 'ubus';
import * as uloop from 'uloop';
import * as fs from 'fs';

const cfg = json(fs.readfile('/etc/lcc/bridge.json'));
const base = `${cfg.prefix}/${cfg.host}`;
const CLIENTS = '/etc/lcc/clients.json';
const MOVES = ['/etc/lcc/credentials', '/var/run/lcc-moves'];      // and under which other addresses (lcc-moves.uc)
let known = {}, read = null;               // mac → {name, net}
let same = {};                             // mac → the client's own one, which it is reported under

// Who is known changes often, and never with a restart: whoever watches the
// Wi-Fi has a say in who gets in.
function read_clients() {
	let is = join(' ', map([CLIENTS, ...MOVES], (p) => { let st = fs.stat(p); return st ? `${st.inode} ${st.mtime} ${st.size}` : '-'; }));
	if (is == read)
		return null;
	read = is;
	let was = known;
	try { known = json(fs.readfile(CLIENTS) || '{}'); } catch (e) { read = null; return null; }
	// Only by a password of its own: a name alone brings nobody home.
	let nets = {}, first = {}, not = {};
	same = {};
	for (let mac, c in known)
		nets[c.name] = c.net, first[c.name] ??= mac;
	for (let path in MOVES)
		for (let l in split(fs.readfile(path) ?? '', '\n')) {
			let w = split(l, ' ');
			if (w[0] == 'not')
				not[w[1]] = w[2];
			let mac = w[0] == 'is' && w[3] != 'name' ? w[1] : length(w) == 4 && match(w[0], /^([0-9a-f]{2}:){5}[0-9a-f]{2}$/) ? w[0] : null;
			let name = w[0] == 'is' ? w[2] : w[1];
			if (mac && !known[mac] && nets[name] && not[mac] != name)
				known[mac] = { name, net: nets[name] }, same[mac] = first[name];
		}
	return filter(keys(known), (mac) => was[mac]?.name != known[mac].name);
}

function log(msg) {
	system(['logger', '-t', 'lcc-bridge', msg]);
}

// Messages go out one after the other, beside the rest: with the broker away
// each takes seconds, and hostapd waits for an answer from here when somebody
// joins. What is retained is kept until it is through, the newest of each
// topic. An event is only worth something while it is fresh.
let queue = [], busy = false, reached = true, misses = 0;

function send() {
	if (busy)
		return;
	queue = filter(queue, (m) => m.retain || time() - m.at < 60);
	let m = queue[0];
	if (!m)
		return;
	busy = true;
	let args = ['-q', '1', '-t', m.topic, '-m', m.text];
	if (m.retain)
		push(args, '-r');
	let limit, late = false;
	let p = uloop.process('mosquitto_pub', args, getenv(), function(rc) {
		limit.cancel();
		if (late)
			rc = 'no answer';                // killed, that is 0 here
		if (rc == 0)
			queue = filter(queue, (x) => x != m);
		else if (queue[0] == m)
			push(queue, shift(queue));       // should it be this one that is no good
		if ((rc == 0) != reached) {
			reached = rc == 0;
			log(reached ? 'the broker is back' : `the broker cannot be reached (rc=${rc}), trying again`);
		}
		// Away for long: not every ten seconds a line in the log for it.
		misses = rc == 0 ? 0 : min(misses + 1, 6);
		uloop.timer(misses * 10000, () => { busy = false; send(); });
	});
	limit = uloop.timer(10000, () => { late = true; system(['kill', `${p.pid()}`]); });
}

function publish(topic, payload, retain) {
	topic = `${base}/${topic}`;
	if (retain)
		queue = filter(queue, (m) => m.topic != topic);
	push(queue, { topic, retain, at: time(), text: type(payload) == 'string' ? payload : sprintf('%J', payload) });
	send();
}

function mac_id(mac) {
	return replace(lc(mac), /:/g, '');
}

uloop.init();
// hostapd does not answer about a Wi-Fi it is just taking down, and nobody
// gets in while we wait for that: two seconds, not the usual thirty.
const conn = ubus.connect(null, 2);

// --- WLAN clients -----------------------------------------------------------
let ifaces = {};    // hostapd.<ifname> → {ssid, net, band}
let present = {};   // mac → ifname

function iface_info(obj) {
	let st = conn.call(obj, 'get_status');
	if (!st)
		return ifaces[obj] ?? { ssid: '', net: 'unknown', band: null };
	let ssid = st.ssid ?? '';
	let freq = st.freq ?? 0;
	return {
		ssid,
		net: cfg.ssid_net[ssid] ?? 'unknown',
		band: freq > 5900 ? '6g' : (freq > 4000 ? '5g' : '2g'),
	};
}

function client_payload(mac, state, ifname) {
	let dev = known[mac];
	let i = ifname ? ifaces[ifname] : null;
	return {
		state,
		mac,
		name: dev?.name,
		known: dev != null,
		net: i?.net,
		ssid: i?.ssid,
		band: i?.band,
		ts: time(),
	};
}

function tell(mac, ifname, announce) {
	publish(`client/${mac_id(same[mac] ?? mac)}`, client_payload(mac, 'home', ifname), true);
	if (announce) {
		let p = client_payload(mac, 'home', ifname);
		publish('event/connect', p, false);
		if (!p.known && p.net in cfg.report_unknown)
			publish('event/unknown', p, false);
	}
}

function client_joined(mac, ifname, announce) {
	mac = lc(mac);
	let was = present[mac];
	present[mac] = ifname;
	announce = announce && !was;
	// Maybe one of ours under a new address: lcc-moves hears of it at the same time.
	if (!known[mac] && match(mac, /^.[26ae]/) && fs.access('/etc/lcc/moves.uc'))
		uloop.timer(1500, () => {
			read_clients();
			if (present[mac])
				tell(mac, present[mac], announce);
		});
	else
		tell(mac, ifname, announce);
}

function client_left(mac) {
	mac = lc(mac);
	let ifname = present[mac];
	delete present[mac];
	let own = same[mac] ?? mac;
	// It may be here under another address by now.
	if (!length(filter(keys(present), (m) => (same[m] ?? m) == own)))
		publish(`client/${mac_id(own)}`, client_payload(mac, 'not_home', ifname), true);
}

let sub = null;

function watch(obj) {
	// A port that asks for a login is there as well, and is no Wi-Fi.
	if (!match(obj, /^hostapd\.[^.]+$/) || ifaces[obj] || !fs.access(`/sys/class/net/${substr(obj, 8)}/phy80211`))
		return;
	ifaces[obj] = iface_info(obj);
	sub.subscribe(obj);
	log(`watching ${obj} (${ifaces[obj].ssid})`);
}

let resync_soon;

function resync() {
	let there = {}, seen = {};
	for (let obj in conn.list()) {
		there[obj] = true;
		watch(obj);
	}
	for (let obj in keys(ifaces)) {
		if (!there[obj])
			continue;
		ifaces[obj] = iface_info(obj);
		let res = conn.call(obj, 'get_clients');
		if (!res) {                              // no answer does not mean that they left
			resync_soon();
			return;
		}
		for (let mac, c in res.clients ?? {}) {
			if (!c.authorized)
				continue;
			mac = lc(mac);
			seen[mac] = obj;
			if (present[mac] != obj)
				client_joined(mac, obj, present[mac] == null);
		}
	}
	for (let mac in keys(present))
		if (!seen[mac])
			client_left(mac);
}

let resync_timer = null;
resync_soon = function() {
	if (resync_timer)
		resync_timer.cancel();
	resync_timer = uloop.timer(3000, () => { resync_timer = null; resync(); });
};

sub = conn.subscriber(
	function(req) {
		// hostapd also reports every probe from the neighbourhood; only
		// who got in and who left counts. Asking to come in (`assoc`) is
		// not being in: that comes before the password, and anybody can
		// do it under anybody's address.
		//
		// Every way out has to answer 0. With usteer running, hostapd waits
		// for all listeners when somebody wants to join and takes the last
		// answer; a function that returns nothing answers 5 ("no data"), and
		// then nobody can join any more.
		if (!(req.type in ['assoc', 'sta-authorized', 'disassoc', 'deauth']))
			return 0;
		let data = req.data ?? {};
		let obj = data.ifname ? `hostapd.${data.ifname}` : null;
		if (req.type == 'sta-authorized' && data.address)
			client_joined(data.address, obj, true);
		else if (req.type != 'assoc' && present[lc(data.address ?? '')])
			client_left(data.address);
		resync_soon();
		return 0;
	},
	function(obj) {
		delete ifaces[obj];
	}
);

conn.listener('ubus.object.add', function(ev, msg) {
	if (msg?.path && match(msg.path, /^hostapd\./))
		uloop.timer(1000, () => resync());
});

// --- Counted firewall drops ----------------------------------------------------
let counters = {};

function nft_counter(chain, comment) {
	let p = fs.popen(`nft -j list chain inet fw4 ${chain} 2>/dev/null`, 'r');
	if (!p)
		return null;
	let out = p.read('all');
	p.close();
	let doc = json(out ?? '{}') ?? {};
	for (let item in doc.nftables ?? []) {
		let r = item.rule;
		if (!r || r.comment != comment)
			continue;
		for (let e in r.expr ?? [])
			if (e.counter)
				return e.counter.packets;
	}
	return null;
}

function last_drop(prefix) {
	let p = fs.popen(`logread -l 200 -e '${replace(prefix, "'", "'\\''")}' 2>/dev/null | tail -n 1`, 'r');
	let line = p ? p.read('all') : '';
	if (p)
		p.close();
	if (!line)
		return null;
	let f = (k) => match(line, regexp(`${k}=([^ ]+)`))?.[1];
	return { src: f('SRC'), dst: f('DST'), proto: f('PROTO'), dport: f('DPT') };
}

function poll_counters() {
	for (let c in cfg.counters) {
		let n = nft_counter(c.chain, c.comment);
		if (n == null || n == counters[c.topic])
			continue;
		let grew = counters[c.topic] != null && n > counters[c.topic];
		counters[c.topic] = n;
		publish(`firewall/${c.topic}`, `${n}`, true);
		if (grew) {
			let d = last_drop(c.log_prefix);
			if (d)
				publish(`firewall/${c.topic}_last`, d, true);
		}
	}
}

// --- Start -------------------------------------------------------------------
log('started');
publish('status', 'online', true);
for (let mac in read_clients() ?? [])
	if (!same[mac])
		publish(`client/${mac_id(mac)}`, client_payload(mac, 'not_home', null), true);
resync();
poll_counters();

uloop.interval(30000, () => resync());
uloop.interval(5000, () => {
	for (let mac in read_clients() ?? [])
		if (present[mac] || !same[mac] && !length(filter(keys(present), (m) => same[m] == mac)))
			publish(`client/${mac_id(same[mac] ?? mac)}`, client_payload(mac, present[mac] ? 'home' : 'not_home', present[mac]), true);
});
uloop.interval(cfg.counter_interval * 1000, () => poll_counters());
uloop.run();
