'use strict';
// Part of lcc-check: whether the Wi-Fi is on the air, and whether those who
// were in it before an apply get in again afterwards. Only they count: with a
// new password, or for a stranger with a wrong one, nobody getting in says
// nothing about the router.
//
//   lcc-joins.uc before <folder>          remembers who is in, in joins.before
//   lcc-joins.uc after <folder> <seconds since then> <touched>
//       touched: 0 nothing that has to do with it was; 1 the Wi-Fi itself,
//       which throws out those it concerns; 2 somebody who has a say in who
//       gets in was restarted. Then it does not count that somebody is still
//       in: one of them in each Wi-Fi is sent away for a moment, and has to
//       get in again.
//
// Somebody who stays away is no sign of a fault: with WPA3 it takes half a
// minute until a device that has nothing to say notices that it was dropped.
// Only those who try, again and again, and do not get in are one, or two in a
// row who were sent away and never came back.
// Prints: wifi_<id> air|join ok|no|?|wait
import * as ubus from 'ubus';
import * as fs from 'fs';
import { cursor } from 'uci';

const mode = ARGV[0], dir = ARGV[1], secs = int(ARGV[2] ?? 0), touched = int(ARGV[3] ?? 0), late = secs >= (touched == 2 ? 45 : 25);
// hostapd does not answer about a Wi-Fi it is just taking down.
const conn = ubus.connect(null, 2);

// Who may come in, as far as the settings say. If that changed, nobody can
// tell a fault from what was wanted.
const WHO = ['ssid', 'encryption', 'key', 'sae_password', 'wpa_psk_file', 'macfilter', 'maclist', 'auth_server', 'auth_port', 'auth_secret', 'hidden', 'ieee80211w', 'maxassoc'];

function configured() {
	let out = {}, u = cursor();
	u.foreach('wireless', 'wifi-iface', (s) => {
		let id = match(s['.name'], /^(wifi_.+)_[256]g$/);
		if (!id || s.mode != 'ap' || s.disabled == '1' || u.get('wireless', s.device, 'disabled') == '1') return;
		let w = out[id[1]] ??= { ssid: s.ssid, who: [], bands: [] };
		push(w.bands, substr(s['.name'], -2));
		push(w.who, [s['.name'], map(WHO, (k) => s[k]), s.wpa_psk_file ? fs.readfile(s.wpa_psk_file) : null,
			s.auth_server ? fs.readfile('/etc/lcc/radius/users') : null]);
	});
	for (let id, w in out) w.who = sprintf('%J', w.who);
	return out;
}

// Whether somebody could have gone to another access point of ours.
function elsewhere() {
	return length(conn.call('usteer', 'remote_info') ?? {}) > 0;
}

// A radio that looks for a channel or waits for radar. Until it is done hostapd
// answers for none of its Wi-Fis, as if they were gone; only the log says so.
const NOT_YET = ['COUNTRY_UPDATE', 'ACS', 'HT_SCAN', 'DFS'];
let state = {};                            // interface → what hostapd said of it last
function waits(w) {
	for (let name, r in conn.call('network.wireless', 'status') ?? {})
		if (r.config?.band in w.bands && length(filter(r.interfaces ?? [], (i) => state[i.ifname] in NOT_YET))) return true;
	return false;
}

// ssid → { on, in: { mac: { at, signal } } }
function air() {
	let out = {};
	for (let o in filter(conn.list(), (x) => index(x, 'hostapd.') == 0)) {
		let st = conn.call(o, 'get_status');
		if (!st) out.busy = true;
		if (!st?.ssid) continue;
		let a = out[st.ssid] ??= { on: false, in: {} };
		if (st.status == 'ENABLED') a.on = true;
		for (let mac, c in conn.call(o, 'get_clients')?.clients ?? {})
			if (c.authorized) a.in[lc(mac)] = { at: o, signal: c.signal ?? -100 };
	}
	return out;
}

const want = configured();
if (mode == 'before') {
	let is = air(), was = {};
	for (let id, w in want) {
		was[id] = { ssid: w.ssid, who: w.who, on: is[w.ssid]?.on ?? false, in: keys(is[w.ssid]?.in ?? {}) };
		printf('%s air %s\n%s join %s\n', id, was[id].on ? 'ok' : 'no', id, length(was[id].in) ? 'ok' : '?');
	}
	fs.writefile(`${dir}/joins.before`, sprintf('%J', was));
	exit(0);
}

const was = json(fs.readfile(`${dir}/joins.before`) || '{}');
let tried = json(fs.readfile(`${dir}/joins.tried`) || '{}');      // mac → how often
let aps = length(filter(conn.list(), (x) => index(x, 'hostapd.phy') == 0));
let ready = touched != 2 || secs >= 20 || !fs.access('/etc/lcc/bridge.json');
let p = fs.popen('logread -t 2>/dev/null', 'r');
if (p) {
	// Our own listener has a say in who gets in: what was before it listened
	// does not count.
	// One try leaves several lines, and more where the air is bad: what is not
	// answered at once is sent again within the second, to the same radio.
	// Whoever is turned away goes to the next radio, or comes back later.
	let since = {}, last = {}, start = false, heard = 0;
	for (let line = p.read('line'); length(line); line = p.read('line')) {
		if (index(line, 'lcc-check: looking') >= 0) { since = {}; start = true; heard = 0; }
		if (index(line, 'lcc-bridge: watching') >= 0) { since = {}; start = true; heard++; }
		let s = match(line, / hostapd: ([^ ]+): interface state [A-Z_]+->([A-Z_]+)/);
		if (s) state[s[1]] = s[2];
		let m = match(line, /\[([0-9]+)\.[0-9]+\].* ([^ ]+): STA (([0-9a-fA-F]{2}:){5}[0-9a-fA-F]{2}) IEEE 802.11: (authenticated|associated)/);
		if (!m) continue;
		let mac = lc(m[3]), t = int(m[1]), old = last[mac];
		if (!since[mac] || old.radio != m[2] || t < old.at || t - old.at > 1) since[mac] = (since[mac] ?? 0) + 1;
		last[mac] = { at: t, radio: m[2] };
	}
	p.close();
	if (start) tried = since;
	else for (let mac, n in since) tried[mac] = max(tried[mac] ?? 0, n);      // the log is short
	if (heard >= aps) ready = true;
	fs.writefile(`${dir}/joins.tried`, sprintf('%J', tried));
}
let sent = json(fs.readfile(`${dir}/joins.sent`) || '{}');
let one = air();
if (touched) sleep(2000);                  // somebody who is thrown out at once is not in
let two = touched ? air() : one;
let busy = one.busy || two.busy;
for (let id, w in want) {
	let a = one[w.ssid], b = two[w.ssid], old = was[id];
	// Waiting for radar or looking for a channel is not off.
	printf('%s air %s\n', id, a?.on && b?.on ? 'ok' : (a || b || busy || waits(w)) ? (late ? '?' : 'wait') : 'no');
	if (!old || !length(old.in) || old.who != w.who) {
		printf('%s join ?\n', id);
		continue;
	}
	let back = filter(old.in, (m) => a?.in?.[m] && b?.in?.[m]);
	if (length(filter(back, (m) => tried[m] || touched != 2))) {
		printf('%s join ok\n', id);
		continue;
	}
	let gone = sent[id] ??= {};               // mac → when it was sent away
	let last = max(0, ...values(gone));
	if (length(back)) {
		// The one that hears us best: it is back the soonest.
		let who = sort(filter(back, (m) => !gone[m]), (x, y) => b.in[y].signal - b.in[x].signal)[0];
		if (who && ready && length(gone) < 2 && (!last || secs - last >= 15)) {
			conn.call(b.in[who].at, 'del_client', { addr: who, reason: 4, deauth: true, ban_time: 0 });
			gone[who] = max(secs, 1);
		}
		printf('%s join %s\n', id, late && !last ? '?' : 'wait');
		continue;
	}
	let again = filter(old.in, (m) => tried[m] > 0), times = 0;
	for (let m in again) times += tried[m];
	let refused = length(again) > 1 || times > 1;
	let lost = length(gone) > 1 && secs - last >= 20 && !elsewhere();
	printf('%s join %s\n', id, refused || lost ? 'no' : late ? '?' : 'wait');
}
fs.writefile(`${dir}/joins.sent`, sprintf('%J', sent));
