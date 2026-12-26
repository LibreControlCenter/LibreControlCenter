'use strict';
// Managed by LibreControlCenter.
// A phone that takes a new MAC address every day and joins with a password of
// its own is still the client that password belongs to. Here it gets that
// client's address, and stands wherever that client stands: in the rules, the
// limits, a pause that is running. All of it as it joins, controller or not.
//
//   moves.uc                   once a minute, and after a new list
//   moves.uc hosts             only the addresses, before the DHCP server starts
//   moves.uc sets              after a start of the firewall
//   moves.uc listen            as somebody joins
//
// /etc/lcc/movers, with the settings:  <client> <address> <tag or -> <mac,mac>
// /etc/lcc/credentials, from the controller:
//   mine <id> <client>         whose password that is
//   is <mac> <client> <how>    an address it had, the newest last
//   not <mac> <client>         somebody said it is not
// /var/run/lcc-moves, who came since then: <mac> <client> <since> <id>
//   and `two <id> <since>`: two at once with one password, so it says nothing.

import * as fs from 'fs';
import * as ubus from 'ubus';

const LIST = '/etc/lcc/credentials', MOVERS = '/etc/lcc/movers', CAME = '/var/run/lcc-moves', PLACED = '/var/run/lcc-moves.placed', HOSTS = '/var/run/lcc-hosts', CTL = '/var/run/hostapd';
const MOST = 8;                // addresses for each; the DHCP server reads no longer lines
const QUIET = 15000;           // ms: who has said nothing for this long may have left without a word
const SURE = 60;               // seconds two have to be here at once
const MAC = '([0-9a-f]{2}:){5}[0-9a-f]{2}';

function output(cmd) {
	let p = fs.popen(cmd, 'r'), s = p?.read('all');
	p?.close();
	return s ?? '';
}

function lines(path) {
	return filter(split(fs.readfile(path) ?? '', '\n'), (l) => length(l) && substr(l, 0, 1) != '#');
}

// Whole or not at all, and only when it is another one.
function put(path, text) {
	if (fs.readfile(path) == text)
		return false;
	let beside = `/var/run/lcc-moves.${fs.basename(path)}.new`;      // the DHCP server reads all there is in its folder
	fs.writefile(beside, text);
	fs.chmod(beside, 0644);
	return fs.rename(beside, path);
}

let clients, owner, mine, not, came, two;

function load() {
	clients = {}, owner = {}, mine = {}, not = {}, came = [], two = {};
	for (let l in lines(MOVERS)) {
		let w = split(l, ' ');
		clients[w[0]] = { ip: w[1], tag: w[2], macs: split(w[3], ','), more: [] };
		for (let m in clients[w[0]].macs)
			owner[m] = w[0];
	}
	let is = [];
	for (let l in lines(LIST)) {
		let w = split(l, ' ');
		if (w[0] == 'mine' && clients[w[2]])
			mine[w[1]] = w[2];
		else if (w[0] == 'is')
			push(is, w);
		else if (w[0] == 'not')
			not[w[1]] = w[2];
	}
	for (let l in lines(CAME)) {
		let w = split(l, ' ');
		if (w[0] == 'two')
			two[w[1]] = +w[2];
		else if (mine[w[3]] == w[1] && not[w[0]] != w[1])
			push(came, w);
	}
	for (let w in [...map(is, (w) => [w[1], w[2]]), ...came]) {
		let c = clients[w[1]];
		if (c && !owner[w[0]] && not[w[0]] != w[1])
			c.more = [...filter(c.more, (m) => m != w[0]), w[0]];
	}
	for (let name, c in clients)
		c.more = slice(c.more, -MOST);
}

function hosts() {
	fs.mkdir(HOSTS, 0755);
	// Whoever calls this may have a umask, and the DHCP server is not root: it
	// would crash over a folder it cannot read, and nobody gets an address.
	fs.chmod(HOSTS, 0755);
	let out = fs.readfile('/etc/lcc/dhcp-hosts') ?? '';
	for (let name, c in clients)
		out += join(',', [...c.macs, ...c.more, ...(c.tag == '-' ? [] : [`set:${c.tag}`]), c.ip, name]) + '\n';
	return put(`${HOSTS}/hosts`, out);
}

// Wherever the address stands that the settings know, the others belong too,
// for as long as it does. Who is somebody's no longer goes from there, once:
// what happens to that address later is not our business.
function sets() {
	let cmds = [], is = {}, gone = [];
	for (let name, c in clients)
		for (let m in c.more)
			is[m] = name;
	for (let m in lines(PLACED))
		if (!is[m] && !owner[m])
			push(gone, m);
	for (let table in ['inet lcc', 'inet fw4', 'inet lcc_apart', 'bridge lcc_apart']) {
		let doc;
		// Who is signed in as whom (who_*) only the controller says.
		// Not `list sets`: that goes through the blocklists, too, and takes a second.
		try { doc = json(output(`nft -j list table ${table} 2>/dev/null`) || '{}'); } catch (e) { continue; }
		for (let item in doc.nftables ?? []) {
			let s = item.set, left = {};
			if (s?.type != 'ether_addr' || !match(s.name, /^[A-Za-z0-9_]+$/) || match(s.name, /^who_/))
				continue;
			for (let e in s.elem ?? [])
				left[e?.elem?.val ?? e] = e?.elem?.expires ?? 0;
			let short = s.name in ['paused', 'spent'];
			for (let name, c in clients) {
				let from = filter(c.macs, (m) => m in left);
				for (let m in c.more) {
					if (length(from) && !(m in left))
						push(cmds, `add element ${table} ${s.name} { ${m}${left[from[0]] ? ` timeout ${left[from[0]]}s` : ''} }`);
					else if (short && !length(from) && m in left)
						push(cmds, `delete element ${table} ${s.name} { ${m} }`);
				}
			}
			for (let m in gone)
				if (m in left)
					push(cmds, `delete element ${table} ${s.name} { ${m} }`);
		}
	}
	// One by one: the firewall may have taken a set away in the meantime.
	for (let c in cmds)
		system(['nft', c]);
	put(PLACED, join('', map(keys(is), (m) => m + '\n')));
}

// Who is in the Wi-Fi with which password.
function stations() {
	let all = {};
	for (let path in fs.glob(`${CTL}/*`) ?? []) {
		let name = fs.basename(path), mac;
		if (name == 'global' || !match(name, /^[A-Za-z0-9_.-]+$/))
			continue;
		let here = {}, said = output(`hostapd_cli -p ${CTL} -i ${name} all_sta 2>/dev/null`);
		// Where they come with a user name nobody has a password of their own. And that
		// name is what a device says before it is let in: with line breaks in it, it can
		// look like another station (monitor.uc).
		if (match(said, /(^|\n)dot1xAuthSessionUserName=/))
			continue;
		for (let l in split(said, '\n')) {
			let kv = match(l, /^(keyid|flags|inactive_msec|connected_time)=(.*)$/);
			if (match(l, regexp(`^${MAC}$`)))
				here[mac = l] = {};
			else if (mac && kv)
				here[mac][kv[1]] = kv[2];
		}
		for (let m, s in here)
			all[m] = s;
	}
	for (let mac, s in all)
		if (index(s.flags ?? '', '[AUTHORIZED]') < 0)
			delete all[mac];
	return all;
}

function random(mac) {
	return !!match(mac, /^.[26ae]/);
}

// True if somebody new was noted. `only`: the one that has just joined.
function look(only) {
	let all = stations(), any = false;
	for (let mac, s in all) {
		let name = mine[s.keyid], c = clients[name];
		if ((only && mac != only) || !c || !random(mac) || owner[mac] || not[mac] == name || mac in c.more || two[s.keyid])
			continue;
		let other = filter(keys(all), (m) => m != mac && (all[m].keyid == s.keyid && random(m) || m in c.macs || m in c.more) && +(all[m].inactive_msec ?? 0) < QUIET);
		if (length(other)) {
			// Whoever changed over may still be counted under the old one.
			if (min(+(s.connected_time ?? 0), +(all[other[0]].connected_time ?? 0)) >= SURE)
				two[s.keyid] = time(), any = true;
			continue;
		}
		push(came, [mac, name, time(), s.keyid]);
		c.more = slice([...c.more, mac], -MOST);
		any = true;
	}
	if (any)
		put(CAME, join('', [...map(slice(came, -200), (w) => join(' ', w) + '\n'), ...map(keys(two), (k) => `two ${k} ${two[k]}\n`)]));
	return any;
}

function all_of_it(what, mac) {
	let lock = fs.open('/var/run/lcc-moves.lock', 'w');
	lock?.lock('x');
	load();
	let any = what == 'look' && look(mac);
	if (what != 'sets' && hosts() && what != 'hosts')
		ubus.connect()?.call('service', 'signal', { name: 'dnsmasq', signal: 1 });
	if (what != 'hosts' && (any || !mac))
		sets();
	lock?.close();
}

if (ARGV[0] == 'listen') {
	// A line of hostapd's and nobody else's: a name somebody gave their phone is in the log as well.
	const JOINED = regexp(`^[A-Za-z]+ [A-Za-z]+ +[0-9]+ [0-9:]+ [0-9]+ daemon\\.[a-z]+ hostapd: [A-Za-z0-9_.-]+: AP-STA-CONNECTED (${MAC}) .*keyid=[A-Za-z0-9]+`);
	let p = fs.popen('logread -f', 'r');
	all_of_it('look');
	for (let l = p.read('line'); length(l); l = p.read('line')) {
		let m = match(l, JOINED);
		if (m && random(m[1]))
			all_of_it('look', m[1]);
	}
} else
	all_of_it(ARGV[0] ?? 'look');
