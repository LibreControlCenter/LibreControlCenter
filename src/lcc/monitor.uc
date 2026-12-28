'use strict';
// What a device is doing right now, as one line of JSON. LibreControlCenter
// sends this script over SSH on every poll; nothing is installed for it.
// Uses only what a stock OpenWrt has: ucode with fs and ubus, sysfs, procfs.

import * as fs from 'fs';
import * as ubus from 'ubus';

const conn = ubus.connect();
// What the controller wants to know besides: {"probe": [addresses]}
const want = json(ARGV[0] ?? '{}');

function read(path) {
	let s = fs.readfile(path);
	return s == null ? null : trim(s);
}

function num(path) {
	let s = read(path);
	return s == null || s == '' ? null : +s;
}

function band(freq) {        // the same split as lcc-bridge
	return freq > 5900 ? '6g' : (freq > 4000 ? '5g' : '2g');
}

// The output of a command, or null.
function output(cmd) {
	let p = fs.popen(cmd, 'r');
	let s = p?.read('all');
	p?.close();
	return s;
}

// A clock that nobody has set since the start may be behind. The controller
// knows the time; Wi-Fis with hours go by it (lcc-hours.uc).
if (want.now && !fs.access('/var/run/lcc-clock')) {
	if (time() < want.now - 60)
		system(['date', '-s', `@${want.now}`], 5000);
	fs.writefile('/var/run/lcc-clock', `${int(fs.readfile('/proc/uptime'))} ${time()}\n`);
}

let out = { time: time() };

// Its log since the line the controller has already. A number that fell means
// the log began anew. Lines about the controller's own visits stay out.
if (want.log != null) {
	let all = conn.call('log', 'read', { lines: 3000, stream: false, oneshot: true })?.log ?? [];
	let me = split(getenv('SSH_CONNECTION') ?? '', ' ')[0], known = want.log;
	let end = length(all) ? all[length(all) - 1].id : known;
	if (end < known)
		known = -1;
	out.log = { last: end, lines: [], missed: known >= 0 && length(all) && all[0].id > known + 1 ? all[0].id - known - 1 : 0 };
	for (let l in all) {
		if (l.id <= known || (me && match(l.msg, /^dropbear\[[0-9]+\]: (Child connection|Pubkey auth succeeded|Exit \()/) && index(l.msg, me + ':') >= 0))
			continue;
		push(out.log.lines, [ l.time / 1000, l.priority, substr(l.msg, 0, 600) ]);
	}
}

let si = conn.call('system', 'info') ?? {};
out.system = {
	uptime: si.uptime,
	load: map(si.load ?? [], (l) => l / 65536.0),
	memory: { total: si.memory?.total, available: si.memory?.available },
	// KiB, as df counts: what is left for packages, and for /tmp in memory.
	storage: { total: si.root?.total, free: si.root?.avail ?? si.root?.free },
	tmp: { total: si.tmp?.total, free: si.tmp?.avail ?? si.tmp?.free },
	connections: { count: num('/proc/sys/net/netfilter/nf_conntrack_count'), max: num('/proc/sys/net/netfilter/nf_conntrack_max') },
};

// CPU time in ticks since the start: busy and all, over every core.
let cpu = split(trim(split(read('/proc/stat') ?? 'cpu 0', '\n')[0]), /\s+/);
let all = 0;
for (let i = 1; i <= 8 && i < length(cpu); i++)
	all += +cpu[i];
out.system.cpu = { busy: all - (+cpu[4] || 0) - (+cpu[5] || 0), all };

// The hottest sensor, in degrees.
for (let z in fs.glob('/sys/class/thermal/thermal_zone*/temp') ?? []) {
	let t = num(z);
	if (t != null && t > 0 && t / 1000.0 > (out.system.temperature ?? 0))
		out.system.temperature = t / 1000.0;
}

// Memory (KiB) and CPU ticks per program. Kernel threads have no memory.
out.programs = {};
for (let d in fs.lsdir('/proc') ?? []) {
	if (!match(d, /^[0-9]+$/))
		continue;
	let st = fs.readfile(`/proc/${d}/stat`);
	let end = st ? rindex(st, ')') : -1;
	if (end < 0)
		continue;                 // it ended while we were reading
	let name = substr(st, index(st, '(') + 1, end - index(st, '(') - 1);
	let f = split(trim(substr(st, end + 1)), ' ');
	let rss = +f[21] * 4;
	if (!rss)
		continue;
	let e = out.programs[name] ??= { memory: 0, ticks: 0, count: 0 };
	e.memory += rss;
	e.ticks += +f[11] + +f[12];
	e.count++;
}

// Every network device with its counters.
out.netdevs = {};
for (let name in fs.lsdir('/sys/class/net') ?? []) {
	if (name == 'lo')
		continue;
	let d = `/sys/class/net/${name}`;
	out.netdevs[name] = {
		up: read(`${d}/operstate`) == 'up',
		carrier: num(`${d}/carrier`) == 1,
		speed: num(`${d}/speed`),
		rx: num(`${d}/statistics/rx_bytes`),
		tx: num(`${d}/statistics/tx_bytes`),
		physical: fs.access(`${d}/device`) && !fs.access(`${d}/phy80211`) && !fs.access(`${d}/dsa`),     // no radio, and not what a switch hangs on
		mac: read(`${d}/address`),
	};
}

const CHIP = 60;               // somewhere in the last five minutes

// Bridge forwarding tables: which MAC was seen on which port. The kernel's
// struct __fdb_entry, 16 bytes each (sysfs, so no `bridge` binary needed).
out.fdb = {};
for (let br in fs.lsdir('/sys/class/net') ?? []) {
	let ports = fs.lsdir(`/sys/class/net/${br}/brif`);
	if (!ports)
		continue;
	let byno = {};
	for (let p in ports)
		byno[num(`/sys/class/net/${br}/brif/${p}/port_no`)] = p;
	let raw = fs.readfile(`/sys/class/net/${br}/brforward`) ?? '';
	let list = [];
	for (let i = 0; i + 16 <= length(raw); i += 16) {
		let mac = join(':', map([0, 1, 2, 3, 4, 5], (k) => sprintf('%02x', ord(raw, i + k))));
		let port = ord(raw, i + 6) | (ord(raw, i + 12) << 8);
		let age = ord(raw, i + 8) | (ord(raw, i + 9) << 8) | (ord(raw, i + 10) << 16) | (ord(raw, i + 11) << 24);
		push(list, { mac, port: byno[port], local: ord(raw, i + 7) == 1, age: age / 100.0 });
	}
	out.fdb[br] = list;
}

// A switch chip passes on by itself what goes from port to port, and only it
// knows who is there. It forgets a MAC after five minutes, but not when it
// last saw one: `chip` is all there is to say.
let chip = [];
try {
	let rtnl = require('rtnl');
	chip = rtnl.request(rtnl.const.RTM_GETNEIGH, rtnl.const.NLM_F_DUMP, { family: 7 }) ?? [];
} catch (e) {}
for (let br, list in out.fdb) {
	let there = {};
	for (let x in list)
		there[`${x.mac} ${x.port}`] = true;
	for (let x in chip) {
		let mac = lc(x.lladdr ?? '');
		// Learned (neither static nor permanent), by the port itself, no group.
		if (!(x.flags & 2) || (x.state & 0xc0) || !mac || (hex(substr(mac, 0, 2)) & 1) || !fs.access(`/sys/class/net/${br}/brif/${x.dev}`))
			continue;
		if (!there[`${mac} ${x.dev}`]) {
			there[`${mac} ${x.dev}`] = true;
			push(list, { mac, port: x.dev, local: false, age: CHIP, chip: true });
		}
	}
}

// Whoever looks for attacks: does it run, and how old are its rules?
if (fs.access('/etc/lcc/intrusion.sh')) {
	let at = '/var/run/lcc-intrusion/', all = fs.stat(at + 'all.tgz'), says = (name) => trim(read(at + name) || '') || null, set = says('set');
	out.intrusion = { runs: output('pidof snort') != '', rules: +(says('count') || 0), set, version: says('version'), why: says('why'), less: says('less'),
		since: set && set != 'free' ? +says('own.at') : all ? all.mtime : null,
		// Which rules for the site's own key are here; null if it has none.
		own: match(read('/etc/lcc/intrusion') || '', /\nOWN=1\n/) ? says('own') || '' : null };
	// What the firewall had for it, and how many of them came into its queue.
	for (let line in split(output('nft list chain inet lcc_intrusion forward 2>/dev/null') || '', '\n')) {
		let m = match(line, /counter packets ([0-9]+) .*queue/);
		if (m)
			out.intrusion.offered = (out.intrusion.offered ?? 0) + int(m[1]);
	}
	for (let line in split(read('/proc/net/netfilter/nfnetlink_queue') || '', '\n')) {
		let f = split(trim(line), /\s+/);
		if (f[0] == '61')
			out.intrusion.taken = int(f[7]);
	}
}

// The lists of bad addresses: which are in use, when each was fetched, which way it works.
let lists = read('/var/run/banIP/banIP.runtime.json');
if (lists) {
	let r = {}, ways = {}, ages = {};
	try {
		r = json(lists);
		for (let file in ['banip.feeds', 'banip.custom.feeds'])
			for (let name, f in json(read('/etc/banip/' + file) || '{}'))
				ways[name] = f.chain ?? 'in';
	} catch (e) {}
	for (let path in fs.glob('/tmp/banIP-backup/banIP.*.gz') ?? []) {
		let name = match(path, /banIP\.([^\/]+)\.gz$/);
		if (name)
			ages[name[1]] = max(0, time() - fs.stat(path).mtime);
	}
	out.blocklists = { status: r.status, active: r.active_feeds ?? [], ages, ways };
}

// Who came in by the page before the internet with which voucher.
if (fs.access('/etc/lcc/welcome.uc'))
	out.vouchers = { list: split(output('md5sum /etc/lcc/vouchers 2>/dev/null') || 'none', ' ')[0], used: read('/etc/lcc/vouchers.used') || '' };

// WLANs and their stations.
out.wifi = [];
for (let obj in conn.list() ?? []) {
	// A port that asks for a login is there as well, and is no Wi-Fi.
	if (!match(obj, /^hostapd\./) || !fs.access(`/sys/class/net/${substr(obj, 8)}/phy80211`))
		continue;
	let st = conn.call(obj, 'get_status') ?? {};
	let cl = conn.call(obj, 'get_clients') ?? {};
	let stations = [], login = {};
	// Which password or user a station came with, and the VLAN that gave it:
	// only hostapd's own socket tells.
	if (want.logins && match(obj, /^hostapd\.[A-Za-z0-9_.-]+$/)) {
		let cli = `hostapd_cli -p /var/run/hostapd -i ${substr(obj, 8)}`, mac = null, twice = false;
		let part = (line) => {
			let kv = match(line, /^(keyid|dot1xAuthSessionUserName|vlan_id)=(.*)$/);
			if (mac && kv)
				login[mac][kv[1]] ??= kv[2];
		};
		for (let line in split(output(`${cli} all_sta 2>/dev/null`) ?? '', '\n'))
			if (match(line, /^([0-9a-f]{2}:){5}[0-9a-f]{2}$/)) {
				twice ||= !!login[line];
				login[mac = line] = {};
			} else
				part(line);
		// The name a station gives itself may have line breaks in it, and look like
		// what is said about another one. Then each is asked for on its own.
		if (twice)
			for (mac in keys(login)) {
				login[mac] = {};
				for (let line in split(output(`${cli} sta ${mac} 2>/dev/null`) ?? '', '\n'))
					part(line);
			}
	}
	// hostapd's keys (ubus.c, hostapd_bss_get_clients): signal, bytes.rx/tx.
	for (let mac, c in cl.clients ?? {}) {
		let sig = c.signal;
		if (sig != null && sig > 2147483647)
			sig -= 4294967296;      // a u32 holding a negative dBm
		// Until it is let in, its name is only what it says. And with a name it has no
		// password of its own, whatever that name looks like.
		let came = c.authorized ? login[lc(mac)] : null;
		push(stations, { mac: lc(mac), signal: sig, rx: c.bytes?.rx, tx: c.bytes?.tx, authorized: !!c.authorized,
			key: came?.dot1xAuthSessionUserName != null ? null : came?.keyid, user: came?.dot1xAuthSessionUserName, vlan: +(came?.vlan_id ?? 0) || null });
	}
	push(out.wifi, {
		iface: substr(obj, 8), ssid: st.ssid, bssid: st.bssid, freq: st.freq, channel: st.channel,
		band: band(st.freq ?? 0), stations,
	});
}

// Who signed in at which port.
try { out.doors = json(read('/var/run/lcc-ports.json') || '{}'); } catch (e) {}

// Since when an access point is in the router's place.
out.standing = num('/var/run/lcc-stands-in');

// Whom this one hears over the link by radio, and how well.
if (fs.access('/sys/class/net/mesh0'))
	out.mesh = map(conn.call('iwinfo', 'assoclist', { device: 'mesh0' })?.results ?? [],
		(x) => ({ mac: lc(x.mac), signal: x.signal, quiet: x.inactive }));

// The list of logins that is here, as a checksum. None: no list and no script.
if (want.logins && fs.access('/etc/lcc/credentials.sh'))
	out.credentials = split(output('md5sum /etc/lcc/credentials 2>/dev/null') || 'none', ' ')[0];

// Known clients that came with a new address (lcc-moves.uc).
if (fs.access('/etc/lcc/moves.uc'))
	out.moves = filter(split(read('/var/run/lcc-moves') || '', '\n'), (l) => length(l));

// Logical interfaces (networks) as netifd sees them.
out.interfaces = {};
for (let i in (conn.call('network.interface', 'dump') ?? {}).interface ?? [])
	out.interfaces[i.interface] = {
		up: i.up, device: i.l3_device ?? i.device, uptime: i.uptime,
		ipv4: map(i['ipv4-address'] ?? [], (a) => `${a.address}/${a.mask}`),
	};

// DHCP leases (the gateway) and the neighbour table.
out.leases = [];
let lf = fs.open('/tmp/dhcp.leases', 'r');
if (lf) {
	let line;
	while ((line = lf.read('line')) != null && line != '') {
		let f = split(trim(line), ' ');
		if (length(f) >= 4)
			push(out.leases, { expires: +f[0], mac: lc(f[1]), ip: f[2], name: f[3] == '*' ? null : f[3] });
	}
	lf.close();
}
function near() {
	let found = [], arp = fs.open('/proc/net/arp', 'r'), line;
	if (!arp)
		return found;
	arp.read('line');
	while ((line = arp.read('line')) != null && line != '') {
		let f = split(trim(line), /\s+/);
		if (length(f) >= 6 && f[2] != '0x0')
			push(found, { ip: f[0], mac: lc(f[3]), device: f[5] });
	}
	arp.close();
	return found;
}
out.neighbours = near();

// Packets each firewall rule has matched (fw4 counts every rule it writes).
out.rules = {};
if (fs.access('/usr/sbin/nft')) {
	let p = fs.popen('nft -j -t list table inet fw4 2>/dev/null', 'r');
	let doc = p ? json(p.read('all') || '{}') : {};
	p?.close();
	// Which list of addresses is in it (files/lcc-sets).
	if (fs.access('/etc/lcc/sets'))
		out.sets = {};
	for (let item in doc.nftables ?? []) {
		// Who is signed in, for the rules of a user: hardware address → seconds left.
		let who = item.set && match(item.set.name, /^who_(.+)$/);
		if (who) {
			let q = fs.popen(`nft -j list set inet fw4 ${item.set.name} 2>/dev/null`, 'r');
			let all = json(q?.read('all') || '{}');
			q?.close();
			(out.who ??= {})[who[1]] = {};
			for (let x in all.nftables ?? [])
				for (let e in x.set?.elem ?? [])
					out.who[who[1]][e?.elem?.val ?? e] = e?.elem?.expires ?? 0;
		}
		let r = item.rule, m = out.sets && item.counter && match(item.counter.name, /^lcc_(.+)_([0-9a-f]+)$/);
		if (m)
			out.sets[m[1]] = m[2];
		if (!r?.comment || !match(r.comment, /^!fw4: /))
			continue;
		let pk = 0;
		for (let e in r.expr ?? [])
			if (e.counter)
				pk = e.counter.packets;
		let name = substr(r.comment, 6);
		out.rules[name] = (out.rules[name] ?? 0) + pk;
	}
}

// Ports that are to be kept from each other, and a switch chip that cannot do it.
if (fs.access('/etc/lcc/alone.nft')) {
	out.not_apart = [];
	require('uci').cursor().foreach('network', 'device', (s) => {
		let is = s.isolate == '1' && trim(read(`/sys/class/net/${s.name}/brport/isolated`) || '');
		if (is === '0')
			push(out.not_apart, s.name);
	});
}

// Which names of apps the DNS has (files/lcc-apps).
if (fs.access('/etc/lcc/apps')) {
	out.apps = {};
	for (let k in fs.lsdir('/tmp/lcc-apps') ?? [])
		if (match(k, /^(no|go)_[0-9a-f]+$/))
			out.apps[k] = trim(read(`/tmp/lcc-apps/${k}`) || '');
}

// Whether the internet answers, and how fast: a link can be up and lead nowhere.
// Who is kept out: banned for good, paused with the seconds that are left.
if (want.cut) {
	let p = fs.popen('nft -j list table inet lcc 2>/dev/null', 'r');
	let doc = json(p?.read('all') || '{}');
	p?.close();
	out.cut = { banned: [], paused: {}, known: [] };
	for (let item in doc.nftables ?? []) {
		let s = item.set;
		if (!s || s.name == 'feature')
			continue;
		if (s.name == 'spent')                   // only where somebody has a time limit
			out.cut.spent = {};
		if (match(s.name, /^in_[0-9]+$/))        // who has passed the welcome page of this VLAN
			(out.cut.passed ??= {})[substr(s.name, 3)] = {};
		for (let e in s.elem ?? []) {
			let mac = e?.elem?.val ?? e;
			if (s.name in ['paused', 'spent'])
				out.cut[s.name][mac] = e?.elem?.expires ?? 0;
			else if (match(s.name, /^in_[0-9]+$/))
				out.cut.passed[substr(s.name, 3)][mac] = e?.elem?.expires ?? 0;
			else if (s.name in out.cut)
				push(out.cut[s.name], mac);
		}
	}
}

// The names that follow our address (ddns-scripts): what it sent, or its last complaint.
if (length(want.ddns)) {
	out.ddns = {};
	let up = int(split(read('/proc/uptime') || '0', '.')[0]);
	for (let id in want.ddns) {
		let text = match(id, /^[a-z0-9_]+$/) ? read(`/var/log/ddns/${id}.log`) : null;
		if (text == null)
			continue;
		let error = null;
		for (let line in split(text, '\n')) {
			let m = match(line, /(EMERG|ALERT|CRIT|ERROR) : (.*)$/);
			if (m)
				error = substr(m[2], 0, 200);
			else if (match(line, /Detect registered|successful/))
				error = null;
		}
		let sent = read(`/var/run/ddns/${id}.update`);
		out.ddns[id] = { ip: read(`/var/run/ddns/${id}.ip`) || null, ago: sent ? max(0, up - int(sent)) : null, error };
	}
}

// Who was heard over WireGuard, by key: other sites, phones, a provider. Never `dump`, it has our own key.
if (length(want.wg)) {
	out.wg = {};
	let set = read('/etc/config/network') || '';
	for (let face in want.wg) {
		// One that was never applied is not down.
		if (!match(face, /^[a-z0-9_]+$/) || index(set, `config interface '${face}'`) < 0)
			continue;
		let peers = {};
		for (let what in ['latest-handshakes', 'transfer']) {
			let p = fs.popen(`wg show ${face} ${what} 2>/dev/null`, 'r');
			for (let line = p.read('line'); length(line); line = p.read('line')) {
				let f = split(trim(line), '\t'), one = peers[f[0]] ??= {};
				if (what == 'transfer')
					one.rx = int(f[1]), one.tx = int(f[2]);
				else
					one.ago = int(f[1]) ? max(0, time() - int(f[1])) : null;
			}
			p.close();
		}
		out.wg[face] = peers;
	}
}

// Which of two lines to the internet is used, and which would do (lcc-lines).
if (fs.access('/var/run/lcc-lines'))
	out.lines = json(read('/var/run/lcc-lines') || 'null');

// Whether names on the internet are found, and how often that had to be mended (lcc-asks).
if (fs.access('/var/run/lcc-asks'))
	try { out.asks = json(read('/var/run/lcc-asks')); } catch (e) {}

if (length(want.probe)) {
	out.internet = { online: false };
	for (let a in want.probe) {
		if (!match(a, /^[0-9.]+$/))
			continue;
		let p = fs.popen(`ping -c 1 -W 2 ${a} 2>/dev/null`, 'r');
		let m = match(p?.read('all') ?? '', /time=([0-9.]+) ms/);
		p?.close();
		if (m) {
			out.internet = { online: true, ms: +m[1] };
			break;
		}
	}
}

// Bytes per device since nlbwmon began to count, [down, up] by MAC.
if (fs.access('/var/run/nlbwmon.sock')) {
	let p = fs.popen('nlbw -c json -g mac 2>/dev/null', 'r');
	let doc = json(p?.read('all') || '{}');
	p?.close();
	out.usage = {};
	for (let r in doc.data ?? [])
		out.usage[lc(r[0])] = [r[2], r[4]];
}

// Who is isolated here (apart.sh), with the seconds that are left, and which ports are off for it.
if (fs.access('/var/run/lcc-apart')) {
	let p = fs.popen('nft -j list table inet lcc_apart 2>/dev/null', 'r');
	let doc = json(p?.read('all') || '{}');
	p?.close();
	out.apart = { macs: {}, ports: {} };
	for (let item in doc.nftables ?? [])
		for (let e in item.set?.elem ?? [])
			out.apart.macs[e?.elem?.val ?? e] = e?.elem?.expires ?? 0;
	for (let f in fs.lsdir('/var/run/lcc-apart', 'port-*') ?? []) {
		let port = substr(f, 5);
		out.apart.ports[port] = !(int(trim(fs.readfile(`/sys/class/net/${port}/flags`) ?? '0x1'), 16) & 1);
	}
}

// The address that asks: whoever runs the controller is never isolated.
out.asker = split(getenv('SSH_CONNECTION') ?? '', ' ')[0] || null;

// Names looked up since the last poll: address → name → [asked, blocked, how often
// there was no such name, asked for something else than an address]. Read once, then
// gone from the device. Whoever asks for more than anybody can read is cut short.
// With the connections it also counts which addresses belong to a name.
const NAMES = '/tmp/lcc-names.log', EACH = 2000, ALL = 20000;
if (fs.access(NAMES)) {
	out.names = {};
	let answers = {};
	let f = fs.open(NAMES, 'r'), line, many = {}, all = 0;
	if (fs.access(NAMES + '.cut')) {
		out.names_cut = true;
		fs.unlink(NAMES + '.cut');
	}
	while ((line = f.read('line')) != null && line != '') {
		if (want.flows) {
			let a = match(line, / (reply|cached|config|\/[^ ]*) [^ ]+ is ([0-9a-f.:]+)\n?$/);
			if (a) {
				answers[a[2]] = true;
				continue;
			}
		}
		let m = match(line, /: [0-9]+ ([0-9a-f.:]+)\/[0-9]+ (query\[([A-Za-z0-9=]+)\]|config|reply|cached|\/[^ ]*) (<name unprintable>|[^ ]+) (from|is)( NXDOMAIN| 0\.0\.0\.0)?/);
		if (!m)
			continue;
		let asked = substr(m[2], 0, 5) == 'query', gone = m[2] == 'reply' || m[2] == 'cached';
		if (!asked && !m[6] || gone && m[6] != ' NXDOMAIN')
			continue;
		let of = (out.names[m[1]] ??= {}), name = lc(m[4]);
		if (!of[name]) {
			if ((many[m[1]] ??= 0) >= EACH)
				continue;
			if (all >= ALL) {
				out.names_cut = true;
				continue;
			}
			many[m[1]]++;
			all++;
		}
		let e = of[name] ??= [0, 0, 0, 0];
		if (gone)
			e[2]++;
		else if (!asked)
			e[1]++;
		else if (m[3] != 'A' && m[3] != 'AAAA' && m[3] != 'HTTPS')
			e[3]++;
		else if (m[3] == 'A')
			e[0]++;           // the same question comes once more for IPv6
		else
			e[0] ||= 1;
	}
	f.close();
	fs.writefile(NAMES, '');
	// Who came since the table was read would be an address without a device.
	let known = {};
	for (let n in out.neighbours)
		known[n.ip] = true;
	if (length(filter(keys(out.names), (a) => !known[a])))
		push(out.neighbours, ...filter(near(), (n) => !known[n.ip]));
	if (want.flows)
		out.answers = keys(answers);
}

// What is connected right now: address → "tcp <to> <port>" → [how many nobody
// answered, the ports it is called from …]. Only of those next to this device and
// of the given addresses (VPN); names and the time are not worth the words.
const FLOWS = '/proc/net/nf_conntrack', MOST = 10000;
if (want.flows) {
	let ours = {}, f = fs.open(FLOWS, 'r'), line, all = 0;
	for (let a in want.flows)
		ours[a] = true;
	for (let n in out.neighbours)
		ours[n.ip] = true;
	out.six = {};
	for (let l in split(output('ip -6 neigh show 2>/dev/null') ?? '', '\n')) {
		let m = match(l, /^([0-9a-f:]+) dev ([^ ]+) .*lladdr ([0-9a-f:]{17})/);
		if (m && substr(m[1], 0, 4) != 'fe80') {
			out.six[m[1]] = m[3];
			ours[m[1]] = true;
		}
	}
	out.flows = f ? {} : null;
	while (f && (line = f.read('line')) != null && line != '') {
		// Its own way comes first, then the one of the answers.
		let proto = match(line, /^[^ ]+ +[0-9]+ (tcp|udp) /)?.[1];
		let m = match(split(line, ' src=')[1] ?? '', /^([^ ]+) dst=([^ ]+) sport=([0-9]+) dport=([0-9]+)/);
		if (!proto || !m || m[4] == '53' || m[4] == '123')
			continue;
		let from = m[1], to = m[2];
		if (index(from, ':') >= 0) {
			from = arrtoip(iptoarr(from) ?? []) ?? from;     // written out in full there
			to = arrtoip(iptoarr(to) ?? []) ?? to;
		}
		if (!ours[from])
			continue;
		if (++all > MOST) {
			out.flows_cut = true;
			break;
		}
		let one = ((out.flows[from] ??= {})[`${proto} ${to} ${m[4]}`] ??= [0]);
		if (index(line, '[UNREPLIED]') >= 0)
			one[0]++;
		if (length(one) < 60)
			push(one, +m[3]);
	}
	f?.close();
}

print(sprintf('%J\n', out));
