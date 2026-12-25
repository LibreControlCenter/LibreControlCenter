'use strict';
// Managed by LibreControlCenter.
// Ports where somebody has to sign in (802.1X on a cable).
//
// netifd keeps such a port out of every network until it is told otherwise
// (`auth`), and hostapd asks whoever is plugged in. This one looks who got
// in, and opens the port into the network that login leads to. The next one
// who plugs in is asked again.
//
// /etc/lcc/ports.json: { "ports": [ { port, vlan, others, server, server_port,
// key, name, own } ] }. others: the VLAN for whoever does not sign in, 0 for
// none; own: the logins are the ones in /etc/lcc/credentials. And "split": the
// VLANs whose devices are apart.

import * as fs from 'fs';
import * as ubus from 'ubus';
import * as uloop from 'uloop';

const EVERY = 2000, SAID = '/var/run/lcc-ports.json', RUN = '/var/run/hostapd';
const PATIENCE = 15;        // seconds somebody has to sign in before the port is one for the others
const LOOK = 5;             // every so many rounds: is it still the same one, and still welcome?

const conf = json(fs.readfile('/etc/lcc/ports.json') ?? '{}');
const ports = (ARGV[0] == 'stop') ? [] : conf.ports ?? [];
const SPLIT = conf.split ?? [];
let was = {};
try { was = json(fs.readfile(SAID) ?? '{}'); } catch (e) { }
let conn = ubus.connect(null, 3), round = 0, said = null;

const log = (text) => system(['logger', '-t', 'lcc-ports', text]);
const clock = () => int(split(fs.readfile('/proc/uptime') ?? '0', '.')[0]);
const read = (port, what) => trim(fs.readfile(`/sys/class/net/${port}/${what}`) ?? '');

function output(cmd) {
	let p = fs.popen(cmd, 'r'), s = p?.read('all');
	p?.close();
	return s ?? '';
}

function conf_of(p) {
	return join('\n', ['driver=wired', `interface=${p.port}`, `ctrl_interface=${RUN}`, 'ieee8021x=1', 'use_pae_group_addr=1',
		'eap_reauth_period=3600', `nas_identifier=${p.name}`, `auth_server_addr=${p.server}`, `auth_server_port=${p.server_port}`,
		`auth_server_shared_secret=${p.key}`, 'logger_syslog=127', 'logger_syslog_level=2', '']);
}

// Closed first: a port that is open already does not change its network.
function put(port, vlan) {
	conn.call('network.device', 'set_state', { name: port, auth_status: false });
	if (vlan)
		conn.call('network.device', 'set_state', { name: port, auth_status: true, auth_vlans: [`${vlan}:u*`] });
	// Kept from the others in a network whose devices are apart, in the switch chip as well.
	let f = `/sys/class/net/${port}/brport/isolated`, want = (vlan in SPLIT) ? '1' : '0';
	if (fs.access(f) && trim(fs.readfile(f)) != want)
		fs.writefile(f, want);
}

function users() {
	let out = {}, now = time();
	for (let line in split(fs.readfile('/etc/lcc/credentials') ?? '', '\n')) {
		let m = match(line, /^user ([0-9]+) ([0-9]+) [A-Za-z0-9]+ (.+)$/);
		if (m && (!+m[1] || +m[1] > now))
			out[m[3]] = +m[2];
	}
	return out;
}

const who = (port, mac) => match(output(`hostapd_cli -p ${RUN} -i ${port} sta ${mac} 2>/dev/null`), /\ndot1xAuthSessionUserName=([^\n]*)/)?.[1] ?? '';
const out = (port, mac) => system(`hostapd_cli -p ${RUN} -i ${port} deauthenticate ${mac} >/dev/null 2>&1`);

let state = {};
for (let p in ports)
	state[p.port] = was[p.port] ?? { vlan: -1, user: null, mac: null, down: null, since: clock() };

// What hostapd should have. Whoever is in stays in when it starts anew.
function known(p, there) {
	let path = `/var/run/lcc-port-${p.port}.conf`, text = conf_of(p), same = fs.readfile(path) == text;
	if (there && same)
		return true;
	if (!same) {
		fs.writefile(path, '');
		fs.chmod(path, 0600);
		system(['chown', 'network:network', path]);      // hostapd's user
		fs.writefile(path, text);
	}
	if (there)
		conn.call('hostapd', 'config_remove', { iface: p.port });
	conn.call('hostapd', 'config_add', { iface: p.port, config: path });
	return false;
}

function look(p, there) {
	let s = state[p.port], down = read(p.port, 'carrier_down_count');
	if (down == '')                                // no such port, or not yet
		return;
	if (!known(p, there))
		return;
	let clients = conn.call(`hostapd.${p.port}`, 'get_clients')?.clients;
	if (!clients)
		return;
	// The cable was out: whoever comes now is somebody new.
	if (s.down != null && s.down != down) {
		for (let mac in keys(clients))
			out(p.port, mac);
		clients = {};
		if (s.user != null)
			log(`${p.port}: ${s.user || s.mac} is gone`);
		s.user = s.mac = null;
		s.since = clock();
	}
	s.down = down;
	let ins = filter(keys(clients), (m) => clients[m].authorized);
	if (s.mac && (clients[s.mac] && !clients[s.mac].authorized || !clients[s.mac] && length(ins)))
		s.user = s.mac = null;
	if (length(ins) && (!s.mac || clients[s.mac] && !(round % LOOK))) {
		let mac = s.mac ?? ins[0], user = who(p.port, mac);
		if (user != s.user || mac != s.mac)
			log(`${p.port}: ${user || mac} signed in`);
		s.mac = mac;
		s.user = user;
	}
	let vlan = 0;
	if (s.mac) {
		let theirs = p.own ? users()[s.user] : 0;
		if (theirs == null) {                      // revoked, or the time is over
			log(`${p.port}: ${s.user || s.mac} may not be here any more`);
			out(p.port, s.mac);
			s.user = s.mac = null;
			s.since = clock();
		} else
			vlan = theirs || p.vlan;
	}
	if (!s.mac && p.others && read(p.port, 'carrier') == '1' && clock() - s.since >= PATIENCE)
		vlan = p.others;
	let open = conn.call('network.device', 'status', { name: p.port })?.auth_status ?? false;
	if (vlan != s.vlan || open != !!vlan) {
		put(p.port, vlan);
		s.vlan = vlan;
	}
}

function tell() {
	let text = sprintf('%J', state);
	if (text != said && fs.writefile(SAID + '.new', text) != null && fs.rename(SAID + '.new', SAID))
		said = text;
}

function tick() {
	conn ??= ubus.connect(null, 3);
	let names = {};
	for (let o in conn?.list() ?? [])
		names[o] = true;
	if (names.hostapd) {
		for (let p in ports)
			look(p, names[`hostapd.${p.port}`]);
		tell();
	} else {
		conn = null;                               // may be the bus itself
		if (!(round % 15))
			system('pidof hostapd >/dev/null || /etc/init.d/wpad start >/dev/null 2>&1');
	}
	round++;
}

// Ports that do not ask any more.
for (let port in keys(was))
	if (!state[port]) {
		conn?.call('hostapd', 'config_remove', { iface: port });
		conn?.call('network.device', 'set_state', { name: port, auth_status: false });
		fs.unlink(`/var/run/lcc-port-${port}.conf`);
	}
if (!length(ports)) {
	fs.unlink(SAID);
	exit(0);
}

uloop.init();
let timer;
timer = uloop.timer(1, () => { timer.set(EVERY); tick(); });
uloop.run();
