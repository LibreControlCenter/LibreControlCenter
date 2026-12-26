'use strict';
// Managed by LibreControlCenter.
// Who may join this device's Wi-Fi, besides the ones with its main password.
//
// /etc/lcc/credentials comes from the controller, a line for each:
//   key <wlan> <until> <vlan> <id> <password>   an individual password
//   user <until> <vlan> <mark> <name>           a login of the RADIUS server; the mark
//                                               is another one after a renewal
//   eap <section>                               a wifi-iface that server decides about
//   +<file> <line>                              what goes to /etc/lcc/radius/<file>
// until: seconds since 1970, 0 for none; vlan: 0 for the Wi-Fi's own network.
//
// hostapd drops whoever joined with a password that is gone. Everybody else
// who should not be there any more, or belongs to another network now, is
// thrown out here.

import * as fs from 'fs';
import * as ubus from 'ubus';
import { cursor } from 'uci';

const RUN = '/var/run/hostapd', RADIUS = '/etc/lcc/radius', MARKS = '/var/run/lcc-marks';
const now = time(), uci = cursor();
let keys = {}, byid = {}, users = {}, marks = {}, eap = {}, files = {};

for (let line in split(fs.readfile('/etc/lcc/credentials') ?? '', '\n')) {
	let m;
	if ((m = match(line, /^key ([a-z0-9_]+) ([0-9]+) ([0-9]+) ([A-Za-z0-9]+) (.+)$/))) {
		if (+m[2] && +m[2] <= now)
			continue;
		push(keys[m[1]] ??= [], `${+m[3] ? `vlanid=${m[3]} ` : ''}keyid=${m[4]} 00:00:00:00:00:00 ${m[5]}\n`);
		byid[m[4]] = +m[3];
	} else if ((m = match(line, /^user ([0-9]+) ([0-9]+) ([A-Za-z0-9]+) (.+)$/))) {
		if (!+m[1] || +m[1] > now)
			users[m[4]] = +m[2], marks[m[4]] = m[3];
	} else if ((m = match(line, /^eap ([A-Za-z0-9_]+)$/)))
		eap[m[1]] = true;
	else if ((m = match(line, /^\+([a-z.]+) ?(.*)$/)))
		files[m[1]] = (files[m[1]] ?? '') + m[2] + '\n';
}

function output(cmd) {
	let p = fs.popen(cmd, 'r');
	let s = p?.read('all');
	p?.close();
	return s ?? '';
}

// Whole or not at all, and only when it is another one.
function put(path, text, owner) {
	if (fs.readfile(path) == text)
		return false;
	fs.writefile(path + '.new', text);
	if (fs.readfile(path + '.new') != text) {      // no space left
		fs.unlink(path + '.new');
		return false;
	}
	fs.chmod(path + '.new', 0600);
	if (owner)
		system(`chown ${owner} ${path}.new 2>/dev/null`);
	return fs.rename(path + '.new', path);
}

let changed = {};
uci.foreach('wireless', 'wifi-iface', (s) => {
	let m = match(s.wpa_psk_file ?? '', /^\/var\/run\/lcc-([a-z0-9_]+)\.psk$/);
	if (m && !(m[1] in changed))
		changed[m[1]] = put(m[0], join('', keys[m[1]] ?? []), 'network:network');      // hostapd's user
});

if (length(files)) {
	fs.mkdir(RADIUS, 0700);
	let any = false;
	for (let name, text in files)
		any = put(`${RADIUS}/${name}`, text) || any;
	if (any && fs.access('/etc/init.d/radiusd') && fs.access(`${RADIUS}/radiusd.conf`))
		system('/etc/init.d/radiusd restart >/dev/null 2>&1');
}

// Whoever joined with what somebody had before a renewal has to join again.
let before = {};
try { before = json(fs.readfile(MARKS) ?? '{}'); } catch (e) { }
put(MARKS, sprintf('%J', marks));

for (let radio in values(ubus.connect()?.call('network.wireless', 'status') ?? {})) {
	for (let i in radio.interfaces ?? []) {
		let m = match(i.config?.wpa_psk_file ?? '', /^\/var\/run\/lcc-([a-z0-9_]+)\.psk$/);
		if (!i.ifname || !match(i.ifname, /^[A-Za-z0-9_.-]+$/) || !(m || eap[i.section]))
			continue;
		let cli = `hostapd_cli -p ${RUN} -i ${i.ifname}`;
		if (m && changed[m[1]])
			system(`${cli} reload_wpa_psk >/dev/null 2>&1`);
		let mac, all = {}, twice = false;
		let part = (line) => {
			let kv = match(line, /^([A-Za-z0-9_]+)=(.*)$/);
			if (mac && kv)
				all[mac][kv[1]] ??= kv[2];
		};
		for (let line in split(output(`${cli} all_sta 2>/dev/null`), '\n'))
			if (match(line, /^([0-9a-f]{2}:){5}[0-9a-f]{2}$/)) {
				twice ||= !!all[line];
				all[mac = line] = {};
			} else
				part(line);
		// A name with line breaks in it can look like another station (monitor.uc).
		if (twice)
			for (mac in keys(all)) {
				all[mac] = {};
				for (let line in split(output(`${cli} sta ${mac} 2>/dev/null`), '\n'))
					part(line);
			}
		for (let mac, s in all) {
			if (index(s.flags ?? '', '[AUTHORIZED]') < 0)
				continue;
			let user = s.dot1xAuthSessionUserName ?? '', renewed = eap[i.section] && before[user] && before[user] != marks[user];
			let vlan = eap[i.section] ? users[user] : s.keyid ? byid[s.keyid] : +(s.vlan_id ?? 0);
			if (vlan == null || renewed || (+(i.config.dynamic_vlan ?? 0) && vlan != +(s.vlan_id ?? 0)))
				system(`${cli} deauthenticate ${mac} >/dev/null 2>&1`);
		}
	}
}
