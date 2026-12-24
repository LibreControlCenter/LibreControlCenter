'use strict';
// Managed by LibreControlCenter.
// Wi-Fis that are only on at certain hours. /etc/lcc/hours, a line for each:
//   <section> <days> <start> <stop>      wifi_guest_2g mon,tue 07:00 22:00
// A window belongs to the day it begins on; one that ends before it begins
// runs into the next day. A section with several lines is on in any of them.
//
// After a power cut the clock starts anywhere. /var/run/lcc-clock says when
// somebody who knows the time told it: a time server, or the controller
// (seconds since the start, and the time then). Until then these Wi-Fis are on:
// better one too many than nobody getting in.
import * as fs from 'fs';
import { cursor } from 'uci';

// Not while the controller is at work here: what it is changing is not
// confirmed yet, and it calls this itself when it is through.
if (ARGV[0] == 'watch' && (fs.access('/etc/lcc-apply/open') || fs.access('/etc/lcc-apply/undo')))
	exit(0);

function clock() {
	let m = match(fs.readfile('/var/run/lcc-clock') ?? '', /^([0-9]+) ([0-9]+)/);
	return m ? int(m[2]) + int(fs.readfile('/proc/uptime')) - int(m[1]) : null;
}

const DAYS = ['sun', 'mon', 'tue', 'wed', 'thu', 'fri', 'sat'];
const sure = clock(), t = localtime(sure ?? time()), now = sprintf('%02d:%02d', t.hour, t.min), today = DAYS[t.wday % 7], before = DAYS[(t.wday + 6) % 7];
let on = {};
for (let line in split(fs.readfile('/etc/lcc/hours') ?? '', '\n')) {
	let m = match(line, /^([A-Za-z0-9_]+) ([a-z,]+) ([0-9:]+) ([0-9:]+)$/);
	if (!m)
		continue;
	let days = split(m[2], ','), start = m[3], stop = m[4];
	on[m[1]] ||= sure == null ? true : start < stop ? (today in days && now >= start && now < stop)
		: (today in days && now >= start) || (before in days && now < stop);
}

let uci = cursor(), changed = 0;
for (let section, open in on) {
	let want = open ? '0' : '1';
	if (uci.get('wireless', section) == null || (uci.get('wireless', section, 'disabled') ?? '0') == want)
		continue;
	uci.set('wireless', section, 'disabled', want);
	system(['logger', '-t', 'lcc-hours', `${section} ${open ? 'on' : 'off'}`]);
	changed++;
}
if (changed) {
	uci.commit('wireless');
	system('wifi reload');
}
