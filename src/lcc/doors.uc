'use strict';
// Which of these ports are open at these addresses: {"at": [...], "ports": [...]}.
// It only connects and hangs up again, and sends nothing. One line of JSON:
// address → [whether it answered at all, the open ports …].

import * as socket from 'socket';

const want = json(ARGV[0]), AT_ONCE = 120, WAIT = 1500;
let out = {}, jobs = [];
// Not all doors of one device at the same moment: some are easily upset.
for (let p in want.ports)
	for (let a in want.at)
		push(jobs, [ a, p ]);
for (let a in want.at)
	out[a] = [ false ];

const began = clock(true);
function ms() {
	let t = clock(true);
	return (t[0] - began[0]) * 1000 + (t[1] - began[1]) / 1000000;
}

let open = [];
while (length(jobs) || length(open)) {
	while (length(jobs) && length(open) < AT_ONCE) {
		let j = shift(jobs), s = socket.create(socket.AF_INET, socket.SOCK_STREAM | socket.SOCK_NONBLOCK);
		if (!s)
			break;
		s.connect(j[0], j[1]);
		push(open, { s, at: j[0], port: j[1], until: ms() + WAIT });
	}
	let ready = socket.poll(100, ...map(open, (o) => [ o.s, socket.POLLOUT ])) ?? [];
	let now = ms(), left = [];
	for (let i, o in open) {
		let r = ready[i]?.[1] ?? 0;
		if (r) {
			// Refused is an answer as well.
			if (o.s.peername()) {
				out[o.at][0] = true;
				push(out[o.at], o.port);
			}
			else if (r & socket.POLLHUP) {
				out[o.at][0] = true;
			}
			o.s.close();
		}
		else if (now > o.until) {
			o.s.close();
		}
		else {
			push(left, o);
		}
	}
	open = left;
}
print(sprintf('%J\n', out));
