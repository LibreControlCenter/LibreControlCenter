{%
'use strict';
// Managed by LibreControlCenter.
// In template mode: two closing braces side by side would end it.
// The page somebody new sees before the internet. uhttpd asks `handle_request`;
// cut.sh sends every web page there that is asked for without encryption, which
// is how a phone finds out that there is a page.
//
//   ucode -T welcome.uc restore          after a start: whoever has a voucher that still runs is in
//   ucode -T welcome.uc take             the vouchers from the controller, on stdin
//
// /etc/lcc/welcome.json      per VLAN: title, text, vouchers, hours, address, colour
// /etc/lcc/vouchers          <code> <vlan> <minutes> <devices> <to be used until, or 0>
// /etc/lcc/vouchers.used     <code> <first used> <mac>...

const fs = require('fs');
const LIST = '/etc/lcc/vouchers', USED = '/etc/lcc/vouchers.used';
const PORT = 2080;

const WORDS = {
	en: { go: 'Go online', code: 'Voucher', wrong: 'This voucher is not valid.', full: 'This voucher is in use on as many devices as it is for.',
	      over: 'This voucher has run out.', here: 'You are online.', accept: 'With "Go online" you accept this.', lost: 'Your device was not recognised. Join the Wi-Fi again.' },
	de: { go: 'Ins Internet', code: 'Gutschein', wrong: 'Dieser Gutschein gilt nicht.', full: 'Dieser Gutschein wird schon auf so vielen Geräten benutzt, wie er gilt.',
	      over: 'Dieser Gutschein ist abgelaufen.', here: 'Du bist online.', accept: 'Mit "Ins Internet" stimmst du dem zu.', lost: 'Dein Gerät wurde nicht erkannt. Verbinde dich noch einmal mit dem WLAN.' }
};

function lines(path) {
	return map(filter(split(fs.readfile(path) ?? '', '\n'), (l) => length(l)), (l) => split(l, ' '));
}

function vouchers() {
	let out = {};
	for (let v in lines(LIST))
		out[v[0]] = { vlan: v[1], minutes: +v[2], devices: +v[3], ends: +v[4] };
	return out;
}

function used() {
	let out = {};
	for (let u in lines(USED))
		out[u[0]] = { first: +u[1], macs: slice(u, 2) };
	return out;
}

// Whole or not at all.
function put(path, text) {
	if (fs.readfile(path) == text)
		return true;
	fs.writefile(path + '.new', text);
	fs.chmod(path + '.new', 0600);
	return fs.readfile(path + '.new') == text && fs.rename(path + '.new', path);
}

function keep(all) {
	return put(USED, join('', map(keys(all), (c) => `${c} ${all[c].first} ${join(' ', all[c].macs)}\n`)));
}

function locked(what) {
	let f = fs.open('/var/run/lcc-welcome.lock', 'w');
	f.lock('x');
	let got = what();
	f.close();
	return got;
}

const run = (args) => system(['/etc/lcc/cut.sh', ...args]) == 0;
// Somebody may have set the clock back meanwhile: never more than the voucher gives.
const left = (v, u) => min(v.minutes * 60, u.first + v.minutes * 60 - time());

// → the seconds it is good for, or which words say why not
function redeem(code, vlan, mac) {
	return locked(() => {
		let v = vouchers()[code], all = used(), u = all[code];
		if (!v || v.vlan != vlan)
			return 'wrong';
		if (!u) {
			if (v.ends && time() > v.ends)
				return 'over';
			u = all[code] = { first: time(), macs: [] };
		}
		if (left(v, u) <= 0)
			return 'over';
		if (!(mac in u.macs)) {
			if (length(u.macs) >= v.devices)
				return 'full';
			push(u.macs, mac);
			keep(all);
		}
		return left(v, u);
	});
}

function restore() {
	locked(() => {
		let all = vouchers(), was = used();
		for (let code, u in was)
			if (all[code] && left(all[code], u) > 0)
				run(['welcome', all[code].vlan, left(all[code], u), ...u.macs]);
	});
}

function take(text) {
	return locked(() => {
		let was = vouchers();
		if (!put(LIST, text))
			return false;
		let all = vouchers(), had = used(), gone = false;
		for (let code, u in had)
			if (!all[code]) {
				if (was[code])
					run(['unwelcome', was[code].vlan, ...u.macs]);
				delete had[code];
				gone = true;
			}
		return gone ? keep(had) : true;
	});
}

const plain = (s) => replace(replace(replace(replace(s ?? '', '&', '&amp;'), '<', '&lt;'), '>', '&gt;'), '"', '&quot;');

function page(n, w, said, online) {
	let text = join('', map(split(n.text ?? '', /\n\s*\n/), (p) => length(trim(p)) ? `<p>${replace(plain(trim(p)), '\n', '<br>')}</p>` : ''));
	let form = online ? `<p class="said">${w.here}</p>` : `<form method="post" action="/">
${n.vouchers ? `<label>${w.code}<input name="code" autocomplete="off" autocapitalize="characters" spellcheck="false" required></label>` : ''}
${said ? `<p class="said" role="alert">${said}</p>` : ''}
<button name="ok" value="1">${w.go}</button>
${length(text) ? `<small>${plain(w.accept)}</small>` : ''}
</form>`;
	return `<!doctype html>
<html><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1"><title>${plain(n.title)}</title>
<style>
:root{color-scheme:light dark;--c:${n.color} }
body{margin:0;font:17px/1.5 system-ui,sans-serif;background:#fff;color:#1b1d1f}
main{max-width:26rem;margin:0 auto;padding:12vh 1.5rem 3rem;border-top:.5rem solid var(--c)}
h1{font-size:1.9rem;line-height:1.15;margin:0 0 1.2rem;font-weight:650}
p{margin:0 0 1rem}
form{margin-top:1.8rem}
label{display:block;font-size:.95rem;margin-bottom:1rem}
input{display:block;box-sizing:border-box;width:100%;margin-top:.3rem;padding:.7rem .8rem;font:600 1.4rem ui-monospace,monospace;letter-spacing:.12em;text-transform:uppercase;border:1.5px solid #8a8f94;border-radius:.4rem;background:transparent;color:inherit}
button{width:100%;padding:.9rem;font:600 1.1rem system-ui,sans-serif;border:0;border-radius:.4rem;background:#1b1d1f;color:#fff}
small{display:block;margin-top:.8rem;opacity:.75}
.said{font-weight:600}
@media(prefers-color-scheme:dark){body{background:#15171a;color:#eceef0}button{background:#eceef0;color:#15171a} }
</style></head><body><main><h1>${plain(n.title)}</h1>
${text}${form}</main></body></html>
`;
}

function answer(status, type, body, more) {
	uhttpd.send(`Status: ${status}\r\nContent-Type: ${type}\r\nCache-Control: no-store\r\n${more ?? ''}\r\n`, body);
}

global.handle_request = function(env) {
	let who = env.REMOTE_ADDR, mac, vlan;
	for (let l in split(fs.readfile('/proc/net/arp') ?? '', '\n')) {
		let m = match(l, /^([0-9.]+) +0x[0-9a-f]+ +0x[0-9a-f]+ +([0-9a-f:]{17}) .* br-lan\.([0-9]+)$/);
		if (m && m[1] == who)
			mac = m[2], vlan = m[3];
	}
	let n = json(fs.readfile('/etc/lcc/welcome.json') ?? '{}')[vlan];
	if (!n)
		return answer('404 Not Found', 'text/plain', 'Nothing here.\n');
	let w = WORDS[match(env.HTTP_ACCEPT_LANGUAGE ?? env.headers?.['accept-language'] ?? '', /^de/) ? 'de' : 'en'];
	let host = env.HTTP_HOST ?? env.headers?.host, own = `${n.address}:${PORT}`;
	if (host != own)
		return answer('302 Found', 'text/plain', '', `Location: http://${own}/\r\n`);
	let is = system(`nft get element inet lcc in_${vlan} '{ ${mac} }' >/dev/null 2>&1`) == 0, said;
	if (env.REQUEST_METHOD == 'POST' && !is) {
		let body = '', part;
		while (length(body) < 2000 && (part = uhttpd.recv(1000)) != null && length(part))
			body += part;
		let secs = n.hours * 3600;
		if (n.vouchers) {
			let code = match(body, /(^|&)code=([^&]*)/)?.[2] ?? '';
			secs = redeem(uc(replace(replace(code, /%[0-9A-Fa-f]{2}/g, ''), /[^A-Za-z0-9]/g, '')), vlan, mac);
		}
		if (type(secs) == 'string')
			said = w[secs];
		else
			is = run(['welcome', vlan, secs, mac]);
	}
	answer('200 OK', 'text/html; charset=utf-8', page(n, w, said, is));
};

if (global.ARGV?.[0] == 'restore')
	restore();
else if (global.ARGV?.[0] == 'take')
	print(take(fs.stdin.read('all') ?? '') ? 'done\n' : 'no space left\n');
%}
