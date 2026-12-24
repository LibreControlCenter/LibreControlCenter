// What the radios of this device hear, once. Read only: nothing is changed,
// but a radio leaves its channel for a few seconds while it listens.
import { connect } from 'ubus';
import { popen } from 'fs';
let conn = connect(null, 60), out = { radios: [] };
const FROM = { '2g': 2400, '5g': 5000, '6g': 5925, '60g': 57000 }, TO = { '2g': 2500, '5g': 5925, '6g': 7200, '60g': 71000 };
let ask = (what, dev) => conn.call('iwinfo', what, { device: dev });
// How strong each channel may send here, in dBm: the country says, and not the same for all.
let strength = (phy) => {
	let out = {}, ch = null, p = match(phy ?? '', /^[a-z0-9]+$/) ? popen(`iw phy ${phy} channels 2>/dev/null`) : null;
	for (let l = p?.read('line'); length(l); l = p.read('line')) {
		ch = match(l, /MHz \[([0-9]+)\]/)?.[1] ?? ch;
		let dbm = match(l, /TX power: ([0-9.]+)/)?.[1];
		if (ch && dbm)
			out[ch] = +dbm;
	}
	p?.close();
	return out;
};
for (let name, r in conn.call('network.wireless', 'status') ?? {}) {
	let one = { name, band: r.config?.band, up: r.up, neighbours: [] }, iface = null;
	let mine = (x) => x.mhz == null || (x.mhz >= FROM[one.band] && x.mhz < TO[one.band]);
	for (let i in r.interfaces ?? [])
		iface ??= i.ifname;
	if (iface) {
		let info = ask('info', iface) ?? {};
		one.channel = info.channel;
		one.htmode = info.htmode;
		one.power = strength(info.phy);
		one.most = r.config?.txpower;
		one.channels = map(filter(ask('freqlist', iface)?.results ?? [], (f) => !f.restricted && mine(f)), (f) => f.channel);
		let seen = ask('scan', iface);
		one.error = seen ? null : (conn.error() ?? 'no answer');
		for (let n in filter(seen?.results ?? [], mine))
			push(one.neighbours, { ssid: n.ssid, bssid: n.bssid, channel: n.channel, signal: n.signal, open: !n.encryption?.enabled,
				width: n.ht_operation?.channel_width, side: n.ht_operation?.secondary_channel_offset,
				vht: n.vht_operation, he: n.he_operation, eht: n.eht_operation });
		one.survey = map(filter(ask('survey', iface)?.results ?? [], mine), (s) => ({ mhz: s.mhz, noise: s.noise, active: s.active_time, busy: s.busy_time }));
	}
	push(out.radios, one);
}
print(out);
