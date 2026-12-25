// What the site means, worked out from its JSON: addresses, who reaches whom,
// and the smallest set of changes that gets from one site to another.
// Pure functions, no DOM: tests/net.test.mjs runs them under node.
import { tr } from "./lang.js";

export const list = (v) => (v === undefined || v === null ? [] : Array.isArray(v) ? v : [v]);
export const clone = (o) => (o === undefined ? undefined : JSON.parse(JSON.stringify(o)));
export const slug = (s) =>
  String(s)
    .toLowerCase()
    .replace(/[^a-z0-9]+/g, "_")
    .replace(/^[^a-z]+|_+$/g, "") || "x";

// --- addresses ------------------------------------------------------------------

export const toInt = (ip) => {
  const p = String(ip).trim().split(".");
  if (p.length !== 4 || p.some((x) => !/^\d{1,3}$/.test(x) || +x > 255)) return null;
  return p.reduce((n, x) => n * 256 + +x, 0);
};
export const toIp = (n) => [24, 16, 8, 0].map((s) => Math.floor(n / 2 ** s) % 256).join(".");

// {base, size, router, prefix}: offsets in the site count from `base`.
export function subnet(net) {
  const [ip, len] = net.address.split("/");
  const size = 2 ** (32 - +len),
    router = Number(toInt(ip));
  return { base: router - (router % size), size, router, prefix: +len };
}
export const ipAt = (net, offset) => toIp(subnet(net).base + offset);
export const pool = (net) => {
  if (net.dhcp === null) return null;
  const d = { start: 100, limit: 150, ...(net.dhcp || {}) };
  return { first: d.start, last: Math.min(d.start + d.limit - 1, subnet(net).size - 2) };
};
// A pool that fits: the usual one in a /24 (left out of the site), else what lies behind the first two fifths.
export const fitPool = (address) => {
  const { size, prefix } = subnet({ address });
  if (prefix === 24) return undefined;
  const start = Math.max(2, Math.floor(size * 0.4));
  return { start, limit: size - 1 - start };
};
export const overlaps = (a, b) => {
  const x = subnet(a),
    y = subnet(b);
  return x.base < y.base + y.size && y.base < x.base + x.size;
};

// offset → who has it: "router", "client:<name>", "device:<name>"
export function taken(doc, net) {
  const s = subnet(net),
    out = new Map([[s.router - s.base, { kind: "router", name: tr("the router") }]]);
  for (const c of doc.clients || []) if (c.network === net.name) out.set(c.host, { kind: "client", name: c.name });
  if (net.name === doc.management_network)
    for (const d of doc.devices)
      if (d.role !== "gateway") out.set(Number(toInt(d.address)) - s.base, { kind: "device", name: d.name });
  return out;
}

// Where a client is. What the devices see (`live`, worked out by the server)
// comes before what it is set up for; both differ until it joins the right
// Wi-Fi or port. Everything that asks this asks here.
export const macsIn = (c) => [c.mac, ...(c.macs || [])].map((m) => m.toLowerCase());
export const seenAs = (live, c) => {
  const macs = macsIn(c),
    all = (live || {}).clients || [];
  // Its own address first, then one it was recognised under.
  return all.find((l) => macs.includes(l.mac)) || all.find((l) => l.moved && l.name === c.name) || null;
};
export const placeOf = (doc, live, c, l = seenAs(live, c)) =>
  l && l.network && doc.networks.some((n) => n.name === l.network) ? l.network : c.network;

// Free for a fixed address: in the subnet, nobody's, and not handed out by DHCP.
export function isFree(doc, net, offset, self, all = taken(doc, net)) {
  const p = pool(net);
  if (!(offset >= 1 && offset <= subnet(net).size - 2)) return false;
  if (p && offset >= p.first && offset <= p.last) return false;
  const t = all.get(offset);
  return !t || (t.kind === "client" && t.name === self);
}
export function nextFree(doc, net, from = 1, step = 1, self) {
  const last = subnet(net).size - 2,
    all = taken(doc, net),
    p = pool(net);
  for (let i = 0, o = from; i < last; i++, o += step) {
    if (p && o >= p.first && o <= p.last) o = step > 0 ? p.last + 1 : p.first - 1;
    if (o > last) o = 1;
    if (o < 1) o = last;
    if (isFree(doc, net, o, self, all)) return o;
  }
  return null;
}
// The first free address after the fixed ones already there.
export function suggest(doc, net) {
  const used = [...taken(doc, net)].filter(([, t]) => t.kind === "client").map(([o]) => o);
  return nextFree(doc, net, used.length ? Math.max(...used) + 1 : 10) ?? nextFree(doc, net);
}

// --- who reaches whom, in fw4's order: rules, then forwardings, then the zone --------

const isFull = (p) => !p.length || p.includes("all") || (p.includes("tcp") && p.includes("udp"));
const pingOnly = (r) => list(r.proto).length > 0 && list(r.proto).every((p) => /icmp/.test(p));
export const off = (r) => r.enabled === 0 || r.enabled === "0";
export const timed = (r) =>
  ["start_time", "stop_time", "weekdays", "monthdays", "start_date", "stop_date"].some((k) => list(r[k]).length);
// By a website, a user, a country or a list: nobody can say here who that is.
export const narrow = (r) => ["dest_name", "src_user", "src_list", "dest_list"].some((k) => list(r[k]).length);
// About particular devices, ports or hours: an exception, not the general answer.
export const special = (r) =>
  narrow(r) ||
  [r.src_mac, r.src_ip, r.dest_ip, r.dest_port, r.src_port].some((v) => list(v).length) ||
  !isFull(list(r.proto)) ||
  timed(r);

// The devices behind "@name": one, or everybody in a group.
export const members = (doc, v) => {
  const n = String(v).replace(/^@/, ""),
    g = (doc.groups || []).find((x) => x.name === n);
  return g ? g.members : [n];
};
const hits = (doc, vals, who) =>
  !vals.length || (!!who && vals.some((v) => String(v).startsWith("@") && members(doc, v).includes(who)));

// from {net, name?}, to {net, name?}; net "wan" is the internet.
// → {ok, why: same|isolated|apart|rule|open|zone, rule?, some: [rules that let part of it through]}
export function reach(doc, from, to) {
  const inside = from.net === to.net && doc.networks.find((n) => n.name === from.net),
    through = !!inside && inside.apart === "rules";
  if (inside && inside.apart === "on") return { ok: false, why: "apart", some: [] };
  if (from.net === to.net && !through) {
    const wl = ((doc.wifi || {}).wlans || []).find((w) => w.network === from.net && w.isolate);
    return wl ? { ok: false, why: "isolated", wlan: wl, some: [] } : { ok: true, why: "same", some: [] };
  }
  const some = [],
    fw = doc.firewall || {};
  for (const r of fw.rules || []) {
    if (off(r) || (r.src !== from.net && r.src !== "*") || (r.dest !== to.net && r.dest !== "*") || pingOnly(r))
      continue;
    if (!hits(doc, [...list(r.src_mac), ...list(r.src_ip)], from.name) || !hits(doc, list(r.dest_ip), to.name))
      continue;
    if (list(r.dest_port).length || list(r.src_port).length || !isFull(list(r.proto)) || timed(r) || narrow(r)) {
      some.push(r);
      continue;
    }
    return { ok: r.target === "ACCEPT", why: "rule", rule: r, some };
  }
  if (through) return { ok: (inside.zone || {}).forward === "ACCEPT", why: "apart", some };
  if ((fw.forwardings || []).some((f) => f.src === from.net && f.dest === to.net))
    return { ok: true, why: "open", some };
  return { ok: false, why: "zone", some };
}

// --- ads and names, for some different from everybody --------------------------------

// Whether ads are blocked for "@client", "@group" or a network, while they are
// blocked at all: the closest answer counts.
export function adsFor(doc, who) {
  const sp = (doc.dns || {}).special || [],
    own = sp.find((x) => x.who === who);
  if (own) return own.ads !== false;
  const c = who.startsWith("@") && (doc.clients || []).find((x) => "@" + x.name === who);
  if (!c) return true;
  const up =
    sp.find((x) => (doc.groups || []).some((g) => "@" + g.name === x.who && g.members.includes(c.name))) ||
    sp.find((x) => x.who === c.network);
  return !up || up.ads !== false;
}
// What somebody is not to reach (apps, kinds of websites, names), or is on purpose.
const blocks = (e) => e.open || ["apps", "categories", "blocked"].some((k) => list(e[k]).length);
// The list without what it says about ads and servers.
export function sameAds(doc) {
  const left = ((doc.dns || {}).special || []).filter(blocks).map(({ ads, servers, ...e }) => e);
  if (left.length) doc.dns.special = left;
  else delete (doc.dns || {}).special;
}
// The list with one of them set; an entry that says nothing any more goes.
export function setFor(doc, who, patch) {
  const dns = (doc.dns ||= {}),
    sp = dns.special || [],
    e = { ...(sp.find((x) => x.who === who) || { who }), ...patch };
  const rest = sp.filter((x) => x.who !== who);
  if (!list(e.servers).length) delete e.servers;
  dns.special = rest;
  if (e.ads !== false && adsFor(doc, who)) delete e.ads;
  if (e.ads !== undefined || e.servers || blocks(e)) dns.special = [...rest, e];
  if (!dns.special.length) delete dns.special;
  return doc;
}
// Blocked for these alone.
export function adsOnly(doc, whos) {
  for (const n of doc.networks) setFor(doc, n.name, { ads: whos.includes(n.name) });
  for (const x of [...((doc.dns || {}).special || [])])
    if (x.who.startsWith("@") && !whos.includes(x.who)) setFor(doc, x.who, { ads: undefined });
  for (const w of whos) setFor(doc, w, { ads: true });
  return doc;
}

// --- making it so ---------------------------------------------------------------------

function freeId(doc, wanted) {
  const ids = new Set(
    [...((doc.firewall || {}).rules || []), ...((doc.firewall || {}).redirects || [])].map((r) => r.id),
  );
  let id = wanted;
  for (let i = 2; ids.has(id); i++) id = `${wanted}_${i}`;
  return id;
}
export const newRuleId = (doc, name) => freeId(doc, slug(name));

const only = (v, what) => list(v).length === 1 && list(v)[0] === what;

// One device to the internet, a network or another device (either end may be a
// whole network, but not both). Changes `doc`; true when reach() then says so.
export function setReach(doc, from, to, allow) {
  const fw = (doc.firewall ||= {}),
    rules = (fw.rules ||= []);
  const src = from.name && "@" + from.name,
    dest = to.name && "@" + to.name;
  const exact = (r) =>
    r.src === from.net &&
    r.dest === to.net &&
    !list(r.dest_port).length &&
    !timed(r) &&
    !narrow(r) &&
    (src
      ? (only(r.src_mac, src) && !list(r.src_ip).length) || (only(r.src_ip, src) && !list(r.src_mac).length)
      : !list(r.src_mac).length && !list(r.src_ip).length) &&
    (dest ? only(r.dest_ip, dest) : !list(r.dest_ip).length);
  for (let i = 0; i < 6; i++) {
    const now = reach(doc, from, to);
    if (now.ok === allow) return true;
    if (["same", "isolated", "apart"].includes(now.why)) return false;
    if (now.rule && exact(now.rule)) {
      rules.splice(rules.indexOf(now.rule), 1);
      continue;
    }
    const name = `${allow ? tr("Allow") : tr("Block")}-${from.name || from.net}-${to.name || (to.net === "wan" ? "internet" : to.net)}`;
    const rule = { id: newRuleId(doc, name), name, src: from.net, dest: to.net };
    if (src) rule.src_mac = [src];
    if (dest) rule.dest_ip = [dest];
    rule.target = allow ? "ACCEPT" : "REJECT";
    rules.splice(now.rule ? rules.indexOf(now.rule) : rules.length, 0, rule);
  }
  return reach(doc, from, to).ok === allow;
}

// A whole network to another one or to the internet.
export function setNetReach(doc, src, dest, allow) {
  const fw = (doc.firewall ||= {}),
    rules = (fw.rules ||= []);
  for (const r of rules) {
    if (r.src !== src || r.dest !== dest || special(r)) continue;
    if ((r.target === "ACCEPT") === allow) delete r.enabled;
    else r.enabled = 0;
  }
  fw.forwardings ||= [];
  const i = fw.forwardings.findIndex((f) => f.src === src && f.dest === dest);
  if (allow && i < 0) fw.forwardings.push({ src, dest });
  if (!allow && i >= 0) fw.forwardings.splice(i, 1);
  return reach(doc, { net: src }, { net: dest }).ok === allow;
}

// Services a router offers its networks, by the names everybody uses. What a
// zone's own policy keeps out needs a rule; without the first two a device
// joins and gets no address, or no names. Any other protocol and port works
// the same way, this list only saves the typing.
export const SERVICES = [
  { id: "dhcp", label: "DHCP", sub: tr("IPv4 addresses"), rule: { proto: "udp", dest_port: 67, family: "ipv4" } },
  { id: "dns", label: "DNS", sub: tr("name lookups"), rule: { proto: ["tcp", "udp"], dest_port: 53 } },
  { id: "ping", label: "Ping", sub: "ICMP echo", rule: { proto: "icmp", icmp_type: ["echo-request"], family: "ipv4" } },
  { id: "ntp", label: "NTP", sub: "time", rule: { proto: "udp", dest_port: 123 } },
  { id: "dhcpv6", label: "DHCPv6", sub: tr("IPv6 addresses"), rule: { proto: "udp", dest_port: 547, family: "ipv6" } },
  {
    id: "icmpv6",
    label: "ICMPv6",
    sub: tr("IPv6 router and neighbour discovery"),
    rule: {
      proto: "icmp",
      icmp_type: ["echo-request", "router-solicitation", "neighbour-solicitation", "neighbour-advertisement"],
      family: "ipv6",
    },
  },
  { id: "mdns", label: "mDNS", sub: tr("AirPlay, Cast, printers"), rule: { proto: "udp", dest_port: 5353 } },
  { id: "ssdp", label: "SSDP", sub: tr("UPnP discovery"), rule: { proto: "udp", dest_port: 1900 } },
  { id: "ssh", label: "SSH", sub: tr("command line"), rule: { proto: "tcp", dest_port: 22 } },
  { id: "web", label: tr("HTTP and HTTPS"), sub: tr("web interface"), rule: { proto: "tcp", dest_port: [80, 443] } },
  { id: "snmp", label: "SNMP", sub: tr("monitoring"), rule: { proto: "udp", dest_port: 161 } },
  { id: "metrics", label: tr("Prometheus exporter"), sub: tr("monitoring"), rule: { proto: "tcp", dest_port: 9100 } },
  { id: "syslog", label: "Syslog", sub: tr("logs of other devices"), rule: { proto: "udp", dest_port: 514 } },
  { id: "radius", label: "RADIUS", sub: tr("logins"), rule: { proto: "udp", dest_port: [1812, 1813] } },
  { id: "mqtt", label: "MQTT", sub: tr("messages"), rule: { proto: "tcp", dest_port: 1883 } },
  { id: "tftp", label: "TFTP", sub: tr("network boot"), rule: { proto: "udp", dest_port: 69 } },
  { id: "smb", label: "SMB", sub: tr("file shares"), rule: { proto: "tcp", dest_port: 445 } },
  { id: "wireguard", label: "WireGuard", sub: "VPN", rule: { proto: "udp", dest_port: 51820 } },
  { id: "ipsec", label: "IPsec", sub: "VPN", rule: { proto: "udp", dest_port: [500, 4500] } },
  { id: "openvpn", label: "OpenVPN", sub: "VPN", rule: { proto: "udp", dest_port: 1194 } },
  { id: "iperf", label: "iperf3", sub: tr("speed test"), rule: { proto: ["tcp", "udp"], dest_port: 5201 } },
];
const setOf = (v) => list(v).map(String).sort().join();
const protos = (r) => setOf(list(r.proto).map((p) => (p === "icmpv6" ? "icmp" : p)));
const serves = (r, s) =>
  protos(r) === protos(s.rule) &&
  setOf(r.dest_port) === setOf(s.rule.dest_port) &&
  !list(r.src_port).length &&
  (protos(r) !== "icmp" ||
    ((r.family === "ipv6") === (s.rule.family === "ipv6") &&
      (!list(r.icmp_type).length || list(r.icmp_type).includes("echo-request")))) &&
  !(r.family && s.rule.family && r.family !== s.rule.family);
// The one a rule is about, if it has a name.
export const serviceOf = (r) => SERVICES.find((s) => serves(r, s));
// What decides about the router itself for a network, in the order it is asked.
export const inputRules = (doc, net) =>
  ((doc.firewall || {}).rules || []).filter((r) => !r.dest && (r.src === net || r.src === "*"));
function served(id) {
  const s = SERVICES.find((x) => x.id === id);
  if (!s) throw new Error(tr`no service ${id}`);
  return s;
}
export function serviceRule(doc, net, service) {
  const s = served(service);
  return inputRules(doc, net).find(
    (r) =>
      r.src === net &&
      r.target === "ACCEPT" &&
      !list(r.src_mac).length &&
      !list(r.src_ip).length &&
      !narrow(r) &&
      serves(r, s),
  );
}
// Whether the router answers there: the first rule that fits, else the zone.
export function serviceOpen(doc, net, service) {
  const s = served(service),
    n = doc.networks.find((x) => x.name === net) || {};
  const has = (have, want) => !list(have).length || list(want).every((x) => list(have).map(String).includes(String(x)));
  const r = inputRules(doc, net).find(
    (q) =>
      !off(q) &&
      !timed(q) &&
      !narrow(q) &&
      !list(q.src_mac).length &&
      !list(q.src_ip).length &&
      !list(q.src_port).length &&
      !(q.family && s.rule.family && q.family !== s.rule.family) &&
      (list(q.proto).includes("all") || has(q.proto, list(s.rule.proto).at(-1))) &&
      has(q.dest_port, s.rule.dest_port) &&
      has(q.icmp_type, list(s.rule.icmp_type)[0]),
  );
  return ((r && r.target) || (n.zone || {}).input || "REJECT") === "ACCEPT";
}
export const makeServiceRule = (doc, net, service, target = "ACCEPT") => {
  const s = served(service),
    verb = target === "ACCEPT" ? tr("Allow") : tr("Block");
  return {
    id: newRuleId(doc, `${net}_${service}`),
    name: `${verb}-${net}-${service.toUpperCase()}`,
    src: net,
    ...clone(s.rule),
    target,
  };
};

// --- Wi-Fi security, in OpenWrt's words --------------------------------------------------

export const isEnterprise = (w) => ["wpa3", "wpa3-mixed", "wpa2+ccmp"].includes(w.encryption);
export const isOpen = (w) => ["none", "owe"].includes(w.encryption);
export const isWpa2 = (w) => ["psk2+ccmp", "psk2", "psk-mixed"].includes(w.encryption);

// --- from one site to another ------------------------------------------------------------

const same = (a, b) => JSON.stringify(a) === JSON.stringify(b);

// The changes for POST /changes that turn `a`'s firewall into `b`'s. Rules go
// one by one, so comments in the file and everything untouched stay.
export function firewallOps(a, b) {
  const ops = [],
    fa = a.firewall || {},
    fb = b.firewall || {};
  for (const collection of ["rules", "redirects"]) {
    const old = fa[collection] || [],
      now = fb[collection] || [];
    let order = old.map((r) => r.id);
    for (const r of old)
      if (!now.some((q) => q.id === r.id)) {
        ops.push({ op: "remove", collection, key: r.id });
        order = order.filter((x) => x !== r.id);
      }
    for (let i = now.length - 1; i >= 0; i--) {
      const r = now[i],
        before = now[i + 1] && now[i + 1].id,
        was = old.find((q) => q.id === r.id);
      if (!was) {
        ops.push({ op: "put", collection, key: r.id, value: r, ...(before ? { before } : {}) });
        order.splice(before ? order.indexOf(before) : order.length, 0, r.id);
        continue;
      }
      if (!same(was, r)) ops.push({ op: "put", collection, key: r.id, value: r });
      const at = order.indexOf(r.id),
        next = order[at + 1];
      if (next !== before) {
        ops.push({ op: "move", collection, key: r.id, before: before || null });
        order.splice(at, 1);
        order.splice(before ? order.indexOf(before) : order.length, 0, r.id);
      }
    }
  }
  if (!same(fa.forwardings || [], fb.forwardings || [])) ops.push({ op: "section", section: "firewall", value: fb });
  return ops;
}

// Another router address: everything that spells the old one out moves along.
// A network that only grows or shrinks keeps every address it has; one that
// goes elsewhere keeps their places in it.
export function readdressOps(doc, net, address) {
  const moved = { ...clone(net), address },
    was = subnet(net),
    now = subnet(moved),
    shift = overlaps(net, moved) ? was.base - now.base : 0,
    left = [];
  const place = (offset, name) => {
    const o = offset + shift;
    if (o < 1 || o > now.size - 2) left.push(`${name} (${toIp(was.base + offset)})`);
    return o;
  };
  const p = pool(net);
  if (p && (shift || was.size !== now.size)) {
    const first = Math.max(p.first + shift, 1),
      last = Math.min(p.last + shift, now.size - 2);
    moved.dhcp = {
      ...(moved.dhcp || {}),
      ...(last > first ? { start: first, limit: last - first + 1 } : fitPool(address) || { start: 100, limit: 150 }),
    };
  }
  const oldIp = toIp(was.router),
    newIp = toIp(now.router);
  if (moved.dhcp && moved.dhcp.options)
    moved.dhcp.options = moved.dhcp.options.map((o) =>
      o
        .split(",")
        .map((x) => (x === oldIp ? newIp : x))
        .join(","),
    );
  const ops = [{ op: "put", collection: "networks", key: net.name, value: moved }];
  for (const c of doc.clients || [])
    if (c.network === net.name) {
      const host = place(c.host, c.name);
      if (host !== c.host) ops.push({ op: "put", collection: "clients", key: c.name, value: { ...clone(c), host } });
    }
  if (net.name === doc.management_network)
    for (const d of doc.devices)
      ops.push({
        op: "put",
        collection: "devices",
        key: d.name,
        value: {
          ...clone(d),
          address: d.role === "gateway" ? newIp : toIp(now.base + place(Number(toInt(d.address)) - was.base, d.name)),
        },
      });
  if (left.length)
    throw new Error(
      tr`${left.join(", ")} ${left.length > 1 ? tr("have") : tr("has")} no place in ${address}. Move ${left.length > 1 ? tr("them") : tr("it")} first.`,
    );
  return ops;
}

// A number the subnet pattern suggests: VLAN 40 next to 10.0.10.0/24 → 10.0.40.1/24.
export function newNetwork(doc) {
  const vlans = doc.networks.map((n) => n.vlan);
  let vlan = Math.max(0, ...vlans) + 10;
  if (vlan > 4094) for (vlan = 2; vlans.includes(vlan);) vlan++;
  const p = toIp(subnet(doc.networks[0]).router).split(".").map(Number),
    used = [...doc.networks, ...(doc.vpn ? [doc.vpn] : [])],
    from = vlan < 255 ? vlan : 100;
  // Next to the first one, or anywhere in 10.x.x.x if that fills its part.
  for (const two of [`${p[0]}.${p[1]}`, ...[...Array(256).keys()].map((i) => `10.${i}`)])
    for (let i = 0; i < 255; i++) {
      const address = `${two}.${(from + i) % 255}.1/24`;
      if (!used.some((n) => overlaps(n, { address }))) return { vlan, address };
    }
  return { vlan, address: "" };
}

// --- words ---------------------------------------------------------------------------------

// The name of a website, however somebody pasted it.
export const checkSite = (v) => {
  v = v
    .toLowerCase()
    .replace(/^https?:\/\//, "")
    .replace(/\/.*$/, "")
    .replace(/^(\*\.|www\.)/, "");
  if (!/^([a-z0-9_-]+\.)+[a-z0-9-]+$/.test(v)) throw new Error(tr("A name like example.org."));
  return v;
};

// What is a side of a rule without being a network: the phones that dial in, and other sites.
export const tunnels = (doc) => [doc.vpn, doc.links].filter(Boolean);
export const zoneName = (z) => (z === "wan" ? tr("Internet") : z === "*" ? tr("any network") : z);
const bare = (v) => String(v).replace(/^@(vpn:)?/, "");
export function ruleParts(r, show = (v) => v, lists = (v) => v) {
  const src = [
      ...[...list(r.src_mac), ...list(r.src_ip)].map(bare).map(show),
      ...list(r.src_user).map((u) => tr`${u} (signed in)`),
      ...list(r.src_list).map(lists),
    ],
    dest = [...list(r.dest_ip).map(bare).map(show), ...list(r.dest_name), ...list(r.dest_list).map(lists)];
  const proto = list(r.proto),
    ports = list(r.src_dport ?? r.dest_port).join(", ");
  const what = pingOnly(r)
    ? "ping"
    : ports
      ? tr`${proto.length === 1 ? proto[0].toUpperCase() + " " : ""}port ${ports}`
      : isFull(proto)
        ? ""
        : proto.join(", ").toUpperCase();
  return {
    from: src.length ? src.join(", ") : r.src ? zoneName(r.src) : tr("the router"),
    to: dest.length ? dest.join(", ") : r.dest ? zoneName(r.dest) : r.src ? tr("the router") : tr("anywhere"),
    what,
    when: whenText(r),
    target: r.target,
  };
}
export function whenText(r) {
  const hm = (t) => String(t || "").slice(0, 5);
  const time =
    r.start_time || r.stop_time ? tr`${hm(r.start_time) || "00:00"} to ${hm(r.stop_time) || "24:00"}^time` : "";
  return [list(r.weekdays).join(" ").replace(/,/g, " "), time].filter(Boolean).join(", ");
}

// A device to another network. Its own exceptions come along: a rule names the
// network it is about, and would never match again if it stayed behind.
export function moveClient(doc, name, network, host) {
  const c = doc.clients.find((x) => x.name === name),
    at = "@" + name;
  const rules = (doc.firewall || {}).rules || [];
  for (const r of [...rules]) {
    const from = only(r.src_mac, at) || only(r.src_ip, at),
      to = only(r.dest_ip, at);
    if (from && r.src === c.network) r.src = network;
    if (to && r.dest === c.network) r.dest = network;
    if ((from || to) && r.src === r.dest) rules.splice(rules.indexOf(r), 1); // inside one network no rule is asked
  }
  c.network = network;
  c.host = host;
}

/** Whether a Wi-Fi is sent right now, by what the devices say. null: nobody knows.
 * One with a switch or hours can be off although the site has it on. */
export function onAir(live, w) {
  if (w.enabled === false) return false;
  const boxes = Object.values((live || {}).devices || {}).filter((d) => d.reachable && d.wifi);
  return boxes.length ? boxes.some((d) => d.wifi.some((x) => x.ssid === w.ssid)) : null;
}

// Whose clients have to join again when `w` goes on or off by itself, and is
// not WPA2: the Wi-Fi right before it on a radio and all behind it. The order
// is the one of `in_order` in render.py.
export function disturbed(doc, w) {
  const swaps = (x) => !!((x.hours || []).length || x.toggle),
    all = ((doc.wifi || {}).wlans || []).filter((x) => x.enabled !== false),
    out = new Set();
  if (!swaps(w)) return [];
  const boxes = (x) =>
    (x.devices || []).length ? x.devices : doc.devices.filter((d) => d.role !== "switch").map((d) => d.name);
  const l = all
    .map((x, i) => [Number(swaps(x)) * 2 + Number(isWpa2(x)), i, x])
    .sort((a, b) => a[0] - b[0] || a[1] - b[1])
    .map(([, , x]) => x);
  for (const box of boxes(w))
    for (const b of w.bands) {
      const on = l.filter((x) => x.bands.includes(b) && boxes(x).includes(box)),
        i = on.indexOf(w);
      on.forEach((x, k) => k !== i && k >= i - 1 && !isWpa2(x) && out.add(x.ssid));
    }
  return [...out];
}
