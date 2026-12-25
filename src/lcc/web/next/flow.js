// What the firewall lets through right now, worked out from its rules: for each
// pair of networks the general answer, what differs from it, and which rules
// change nothing. And one connection followed through the rules.
// Pure functions, no DOM: tests/net.test.mjs runs them under node.
import { SERVICES, list, members, narrow, off, reach, special, subnet, timed, tunnels, toInt } from "./net.js";
import { tr } from "./lang.js";

const same = (a, b) => JSON.stringify(list(a).map(String).sort()) === JSON.stringify(list(b).map(String).sort());
const names = (doc, v) => [
  ...new Set(
    list(v).flatMap((x) =>
      String(x).startsWith("@") ? members(doc, x).map((m) => "@" + m) : [String(x).toLowerCase()],
    ),
  ),
];
const who = (doc, r) => names(doc, [...list(r.src_mac), ...list(r.src_ip)]),
  where = (doc, r) => names(doc, r.dest_ip);
// fw4 takes a rule without a protocol for TCP and UDP.
const protos = (r) => {
  const p = list(r.proto)
    .map((x) => (x === "icmpv6" ? "icmp" : x === "tcpudp" ? ["tcp", "udp"] : x))
    .flat();
  return !p.length ? ["tcp", "udp"] : p.includes("any") ? ["all"] : p;
};
const span = (p) => {
  const [a, b] = String(p).split(/[-:]/).map(Number);
  return [a, b || a];
};
// Everything else a rule can ask for. Two are alike there or are not compared.
const EXTRA = [
  "src_port",
  "icmp_type",
  "limit",
  "ipset",
  "dest_name",
  "src_user",
  "src_list",
  "dest_list",
  "mark",
  "extra",
  "start_time",
  "stop_time",
  "weekdays",
  "monthdays",
  "start_date",
  "stop_date",
];
const wide = (a, b) => !a.length || (b.length > 0 && b.every((x) => a.includes(x)));

// Whether whatever fits `b` fits `a` too, so that `b` behind it is never asked.
function covers(doc, a, b) {
  const pa = protos(a),
    pb = protos(b),
    sa = list(a.dest_port).map(span),
    sb = list(b.dest_port).map(span);
  return (
    wide(who(doc, a), who(doc, b)) &&
    wide(where(doc, a), where(doc, b)) &&
    (pa.includes("all") || pb.every((x) => pa.includes(x))) &&
    (!sa.length || (sb.length > 0 && sb.every(([x, y]) => sa.some(([p, q]) => p <= x && y <= q)))) &&
    (!a.family || a.family === "any" || a.family === b.family) &&
    EXTRA.every((k) => !list(a[k]).length || same(a[k], b[k]))
  );
}
// Whether nothing can fit both.
function apart(doc, a, b) {
  const no = (x, y) =>
    x.length > 0 && y.length > 0 && [...x, ...y].every((v) => v.startsWith("@")) && !x.some((v) => y.includes(v));
  const pa = protos(a),
    pb = protos(b),
    sa = list(a.dest_port).map(span),
    sb = list(b.dest_port).map(span);
  return (
    no(who(doc, a), who(doc, b)) ||
    no(where(doc, a), where(doc, b)) ||
    (!pa.includes("all") && !pb.includes("all") && !pa.some((x) => pb.includes(x))) ||
    (sa.length > 0 && sb.length > 0 && !sa.some(([p, q]) => sb.some(([x, y]) => x <= q && p <= y))) ||
    (!!a.family && !!b.family && a.family !== b.family)
  );
}
const general = (r) => !special(r) && (!r.family || r.family === "any") && !EXTRA.some((k) => list(r[k]).length);
// A side that names only clients of other networks fits nobody.
const lives = (doc, v, net) =>
  !v.length ||
  v.some(
    (x) =>
      !x.startsWith("@") ||
      (doc.clients || []).some((c) => "@" + c.name === x && (c.network === net || c.planned === net)),
  );

// Rules in the order they are asked, with what the controller puts in front.
export const rulesOf = (doc) => [
  ...((doc.dns || {}).force
    ? doc.networks.map((n) => ({
        id: `dns_tls_${n.name}`,
        auto: true,
        name: tr("DNS over TLS"),
        src: n.name,
        dest: "wan",
        proto: ["tcp", "udp"],
        dest_port: 853,
        target: "REJECT",
      }))
    : []),
  ...((doc.firewall || {}).rules || []),
];
const zone = (doc, name) =>
  ((name === "wan" ? null : [...doc.networks, ...tunnels(doc)].find((n) => n.name === name)) || {}).zone || {};
const between = (r, src, dest) =>
  (r.src === src || r.src === "*") && (dest === null ? !r.dest : r.dest === dest || r.dest === "*");

// From one network to another, to "wan" (the internet), or to the router (null).
// ok: the answer for whatever no exception fits. except: rules that say
// otherwise. never: rules with the same answer that cut into the exceptions.
// rules: these, and what keeps a later rule from counting, in order. idle: rules that change nothing, as things stand.
export function flow(doc, src, dest) {
  const on = rulesOf(doc).filter((r) => r.src && !off(r) && between(r, src, dest)),
    i = on.findIndex(general),
    base = i < 0 ? null : on[i];
  const input = zone(doc, src).input || (doc.vpn && doc.vpn.name === src ? "ACCEPT" : "REJECT");
  const ok = base
    ? base.target === "ACCEPT"
    : dest === null
      ? input === "ACCEPT"
      : ((doc.firewall || {}).forwardings || []).some((f) => f.src === src && f.dest === dest);
  const live = [],
    idle = i < 0 ? [] : on.slice(i + 1);
  for (const r of i < 0 ? on : on.slice(0, i))
    (lives(doc, who(doc, r), src) && lives(doc, where(doc, r), dest) && !live.some((e) => covers(doc, e, r))
      ? live
      : idle
    ).push(r);
  const other = (r) => (r.target === "ACCEPT") !== ok,
    later = (r, l) => l.slice(l.indexOf(r) + 1).some((x) => other(x) && !apart(doc, r, x));
  const never = live.filter((r) => !other(r) && later(r, live)),
    except = live.filter(other),
    rules = live.filter((r) => other(r) || later(r, i < 0 ? on : on.slice(0, i)));
  return { ok, base, rules, except, never, idle: [...idle, ...live.filter((r) => !rules.includes(r))] };
}

// The rules that change nothing anywhere.
export function idleRules(doc) {
  const zones = ["wan", ...doc.networks.map((n) => n.name), ...tunnels(doc).map((v) => v.name)],
    used = new Set();
  for (const a of zones)
    for (const b of [null, ...zones])
      if (a !== b) {
        const f = flow(doc, a, b);
        for (const r of [...f.rules, f.base]) if (r) used.add(r.id);
      }
  return new Set(
    rulesOf(doc)
      .filter((r) => r.src && !off(r) && !used.has(r.id))
      .map((r) => r.id),
  );
}

// --- one connection --------------------------------------------------------------------

const inNet = (cidr, ip) => {
  const [a, l = 32] = String(cidr).split("/"),
    x = toInt(a),
    y = toInt(ip);
  if (x === null || y === null) return false;
  const s = 2 ** (32 - +l);
  return Math.floor(x / s) === Math.floor(y / s);
};
// Which side of the firewall an address is on: {net, name?} or the router (net null).
export function whereIs(doc, ip) {
  const x = Number(toInt(ip));
  for (const n of [...doc.networks, ...(doc.vpn ? [doc.vpn] : [])]) {
    const s = subnet(n);
    if (x === s.router) return { net: null, ip };
    if (x >= s.base && x < s.base + s.size) {
      const c = (doc.clients || []).find((k) => k.network === n.name && s.base + k.host === x);
      return { net: n.name, ip, ...(c ? { name: c.name } : {}) };
    }
  }
  if (((doc.links || {}).peers || []).some((p) => p.networks.some((n) => inNet(n, ip))))
    return { net: doc.links.name, ip };
  return { net: "wan", ip };
}
const isWho = (doc, v, w) =>
  !v.length ||
  v.some((x) =>
    x.startsWith("@")
      ? !!w.name && x === "@" + w.name
      : /^([0-9a-f]{2}:){5}/.test(x)
        ? (w.macs || []).some((m) => m.toLowerCase() === x)
        : !!w.ip && inNet(x, w.ip),
  );
const DAY = ["sun", "mon", "tue", "wed", "thu", "fri", "sat"];
function atTime(r, t) {
  const day = list(r.weekdays)
      .flatMap((d) =>
        String(d)
          .toLowerCase()
          .split(/[\s,]+/),
      )
      .map((d) => d.slice(0, 3))
      .filter(Boolean),
    pad = (n) => String(n).padStart(2, "0"),
    now = `${pad(t.getHours())}:${pad(t.getMinutes())}`,
    date = `${t.getFullYear()}-${pad(t.getMonth() + 1)}-${pad(t.getDate())}`;
  const a = String(r.start_time || "00:00").slice(0, 5),
    b = String(r.stop_time || "24:00").slice(0, 5);
  return (
    (!day.length || day.includes(DAY[t.getDay()])) &&
    (a <= b ? a <= now && now <= b : now >= a || now <= b) &&
    (!r.start_date || r.start_date <= date) &&
    (!r.stop_date || date <= r.stop_date)
  );
}
function fits(doc, r, from, to, what, t) {
  const p = protos(r),
    ports = list(r.dest_port).map(span);
  return (
    isWho(doc, who(doc, r), from) &&
    isWho(doc, where(doc, r), to) &&
    r.family !== "ipv6" &&
    (p.includes("all") || p.includes(what.proto)) &&
    (!ports.length || ports.some(([a, b]) => a <= what.port && what.port <= b)) &&
    (what.proto !== "icmp" || !list(r.icmp_type).length || list(r.icmp_type).includes("echo-request")) &&
    !list(r.src_port).length &&
    !list(r.ipset).length &&
    !list(r.mark).length &&
    !narrow(r) &&
    (!timed(r) || atTime(r, t))
  );
}
// from and to: {net, name?, ip?, macs?}, to.net null is the router. what:
// {proto, port}. IPv4, at the time `t`.
// → {ok, why: same|isolated|apart|rule|open|zone|forward, rule?, sent?: where a redirect takes it}
/** @returns {{ ok: boolean, why: string, rule?: any, sent?: any }} */
export function decide(doc, from, to, what, t = new Date()) {
  if (from.net === to.net) {
    const at = doc.networks.find((n) => n.name === from.net),
      hit =
        at &&
        at.apart === "rules" &&
        rulesOf(doc).find((r) => !off(r) && between(r, from.net, to.net) && fits(doc, r, from, to, what, t));
    if (hit) return { ok: hit.target === "ACCEPT", why: "rule", rule: hit };
    const r = reach(at ? { ...doc, firewall: {} } : doc, from, to);
    return { ok: r.ok, why: r.why };
  }
  /** @type {any} */
  let sent = null,
    port = what;
  for (const r of (doc.firewall || {}).redirects || []) {
    if (
      off(r) ||
      (r.src !== from.net && r.src !== "*") ||
      (r.target && r.target !== "DNAT") ||
      !(from.net === "wan" ? to.net === null : to.net === "wan")
    )
      continue;
    if (!fits(doc, { ...r, dest_ip: undefined, dest_port: r.src_dport }, from, {}, what, t)) continue;
    const c = r.dest_ip && (doc.clients || []).find((x) => "@" + x.name === list(r.dest_ip)[0]);
    sent = {
      rule: r,
      to: c ? { net: c.network, name: c.name } : r.dest_ip ? whereIs(doc, String(list(r.dest_ip)[0])) : { net: null },
    };
    port = { ...what, port: list(r.dest_port).length ? span(list(r.dest_port)[0])[0] : what.port };
    to = sent.to;
    break;
  }
  const extra = sent ? { sent } : {};
  for (const r of rulesOf(doc))
    if (r.src && !off(r) && between(r, from.net, to.net) && fits(doc, r, from, to, port, t))
      return { ok: r.target === "ACCEPT", why: "rule", rule: r, ...extra };
  if (sent) return { ok: true, why: "forward", ...extra };
  const f = flow({ ...doc, dns: {}, firewall: { ...doc.firewall, rules: [] } }, from.net, to.net);
  return { ok: f.ok, why: to.net === null || !f.ok ? "zone" : "open" };
}

// --- words -------------------------------------------------------------------------------

const PORTS = {
  80: "HTTP",
  443: "HTTPS",
  853: tr("DNS over TLS"),
  53: "DNS",
  123: "NTP",
  ...Object.fromEntries(
    SERVICES.filter((s) => list(s.rule.dest_port).length === 1).map((s) => [s.rule.dest_port, s.label]),
  ),
};
// What a rule is about apart from who: a service by name, or protocol and port.
export function whatOf(r) {
  const p = protos(r),
    ports = list(r.dest_port),
    full = p.includes("all") || (p.includes("tcp") && p.includes("udp"));
  if (p.every((x) => x === "icmp"))
    return !list(r.icmp_type).length
      ? "ICMP"
      : r.family === "ipv6" && list(r.icmp_type).length > 1
        ? "ICMPv6"
        : list(r.icmp_type).includes("echo-request")
          ? r.family === "ipv6"
            ? tr("Ping over IPv6")
            : "Ping"
          : `ICMP ${list(r.icmp_type).join(", ")}`;
  if (!ports.length) return full ? "" : p.map((x) => x.toUpperCase()).join(" and ");
  const s = ports.length === 1 ? PORTS[ports[0]] : same(ports, [80, 443]) ? tr("HTTP and HTTPS") : null;
  return s || `${full ? "port" : p.map((x) => x.toUpperCase()).join(" and ")} ${ports.join(", ")}`;
}
