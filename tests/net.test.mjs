// node tests/net.test.mjs: the page's network arithmetic, without a browser.
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import * as N from "../src/lcc/web/next/net.js";

const doc = JSON.parse(readFileSync(0, "utf8"));   // the demo site as the API gives it
const net = (n, d = doc) => d.networks.find((x) => x.name === n);
const ids = (d) => d.firewall.rules.map((r) => r.id);

assert.equal(N.toIp(N.toInt("192.168.20.1")), "192.168.20.1");
assert.equal(N.toInt("1.2.3"), null);
assert.equal(N.toInt("1.2.3.256"), null);
assert.equal(N.ipAt(net("things"), 30), "192.168.20.30");
assert.equal(N.ipAt({ address: "10.0.5.1/22" }, 300), "10.0.5.44");
assert.deepEqual(N.pool(net("things")), { first: 100, last: 199 });
assert.equal(N.isFree(doc, net("lan"), 1), false);          // the router
assert.equal(N.isFree(doc, net("lan"), 2), false);          // the access point
assert.equal(N.isFree(doc, net("lan"), 20), false);         // the printer
assert.equal(N.isFree(doc, net("lan"), 20, "printer"), true);
assert.equal(N.isFree(doc, net("things"), 150), false);     // handed out
assert.equal(N.suggest(doc, net("lan")), 21);

const R = (d, a, b, an, bn) => N.reach(d, { net: a, name: an }, { net: b, name: bn }).ok;
assert.equal(R(doc, "lan", "wan"), true);
assert.equal(R(doc, "lan", "things"), true);
assert.equal(R(doc, "things", "lan"), false);
assert.equal(R(doc, "things", "wan"), false);
assert.equal(R(doc, "things", "wan", "thermostat"), true);
assert.equal(N.reach(doc, { net: "visitors" }, { net: "lan", name: "printer" }).some.length, 1);

// Flip, look, flip back: the site is the one we started with.
let d = N.clone(doc);
assert.ok(N.setReach(d, { net: "lan", name: "nas" }, { net: "wan" }, false));
assert.equal(R(d, "lan", "wan", "nas"), false);
assert.equal(R(d, "lan", "wan", "printer"), true);
assert.deepEqual(N.firewallOps(doc, d).map((o) => o.op), ["put"]);
assert.ok(N.setReach(d, { net: "lan", name: "nas" }, { net: "wan" }, true));
assert.deepEqual(N.firewallOps(doc, d), []);

d = N.clone(doc);
assert.ok(N.setReach(d, { net: "things", name: "thermostat" }, { net: "wan" }, false));
assert.ok(!ids(d).includes("thermostat_wan"));              // its own rule goes, no second one
assert.equal(d.firewall.rules.length, doc.firewall.rules.length - 1);

d = N.clone(doc);
assert.ok(N.setReach(d, { net: "things", name: "thermostat" }, { net: "lan", name: "nas" }, true));
assert.equal(R(d, "things", "lan", "thermostat", "nas"), true);
assert.equal(R(d, "things", "lan", "thermostat", "printer"), false);

d = N.clone(doc);
assert.ok(N.setNetReach(d, "things", "wan", true));
assert.equal(R(d, "things", "wan"), true);
assert.ok(N.setNetReach(d, "things", "wan", false));
assert.equal(R(d, "things", "wan"), false);
assert.equal(R(d, "things", "wan", "thermostat"), true);    // exceptions stay

// The order comes out right whatever is moved, added and taken out at once.
const replay = (a, ops) => {
  const out = N.clone(a);
  for (const o of ops) {
    const l = out.firewall[o.collection] || [];
    const at = l.findIndex((r) => r.id === o.key), to = (l) => (o.before ? l.findIndex((r) => r.id === o.before) : l.length);
    if (o.op === "remove") l.splice(at, 1);
    if (o.op === "put") at < 0 ? l.splice(to(l), 0, o.value) : (l[at] = o.value);
    if (o.op === "move") { const [r] = l.splice(at, 1); l.splice(to(l), 0, r); }
    if (o.op === "section") out.firewall = o.value;
  }
  return out;
};
let seed = 7;
const rnd = (n) => (seed = (seed * 16807) % 2147483647) % n;
for (let i = 0; i < 300; i++) {
  d = N.clone(doc);
  for (let k = 0; k < 4; k++) {
    const l = d.firewall.rules, x = rnd(4);
    if (x === 0) l.splice(rnd(l.length + 1), 0, { id: `n${i}_${k}`, src: "lan", target: "DROP" });
    if (x === 1 && l.length) l.splice(rnd(l.length), 1);
    if (x === 2 && l.length) l.splice(rnd(l.length), 0, l.splice(rnd(l.length), 1)[0]);
    if (x === 3 && l.length) l[rnd(l.length)].log = "x" + k;
  }
  assert.deepEqual(replay(doc, N.firewallOps(doc, d)).firewall, d.firewall);
}

const ops = N.readdressOps(doc, net("lan"), "10.1.2.1/24");
assert.deepEqual(ops.map((o) => o.value.address), ["10.1.2.1/24", "10.1.2.1", "10.1.2.2"]);
assert.deepEqual(N.readdressOps(doc, net("things"), "10.1.3.1/24")[0].value.dhcp.options, ["42,10.1.3.1"]);
assert.deepEqual(N.newNetwork(doc), { vlan: 40, address: "192.168.40.1/24" });

// --- networks of any size ------------------------------------------------------------
{
  const own = (address, more = {}) => ({ name: "n", vlan: 5, address, ...more });
  const one = (n, clients = [], devices = []) => ({ networks: [n], management_network: devices.length ? "n" : "x", clients, devices });
  const big = own("10.0.0.1/22"), at = (host, name = "nas") => ({ name, network: "n", host });
  assert.equal(N.isFree(one(big), big, 700), true);
  assert.equal(N.isFree(one(big), big, 1023), false);        // for everybody
  assert.equal(N.suggest(one(big, [at(300)]), big), 301);
  assert.equal(N.nextFree(one(big), big, 249, -1), 99);      // over the pool in one step
  const small = own("10.0.0.129/28", { dhcp: N.fitPool("10.0.0.129/28") });
  assert.deepEqual(N.pool(small), { first: 6, last: 14 });
  assert.equal(N.suggest(one(small), small), 2);
  assert.equal(N.nextFree(one(small, [2, 3, 4, 5].map((h) => at(h, "c" + h))), small), null);
  assert.equal(N.pool(own("10.0.0.1/25")).last, 126);        // ends with the network, as on the router
  assert.equal(N.fitPool("10.0.0.1/24"), undefined);

  // It grows: everybody keeps the address, and so does the pool.
  const grown = N.readdressOps(one(own("10.0.1.1/24"), [at(20)], [{ name: "ap", role: "ap", address: "10.0.1.4" }]), own("10.0.1.1/24"), "10.0.1.1/22");
  const val = (ops, c) => ops.find((o) => o.collection === c).value;
  assert.equal(N.ipAt(val(grown, "networks"), val(grown, "clients").host), "10.0.1.20");
  assert.deepEqual(N.pool(val(grown, "networks")), { first: 356, last: 505 });
  assert.equal(val(grown, "devices").address, "10.0.1.4");
  // It shrinks: who has no place in it is named.
  assert.throws(() => N.readdressOps(one(big, [at(20), at(300, "cam")]), big, "10.0.0.1/24"), /^Error: cam \(10\.0\.1\.44\) has no place/);
  assert.deepEqual(N.pool(val(N.readdressOps(one(own("10.0.0.1/24")), own("10.0.0.1/24"), "10.0.0.1/26"), "networks")), { first: 25, last: 62 });
  // It goes elsewhere: the last number stays.
  const gone = N.readdressOps(one(own("10.0.1.1/24"), [at(20)]), own("10.0.1.1/24"), "10.9.0.1/24");
  assert.deepEqual(gone.map((o) => o.collection), ["networks"]);
  assert.equal(val(gone, "networks").dhcp, undefined);

  // The next one stays clear of the large one and of the VPN.
  const next = (...a) => N.newNetwork({ networks: a.map((x) => own(x)), vpn: { address: "10.1.15.1/24" } });
  assert.equal(next("10.0.0.1/16").address, "10.1.16.1/24");
}
assert.ok(N.serviceRule(doc, "things", "dhcp") && N.serviceRule(doc, "things", "dns") && !N.serviceRule(doc, "things", "ntp"));
console.log("ok");

// --- what is allowed -----------------------------------------------------------------
const F = await import("../src/lcc/web/next/flow.js");
{
  const f = F.flow(doc, "things", "wan");
  assert.equal(f.ok, false);
  assert.deepEqual(f.except.map((r) => r.id), ["thermostat_wan"]);
  assert.equal(f.base.id, "things_drop_wan");
  assert.deepEqual(F.flow(doc, "things", null).except.map(F.whatOf), ["DHCP", "DNS"]);
  // A ban in front of an exception with the same answer as everybody's still cuts into it.
  const d = N.clone(doc), no = (id, x) => ({ id, src: "things", dest: "wan", target: "REJECT", ...x });
  d.firewall.rules.unshift(no("no_dot", { proto: ["tcp", "udp"], dest_port: 853 }));
  assert.deepEqual(F.flow(d, "things", "wan").never.map((r) => r.id), ["no_dot"]);
  assert.equal(F.idleRules(d).size, 0);
  // Behind the general rule, or covered by an earlier one, it does nothing.
  d.firewall.rules.push(no("late", { dest_ip: ["10.0.0.0/8"] }));
  d.firewall.rules.splice(1, 0, no("twice", { proto: "tcp", dest_port: 853 }));
  assert.deepEqual([...F.idleRules(d)].sort(), ["late", "twice"]);
  const go = (from, to, proto, port) => F.decide(d, from, to, { proto, port });
  assert.equal(go({ net: "things", name: "thermostat" }, { net: "wan" }, "tcp", 443).ok, true);
  assert.equal(go({ net: "things", name: "thermostat" }, { net: "wan" }, "tcp", 853).rule.id, "no_dot");
  assert.equal(go({ net: "things", name: "thermostat" }, { net: "wan" }, "icmp").ok, false);    // a rule without a protocol is TCP and UDP
  assert.equal(go({ net: "visitors" }, { net: "wan" }, "udp", 53).sent.to.net, null);           // caught, and answered here
  assert.equal(go({ net: "visitors" }, { net: "lan", name: "printer" }, "tcp", 631).ok, true);
  assert.equal(go({ net: "visitors" }, { net: "lan", name: "printer" }, "tcp", 80).why, "zone");
  assert.deepEqual(F.whereIs(doc, "192.168.20.1").net, null);
  assert.equal(F.whereIs(doc, "9.9.9.9").net, "wan");
  const night = { ...N.clone(doc) }; night.firewall.rules.unshift({ id: "n", src: "lan", dest: "wan", target: "REJECT", start_time: "22:00", stop_time: "06:00" });
  const at = (h) => F.decide(night, { net: "lan" }, { net: "wan" }, { proto: "tcp", port: 443 }, new Date(2026, 0, 5, h)).ok;
  assert.deepEqual([at(21), at(23), at(3), at(7)], [true, false, false, true]);
}
// Random rules: leaving out what is said to change nothing changes nothing.
{
  let s = 7; const rnd = (n) => (s = (s * 48271) % 2147483647) % n, pick = (l) => l[rnd(l.length)], some = (l) => (rnd(3) ? undefined : [pick(l)]);
  const zones = ["lan", "things", "visitors", "wan"], cl = doc.clients.map((c) => "@" + c.name); let idle = 0;
  for (let i = 0; i < 400; i++) {
    const d = N.clone(doc);
    d.firewall.rules = Array.from({ length: 2 + rnd(9) }, (_, k) => JSON.parse(JSON.stringify({ id: "r" + k, src: pick([...zones, "*"]), dest: pick([...zones, "*", undefined]), src_mac: some(cl), dest_ip: some([...cl, "10.9.0.0/16"]),
      proto: pick([undefined, undefined, "tcp", "udp", ["tcp", "udp"], "all"]), dest_port: pick([undefined, undefined, 443, "400-500", 53]), target: pick(["ACCEPT", "REJECT"]), enabled: rnd(8) ? undefined : 0 })));
    d.firewall.redirects = [];
    const gone = F.idleRules(d), e = N.clone(d); e.firewall.rules = e.firewall.rules.filter((r) => !gone.has(r.id)); idle += gone.size;
    for (const a of zones) for (const b of [null, ...zones]) if (a !== b) for (const x of [undefined, ...doc.clients.filter((c) => c.network === a).map((c) => c.name)]) for (const y of [undefined, ...doc.clients.filter((c) => c.network === b).map((c) => c.name), "ip"]) for (const [proto, port] of [["tcp", 443], ["udp", 443], ["tcp", 53], ["tcp", 450], ["udp", 9]]) {
      const from = { net: a, name: x }, to = y === "ip" ? { net: b, ip: "10.9.1.2" } : { net: b, name: y }, f = F.flow(d, a, b);
      const one = F.decide(d, from, to, { proto, port }).ok, only = N.clone(d); only.firewall.rules = f.rules;
      assert.equal(F.decide(e, from, to, { proto, port }).ok, one, JSON.stringify([d.firewall.rules, [...gone], from, to, proto, port]));
      const hit = F.decide(only, from, to, { proto, port }); assert.equal(hit.why === "rule" ? hit.ok : f.ok, one, JSON.stringify([d.firewall.rules, f, from, to, proto, port]));
    }
  }
  assert.ok(idle > 100);
}

// Who has to join again when a Wi-Fi goes by itself. Same order as render.py.
{
  const d = structuredClone(doc), w = (id) => d.wifi.wlans.find((x) => x.id === id);
  assert.deepEqual(N.disturbed(d, w("main")), []);                                          // always on
  // 2.4 GHz: main, things (WPA2), visitors. 5 GHz: main, office, visitors.
  assert.deepEqual(N.disturbed(d, w("visitors")), ["Demo-Office"]);
  w("visitors").bands = ["2g"]; assert.deepEqual(N.disturbed(d, w("visitors")), []);        // things is in between
  w("things").enabled = false; assert.deepEqual(N.disturbed(d, w("visitors")), ["Demo"]);
}

// Setting ads for somebody leaves alone what they are not to reach.
{
  const d = structuredClone(doc), of = (who) => ((d.dns || {}).special || []).find((x) => x.who === who);
  d.dns = { special: [{ who: "@nas", apps: ["clips"] }, { who: "lan", open: true }, { who: "@printer", ads: false }] };
  N.setFor(d, "@nas", { ads: false }); assert.deepEqual(of("@nas"), { who: "@nas", apps: ["clips"], ads: false });
  N.setFor(d, "@nas", { ads: undefined }); assert.deepEqual(of("@nas").apps, ["clips"]);
  N.sameAds(d); assert.deepEqual(d.dns.special.map((x) => x.who).sort(), ["@nas", "lan"]); assert.equal(of("lan").open, true);
}

// A rule for one website, a user or a country is no answer for everybody, and stays when a whole path is switched.
for (const by of [{ dest_name: ["example.org"] }, { src_user: ["ben"] }, { dest_list: "far" }, { src_list: "far" }]) {
  const d = structuredClone(doc), r = { id: "one", src: "visitors", dest: "wan", target: "ACCEPT", ...by }, was = R(doc, "visitors", "wan"), web = { proto: "tcp", port: 443 };
  d.firewall.rules = [r, ...d.firewall.rules];
  assert.equal(R(d, "visitors", "wan"), was); assert.deepEqual(N.reach(d, { net: "visitors" }, { net: "wan" }).some.map((x) => x.id), ["one"]);
  assert.equal(F.decide(d, { net: "visitors" }, { net: "wan" }, web).ok, F.decide(doc, { net: "visitors" }, { net: "wan" }, web).ok);
  N.setNetReach(d, "visitors", "wan", !was); assert.equal(R(d, "visitors", "wan"), !was); assert.equal(d.firewall.rules[0].enabled, undefined);
}

// Inside one network, when its devices are kept apart.
{
  const d = structuredClone(doc), at = d.networks.find((n) => n.name === "visitors"), me = { net: "visitors" }, to = (port) => F.decide(d, me, me, { proto: "tcp", port });
  assert.equal(to(80).why === "same" || to(80).why === "isolated", true);
  at.apart = "on"; assert.deepEqual([to(80).ok, to(80).why, R(d, "visitors", "visitors")], [false, "apart", false]);
  at.apart = "rules"; at.zone = { ...at.zone, forward: "REJECT" }; assert.equal(to(80).ok, false);
  d.firewall.rules.push({ id: "in", src: "visitors", dest: "visitors", proto: "tcp", dest_port: 80, target: "ACCEPT" }); assert.deepEqual([to(80).ok, to(22).ok], [true, false]);
  at.zone.forward = "ACCEPT"; assert.equal(to(22).ok, true);
}

// A service of the router for one user or country is not open for the network, and its switch leaves that rule alone.
for (const by of [{ src_user: ["ben"] }, { src_list: "far" }]) {
  const d = structuredClone(doc); d.firewall.rules.unshift({ id: "one", src: "visitors", proto: "tcp", dest_port: 22, target: "ACCEPT", ...by });
  assert.equal(N.serviceOpen(d, "visitors", "ssh"), N.serviceOpen(doc, "visitors", "ssh")); assert.equal(N.serviceOpen(d, "visitors", "ssh"), false);
  assert.equal(N.serviceRule(d, "visitors", "ssh"), undefined);
}

// A client that was recognised under another address is found under that one,
// as long as it is not there with its own.
const tab = { name: "tab", mac: "02:AA:00:00:00:01" }, other = { mac: "a6:00:00:00:00:02", name: "tab", moved: true };
assert.equal(N.seenAs({ clients: [other] }, tab), other);
assert.equal(N.seenAs({ clients: [other, { mac: "02:aa:00:00:00:01", name: "tab" }] }, tab).mac, "02:aa:00:00:00:01");
assert.equal(N.seenAs({ clients: [{ ...other, moved: false }] }, tab), null);
