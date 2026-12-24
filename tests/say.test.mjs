// node tests/say.test.mjs: what a typed sentence is taken for. The rule that
// matters most: a word that was not understood is named, never dropped.
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { inEnglish } from "../src/lcc/web/next/de-ask.js";
import { understand } from "../src/lcc/web/next/say.js";

const doc = JSON.parse(readFileSync(0, "utf8")), now = new Date(2026, 4, 5, 15, 0);
doc.clients = [["laptop", "lan", 30], ["tv-living", "things", 31], ["ps4", "things", 32], ["nas", "lan", 33], ["printer", "lan", 34], ["phone-anna", "lan", 35], ["phone-ben", "lan", 36], ["switch-1", "things", 37]]
  .map(([name, network, host], i) => ({ name, network, host, mac: `02:00:00:00:00:0${i}` }));
doc.clients[1].title = "Big screen";
doc.groups = [{ name: "Kids", members: ["ps4", "phone-ben"] }];
const live = { clients: [{ known: false, hostname: "Galaxy-S9", mac: "02:c1:00:00:00:09", network: "lan" }] };
const icon = (n) => (/^phone/.test(n) ? "phone" : /^ps/.test(n) ? "pad" : /laptop/.test(n) ? "pc" : "chip");
const ask = (t) => understand(t, doc, live, icon, now);
const rule = (r) => ({ kind: "rule", r }), ads = (p) => [{ kind: "ads", block: true, some: [], but: [], only: false, ...p }];
const night = { start_time: "22:00", stop_time: "06:00", target: "REJECT" };

// text, what it becomes, and the words that have to be named as not understood
// (null: any, but some).
const cases = [
  ["block ads except for tv", ads({ but: ["@tv-living"] })],
  ["block ads for tv", ads({ some: ["@tv-living"] })],
  ["no ads on the laptop", ads({ some: ["@laptop"] })],
  ["allow ads only for big screen", ads({ block: false, some: ["@tv-living"], only: true })],
  ["block trackers on visitors", ads({ some: ["visitors"] })],
  ["turn off ad blocking", ads({ block: false })],
  ["turn off ad blocking for one hour", ads({ block: false }), ["one", "hour"]],
  ["block ads except for kids and the laptop", ads({ but: ["@Kids", "@laptop"] })],
  ["turn off visitors wifi from 22 to 7", [{ kind: "wifi", id: "visitors", field: "hours", on: [{ start: "07:00", stop: "22:00" }] }]],
  ["visitors wifi only from 8 to 20 on weekdays", [{ kind: "wifi", id: "visitors", field: "hours", on: [{ start: "08:00", stop: "20:00", days: ["mon", "tue", "wed", "thu", "fri"] }] }]],
  ["turn off visitors wifi from 22 to 7 on fridays", [{ kind: "wifi", id: "visitors", field: "hours", on: [{ start: "07:00", stop: "22:00" }] }], ["fridays"]],
  ["block laptop", [{ kind: "reach", me: { net: "lan", name: "laptop" }, to: "wan", on: false, but: [] }]],
  ["new guest Anna for 2 days", [{ kind: "login", of: "password", name: "Anna", minutes: 2880 }]],
  ["Password for guest Mimi", [{ kind: "login", of: "password", name: "Mimi" }]],
  ["add a guest called Plumber for 1 week", [{ kind: "login", of: "password", name: "Plumber", minutes: 10080 }]],
  ["new guest Anna on the roof", [{ kind: "login", of: "password", name: "Anna" }], ["roof"]],
  ["new certificate for anna.meyer", [{ kind: "login", of: "certificate", name: "anna.meyer" }]],
  ["add user Scanner for 1 day", [{ kind: "login", of: "login", name: "Scanner", minutes: 1440 }]],
  ["Wi-Fi password for a visitor called Ben", [{ kind: "login", of: "password", name: "Ben" }]],
  ["kick laptop", [{ kind: "who", act: "kick", name: "laptop", macs: ["02:00:00:00:00:00"] }]],
  ["ban galaxy-s9", [{ kind: "who", act: "ban", name: "Galaxy-S9", macs: ["02:c1:00:00:00:09"] }]],
  ["pause laptop for 30 minutes", [{ kind: "who", act: "pause", name: "laptop", macs: ["02:00:00:00:00:00"], minutes: 30 }]],
  ["block ps4 for 2 hours", [{ kind: "who", act: "pause", name: "ps4", macs: ["02:00:00:00:00:02"], minutes: 120 }]],
  ["pause kids until 8", [{ kind: "who", act: "pause", name: "Kids", macs: ["02:00:00:00:00:02", "02:00:00:00:00:06"], minutes: 300 }]],
  ["block tv except on weekends", [rule({ src: "things", src_mac: ["@tv-living"], dest: "wan", weekdays: ["mon", "tue", "wed", "thu", "fri"], target: "REJECT" })]],
  ["block tv on weekdays from 22 to 6 except friday", [rule({ src: "things", src_mac: ["@tv-living"], dest: "wan", weekdays: ["mon", "tue", "wed", "thu"], ...night })]],
  ["ps4 and tv off 22 to 6", ["ps4", "tv-living"].map((n) => rule({ src: "things", src_mac: ["@" + n], dest: "wan", ...night }))],
  ["ps4, tv off 22 to 6", ["ps4", "tv-living"].map((n) => rule({ src: "things", src_mac: ["@" + n], dest: "wan", ...night }))],
  ["kids off at night", [rule({ src: "*", src_mac: ["@Kids"], dest: "wan", ...night })]],
  ["allow tv to nas but not printer", [["printer", "REJECT"], ["nas", "ACCEPT"]].map(([n, target]) => rule({ src: "things", src_mac: ["@tv-living"], dest: "lan", dest_ip: ["@" + n], target }))],
  ["kids off at night except phone-ben", [rule({ src: "lan", src_mac: ["@phone-ben"], dest: "wan", ...night, target: "ACCEPT" }), rule({ src: "*", src_mac: ["@Kids"], dest: "wan", ...night })]],
  ["let tv reach nas", [rule({ src: "things", src_mac: ["@tv-living"], dest: "lan", dest_ip: ["@nas"], target: "ACCEPT" })]],
  ["block lan to things except nas", [{ kind: "reach", me: { net: "lan" }, to: "things", on: false, but: [{ net: "lan", name: "nas" }] }]],
  ["let visitors reach printer only on monday", [rule({ src: "visitors", dest: "lan", dest_ip: ["@printer"], weekdays: ["mon"], target: "ACCEPT" })]],
  ["only laptop can reach nas", [], null],
  ["limit laptop to 20 mbit", [], ["limit", "laptop", "20", "mbit"]],
  ["block games on tv", [], null],
  ["block new devices on lan", [{ kind: "newcomers", nets: ["lan"], wait: true }]],
  ["let new devices in", [{ kind: "newcomers", nets: doc.networks.map((n) => n.name), wait: false }]],
  ["block tiktok", [{ kind: "names", names: ["tiktok.com", "tiktokcdn.com", "tiktokv.com"], cut: true }]],
  ["block tiktok.com on laptop", [{ kind: "names", names: ["tiktok.com"], cut: true }], ["laptop"]],
  ["unblock ads.example.org", [{ kind: "names", names: ["ads.example.org"], cut: false }]],
  ["open port 443 to nas", [{ kind: "forward", r: { src: "wan", proto: ["tcp"], src_dport: 443, dest: "lan", dest_ip: "@nas", target: "DNAT" } }]],
  ["open port 443 to nas only from 1.2.3.4", [{ kind: "forward", r: { src: "wan", proto: ["tcp"], src_dport: 443, src_ip: ["1.2.3.4"], dest: "lan", dest_ip: "@nas", target: "DNAT" } }]],
  ["move tv and laptop to visitors", [{ kind: "place", name: "tv-living", net: "visitors" }, { kind: "place", name: "laptop", net: "visitors" }]],
  ["move tv to visitors for today", [{ kind: "place", name: "tv-living", net: "visitors" }], ["today"]],
  ["move tv to visitors, block ps4", [{ kind: "place", name: "tv-living", net: "visitors" }, { kind: "reach", me: { net: "things", name: "ps4" }, to: "wan", on: false, but: [] }]],
  ["lan dhcp 100 to 180", [{ kind: "range", net: "lan", first: 100, last: 180 }]],
  ["lan dhcp 100 to 180 except 150", [{ kind: "range", net: "lan", first: 100, last: 180 }], ["150"]],
  ["2.4 channel 6", [{ kind: "radio", band: "2g", channel: 6 }]],
  ["restart gw at 4", [{ kind: "restart", name: "gw" }], ["4"]],
  ["use 1.1.1.3 for dns on kids", [{ kind: "dns", servers: ["1.1.1.3"], who: ["@Kids"] }]],
  ["rename tv to Telly in the den", [{ kind: "title", name: "tv-living", title: "Telly in the den" }]],
  ["wake nas", [{ kind: "wake", name: "nas" }]],
  ["laptop .50", [{ kind: "place", name: "laptop", net: "lan", host: 50 }]],
  ["block printer to nas", [], []],
  ["new network work", [{ kind: "network", name: "work" }]],
  ["firmware", [], []],
];
let bad = 0;
for (const [text, want, left = []] of cases) {
  const got = ask(text);
  try { assert.deepEqual(got.wishes, want); if (left) assert.deepEqual(got.left, left); else assert.ok(got.left.length, "it has to say what it did not take in"); }
  catch { bad++; console.log(`FAIL ${text}\n   got  ${JSON.stringify(got.wishes)} left ${got.left}\n   want ${JSON.stringify(want)} left ${left}`); }
}
assert.deepEqual(ask("phone off").unsure, [{ word: "phone", names: ["phone-anna", "phone-ben"] }]);
assert.deepEqual(ask("phone off").wishes, []);
// Somebody who is in another network than planned is meant where they are,
// with the whole name and with a part of it.
{
  const there = { clients: [{ known: true, name: "tv-living", mac: "02:00:00:00:00:01", network: "lan" }] };
  for (const t of ["block tv-living internet", "block tv internet"]) {
    const w = understand(t, doc, there, icon, now).wishes;
    assert.ok(JSON.stringify(w).includes('"lan"') && !JSON.stringify(w).includes('"things"'), `${t}: ${JSON.stringify(w)}`);
  }
}
// In German: the same is understood as in the English sentence beside it.
const pairs = [
  ["Laptop sperren", "block laptop"],
  ["sperre das Internet für die ps4", "block internet for ps4"],
  ["ps4 von 22 bis 6 Uhr aus", "ps4 off 22 to 6"],
  ["ps4 und tv zwischen 22 und 6 aus", "ps4 and tv off 22 to 6"],
  ["Kids nachts aus", "kids off at night"],
  ["Kids nachts aus außer phone-ben", "kids off at night except phone-ben"],
  ["blockiere tv außer am Wochenende", "block tv except on weekends"],
  ["tv werktags von 22 bis 6 sperren außer freitags", "block tv on weekdays from 22 to 6 except friday"],
  ["kein Internet für den Laptop", "no internet for the laptop"],
  ["pausiere Laptop für 30 Minuten", "pause laptop for 30 minutes"],
  ["Kids bis 8 Uhr pausieren", "pause kids until 8"],
  ["ps4 für 2 Stunden sperren", "block ps4 for 2 hours"],
  ["wirf den Laptop raus", "kick laptop"],
  ["verbanne galaxy-s9", "ban galaxy-s9"],
  ["TikTok sperren", "block tiktok"],
  ["Werbung blockieren außer für tv", "block ads except for tv"],
  ["keine Werbung auf dem Laptop", "no ads on the laptop"],
  ["schalte das visitors WLAN von 22 bis 7 aus", "turn off visitors wifi from 22 to 7"],
  ["visitors WLAN aus", "visitors wifi off"],
  ["neue Geräte müssen warten", "new devices wait"],
  ["neuer Gast Anna für 2 Tage", "new guest Anna for 2 days"],
  ["neues Zertifikat für anna.meyer", "new certificate for anna.meyer"],
  ["neues Netzwerk work", "new network work"],
  ["verschiebe tv und laptop nach visitors", "move tv and laptop to visitors"],
  ["tv nach visitors verschieben, ps4 sperren", "move tv to visitors, block ps4"],
  ["öffne Port 443 zu nas", "open port 443 to nas"],
  ["Port 443 an nas weiterleiten", "forward port 443 to nas"],
  ["2.4 Kanal 6", "2.4 channel 6"],
  ["starte gw neu", "restart gw"],
  ["gw neu starten", "restart gw"],
  ["benenne tv in Fernseher unten um", "rename tv to Fernseher unten"],
  ["wecke nas auf", "wake nas"],
  ["tv darf auf nas", "let tv reach nas"],
  ["Laptop samstags sperren", "block laptop on saturday"],
];
const names = [...doc.clients.flatMap((c) => [c.name, c.title]), ...doc.groups.map((g) => g.name), ...doc.networks.map((n) => n.name), "gw"];
const plain = ({ wishes, left, unsure }) => ({ wishes, left, unsure });
for (const [de, en] of pairs) {
  const got = plain(ask(inEnglish(de, names))), want = plain(ask(en));
  try { assert.ok(want.wishes.length, "the English one means nothing"); assert.deepEqual(got, want); }
  catch (e) { bad++; console.log(`FAIL ${de}\n   = ${inEnglish(de, names)}\n   got  ${JSON.stringify(got)}\n   want ${JSON.stringify(want)}`); }
}
assert.deepEqual(ask(inEnglish("sperre laptop auf dem Dach", names)).left, ["dach"]);
if (bad) process.exit(1);
