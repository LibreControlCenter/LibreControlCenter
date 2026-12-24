// What a typed sentence asks for. Plain word matching, no model.
// Every word has to be accounted for: what nothing here understood comes back
// in `left`, and the page says so instead of dropping it.
// Pure functions, no DOM: tests/say.test.mjs runs them under node.
import { ASKS, ref } from "./asks.js";
import { isFree, list, members, placeOf, pool, toInt, tunnels } from "./net.js";
import { FILL, NO, VERB, Words, YES, tidy } from "./phrase.js";

const LOOKS = {
  tv: "tv",
  television: "tv",
  phone: "phone",
  printer: "printer",
  laptop: "pc",
  pc: "pc",
  computer: "pc",
  console: "pad",
  playstation: "pad",
  camera: "cam",
  vacuum: "robot",
  robot: "robot",
  washer: "washer",
  reader: "book",
  tablet: "book",
  server: "nas",
};

// Everything in the text that has a name here: whole names first, then a part
// of one ("tv" for tv-kitchen) or what it looks like, if only one fits.
function named(w, doc, live, iconOf) {
  const spell = (s) => [...new Set([s, s.replace(/[-_]/g, " ")].map((x) => tidy(x)))],
    out = [],
    unsure = [];
  const all = [
    ...(doc.clients || []).flatMap((c) =>
      [c.name, c.title]
        .filter(Boolean)
        .map((say) => ({ kind: "client", name: c.name, net: placeOf(doc, live, c), say })),
    ),
    ...(doc.groups || []).map((g) => ({ kind: "group", name: g.name, say: g.name })),
    ...[...doc.networks, ...tunnels(doc)].flatMap((n) =>
      [n.name, n.title].filter(Boolean).map((say) => ({ kind: "net", net: n.name, say })),
    ),
    ...((doc.wifi || {}).wlans || []).map((x) => ({ kind: "wlan", id: x.id, net: x.network, say: x.ssid })),
    ...doc.devices.map((d) => ({ kind: "box", name: d.name, say: d.name })),
    ...((live || {}).clients || [])
      .filter((l) => !l.known && l.hostname)
      .map((l) => ({ kind: "new", mac: l.mac, net: l.network, name: l.hostname, say: l.hostname })),
  ]
    .flatMap((x) => spell(x.say).map((s) => ({ ...x, s })))
    .sort((a, b) => b.s.length - a.s.length);
  const free = (i, end) => !out.some((o) => i < o.end - 1 && end - 1 > o.i);
  for (const x of all)
    for (let i = w.t.indexOf(x.s); i >= 0; i = w.t.indexOf(x.s, i + 1))
      if (free(i, i + x.s.length)) out.push({ ...x, i, end: i + x.s.length });
  for (const m of w.t.matchAll(/[a-z0-9äöüß]{2,}/g)) {
    if (
      !free(m.index - 1, m.index + m[0].length + 1) ||
      FILL.has(m[0]) ||
      w.t[m.index - 1] !== " " ||
      w.t[m.index + m[0].length] !== " " ||
      COMMON.has(m[0])
    )
      continue;
    const by = (f) => (doc.clients || []).filter(f),
      part = by((c) =>
        [c.name, c.title || ""].some((s) =>
          s
            .toLowerCase()
            .split(/[-_ ]+/)
            .includes(m[0]),
        ),
      ),
      fit = part.length ? part : LOOKS[m[0]] ? by((c) => iconOf(c.name) === LOOKS[m[0]]) : [];
    if (fit.length === 1)
      out.push({
        kind: "client",
        name: fit[0].name,
        net: placeOf(doc, live, fit[0]),
        i: m.index - 1,
        end: m.index + m[0].length + 1,
      });
    else if (fit.length > 1) unsure.push({ word: m[0], names: fit.map((c) => c.name) });
  }
  return { found: out.sort((a, b) => a.i - b.i), unsure };
}
const COMMON = new Set(
  (
    "block blocked off no not without stop deny cut disable close open allow on let unblock enable move kick ban pause restart reboot hide show rename call wake ping turn switch limit use new unknown device devices network networks wifi wi-fi wlan lan-party " +
    "internet web online night nights port ports channel dns dhcp range pool only except but other than all every everyone everything everybody hour hours minute minutes min day days today tomorrow until till after before between home house pro max mini plus one two three ghz mbit priority guest-list password name"
  ).split(" "),
);

// One sentence with what is found in it, and each reader in turn.
function one(text, ctx) {
  const { doc, live, iconOf, now } = ctx,
    cut = tidy(text).match(/ (?:except(?: for)?|but not|other than|apart from|besides|excluding) /),
    at = cut ? Number(cut.index) : 0;
  const w = new Words(cut ? tidy(text).slice(0, at + 1) : text),
    x = new Words(cut ? tidy(text).slice(at + cut[0].length - 1) : "");
  const a = named(w, doc, live, iconOf),
    b = named(x, doc, live, iconOf),
    found = a.found,
    exc = b.found.filter((e) => ["client", "group", "net"].includes(e.kind)),
    of = (...k) => found.filter((e) => k.includes(e.kind));
  const done = (wishes, extra = []) => ({
      wishes,
      unsure: [...a.unsure, ...b.unsure],
      left: [...w.left(), ...x.left(), ...extra],
    }),
    nothing = () => ({ wishes: [], unsure: [...a.unsure, ...b.unsure], left: w.left().concat(x.left()), about: found });
  const take = (l) => l.map((e) => w.mark(e)),
    except = () => exc.map((e) => x.mark(e)),
    no = NO.test(w.t),
    yes = !no && YES.test(w.t),
    verb = () => {
      w.all(NO);
      w.all(YES);
    };
  const who = of("client", "group", "net", "new"),
    macsOf = (e) =>
      e.kind === "new"
        ? [e.mac]
        : (e.kind === "net"
            ? doc.clients.filter((c) => placeOf(doc, live, c) === e.net)
            : members(doc, e.name).map((n) => doc.clients.find((c) => c.name === n))
          )
            .flatMap((c) => [c.mac, ...(c.macs || [])])
            .concat(
              e.kind === "net"
                ? ((live || {}).clients || []).filter((l) => !l.known && l.network === e.net).map((l) => l.mac)
                : [],
            );

  const ips = [...w.t.matchAll(/ (\d+\.\d+\.\d+\.\d+)(?= )/g)].map((m) => m[1]).filter((i) => toInt(i) !== null),
    c = of("client")[0],
    n1 = of("net")[0],
    it = { doc, live, now, text, w, x, a, of, done, nothing, take, except, no, yes, verb, who, macsOf, ips, c, n1 };
  for (const ask of ASKS) {
    const got = ask(it);
    if (got) return got;
  }
  return nothing();
}

// Several at once: "ps4 and tv off 22 to 6", "move tv to guest, block ps4".
export function understand(text, doc, live, iconOf = () => "chip", now = new Date()) {
  const ctx = { doc, live, iconOf, now },
    bits = String(text)
      .split(/[,;]| then /i)
      .flatMap((p) => {
        const out = [p];
        for (;;) {
          const last = out.pop() || "",
            m = [...last.matchAll(/ and /gi)].find((q) => VERB.test(last.slice(q.index + 5).toLowerCase()));
          if (!m) {
            out.push(last);
            return out;
          }
          out.push(last.slice(0, m.index), last.slice(m.index + 5));
        }
      })
      .map((p) => p.trim())
      .filter(Boolean);
  // "ps4, tv off": a bit that only names something belongs to the next one.
  const parts = [];
  let carry = "";
  for (const b of bits) {
    const bare = tidy(b),
      bw = new Words(b),
      names = named(bw, doc, live, iconOf).found,
      only =
        !NO.test(bare) &&
        !YES.test(bare) &&
        !VERB.test(bare.trim()) &&
        names.length &&
        (names.forEach((e) => bw.mark(e)), !bw.left().length);
    if (only && b !== bits.at(-1)) carry += b + " and ";
    else if (only && parts.length) parts[parts.length - 1] += " and " + b;
    else {
      parts.push(carry + b);
      carry = "";
    }
  }
  const got = parts.map((p) => one(p, ctx)),
    all = (k) => got.flatMap((g) => g[k] || []),
    any = got.some((g) => g.wishes.length);
  return {
    wishes: all("wishes"),
    left:
      any || got.some((g) => g.about && g.about.length) || got.some((g) => g.unsure.length)
        ? [...new Set(all("left"))]
        : [],
    unsure: all("unsure"),
    about: all("about"),
    why: got.find((g) => g.why)?.why,
  };
}
export { isFree, list, pool, ref };
