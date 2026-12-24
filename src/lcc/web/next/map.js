// Who is where: what the site says of a client and what the devices see of it.
import { item, netName, html, items, places, store } from "./base.js";
import { flow } from "./flow.js";
import { ipAt, placeOf, seenAs, subnet, toIp } from "./net.js";
import { tr } from "./lang.js";

export const liveOf = (c) => seenAs(store.live, c);
export const netOf = (c, l = liveOf(c)) => placeOf(store.doc, store.live, c, l);
// Its reserved address is not one it has while it is in another network.
export const ipOf = (c, l = liveOf(c)) =>
  (l && l.ip) || (netOf(c, l) === c.network ? ipAt(item("networks", c.network), c.host) : "");
// The site as if every client were set up for where it is, to ask what it may do there.
export const asIs = () => ({
  ...store.doc,
  clients: items("clients").map((c) => (netOf(c) === c.network ? c : { ...c, network: netOf(c), planned: c.network })),
});
export const strangers = (net) =>
  ((store.live || {}).clients || []).filter(
    (l) => !l.known && !l.banned && !items("banned").some((b) => b.mac === l.mac) && (!net || l.network === net),
  );
export const range = (n) => {
  const s = subnet(n);
  return `${toIp(s.base)}/${s.prefix}`;
};

// open, shut, or shut (open) with exceptions: what the gate shows.
export function gate(doc, src, dest) {
  const r = flow(doc, src, dest);
  return { ok: r.ok, ex: r.except };
}

const and = (l) => (l.length < 2 ? l.join("") : tr`${l.slice(0, -1).join(", ")} and ${l.at(-1)}`);
// What a network may do, said in one line.
export function mayWords(name) {
  const out = [
    "wan",
    ...places()
      .map((o) => o.name)
      .filter((o) => o !== name),
  ].map((o) => [o === "wan" ? tr("the internet") : netName(o), gate(asIs(), name, o)]);
  const open = out.filter(([, g]) => g.ok).map(([o]) => o),
    some = out.filter(([, g]) => !g.ok && g.ex.length).map(([o]) => o);
  return open.length
    ? tr`Reaches ${and(open)}${some.length ? tr`, limited access to ${and(some)}` : ""}`
    : some.length
      ? tr`Limited access to ${and(some)}`
      : tr("Reaches nothing");
}

export function Graph({ history, max }) {
  if (!history || history.length < 3) return null;
  const pts = history.slice(-90),
    top = max || Math.max(...pts.map((p) => p[1]), 1),
    W = 300,
    H = 44;
  const d = pts
    .map(
      (p, i) =>
        `${i ? "L" : "M"}${((i / (pts.length - 1)) * W).toFixed(1)} ${(H - 2 - (p[1] / top) * (H - 6)).toFixed(1)}`,
    )
    .join("");
  return (
    html`<svg class="graph" viewBox=${`0 0 ${W} ${H}`} preserveAspectRatio="none" aria-hidden="true">
      <path d=${`${d}L${W} ${H}L0 ${H}Z`} class="a" />
      <path d=${d} class="b" />
    </svg>`
  );
}

// How busy a box is, in a few words, with what is wrong first.
export const use = (r) => {
  if (!r || !r.memory) return "";
  const al = store.doc.alerts || {},
    full = (al.full ?? 95) / 100,
    mem = 1 - r.memory.free / r.memory.total,
    filled = r.storage && 1 - r.storage.free / r.storage.total >= full;
  return [
    filled && tr("storage full"),
    r.temperature >= (al.hot ?? 88) && `${Math.round(r.temperature)} °C`,
    r.cpu !== null && `CPU ${Math.round(r.cpu * 100)} %`,
    tr`memory ${Math.round(mem * 100)} %`,
  ]
    .filter(Boolean)
    .slice(0, 2)
    .join(", ");
};
