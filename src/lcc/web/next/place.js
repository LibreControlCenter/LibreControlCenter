// Where a device is and which address it has.
import {
  Choice,
  Err,
  Field,
  clone,
  color,
  edit,
  html,
  item,
  items,
  netName,
  netOpts,
  save,
  store,
  toast,
  useSaver,
  useState,
} from "./base.js";
import { liveOf, netOf, range } from "./map.js";
import { firewallOps, ipAt, isFree, moveClient, nextFree, pool, subnet, suggest, taken, toInt } from "./net.js";
import { Plan, Sheet } from "./parts.js";
import { tr } from "./lang.js";

export const net = (name) => item("networks", name);

export const checkMac = (v) => {
  const m = v.toLowerCase().replace(/[-.\s]/g, ":");
  if (!/^([0-9a-f]{2}:){5}[0-9a-f]{2}$/.test(m)) throw new Error(tr("A MAC address looks like 02:1a:2b:3c:4d:5e."));
  return m;
};

export const checkName = (v) => {
  if (!/^[A-Za-z0-9]([A-Za-z0-9-]{0,61}[A-Za-z0-9])?$/.test(v))
    throw new Error(tr("Letters, digits and dashes only: the name is also what you type to reach it."));
  return v;
};

const prefixOf = (n) => (subnet(n).prefix >= 24 ? ipAt(n, 0).split(".").slice(0, 3).join(".") + "." : "");

export const showOffset = (n, o) => (prefixOf(n) ? +ipAt(n, o).split(".")[3] : ipAt(n, o));

export function readOffset(n, v) {
  const s = subnet(n),
    full = v.includes(".") ? v : prefixOf(n) + v,
    i = toInt(full);
  if (i === null || i <= s.base || i >= s.base + s.size - 1)
    throw new Error(tr`${full} is not an address in ${range(n)}.`);
  return i - s.base;
}

// Picks a fixed address: tap a free cell, step, or type it.
export function Place({ n, host, self, onSave, doc = store.doc }) {
  const s = useSaver(),
    [at, setAt] = useState(null),
    step = (d) => s.run(() => onSave(nextFree(doc, n, host + d, d, self)));
  const take = (o) => {
    const t = taken(doc, n).get(o);
    if (t && t.name !== self) throw new Error(tr`${ipAt(n, o)} belongs to ${t.name}.`);
    if (!isFree(doc, n, o, self)) {
      const p = pool(n) || { first: 0, last: 0 };
      throw new Error(
        tr`${ipAt(n, o)} is in the DHCP pool (${ipAt(n, p.first)} to ${ipAt(n, p.last)}). Pick one outside it, or move the pool in ${n.name}.`,
      );
    }
    return onSave(o);
  };
  return (
    html`
      <${Plan}
        n=${n}
        doc=${doc}
        live=${((store.live || {}).clients || []).filter((l) => l.network === n.name)}
        me=${host}
        pick=${at}
        onPick=${(o) => {
          setAt(o);
          s.run(async () => {
            await take(o);
            setAt(null);
          });
        }}
      />
      <${Err}
        onReset=${() => {
          s.clear();
          setAt(null);
        }}
      >
        ${s.error}
      <//>
      <div class="addr-edit">
        <${Field}
          label="Reserved address"
          prefix=${prefixOf(n)}
          value=${showOffset(n, host)}
          mode="decimal"
          onSave=${(v) => take(readOffset(n, v))}
        />
        <div class="steps">
          <button type="button" class="btn" aria-label="Next lower free address" onClick=${() => step(-1)}>
            −
          </button>
          <button type="button" class="btn" aria-label="Next higher free address" onClick=${() => step(1)}>
            +
          </button>
        </div>
      </div>
    `
  );
}

const ssidsOf = (name) =>
  items("wlans")
    .filter((w) => w.network === name)
    .map((w) => w.ssid);

export const moveTo = (c, to, want = c.host) =>
  save((doc) => {
    const next = clone(doc),
      target = next.networks.find((x) => x.name === to),
      host = isFree(next, target, want) ? want : suggest(next, target);
    if (host === null) throw new Error(tr`No free address left in ${to}. Make its DHCP pool smaller first.`);
    moveClient(next, c.name, to, host);
    return [
      { op: "put", collection: "clients", key: c.name, value: next.clients.find((x) => x.name === c.name) },
      ...firewallOps(doc, next),
    ];
  }, `Move ${c.name} to ${to}`).then(() => toast(tr`${c.name} is set up for ${to}`));

// It is somewhere else than it is set up for: say so, and offer the way that needs no walk to the device.
export function Elsewhere({ c, l }) {
  const s = useSaver(),
    is = netOf(c, l),
    ssids = ssidsOf(c.network);
  if (is === c.network) return null;
  return (
    html`<div class="elsewhere">
      <p>
        <b>
          Connected in ${netName(is)}, but set up for ${netName(c.network)}.
        </b>${" "}
        ${ssids.length
          ? tr`To get it into ${netName(c.network)}, connect it to ${ssids.join(tr(" or "))}.`
          : tr`The port it is plugged into decides.`}
      </p>
      <button type="button" class="btn go" disabled=${s.busy} onClick=${() => s.run(() => moveTo(c, is))}>
        Set it up for ${netName(is)}
      </button>
      <${Err}>${s.error}<//>
    </div>`
  );
}

export function AddressSheet({ c }) {
  const n = net(c.network),
    ssids = ssidsOf(c.network),
    l = liveOf(c),
    fixed = ipAt(n, c.host),
    move = (to) => moveTo(c, to);
  return (
    html`<${Sheet}
      title=${tr`Where ${c.name} lives`}
      sub=${
        l && l.ip !== fixed
          ? tr`It has ${l.ip} now and gets ${fixed} the next time it connects${netOf(c, l) === c.network ? "" : ` in ${c.network}`}.`
          : tr("A new address counts from the next time it connects.")
      }
      c=${color(c.network)}
    >
      <${Choice}
        label="Network"
        value=${c.network}
        options=${netOpts()}
        onSave=${move}
        hint=${
          ssids.length
            ? tr`On Wi-Fi it has to join ${ssids.join(tr(" or "))} for this. On a cable the port decides.`
            : tr`No Wi-Fi leads to ${c.network}. The port it is plugged into decides.`
        }
      />
      <${Place} n=${n} host=${c.host} self=${c.name} onSave=${(host) => edit("clients", c.name, { host })} key=${c.network} />
    <//>`
  );
}
