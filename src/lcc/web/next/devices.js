// Every known device, and letting in a new one.
import {
  Choice,
  Err,
  Field,
  Pick,
  color,
  href,
  html,
  item,
  items,
  Net,
  netName,
  netOpts,
  nick,
  save,
  store,
  toast,
  useSaver,
  useState,
  turn,
  bytes,
  gateway,
} from "./base.js";
import { Device } from "./device.js";
import { outOfTime } from "./limits.js";
import { asIs, ipOf, liveOf, netOf, strangers } from "./map.js";
import { reach, suggest } from "./net.js";
import { Narrow, Page, Sheet, useWide } from "./parts.js";
import { Stranger, isBanned, membersOf, pausedTill, who } from "./people.js";
import { GroupPage } from "./groups.js";
import { Place, checkMac, checkName, net } from "./place.js";
import { Find, counted, useBy } from "./filter.js";
import { useLately } from "./span.js";
import { Used } from "./usage.js";
import { Bars, Spark } from "./viz.js";
import { tr } from "./lang.js";

// Nobody it is about yet: a form. Somebody who is here: what to do about them.
export const NewDevice = ({ mac }) =>
  mac ? (
    html`<${Stranger} mac=${mac} />`
  ) : (
    html`<${Sheet} title="Add a client" sub="With a reserved address and a name of its own.">
      <${KeepForm} />
    <//>`
  );

export function KeepForm({ mac, waiting }) {
  const found = strangers().find((l) => l.mac === mac),
    first = (found && found.network) || store.doc.management_network;
  const [v, setV] = useState({
      mac: mac || "",
      name: (found && found.hostname) || "",
      network: first,
      host: suggest(store.doc, net(first)),
    }),
    s = useSaver();
  const n = net(v.network),
    up = (p) => setV({ ...v, ...p }),
    seen = strangers();
  const add = () =>
    s.run(async () => {
      const value = { name: checkName(v.name), mac: checkMac(v.mac), network: v.network, host: v.host };
      if (item("clients", value.name)) throw new Error(tr`${value.name} is already taken.`);
      await save([{ op: "put", collection: "clients", key: value.name, value }], `Add ${value.name}`);
      if (waiting) await who("allow", [value.mac], value.name);
      toast(tr`${value.name} added`);
      turn(href("devices", value.name));
    });
  return (
    html`<div class="in-sheet" style=${`--c:${color(v.network)}`}>
      ${!mac && seen.length > 0 && (
        html`<${Pick}
          label="Connected, but unknown"
          value=${v.mac}
          options=${[
            ["", tr("None of these")],
            ...seen.map((l) => [l.mac, tr`${l.hostname || tr("No name")} in ${l.network || "?"}, ${l.mac}`]),
          ]}
          onSave=${(m) => {
            const l = seen.find((x) => x.mac === m);
            up(
              l
                ? {
                    mac: m,
                    name: v.name || l.hostname || "",
                    network: l.network || v.network,
                    host: suggest(store.doc, net(l.network || v.network)),
                  }
                : { mac: "" },
            );
          }}
        />`
      )}
      <${Field} label="Name" value=${v.name} placeholder="printer" onSave=${(x) => up({ name: x && checkName(x) })} />
      ${!mac && (
        html`<${Field}
          label="MAC address"
          value=${v.mac}
          placeholder="02:1a:2b:3c:4d:5e"
          onSave=${(x) => up({ mac: x && checkMac(x) })}
        />`
      )}
      <${Choice}
        label="Network"
        value=${v.network}
        options=${netOpts()}
        onSave=${(x) => up({ network: x, host: suggest(store.doc, net(x)) })}
      />
      ${v.host === null ? (
        html`<p class="hint strong">No free address in ${v.network}. Make its DHCP pool smaller first.</p>`
      ) : (
        html`<${Place} n=${n} host=${v.host} onSave=${(host) => up({ host })} />`
      )}
      <${Err}>${s.error}<//>
      <button type="button" class="btn go wide" disabled=${s.busy || v.host === null} onClick=${add}>
        Add client
      </button>
    </div>`
  );
}

const PERIOD = [
  ["today", tr("Today")],
  ["week", tr("7 days")],
  ["month", tr("Month")],
  ["last", tr("Last month")],
];
const STATE = {
  unknown: tr("Unknown"),
  banned: tr("Banned"),
  paused: tr("Paused"),
  here: tr("Connected"),
  away: tr("Not connected"),
};

// Everybody there is: who is set up, who signed in to a Wi-Fi, and who nobody knows.
function everybody() {
  const doc = asIs(),
    of = (l) =>
      l && l.via ? { at: l.via.device, on: l.via.ssid || "cable", port: l.via.port, dbm: l.via.signal } : {};
  const known = items("clients").map((c) => {
    const l = liveOf(c),
      macs = [c.mac, ...(c.macs || [])],
      is = netOf(c, l);
    return {
      ...of(l),
      id: c.name,
      to: href("devices", c.name),
      name: nick(c.name),
      net: is,
      ip: ipOf(c, l),
      mac: c.mac,
      state: isBanned(macs)
        ? "banned"
        : pausedTill(macs) || outOfTime(c.name)
          ? "paused"
          : l || !store.live
            ? "here"
            : "away",
      note: [
        !reach(doc, { net: is, name: c.name }, { net: "wan" }).ok && tr("no internet"),
        is !== c.network && tr`set up for ${netName(c.network)}`,
      ].filter(Boolean),
    };
  });
  const others = strangers().map((l) => ({
    ...of(l),
    id: l.mac,
    to: href("devices") + "?add-device:" + encodeURIComponent(l.mac),
    name: l.login ? l.login.name : l.hostname || l.mac,
    net: l.network,
    ip: l.ip,
    mac: l.mac,
    state: l.login ? "here" : "unknown",
    note: [
      l.waiting && tr("waiting"),
      l.maybe && tr`maybe ${nick(l.maybe)} with a new MAC`,
      l.login && l.hostname,
    ].filter(Boolean),
  }));
  return [...others, ...known];
}

const ORDER = Object.keys(STATE),
  num = (ip) => (ip || "").split(".").reduce((a, x) => a * 256 + +x, 0);
const COLS = [
  ["name", tr("Name")],
  ["net", tr("Network")],
  ["ip", tr("IP address")],
  ["at", tr("Connected to")],
  ["dbm", tr("Signal")],
  ["used", tr("Last 24 hours")],
];

function Present({ sel, side }) {
  const wide = useWide(),
    by = useBy(),
    got = useLately(24),
    [q, setQ] = useState(""),
    [[key, up], setSort] = useState(["", true]),
    words = q.trim().toLowerCase().split(/\s+/).filter(Boolean),
    all = everybody().map((r) => {
      const u = got && got.clients[r.id];
      return { ...r, used: u ? u.down + u.up : 0, by: u ? u.by : null };
    });
  const rows = all.filter(
    (r) =>
      (!by.net || r.net === by.net) &&
      (!by.at || r.at === by.at || r.on === by.at) &&
      (!by.state || r.state === by.state) &&
      words.every((w) => `${r.name} ${r.id} ${r.ip} ${r.mac}`.toLowerCase().includes(w)),
  );
  const val = (r) => (key === "ip" ? num(r.ip) : (r[key] ?? (key === "dbm" ? -999 : "")));
  rows.sort((a, b) => {
    if (!key) return ORDER.indexOf(a.state) - ORDER.indexOf(b.state) || a.name.localeCompare(b.name);
    const x = val(a),
      y = val(b);
    return (typeof x === "number" ? x - y : String(x).localeCompare(String(y))) * (up ? 1 : -1);
  });
  const where = (r) =>
      r.at ? (r.on === "cable" ? `${r.at} ${r.port || ""}` : r.at === gateway().name ? r.on : r.at) : "",
    word = (r) => r.state !== "here" && html`<em class=${r.state === "away" ? "dim" : "warn"}>${STATE[r.state]}</em>`;
  return (
    html`
      <${Find}
        label="Find a client"
        q=${q}
        onQ=${setQ}
        by=${by}
        count=${`${rows.length}`}
        facets=${[
          ["net", tr("Network"), counted(all, (r) => r.net, netName)],
          [
            "at",
            tr("Connected to"),
            [
              ...counted(all, (r) => r.at),
              ...counted(
                all,
                (r) => r.on,
                (x) => (x === "cable" ? tr("Cable") : x),
              ),
            ],
          ],
          [
            "state",
            tr("State"),
            counted(
              all,
              (r) => r.state,
              (x) => STATE[x],
            ),
          ],
        ]}
      />
      <div class=${"tbl clients" + (side ? " less" : "")}>
        ${wide && (
          html`<div class="th">
            ${COLS.map(([k, t]) => (
              html`<button
                type="button"
                class=${"c-" + k}
                aria-pressed=${k === key}
                onClick=${() =>
                  setSort(k === key && !up === (k !== "used") ? ["", true] : [k, k === key ? !up : k !== "used"])
                }
                key=${k}
              >
                ${t}
                ${k === key ? (up ? " ↑" : " ↓") : ""}
              </button>`
            ))}
          </div>`
        )}
        ${rows.map((r) =>
          wide ? (
            html`<a class=${"tr " + r.state + (r.id === sel ? " on" : "")} href=${r.to} key=${r.id}>
              <span class="c-name">
                <b>${r.name}</b> ${word(r)} <small>${r.note.join(", ")}</small>
              </span>
              <span class="c-net">${r.net && html`<${Net} name=${r.net} />`}</span>
              <span class="c-ip">${r.ip}</span>
              <span class="c-at">${where(r)}</span>
              <span class="c-dbm">${r.dbm ? html`<${Bars} dbm=${r.dbm} />` : ""}</span>
              <span class="c-used pair">
                <${Spark} v=${r.by} w=${84} c=${color(r.net)} /> ${r.used ? bytes(r.used) : ""}
              </span>
            </a>`
          ) : (
            html`<a class=${"tr " + r.state} href=${r.to} key=${r.id}>
              <span>
                <b>${r.name}</b> ${word(r)}
              </span>
              <span class="pair">
                ${r.dbm ? html`<${Bars} dbm=${r.dbm} />` : ""}
                <${Spark} v=${r.by} w=${64} c=${color(r.net)} />
              </span>
              <small>
                ${r.net && html`<${Net} name=${r.net} />`}
                ${(r.net ? [""] : []).concat([r.ip, ...r.note].filter(Boolean)).join(", ")}
              </small>
              <small class="r">${r.used ? bytes(r.used) : ""}</small>
            </a>`
          ),
        )}
        ${!rows.length && html`<p class="hint none">${all.length ? tr("Nothing matches.") : tr("No clients.")}</p>`}
      </div>
    `
  );
}

const Groups = () => (
  html`<div class="tbl">
    ${items("groups").map((g) => {
      const m = membersOf("@" + g.name);
      return (
        html`<a class="tr" href=${href("devices", "@" + g.name)} key=${g.name}>
          <b>${g.name}</b>
          <span class="r dim">${m.length}</span>
          <small>${m.map((x) => nick(x.name)).join(", ") || tr("nobody yet")}</small>
        </a>`
      );
    })}
    ${!items("groups").length && (
      html`<p class="hint none">A group is what several clients have in common, for one rule or one schedule.</p>`
    )}
  </div>`
);

function One({ name, open }) {
  const back = [href("devices"), tr("All clients")],
    group = name[0] === "@",
    x = group ? item("groups", name.slice(1)) : item("clients", name);
  if (x) return group ? html`<${GroupPage} g=${x} open=${open} key=${name} />` : html`<${Device} c=${x} open=${open} key=${name} />`;
  return (
    html`<${Page} title=${group ? name.slice(1) : name} back=${back}>
      <p class="hint">
        There is no ${group ? tr("group") : tr("client")} called ${group ? name.slice(1) : name}.
      </p>
    <//>`
  );
}

export function Devices({ route, open }) {
  const wide = useWide(),
    sel = route[1],
    tab = sel
      ? sel[0] === "@"
        ? "groups"
        : "now"
      : open[0] === "groups"
        ? "groups"
        : PERIOD.some(([k]) => k === open[0])
          ? "used"
          : "now";
  if (sel && !wide) return html`<${One} name=${sel} open=${open} />`;
  const list = (
    html`<${Page}
      title="Clients"
      side=${
        html`<a class="btn small" href=${href("devices") + (tab === "groups" ? "?add-group" : "?add-device")}>
          ${tab === "groups" ? tr("Add group") : tr("Add client")}
        </a>`
      }
    >
      <nav class="seg" aria-label="What to show">
        <a href=${href("devices")} aria-current=${tab === "now"}>
          Now
        </a>
        <a href=${href("devices") + "?groups"} aria-current=${tab === "groups"}>
          Groups
        </a>
        <a href=${href("devices") + "?week"} aria-current=${tab === "used"}>
          Usage
        </a>
      </nav>
      ${tab === "used" && (
        html`
          <nav class="choice when" aria-label="When">
            ${PERIOD.map(([k, l]) => (
              html`<a href=${href("devices") + "?" + k} aria-current=${k === open[0]}>
                ${l}
              </a>`
            ))}
          </nav>
          <${Used} period=${open[0]} key=${open[0]} />
        `
      )}
      ${tab === "groups" && html`<${Groups} />`}
      ${tab === "now" && html`<${Present} sel=${sel} side=${!!sel} />`}
    <//>`
  );
  if (!sel) return list;
  return (
    html`<div class="lines two-up beside">
      ${list}
      <section class="pane" aria-label=${sel}>
        <${Narrow.Provider} value=${true}>
          <${One} name=${sel} open=${open} />
        <//>
      </section>
    </div>`
  );
}
