// The networks, one at a time: addresses, Wi-Fi, who it talks to, sockets.
import {
  Net,
  netName,
  netOpts,
  nick,
  Choice,
  Err,
  Field,
  Items,
  Num,
  Pick,
  Remove,
  Switch,
  clone,
  color,
  dflt,
  edit,
  editSection,
  href,
  html,
  item,
  items,
  over,
  places,
  save,
  store,
  toast,
  useSaver,
  useState,
  line,
  may,
  turn,
  useApi,
} from "./base.js";
import {
  firewallOps,
  ipAt,
  makeServiceRule,
  fitPool,
  newNetwork,
  pool,
  reach,
  readdressOps,
  serviceOpen,
  setNetReach,
  setReach,
  subnet,
  toInt,
  onAir,
} from "./net.js";
import { crowdWords } from "./air.js";
import { Bands, Strong } from "./viz.js";
import { Key, Lines, Page, Panel, Plan, Sheet, whoAt } from "./parts.js";
import { moveTo, readOffset, showOffset } from "./place.js";
import { mayWords, range } from "./map.js";
import { Face, PortSheet } from "./box.js";
import { saveFirewall } from "./rulepart.js";
import { NetAccess } from "./access.js";
import { flow } from "./flow.js";
import { Logins, hasLogins, loginTitle, loginWords } from "./logins.js";
import { NewWlan, WlanSheet } from "./wifi.js";
import {} from "./join.js";
import { Radios } from "./radios.js";
import { Mesh, meshWords } from "./mesh.js";
import { DhcpShut, RouterServices, zoneWords } from "./zone.js";
import { Answers, Newcomers, answerWords } from "./people.js";
import { WayOut, wayWords } from "./exits.js";
import { Welcome, welcomeWords } from "./welcome.js";
import { tr } from "./lang.js";

const LEASE = ["30m", "1h", "2h", "6h", "12h", "24h", "7d"];
const checkAddress = (v) => {
  const [ip, len = "24"] = v.split("/");
  if (toInt(ip) === null || !(+len >= 8 && +len <= 30))
    throw new Error(tr("The router's address with the size of the network, like 10.0.20.1/24."));
  return `${ip}/${len}`;
};
const checkName = (v) => {
  if (!/^[a-z][a-z0-9_]*$/.test(v)) throw new Error(tr("Small letters, digits and _ only, starting with a letter."));
  return v;
};
const trunks = (doc) =>
  doc.devices.flatMap((d) =>
    Object.entries(d.ports)
      .filter(([, p]) => p && typeof p === "object" && (p.tagged || []).length)
      .map(([port]) => [d.name, port]),
  );

const liveIn = (n) => ((store.live || {}).clients || []).filter((l) => l.network === n.name);
export const portsOf = (n) =>
  store.doc.devices.flatMap((d) =>
    Object.entries(d.ports)
      .filter(([, p]) => p === n.name || (p && (p.untagged === n.name || (p.tagged || []).includes(n.name))))
      .map(([p, s]) => ({ d: d.name, p, tagged: !(s === n.name || s.untagged === n.name) })),
  );

function Addresses({ n }) {
  const doc = store.doc,
    p = pool(n),
    live = liveIn(n),
    s = useSaver(),
    [at, setAt] = useState(null),
    w = at !== null && whoAt(doc, n, at, live),
    d = n.dhcp || {},
    mgmt = doc.management_network === n.name;
  const put1 = (first, last) => edit("networks", n.name, { "dhcp.start": first, "dhcp.limit": last - first + 1 }),
    typed = (first, last) => {
      if (last < first) throw new Error(tr("The last address comes before the first."));
      return put1(first, last);
    };
  const lease = d.leasetime || dflt("Dhcp", "leasetime"),
    setLease = (v) => {
      if (!/^(\d+[smhdw]|infinite)$/.test(v)) throw new Error(tr("A number and a unit, like 12h, 30m or 7d."));
      return edit("networks", n.name, { "dhcp.leasetime": v });
    };
  return (
    html`<${Sheet} c=${color(n.name)}>
      <div>
        <${Plan}
          n=${n}
          doc=${doc}
          live=${live}
          pick=${at}
          onPick=${setAt}
          onRange=${p ? ([a, b]) => s.run(() => put1(a, b)) : undefined}
        />
        <div class="read">
          ${w ? (
            html`
              <b>${w.ip}</b> <span>${w.says}</span>${" "}
              ${w.client ? (
                html`<a class="act" href=${href("devices", w.client)}>
                  Open ${w.client}
                </a>`
              ) : w.mac ? (
                html`<a class="act" href=${over("add-device", w.mac)}>
                  Open
                </a>`
              ) : (
                ""
              )}
            `
          ) : (
            html`<${Key} n=${n} />`
          )}
        </div>
      </div>
      <${Err} onReset=${s.clear}>${s.error}<//>
      <${DhcpShut} n=${n} />
      ${w && w.free && (
        html`<${Pick}
          label=${tr`Reserve ${w.ip} for`}
          value=""
          options=${[
            ["", tr("Pick a client")],
            ...items("clients")
              .filter((c) => c.network === n.name)
              .map((c) => [c.name, tr`${nick(c.name)}, now ${ipAt(n, c.host)}`]),
            ...items("clients")
              .filter((c) => c.network !== n.name)
              .map((c) => [c.name, tr`${nick(c.name)}, moves here from ${netName(c.network)}`]),
          ]}
          onSave=${async (who) => {
            if (!who) return;
            await (item("clients", who).network === n.name
              ? edit("clients", who, { host: at })
              : moveTo(item("clients", who), n.name, at));
            toast(tr`${who} gets ${w.ip}`);
            setAt(null);
          }}
        />`
      )}
      <${Field}
        label="Router address"
        value=${n.address}
        hint=${tr`Reservations keep their last number when this changes, and their whole address when only the size does${mgmt ? tr(", and the router and access points move along") : ""}.`}
        onSave=${async (v) => {
          const a = checkAddress(v);
          await save((dc) => readdressOps(dc, item("networks", n.name, dc), a), `Change ${n.name} to ${a}`);
        }}
      />
      <${Switch}
        label="DHCP server"
        on=${!!p}
        sub=${
          p
            ? tr("Gives an address to every client that asks")
            : tr("Off: only clients with an address set by hand work here")
        }
        onSave=${(v) => edit("networks", n.name, { dhcp: v ? fitPool(n.address) : null })}
      />
      ${p && (
        html`
          <div class="two">
            <${Field}
              label="Pool from"
              prefix=${pre(n)}
              value=${showOffset(n, p.first)}
              mode="decimal"
              onSave=${(v) => typed(readOffset(n, v), p.last)}
            />
            <${Field}
              label="to"
              prefix=${pre(n)}
              value=${showOffset(n, p.last)}
              mode="decimal"
              onSave=${(v) => typed(p.first, readOffset(n, v))}
            />
          </div>
          <${Choice}
            label="Lease time"
            value=${lease}
            options=${[...new Set([...LEASE, lease])].map((x) => [x, x])}
            other=${[
              "45m, 3d, infinite",
              (v) => {
                if (!/^(\d+[smhdw]|infinite)$/.test(v))
                  throw new Error(tr("A number and m, h, d or w, like 45m. Or infinite."));
                return v;
              },
            ]}
            onSave=${setLease}
          />
          <${Items}
            label="DHCP options"
            value=${d.options}
            placeholder="42,10.0.0.1"
            hint="Number, comma, value. 42 is a time server, 6 another DNS server, 66 a boot server."
            check=${(v) => {
              if (!/^(option:[\w-]+|\d+),.+/.test(v)) throw new Error(tr("Number, comma, value: 42,10.0.0.1"));
              return v;
            }}
            onSave=${(v) => edit("networks", n.name, { "dhcp.options": v.length ? v : undefined })}
          />
        `
      )}
    <//>`
  );
}
const pre = (n) => (subnet(n).prefix >= 24 ? "." : "");

function Details({ n }) {
  const mgmt = store.doc.management_network === n.name,
    refl = store.doc.mdns_reflector || [];
  return (
    html`<${Sheet} c=${color(n.name)}>
      <${Field}
        label="Display name"
        value=${n.title}
        placeholder=${n.name}
        onSave=${(v) => edit("networks", n.name, { title: v || undefined })}
      />
      <${Field}
        label="Name"
        value=${n.name}
        hint="Rules, Wi-Fi and ports that name it follow."
        onSave=${async (v) => {
          checkName(v);
          await save([{ op: "rename", collection: "networks", key: n.name, to: v }], `Rename ${n.name} to ${v}`);
          turn(href("networks", v) + "?details");
        }}
      />
      <${Num}
        label="VLAN"
        min="1"
        max="4094"
        value=${n.vlan}
        hint="Its tag (802.1Q) on trunk ports."
        onSave=${(v) => {
          const o = items("networks").find((x) => x.vlan === v && x.name !== n.name);
          if (o) throw new Error(tr`VLAN ${v} is ${o.name}'s.`);
          return edit("networks", n.name, { vlan: v });
        }}
      />
      <${Switch}
        label="IPv6"
        on=${n.ip6assign > 0}
        onSave=${(v) => edit("networks", n.name, { ip6assign: v ? 64 : undefined })}
      />
      ${n.ip6assign > 0 && (
        html`<${Num}
          label="IPv6 prefix size"
          prefix="/"
          min="48"
          max="64"
          value=${n.ip6assign}
          onSave=${(v) => edit("networks", n.name, { ip6assign: v })}
        />`
      )}
      <${Choice}
        label="mDNS reflector, between"
        hint="Lets AirPlay, Cast and printers be found from another network."
        multi
        value=${refl}
        options=${netOpts()}
        onSave=${(v) => editSection("mdns_reflector", v)}
      />
      ${!mgmt && (
        html`<${Remove}
          label=${tr`Delete ${n.name}`}
          sure="The network, its rules and its ports go. Clients and Wi-Fis have to be moved first."
          onDo=${async () => {
            await save([{ op: "remove", collection: "networks", key: n.name }], `Remove network ${n.name}`);
            turn(href("networks"));
          }}
        />`
      )}
    <//>`
  );
}

const APART = { off: tr("reach each other"), rules: tr("only through the router"), on: tr("kept apart") };
const Beside = ({ n }) => (
  html`
    <${Choice}
      label="Devices in this network"
      value=${n.apart || "off"}
      options=${Object.entries(APART)}
      onSave=${(v) => edit("networks", n.name, { apart: v === "off" ? undefined : v })}
    />
    ${(n.apart || "off") !== "off" && (
      html`<p class="hint">
        ${n.apart === "on"
          ? tr("Nobody reaches anybody here, only the internet and what else the network may.")
          : tr("Rules and the search for attacks count between them. It is as fast as the router's processor.")}${" "}
        ${tr(
          "Printers and televisions are not found by themselves any more. Behind another switch at one port they still reach each other.",
        )}
      </p>`
    )}
  `
);

const Sockets = ({ n, device, port }) => (
  html`
    ${store.doc.devices.map((x) => (
      html`<${Face} d=${x} only=${n.name} to=${(p) => over("sockets", x.name, p)} on=${device === x.name && port} key=${x.name} />`
    ))}
    ${port ? (
      html`<${PortSheet} device=${device} port=${port} key=${device + port} />`
    ) : (
      html`<p class="hint">Tap a port to change what is on it.</p>`
    )}
  `
);

// The patch panel of one end, outward or inward.
export function Reaches({ me, c, icon, draft, onDraft, inward: turned, onTurn }) {
  const [mine, setMine] = useState(false),
    inward = onTurn ? turned : mine,
    setIn = onTurn || setMine,
    doc = draft || store.doc,
    others = places().filter((o) => o.name !== me.net),
    single = !!me.name;
  const right = [
    ...(inward ? [] : [{ id: "wan", label: tr("Internet") }]),
    ...others.map((o) => ({ id: o.name, label: netName(o.name) })),
  ];
  const side = (id) => (inward ? [{ net: id }, me] : [me, { net: id }]);
  const state = (_, id) => {
    const [a, b] = side(id),
      r = reach(doc, a, b),
      ex = single ? r.some : flow(doc, a.net, b.net).except;
    const was = draft && reach(store.doc, a, b).ok !== r.ok;
    return {
      ok: r.ok,
      ex: ex.length,
      name: tr`${a.name || a.net} to ${b.name || (b.net === "wan" ? tr("the internet^to") : b.net)}`,
      says: was
        ? r.ok
          ? tr("allowed, was blocked")
          : tr("blocked, was allowed")
        : ex.length
          ? `${r.ok ? tr("allowed") : tr("blocked")}, ${ex.length} ${ex.length > 1 ? tr("exceptions") : tr("exception")}`
          : single && r.why === "rule"
            ? r.ok
              ? tr("allowed, own rule")
              : tr("blocked, own rule")
            : r.ok
              ? tr("allowed")
              : tr("blocked"),
    };
  };
  const flip = (_, id, v) => {
    const [a, b] = side(id);
    if (draft) {
      const next = clone(draft);
      if (!(single ? setReach(next, a, b, v) : setNetReach(next, a.net, b.net, v)))
        throw new Error(tr("No rule can do that here."));
      return onDraft(next);
    }
    return saveFirewall(
      (d) => (single ? setReach(d, a, b, v) : setNetReach(d, a.net, b.net, v)),
      `${v ? "Allow" : "Block"} ${a.name || a.net} to ${b.name || b.net}`,
    );
  };
  return (
    html`
      <div class="seg fit-in" role="group" aria-label="Direction">
        <button type="button" aria-pressed=${!inward} onClick=${() => setIn(false)}>
          Outbound
        </button>
        <button type="button" aria-pressed=${inward} onClick=${() => setIn(true)}>
          Inbound
        </button>
      </div>
      <${Panel}
        left=${[{ id: me.name || me.net, label: me.name ? nick(me.name) : netName(me.net), c, icon }]}
        right=${right}
        state=${state}
        onFlip=${flip}
        back=${inward}
      />
    `
  );
}

const wifiWords = (w) => {
  const on = ((store.live || {}).clients || []).filter((c) => c.via && c.via.ssid === w.ssid).length;
  return w.enabled === false
    ? tr("off")
    : (w.toggle || (w.hours || []).length) && onAir(store.live, w) === false
      ? tr("off right now")
      : store.live
        ? `${on} ${on === 1 ? tr("client") : tr("clients")}`
        : "";
};

const portWords = (ports) =>
  ports.length
    ? [...new Set(ports.map((x) => x.d))]
        .map((d) => `${d}: ${[...new Set(ports.filter((x) => x.d === d).map((x) => x.p))].join(", ")}`)
        .join("; ")
    : tr("none");
const hereIn = (net) => ((store.live || {}).clients || []).filter((l) => l.network === net).length;

const AllNetworks = () => (
  html`<${Page}
    title="Networks"
    side=${
      html`<a class="btn small" href=${over("add-network")}>
        Add network
      </a>`
    }
  >
    <div class="tbl nets">
      ${items("networks").map((n) => (
        html`<a class="tr" href=${href("networks", n.name)} key=${n.name}>
          <b>
            <${Net} name=${n.name} />
          </b>
          <span class="r">${hereIn(n.name)} here</span>
          <small>
            ${range(n)}, VLAN ${n.vlan}
          </small>
          <small class="r">
            ${items("wlans")
              .filter((w) => w.network === n.name)
              .map((w) => w.ssid)
              .join(", ")}
          </small>
        </a>`
      ))}
    </div>
  <//>`
);

export function Networks({ route, open }) {
  const n = route[1] && item("networks", route[1]),
    back = [href("networks"), tr("All networks")];
  if (!route[1]) return html`<${AllNetworks} />`;
  if (!n)
    return (
      html`<${Page} title=${route[1]} back=${back}>
        <p class="hint">There is no network called ${route[1]}.</p>
      <//>`
    );
  const p = pool(n),
    fixed = items("clients").filter((x) => x.network === n.name).length;
  return (
    html`<${Page} title=${netName(n.name)} back=${back} sub=${tr`${range(n)}, VLAN ${n.vlan}, ${hereIn(n.name)} connected`}>
      <${Lines}
        key=${n.name}
        open=${open}
        groups=${[
          {
            title: "Wi-Fi",
            rows: [
              ...items("wlans")
                .filter((w) => w.network === n.name)
                .map((w) => ({ id: "to:" + w.id, label: w.ssid, says: wifiWords(w), to: line("wifi", w.id) })),
              { id: "to:add-wifi", label: tr("Add a Wi-Fi"), says: "", to: line("add-wifi", n.name) },
            ],
          },
          {
            title: tr("What it may do"),
            rows: [
              {
                id: "talks",
                label: tr("Firewall access"),
                says: mayWords(n.name),
                body: (from) => html`<${NetAccess} n=${n} from=${from} />`,
              },
              {
                id: "answers",
                label: tr("DNS filter"),
                says: answerWords(n.name),
                body: () => html`<${Answers} who=${n.name} its=${tr("everyone here")} />`,
              },
              n.name !== store.doc.management_network && {
                id: "apart",
                label: tr("Between its devices"),
                says: APART[n.apart || "off"],
                body: () => html`<${Beside} n=${n} />`,
              },
              {
                id: "new",
                label: tr("Unknown devices"),
                says: n.new_devices === "wait" ? tr("need approval") : tr("allowed"),
                body: () => html`<${Newcomers} n=${n} />`,
              },
              {
                id: "welcome",
                label: tr("Welcome page"),
                says: welcomeWords(n),
                body: () => html`<${Welcome} n=${n} />`,
              },
              store.doc.exits && {
                id: "way",
                label: tr("Internet through"),
                icon: "globe",
                says: wayWords(n.name),
                body: () => html`<${WayOut} who=${n.name} />`,
              },
            ],
          },
          {
            title: tr("Setup"),
            rows: [
              {
                id: "addresses",
                label: tr("Addresses and DHCP"),
                warn: !!p && !serviceOpen(store.doc, n.name, "dhcp"),
                says: `${p ? tr`DHCP for ${p.last - p.first + 1}` : tr("no DHCP")}, ${fixed} ${fixed === 1 ? tr("reservation") : tr("reservations")}`,
                body: () => html`<${Addresses} n=${n} />`,
              },
              { id: "router", label: tr("Router services"), says: zoneWords(n), body: () => html`<${RouterServices} n=${n} />` },
              {
                id: "sockets",
                label: tr("Ports"),
                says: portWords(portsOf(n)),
                body: (d, port) => html`<${Sockets} n=${n} device=${d} port=${port} />`,
              },
              {
                id: "details",
                label: tr("VLAN, IPv6, name"),
                says: `VLAN ${n.vlan}, IPv6 ${n.ip6assign ? tr("on") : tr("off")}`,
                body: () => html`<${Details} n=${n} />`,
              },
            ],
          },
        ]}
      />
    <//>`
  );
}

const GHZ = { "2g": "2.4", "5g": "5", "6g": "6", "60g": "60" };
// One is weak: nobody asks for a password, or it is one that is soon guessed.
const strength = (w, weak) =>
  weak.includes(w.id) || w.encryption === "none" ? 1 : /^psk/.test(w.encryption || "") ? 2 : 3;

export function Wlans({ open }) {
  const [advice] = useApi(may("everything") ? "advice" : null, [store.doc]),
    [air] = useApi("air"),
    weak = (advice || []).map((a) => a.id),
    all = [...new Set(items("wlans").flatMap((w) => w.bands.map((b) => GHZ[b])))].sort((a, b) => +a - +b),
    crowds = Object.values(air || {}).flatMap((x) => x.radios.map((r) => r.crowd).filter((c) => c !== undefined));
  return (
    html`<${Page}
      title="Wi-Fi"
      side=${
        html`<a class="btn small" href=${line("add-wifi")}>
          Add Wi-Fi
        </a>`
      }
    >
      <${Lines}
        open=${open}
        groups=${[
          {
            rows: [
              ...items("wlans").flatMap((w) => [
                {
                  id: "wifi:" + w.id,
                  label: w.ssid,
                  says: wifiWords(w),
                  art: (
                    html`<span class="art">
                      <${Bands}
                        c=${color(w.network)}
                        on=${w.enabled === false ? [] : w.bands.map((b) => GHZ[b])}
                        all=${all}
                      />
                      <${Strong} n=${strength(w, weak)} />
                    </span>`
                  ),
                  body: () => html`<${WlanSheet} id=${w.id} key=${w.id} />`,
                },
                hasLogins(w) && {
                  id: "logins:" + w.id,
                  label: loginTitle(w),
                  sub: true,
                  says: loginWords(w),
                  body: (first, name, minutes) => (
                    html`<${Logins}
                      w=${w}
                      first=${first}
                      name=${name}
                      minutes=${minutes}
                      key=${w.id + (first || "") + (name || "")}
                    />`
                  ),
                },
              ]),
              open[0] === "add-wifi" && {
                id: "add-wifi",
                label: tr("New Wi-Fi"),
                says: "",
                body: (net) => html`<${NewWlan} network=${net} />`,
              },
            ],
          },
          {
            title: tr("Radios"),
            rows: [
              Object.keys((store.doc.wifi || {}).radios || {}).length > 0 && {
                id: "radios",
                label: tr("Radios and channels"),
                says:
                  Object.values(store.doc.wifi.radios)
                    .map((r) => r.channel ?? "auto")
                    .join(", ") + (crowds.length ? `, ${crowdWords(Math.max(...crowds))}` : ""),
                body: () => html`<${Radios} />`,
              },
              (store.doc.devices.filter((d) => d.role !== "switch").length > 1 || (store.doc.wifi || {}).mesh) && {
                id: "mesh",
                label: tr("Access points without a cable"),
                says: meshWords(),
                body: () => html`<${Mesh} />`,
              },
            ],
          },
        ].filter((g) => g.rows.some(Boolean))}
      />
    <//>`
  );
}

export function NewNetwork({ name = "" }) {
  const [v, setV] = useState({ name, ...newNetwork(store.doc), wan: true, seen: true, trunk: true }),
    s = useSaver(),
    up = (p) => setV({ ...v, ...p });
  const lines = trunks(store.doc),
    mgmt = store.doc.management_network;
  const add = () =>
    s.run(async () => {
      if (!v.name) throw new Error(tr("It needs a name."));
      checkName(v.name);
      if (item("networks", v.name)) throw new Error(tr`${v.name} is already taken.`);
      const size = fitPool(v.address);
      await save((doc) => {
        const next = clone(doc),
          ops = [
            {
              op: "put",
              collection: "networks",
              key: v.name,
              value: { name: v.name, vlan: v.vlan, address: v.address, ...(size ? { dhcp: size } : {}) },
            },
          ];
        next.networks.push(ops[0].value);
        const fw = (next.firewall ||= {});
        fw.rules ||= [];
        for (const id of ["ping", "dns", "dhcp"]) fw.rules.unshift(makeServiceRule(next, v.name, id));
        if (v.wan) setNetReach(next, v.name, "wan", true);
        if (v.seen) setNetReach(next, mgmt, v.name, true);
        if (v.trunk)
          for (const name of new Set(lines.map(([d]) => d))) {
            const d = clone(item("devices", name, doc));
            for (const [dev, port] of lines) if (dev === name) d.ports[port].tagged.push(v.name);
            ops.push({ op: "put", collection: "devices", key: name, value: d });
          }
        return [...ops, ...firewallOps(doc, next)];
      }, `Add network ${v.name}`);
      toast(tr`${v.name} added`);
      turn(href("networks", v.name));
    });
  return (
    html`<${Sheet}
      title="New network"
      sub="With DHCP, DNS and ping allowed from the start. Give it a Wi-Fi or a port afterwards."
    >
      <${Field} label="Name" value=${v.name} placeholder="work" onSave=${(x) => up({ name: x && checkName(x) })} />
      <div class="two">
        <${Num} label="VLAN" min="1" max="4094" value=${v.vlan} onSave=${(x) => up({ vlan: x })} />
        <${Field} label="Router address" value=${v.address} onSave=${(x) => up({ address: checkAddress(x) })} />
      </div>
      <${Switch} label="Internet access" on=${v.wan} onSave=${(x) => up({ wan: x })} />
      <${Switch} label=${tr`Access from ${mgmt}`} on=${v.seen} onSave=${(x) => up({ seen: x })} />
      ${lines.length > 0 && (
        html`<${Switch}
          label="Tag it on trunk ports"
          sub=${`${lines.map((l) => l.join(" ")).join(", ")}`}
          on=${v.trunk}
          onSave=${(x) => up({ trunk: x })}
        />`
      )}
      <${Err}>${s.error}<//>
      <button type="button" class="btn go wide" disabled=${s.busy} onClick=${add}>
        Add network
      </button>
    <//>`
  );
}
