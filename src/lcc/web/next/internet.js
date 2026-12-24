// The line to the internet, and sharing it fairly.
import {
  Card,
  Choice,
  Err,
  Field,
  Items,
  Num,
  Pick,
  Secret,
  Switch,
  edit,
  editSection,
  gateway,
  html,
  item,
  save,
  store,
  useSaver,
  useState,
  whoName,
  whos,
} from "./base.js";
import { checkMac } from "./place.js";
import { toInt } from "./net.js";
import { tr } from "./lang.js";

export const ZONES = {
  "Europe/Berlin": "CET-1CEST,M3.5.0,M10.5.0/3",
  "Europe/London": "GMT0BST,M3.5.0/1,M10.5.0",
  "Europe/Lisbon": "WET0WEST,M3.5.0/1,M10.5.0",
  "Europe/Helsinki": "EET-2EEST,M3.5.0/3,M10.5.0/4",
  "Europe/Istanbul": "<+03>-3",
  "America/New_York": "EST5EDT,M3.2.0,M11.1.0",
  "America/Chicago": "CST6CDT,M3.2.0,M11.1.0",
  "America/Denver": "MST7MDT,M3.2.0,M11.1.0",
  "America/Los_Angeles": "PST8PDT,M3.2.0,M11.1.0",
  "Asia/Kolkata": "IST-5:30",
  "Asia/Tokyo": "JST-9",
  "Australia/Sydney": "AEST-10AEDT,M10.1.0,M4.1.0/3",
  UTC: "UTC",
};

export const ip = (v) => {
  if (toInt(v) === null) throw new Error(tr("An address like 192.168.1.1."));
  return v;
};

const cidr = (v) => {
  const [a, l] = v.split("/");
  ip(a);
  if (!(+l >= 1 && +l <= 32)) throw new Error(tr("With its size: 192.168.1.2/24."));
  return v;
};

// `at` is which line: "wan", "wan2" for the second one, or "stands_in" for the
// one an access point has when it takes over.
export function Internet({ gw, at = "wan" }) {
  const w = gw[at],
    second = at === "wan2",
    put1 = (p, v) => edit("devices", gw.name, { [`${at}.${p}`]: v }),
    is = w.proto || "dhcp";
  // Static and PPPoE only count once everything they need is there.
  const [st, setSt] = useState(null),
    ask = st || is,
    [a, setA] = useState({ address: w.address || "", gateway: w.gateway || "" }),
    [d, setD] = useState({ username: w.username || "", password: w.password || null });
  const turn = (proto, how = {}) =>
    edit("devices", gw.name, {
      ...Object.fromEntries(["address", "gateway", "username", "password"].map((k) => [`${at}.${k}`, how[k]])),
      [`${at}.proto`]: proto,
    });
  const setFixed = async (n) => {
    setA(n);
    if (n.address && n.gateway) await turn("static", n);
  };
  const setDial = async (n) => {
    setD(n);
    if (n.username && n.password) await turn("pppoe", n);
  };
  return (
    html`<${Card} id=${second ? "second" : "internet"} title=${second ? tr("Second line") : tr("Internet connection")}>
      <${Choice}
        label="IPv4 address"
        value=${ask}
        options=${[
          ["dhcp", "DHCP"],
          ["static", tr("Static")],
          ["pppoe", "PPPoE"],
        ]}
        onSave=${async (v) => {
          setSt(v);
          if (v === "dhcp") return v === is ? undefined : turn(v);
          await (v === "static" ? setFixed(a) : setDial(d));
        }}
      />
      ${ask === "pppoe" && (
        html`
          <${Field}
            label="User name"
            value=${d.username}
            placeholder="name@provider"
            onSave=${(v) => setDial({ ...d, username: v })}
          />
          <${Secret}
            label="Password"
            node=${d.password}
            name=${`${at}_password`}
            onName=${(password) => setDial({ ...d, password })}
          />
        `
      )}
      ${ask === "static" && (
        html`<div class="two">
          <${Field}
            label="Address"
            value=${a.address}
            placeholder="192.168.1.2/24"
            onSave=${(v) => setFixed({ ...a, address: cidr(v) })}
          />
          <${Field}
            label="Gateway"
            value=${a.gateway}
            placeholder="192.168.1.1"
            onSave=${(v) => setFixed({ ...a, gateway: ip(v) })}
          />
        </div>`
      )}
      <${Items}
        label="DNS servers"
        value=${w.dns}
        placeholder="9.9.9.9"
        check=${ip}
        hint="Empty takes the provider's."
        onSave=${(v) => put1("dns", v.length ? v : undefined)}
      />
      <div class="also">
        <h4>${second ? tr("Port and IPv6") : tr("Port, IPv6 and NAT")}</h4>
        <${Field} label="WAN port" value=${w.port} onSave=${(v) => put1("port", v)} />
        <${Field}
          label="VLAN tag"
          value=${w.vlan}
          mode="numeric"
          placeholder="none"
          hint="Some lines need one if there is only a modem in front, 7 at Telekom."
          onSave=${(v) => {
            if (v && !(+v >= 1 && +v <= 4094)) throw new Error(tr("A number from 1 to 4094."));
            return put1("vlan", v ? +v : undefined);
          }}
        />
        <${Switch}
          label="IPv6"
          sub=${second ? tr("Up while this line is used") : ""}
          on=${w.ipv6 !== false}
          onSave=${(v) => put1("ipv6", v ? undefined : false)}
        />
        ${!second && (
          html`<${Switch}
            label="NAT"
            sub="Off only if the router in front has routes to these networks"
            on=${w.nat !== false}
            onSave=${(v) => put1("nat", v ? undefined : false)}
          />`
        )}
        <${Field}
          label="MAC address"
          value=${w.mac}
          placeholder="its own"
          hint="Some providers expect that of the device that was connected first."
          onSave=${(v) => put1("mac", v ? checkMac(v) : undefined)}
        />
        <${Field}
          label="MTU"
          value=${w.mtu}
          mode="numeric"
          placeholder=${ask === "pppoe" ? "1492" : "1500"}
          hint="Lower it if some pages never load."
          onSave=${(v) => {
            if (v && !(+v >= 576 && +v <= 9200)) throw new Error(tr("A number from 576 to 9200."));
            return put1("mtu", v ? +v : undefined);
          }}
        />
      </div>
    <//>`
  );
}

// The words for a line in one row.
export const lineWords = (w) => ({ static: w.address, pppoe: tr`PPPoE as ${w.username}` })[w.proto] || "DHCP";

// Where a line to the internet can go: first what nothing is plugged into yet.
const portsFor = (d) => [
  ...((((store.live || {}).devices || {})[d.name] || {}).unused || []).filter((p) => !d.ports[p]),
  ...Object.keys(d.ports).reverse(),
];
const portWords = (d, p) => ((d.ports[p] || {}).label ? `${d.ports[p].label} (${p})` : p);

// Both at once: by the limits of the two, if they are known, else half and half.
const fair = (gw) => {
  const [one, two] = [gw.wan, gw.wan2].map((w) => (w.sqm && w.sqm.download_kbit) || 0);
  return one && two ? Math.min(99, Math.max(1, Math.round((100 * two) / (one + two)))) : 50;
};

// For the time nobody answers through the first one, or beside it.
export function SecondLine({ gw }) {
  const s = useSaver(),
    free = portsFor(gw).filter((p) => p !== gw.wan.port),
    [port, setPort] = useState(free[0] || "");
  if (gw.wan2)
    return (
      html`
        <${Card} title=${tr("Both lines at once")}>
          <${Switch}
            label="Use both"
            sub="Else this one waits until nobody answers through the first"
            on=${!!gw.wan2.share}
            onSave=${(v) => edit("devices", gw.name, { "wan2.share": v ? fair(gw) : undefined })}
          />
          ${gw.wan2.share && (
            html`<${Field}
              label="Share of this line"
              value=${gw.wan2.share}
              mode="numeric"
              hint="In percent of the new connections. A single download is not faster, several are. Who asks the same place stays on one line."
              onSave=${(v) => {
                if (!(+v >= 1 && +v <= 99)) throw new Error(tr("A number from 1 to 99."));
                return edit("devices", gw.name, { "wan2.share": +v });
              }}
            />`
          )}
        <//>
        <${Internet} gw=${gw} at="wan2" />
        <div class="card">
          <button
            type="button"
            class="btn wide"
            disabled=${s.busy}
            onClick=${() => s.run(() => edit("devices", gw.name, { wan2: undefined }))}
          >
            Remove the second line
          </button>
          <${Err} onReset=${s.clear}>${s.error}<//>
        </div>
      `
    );
  return (
    html`<${Card} id="second">
      <p class="hint">
        Takes over within half a minute when nobody answers through the first one, and hands back when it works again.
      </p>
      <${Pick} label="Port" value=${port} options=${free.map((p) => [p, portWords(gw, p)])} onSave=${setPort} />
      <${Err} onReset=${s.clear}>${s.error}<//>
      <button
        type="button"
        class="btn go wide"
        disabled=${s.busy || !port}
        onClick=${() =>
          s.run(() =>
            edit("devices", gw.name, {
              ports: Object.fromEntries(Object.entries(gw.ports).filter(([p]) => p !== port)),
              wan2: { port },
            }),
          )
        }
      >
        Use ${port} for a second line
      </button>
    <//>`
  );
}

// An access point that is the router while the real one does not answer.
export const spare = () => store.doc.devices.find((d) => d.stands_in);
export function Spare() {
  const s = useSaver(),
    d = spare(),
    can = store.doc.devices.filter((x) => x.role === "ap"),
    [who, setWho] = useState((can[0] || {}).name || ""),
    ap = can.find((x) => x.name === who),
    ports = ap ? portsFor(ap) : [],
    [port, setPort] = useState("");
  const on = port && ports.includes(port) ? port : ports.find((p) => /wan/i.test(p)) || ports[0] || "";
  if (d)
    return (
      html`
        <p class="hint">
          ${d.name} takes over after 20 seconds without an answer, and gives back as soon as the router is there.
        </p>
        <${Internet} gw=${d} at="stands_in" />
        <div class="card">
          <button
            type="button"
            class="btn wide"
            disabled=${s.busy}
            onClick=${() => s.run(() => edit("devices", d.name, { stands_in: undefined }))}
          >
            Nobody takes over
          </button>
          <${Err} onReset=${s.clear}>${s.error}<//>
        </div>
      `
    );
  if (!can.length) return html`<p class="hint">This needs an access point that runs all the time.</p>`;
  const use = (x) =>
    edit("devices", who, {
      ports: Object.fromEntries(Object.entries(ap.ports).filter(([p]) => p !== x)),
      // At first the same line as the router's: its dial-in, its speed.
      stands_in: { ...gateway().wan, port: x },
    });
  return (
    html`<div class="card">
      <p class="hint">
        An access point can be the router while the real one does not answer. It needs a cable of its own to the modem.
      </p>
      <${Pick} label="Access point" value=${who} options=${can.map((x) => [x.name, x.name])} onSave=${setWho} />
      <${Pick} label="Port to the modem" value=${on} options=${ports.map((p) => [p, portWords(ap, p)])} onSave=${setPort} />
      <${Err} onReset=${s.clear}>${s.error}<//>
      <button type="button" class="btn go wide" disabled=${s.busy || !on} onClick=${() => s.run(() => use(on))}>
        Let ${who} take over
      </button>
    </div>`
  );
}

// SQM: the router holds back a little, so that nothing waits in the modem.
const FIRST_GUESS = { enabled: true, download_kbit: 100000, upload_kbit: 40000 };
export const shape = (gw, at, on) =>
  edit("devices", gw.name, {
    [`${at}.sqm`]: gw[at].sqm ? { ...gw[at].sqm, enabled: on } : { ...FIRST_GUESS, enabled: on },
  });
export const Shaping = ({ gw }) => (
  html`
    <${Shape} gw=${gw} at="wan" />
    ${gw.wan2 && html`<${Shape} gw=${gw} at="wan2" />`}
    <${Priority} gw=${gw} />
  `
);

// Who goes first while the line is full. CAKE alone can do that.
function Priority({ gw }) {
  const p = store.doc.priority || {},
    on = [gw.wan, gw.wan2].filter((w) => w && w.sqm && w.sqm.enabled),
    free = whos().filter(([v]) => ![...(p.first || []), ...(p.last || [])].includes(v));
  const put1 = (patch) => {
    const next = Object.fromEntries(
      Object.entries({ ...p, ...patch }).filter(([, v]) => (Array.isArray(v) ? v.length : v)),
    );
    return editSection("priority", Object.keys(next).length ? next : null);
  };
  return (
    html`<div class="card also">
      <h4>Priority</h4>
      <p class="hint">
        ${!on.length
          ? tr("Works once traffic shaping is on.")
          : on.some((w) => w.sqm.qdisc && w.sqm.qdisc !== "cake")
            ? tr("Works with the queue cake.")
            : tr("Counts while the line is full.")}
      </p>
      <${Switch}
        label="Calls and meetings first"
        sub="WhatsApp, FaceTime, Teams, Zoom, Meet and others"
        on=${!!p.calls}
        onSave=${(calls) => put1({ calls })}
      />
      <${Items}
        label="First"
        value=${p.first}
        show=${whoName}
        options=${free}
        placeholder="Pick a client, a group or a network"
        onSave=${(first) => put1({ first })}
      />
      <${Items}
        label="Last"
        value=${p.last}
        show=${whoName}
        options=${free}
        placeholder="Pick a client, a group or a network"
        onSave=${(last) => put1({ last })}
      />
    </div>`
  );
}

function Shape({ gw, at }) {
  const q = gw[at].sqm,
    put1 = (p, v) => edit("devices", gw.name, { [`${at}.${p}`]: v });
  const speed = (k) => (v) => {
    const m = Number(v.replace(",", "."));
    if (!(m > 0 && m < 1e5)) throw new Error(tr("Mbit/s, like 100."));
    return put1("sqm." + k, Math.round(m * 1000));
  };
  return (
    html`<${Card} title=${at === "wan2" ? tr("Second line") : ""}>
      ${at === "wan2" ? (
        html`<${Switch} label="Shape the second line" on=${!!(q && q.enabled)} onSave=${(v) => shape(gw, at, v)} />`
      ) : (
        html`<p class="hint">Keeps latency low under load (SQM).</p>`
      )}
      ${q && (
        html`
          <div class="two">
            <${Field}
              label="Download"
              suffix="Mbit/s"
              mode="decimal"
              value=${q.download_kbit / 1000}
              onSave=${speed("download_kbit")}
            />
            <${Field}
              label="Upload"
              suffix="Mbit/s"
              mode="decimal"
              value=${q.upload_kbit / 1000}
              onSave=${speed("upload_kbit")}
            />
          </div>
          <p class="hint">About 90 % of what the line really does.</p>
          <div class="also">
            <h4>Link layer and queue</h4>
            <div class="two">
              <${Num}
                label="Overhead per packet"
                suffix="bytes"
                value=${q.overhead ?? 0}
                max="200"
                onSave=${(v) => put1("sqm.overhead", v)}
              />
              <${Pick}
                label="Line type"
                value=${q.linklayer || "ethernet"}
                options=${[
                  ["ethernet", tr("Ethernet or VDSL")],
                  ["atm", "ADSL"],
                  ["none", tr("None")],
                ]}
                onSave=${(v) => put1("sqm.linklayer", v)}
              />
            </div>
            ${!store.doc.priority && (
              html`<${Pick}
                label="Script"
                value=${q.script || "piece_of_cake.qos"}
                options=${[
                  ["piece_of_cake.qos", tr("CAKE, one class")],
                  ["layer_cake.qos", tr("CAKE, by priority (DSCP)")],
                  ["simple.qos", tr("By priority, for fq_codel")],
                  ["simplest.qos", tr("One class, for fq_codel")],
                ]}
                onSave=${(v) => put1("sqm.script", v)}
              />`
            )}
            <${Pick}
              label="Queue"
              value=${q.qdisc || "cake"}
              options=${[
                ["cake", "cake"],
                ["fq_codel", tr("fq_codel, lighter on the CPU")],
              ]}
              onSave=${(v) =>
                save((doc) => {
                  const d = item("devices", gw.name, doc);
                  d[at].sqm.qdisc = v;
                  d[at].sqm.script = v === "cake" ? "piece_of_cake.qos" : "simple.qos";
                  return [{ op: "put", collection: "devices", key: gw.name, value: d }];
                }, "Change the queue")
              }
            />
          </div>
        `
      )}
    <//>`
  );
}

export const norm = (p) =>
  typeof p === "string"
    ? { untagged: p, tagged: [], beside: [] }
    : {
        untagged: (p || {}).untagged,
        tagged: (p || {}).tagged || [],
        label: (p || {}).label,
        beside: (p || {}).beside || [],
        login: (p || {}).login,
        radius: (p || {}).radius,
        others: (p || {}).others,
      };
