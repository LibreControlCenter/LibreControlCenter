// What the router does besides routing: VPN, ad blocking, names, waking
// devices, routes, MQTT.
import {
  Card,
  Choice,
  Err,
  Field,
  Icon,
  Items,
  Num,
  Remove,
  Switch,
  api,
  dflt,
  editSection,
  get,
  html,
  loadSite,
  netOpts,
  save,
  store,
  toInt,
  toast,
  useSaver,
  useState,
  whoName,
  whos,
  line,
} from "./base.js";
import { HomeAssistant } from "./homeassistant.js";
import { lasted } from "./wear.js";
import { Names } from "./names.js";
import { setFor, subnet, toIp } from "./net.js";
import { tr } from "./lang.js";

export const ip = (v) => {
  if (toInt(v) === null) throw new Error(tr("An address like 192.168.1.1."));
  return v;
};

export const domain = (v) => {
  if (!/^([a-z0-9_]([a-z0-9_-]*[a-z0-9_])?\.?)+$/i.test(v)) throw new Error(tr("A name like ads.example.org."));
  return v.toLowerCase();
};

function Peer({ p, v, open, onOpen }) {
  const put1 = (x) =>
      editSection("vpn", {
        ...v,
        peers: x
          ? v.peers.map((q) => (q.name === p.name ? { ...q, ...x } : q))
          : v.peers.filter((q) => q.name !== p.name),
      }),
    s = useSaver(),
    x = (((store.live || {}).tunnels || {})[v.name] || {})[p.name],
    off = p.enabled === false,
    heard = off
      ? tr("switched off")
      : x &&
        (x.up
          ? tr("connected")
          : x.ago === null || x.ago === undefined
            ? tr("never here")
            : tr`last here ${lasted(x.ago)} ago`);
  const rename = async (to) => {
    if (!to) throw new Error(tr("It needs a name."));
    if (to === p.name) return;
    if (v.peers.some((q) => q.name === to)) throw new Error(tr`${to} is there already.`);
    await put1({ name: to });
    onOpen(null);
  };
  return (
    html`
      <button
        type="button"
        class=${"opt-row" + (open ? " on" : "")}
        aria-expanded=${open}
        onClick=${() => onOpen(open ? null : p.name)}
      >
        <span>
          <b>${p.name}</b>
          <small>
            ${toIp(subnet(v).base + p.host)}
            ${heard ? `, ${heard}` : ""}
          </small>
        </span>
        <i class="chev"></i>
      </button>
      ${open && (
        html`<div class="opt-in">
          <${Field} label="Name" value=${p.name} onSave=${rename} />
          <${Err}>${s.error}<//>
          <button
            type="button"
            class="btn small"
            onClick=${() => s.run(() => put1({ enabled: off ? undefined : false }))}
          >
            ${off ? tr("Switch on") : tr("Switch off")}
          </button>
          <${Remove} label=${tr`Delete ${p.name}`} sure="It cannot connect any more." onDo=${() => put1(null)} />
        </div>`
      )}
    `
  );
}

export function Vpn() {
  const v = store.doc.vpn,
    [end, setEnd] = useState(""),
    [name, setName] = useState(""),
    [all, setAll] = useState(true),
    [got, setGot] = useState(null),
    [open, setOpen] = useState(null),
    s = useSaver();
  if (!v)
    return (
      html`<${Card} id="vpn" title="Remote access VPN">
        <p class="hint">
          WireGuard. The internet connection needs a public address, and a router in front has to forward the port.
        </p>
        <${Field} label="Public address or name" value=${end} placeholder="home.example.org" onSave=${setEnd} />
        <${Err}>${s.error}<//>
        <button
          type="button"
          class="btn go wide"
          disabled=${s.busy}
          onClick=${() =>
            s.run(async () => {
              if (!end) throw new Error(tr("Peers have to know where to connect: a name or a public address."));
              await api("POST", `sites/${store.site}/vpn`, { endpoint: end });
              await loadSite(store.site);
              toast(tr("VPN set up"));
            })
          }
        >
          Set up the VPN
        </button>
      <//>`
    );
  const set1 = (p, x) => editSection("vpn." + p, x);
  const file = got && URL.createObjectURL(new Blob([got.config], { type: "text/plain" }));
  return (
    html`<${Card} id="vpn" title="Remote access VPN" side=${html`<span class="side">${(v.peers || []).length} peers</span>`}>
      <div class="opts">
        ${(v.peers || []).map((p) => (
          html`<${Peer} p=${p} v=${v} open=${open === p.name} onOpen=${setOpen} key=${p.name} />`
        ))}
      </div>
      ${got ? (
        html`<div class="qr">
          <p class="strong">
            Scan this with the WireGuard app on ${got.name}. It is shown only now: nobody keeps the key.
          </p>
          ${got.qr && html`<div dangerouslySetInnerHTML=${{ __html: got.qr }}></div>`}
          <div class="row">
            <a class="btn small" href=${file} download=${got.name.replace(/[^A-Za-z0-9]+/g, "-").slice(0, 15) + ".conf"}>
              Save as a file
            </a>
            <button type="button" class="btn small go" onClick=${() => setGot(null)}>
              Done
            </button>
          </div>
          <p class="hint">It works once the change is applied.</p>
        </div>`
      ) : (
        html`
          <${Field} label="New peer" value=${name} placeholder="Anna's phone" onSave=${setName} />
          <${Switch}
            label="Route all traffic"
            sub=${
              all
                ? tr("Internet traffic goes through the tunnel too")
                : tr("Only traffic for the networks here (split tunnel)")
            }
            on=${all}
            onSave=${setAll}
          />
          <button
            type="button"
            class="btn go wide"
            disabled=${s.busy}
            onClick=${() =>
              s.run(async () => {
                if (!name) throw new Error(tr("It needs a name."));
                const r = await api("POST", `sites/${store.site}/vpn/peers`, { name, everything: all });
                setGot({ ...r, name });
                setName("");
                await loadSite(store.site);
              })
            }
          >
            Add
          </button>
        `
      )}
      <${Err}>${s.error}<//>
      <div class="also">
        <h4>Server</h4>
        <${Field} label="Public address or name" value=${v.endpoint} onSave=${(x) => set1("endpoint", x)} />
        <div class="two">
          <${Field} label="Tunnel network" value=${v.address} onSave=${(x) => set1("address", x)} />
          <${Num} label="UDP port" min="1" max="65535" value=${v.port ?? 51820} onSave=${(x) => set1("port", x)} />
        </div>
        <a class="btn" href=${line("reach", v.name)}>
          Firewall access
        </a>
        <${Remove}
          label="Remove the VPN"
          sure="Every peer is disconnected, and the rules of the VPN go."
          onDo=${() => save([{ op: "remove-vpn" }], "Remove the VPN")}
        />
      </div>
    <//>`
  );
}

const LISTS = [
  [
    "https://cdn.jsdelivr.net/gh/hagezi/dns-blocklists@latest/wildcard/pro-onlydomains.txt",
    tr("Hagezi Pro, a good all-round list"),
  ],
  ["https://big.oisd.nl/", tr("OISD Big, careful not to break things")],
  ["https://cdn.jsdelivr.net/gh/StevenBlack/hosts/hosts", "Steven Black"],
  ["https://adaway.org/hosts.txt", tr("AdAway, small, for phones")],
  ["https://hole.cert.pl/domains/v2/domains.txt", tr("CERT Polska, scam sites")],
  ["https://pgl.yoyo.org/as/serverlist.php?hostformat=hosts&showintro=1&mimetype=plaintext", tr("Yoyo, tiny")],
];

export function Ads() {
  const free = ((store.doc.dns || {}).special || []).filter((x) => x.ads === false).map((x) => x.who),
    a = store.doc.ad_blocking || {},
    set1 = (k, v) => editSection("ad_blocking." + k, v),
    [own, setOwn] = useState(false),
    names = Object.fromEntries(LISTS);
  return (
    html`<${Card} id="ads" title="Ad and tracker blocking">
      <p class="hint">Names on these lists do not resolve.</p>
      <${Items}
        label="Blocklists"
        value=${a.lists}
        show=${(u) => (names[u] || u).split(",")[0]}
        options=${LISTS}
        placeholder="Add a list…"
        onSave=${(v) => set1("lists", v)}
      />
      ${own ? (
        html`<${Items}
          label="Lists by URL"
          value=${(a.lists || []).filter((u) => !names[u])}
          placeholder="https://…"
          onSave=${(v) => set1("lists", [...(a.lists || []).filter((u) => names[u]), ...v])}
        />`
      ) : (
        html`<button type="button" class="link" onClick=${() => setOwn(true)}>
          Add a list by URL
        </button>`
      )}
      <${Items}
        label="Excluded"
        value=${free}
        show=${whoName}
        options=${whos()}
        placeholder="Pick a client, a group or a network"
        onSave=${(l) =>
          save((doc) => {
            for (const w of new Set([...free, ...l]))
              if (l.includes(w) !== free.includes(w)) setFor(doc, w, { ads: !l.includes(w) });
            return [{ op: "section", section: "dns", value: doc.dns }];
          }, "Blocklist exclusions")
        }
      />
      <${Items}
        label="Allowlist"
        value=${a.allowed}
        placeholder="shop.example.org"
        check=${domain}
        onSave=${(v) => set1("allowed", v)}
      />
      <${Items}
        label="Denylist"
        value=${a.blocked}
        placeholder="ads.example.org"
        check=${domain}
        onSave=${(v) => set1("blocked", v)}
      />
    <//>`
  );
}

export function Routes() {
  const l = store.doc.routes || [],
    mgmt = store.doc.management_network,
    [v, setV] = useState({ target: "", gateway: "", network: mgmt }),
    s = useSaver();
  return (
    html`<${Card} id="routes" title="Static routes">
      <p class="hint">For networks behind another router.</p>
      ${l.map((r) => (
        html`<div class="opt">
          <span>
            <b>${r.target}</b>
            <small>
              via ${r.gateway} in ${r.network}
            </small>
          </span>
          <button
            type="button"
            class="more"
            aria-label=${tr`Delete ${r.target}`}
            onClick=${() =>
              s.run(() =>
                editSection(
                  "routes",
                  l.filter((x) => x !== r),
                ),
              )
            }
          >
            <${Icon} name="x" size="20" />
          </button>
        </div>`
      ))}
      <div class="two">
        <${Field}
          label="Destination"
          value=${v.target}
          placeholder="10.50.0.0/16"
          onSave=${(x) => setV({ ...v, target: x })}
        />
        <${Field}
          label="Gateway"
          value=${v.gateway}
          placeholder="10.0.10.7"
          onSave=${(x) => setV({ ...v, gateway: x && ip(x) })}
        />
      </div>
      <${Choice}
        label="Interface"
        value=${v.network}
        options=${[...netOpts(), ["wan", "Internet (WAN)"]]}
        onSave=${(network) => setV({ ...v, network })}
      />
      <${Err} onReset=${s.clear}>${s.error}<//>
      <button
        type="button"
        class="btn"
        disabled=${s.busy || !v.target || !v.gateway}
        onClick=${() =>
          s.run(async () => {
            await editSection("routes", [...l, v]);
            setV({ target: "", gateway: "", network: mgmt });
          })
        }
      >
        Add route
      </button>
    <//>`
  );
}

const FEEDS = {
  "cinsscore": tr("Servers seen attacking (CINS)"),
  "spamhaus": tr("Spamhaus DROP, taken-over networks"),
  "dshield": tr("DShield, the worst attackers"),
  "feodo": tr("Feodo, banking trojans"),
  "threatfox": tr("ThreatFox, malware servers"),
  "urlhaus": tr("URLhaus, malware downloads"),
  "firehol1": tr("FireHOL 1, a safe mix of lists"),
  "firehol2": tr("FireHOL 2, attacks of the last days"),
  "firehol3": tr("FireHOL 3, of the last month"),
  "firehol4": tr("FireHOL 4, everything, some by mistake"),
  "hagezi": tr("Hagezi, threats out from home"),
  "debl": tr("blocklist.de, password guessers"),
  "etcompromised": tr("Hacked servers (Emerging Threats)"),
  "threat": "Emerging Threats",
  "greensnow": tr("GreenSnow, scanners"),
  "ipsum": tr("IPsum, on many lists at once"),
  "abuseipdb": tr("AbuseIPDB, worst of 7 days"),
  "turris": tr("Turris, seen by other routers"),
  "tor": tr("Tor exits, both ways"),
  "vpn": tr("VPN services, both ways"),
  "proxy": tr("Open proxies"),
  "doh": tr("DNS over HTTPS servers, so nobody goes around yours"),
  "voip": tr("Phone fraud"),
  "bogon": tr("Addresses that belong to nobody"),
  "binarydefense": "Binary Defense",
  "bruteforceblock": tr("Password guessers"),
  "becyber": "Data-Shield",
  "backscatterer": tr("Backscatterer, mail"),
  "ipblackhole": "IP Blackhole",
  "ipexdbl": "IPEX",
  "ipthreat": tr("Hackers and botnets"),
  "myip": "MyIP",
  "threatview": "ThreatView",
  "uceprotect1": tr("UCEPROTECT 1, spam"),
  "uceprotect2": tr("UCEPROTECT 2, spam"),
  "uceprotect3": tr("UCEPROTECT 3, spam, whole providers"),
  "vpndc": tr("Data centres of VPNs"),
  "webclient": tr("Malware pages"),
};

export const Wake = () => html`<p class="hint">Adds a Wake button to every client that is not connected.</p>`;

export function Threats() {
  const t = store.doc.threat_blocking || {};
  return (
    html`
      <p class="hint">Traffic from and to listed addresses is dropped (banIP).</p>
      <${Items}
        label="Lists"
        value=${t.feeds}
        show=${(f) => (FEEDS[f] || f).split(",")[0]}
        options=${Object.entries(FEEDS)}
        placeholder="Add a list"
        free="Or another by banIP's name for it"
        onSave=${(v) => editSection("threat_blocking.feeds", v)}
      />
      <${Items}
        label="Countries"
        value=${t.countries}
        placeholder="xx"
        hint="Two letters each."
        check=${(v) => {
          if (!/^[a-z]{2}$/i.test(v)) throw new Error(tr("Two letters, like cn."));
          return v.toLowerCase();
        }}
        onSave=${(v) => editSection("threat_blocking.countries", v)}
      />
    `
  );
}

// What the router does for everybody: name, how it stands, and its sheet.
export function services() {
  const d = store.doc,
    a = d.ad_blocking || {},
    t = d.threat_blocking || {},
    dns = d.dns || {},
    ha = get(d, "integrations.homeassistant"),
    n = (l) => (l || []).length;
  return [
    {
      id: "vpn",
      title: tr("Remote access VPN"),
      icon: "lock",
      says: d.vpn
        ? `WireGuard, ${n(d.vpn.peers)} ${n(d.vpn.peers) === 1 ? tr("peer") : tr("peers")}`
        : tr("not set up"),
      body: Vpn,
      on: !!d.vpn,
    },
    {
      id: "ads",
      title: tr("Ad and tracker blocking"),
      icon: "shield",
      says: a.enabled ? `${n(a.lists)} ${n(a.lists) === 1 ? tr("blocklist") : tr("blocklists")}` : tr("off"),
      body: Ads,
      on: !!a.enabled,
      flip: (v) => editSection("ad_blocking", { ...a, enabled: v, lists: n(a.lists) ? a.lists : [LISTS[0][0]] }),
    },
    {
      id: "attackers",
      title: tr("Threat blocking"),
      icon: "x",
      says: t.enabled ? `${n(t.feeds)} ${n(t.feeds) === 1 ? tr("feed") : tr("feeds")}` : tr("off"),
      body: Threats,
      on: !!t.enabled,
      flip: (v) => editSection("threat_blocking", { ...t, enabled: v }),
    },
    {
      id: "names",
      title: tr("DNS server"),
      icon: "book",
      says: `.${dns.domain || dflt("Dns", "domain")}${n(dns.names) ? `, ${n(dns.names)} ${n(dns.names) === 1 ? tr("record") : tr("records")}` : ""}`,
      body: Names,
      on: true,
    },
    {
      id: "wake",
      title: "Wake on LAN",
      icon: "clock",
      says: d.wake_on_lan ? tr("on") : tr("off"),
      body: Wake,
      on: !!d.wake_on_lan,
      flip: (v) => editSection("wake_on_lan", v),
    },
    {
      id: "ways",
      title: tr("Static routes"),
      icon: "net",
      says: n(d.routes) ? `${n(d.routes)}` : tr("none"),
      body: Routes,
      on: n(d.routes) > 0,
    },
    {
      id: "ha",
      title: tr("MQTT and Home Assistant"),
      icon: "home",
      says: ha ? tr`broker on ${ha.client}` : tr("off"),
      body: HomeAssistant,
      on: !!ha,
    },
  ];
}

// One of them.
/** @returns {any} */
export function service(id) {
  const x = services().find((q) => q.id === id);
  if (!x) throw new Error(tr`no service ${id}`);
  return x;
}
