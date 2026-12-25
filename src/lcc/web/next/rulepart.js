// The editors of a firewall rule, one for each part of its sentence.
import {
  Choice,
  Field,
  Items,
  Pick,
  Switch,
  clone,
  html,
  item,
  items,
  netName,
  nick,
  places,
  save,
  store,
  toInt,
  useState,
} from "./base.js";
import { netOf, strangers } from "./map.js";
import { checkSite, firewallOps, list } from "./net.js";
import { Day } from "./parts.js";
import { membersOf } from "./people.js";
import { More } from "./rules.js";
import { loc, tr } from "./lang.js";

export const zones = (router) => [
  ...places().map((n) => [n.name, netName(n.name)]),
  ["wan", tr("Internet")],
  ["*", tr("Any network")],
  ...(router ? [[undefined, tr("The router itself")]] : []),
];

export const DAYS = [
  ["mon", tr("Mo")],
  ["tue", tr("Tu")],
  ["wed", tr("We")],
  ["thu", tr("Th")],
  ["fri", tr("Fr")],
  ["sat", tr("Sa")],
  ["sun", tr("Su")],
];

export const saveFirewall = (change, message) =>
  save((doc) => {
    const next = clone(doc);
    if (change(next) === false)
      throw new Error(tr("No rule can do that here. Look at the rule list for what is in the way."));
    return firewallOps(doc, next);
  }, message);

const who = (v) => String(v).replace(/^@(vpn:)?/, "");

const isMac = (v) => /^([0-9a-f]{2}:){5}/i.test(v),
  hostOf = (mac) =>
    (((store.live || {}).clients || []).find((l) => l.mac === String(mac).toLowerCase()) || {}).hostname;

const shown = (v) => (isMac(v) && hostOf(v)) || nick(who(v));

export const shownAs = shown;

const checkIp = (v) => {
  if (v.startsWith("@")) return v;
  const [ip, len] = v.split("/");
  if (!v.includes(":") && (toInt(ip) === null || (len !== undefined && !(+len >= 0 && +len <= 32))))
    throw new Error(tr`${v} is not an address, like 10.0.0.5 or 10.0.0.0/24.`);
  return v;
};

export const checkPort = (v) => {
  if (!/^\d{1,5}([-:]\d{1,5})?$/.test(v)) throw new Error(tr("A port is a number, or a range like 8000-8010."));
  return /^\d+$/.test(v) ? +v : v;
};

const one = (l) => (l.length ? l : undefined);

// --- countries and lists from outside ---------------------------------------------------

const COUNTRIES =
    "AD AE AF AG AI AL AM AO AR AS AT AU AW AX AZ BA BB BD BE BF BG BH BI BJ BL BM BN BO BQ BR BS BT BW BY BZ CA CD CF CG CH CI CK CL CM CN CO CR CU CV CW CY CZ DE DJ DK DM DO DZ EC EE EG ER ES ET FI FJ FK FM FO FR GA GB GD GE GF GG GH GI GL GM GN GP GQ GR GT GU GW GY HK HN HR HT HU ID IE IL IM IN IO IQ IR IS IT JE JM JO JP KE KG KH KI KM KN KP KR KW KY KZ LA LB LC LI LK LR LS LT LU LV LY MA MC MD ME MF MG MH MK ML MM MN MO MP MQ MR MS MT MU MV MW MX MY MZ NA NC NE NF NG NI NL NO NP NR NU NZ OM PA PE PF PG PH PK PL PM PR PS PT PW PY QA RE RO RS RU RW SA SB SC SD SE SG SI SK SL SM SN SO SR SS ST SV SX SY SZ TC TD TG TH TJ TK TL TM TN TO TR TT TV TW TZ UA UG US UY UZ VA VC VE VG VI VN VU WF WS YE YT ZA ZM ZW".split(
      " ",
    ),
  names = new Intl.DisplayNames([loc], { type: "region" }),
  country = (c) => names.of(c) || c,
  countries = COUNTRIES.map((c) => [c, country(c)]).sort((a, b) => a[1].localeCompare(b[1], loc));

// Lists made here for a rule start with this name, and go when no rule has them any more.
const OURS = "from_";
// One made for a rule that is not saved yet is in no document.
/** @type {Record<string, any>} */
const fresh = {};
const known = (doc = store.doc) => (doc.firewall || {}).lists || [];
const lists = () => [...known(), ...Object.values(fresh).filter((l) => !known().some((k) => k.name === l.name))];
const listOf = (name) => lists().find((l) => l.name === name) || {};

export const listWords = (name) => {
  const l = listOf(name);
  return list(l.countries).length ? list(l.countries).map(country).join(", ") : l.title || name;
};

const short = (s) => {
  let h = 5381;
  for (const c of s) h = (h * 33 + c.charCodeAt(0)) >>> 0;
  return h.toString(36);
};

// The list for just this: one that is there, or a new one with the change that makes it.
/** @returns {[string, any[]]} */
const listFor = (same, name, value) => {
  const have = known().find(same);
  if (have) return [have.name, []];
  fresh[name] = { name, ...value };
  return [name, [{ op: "put", collection: "lists", key: name, value: fresh[name] }]];
};
const ofCountries = (codes) => {
  const key = (l) => [...list(l)].sort().join("_").toLowerCase(),
    k = key(codes);
  return listFor((l) => key(l.countries) === k, OURS + (k.length <= 20 ? k : `${codes.length}_${short(k)}`), {
    countries: codes,
  });
};
const ofAddress = (url) => {
  const host = new URL(url).hostname;
  return listFor((l) => l.url === url, `${OURS}${host.replace(/[^a-z0-9]+/g, "_").slice(0, 24)}_${short(url)}`, {
    title: host,
    url,
  });
};

// What takes away the lists made here that only this rule had, now that it is `value`, or gone.
export const unlisted = (doc, id, value = {}) => {
  const uses = (r) => [...list(r.src_list), ...list(r.dest_list)],
    { rules = [], redirects = [] } = doc.firewall || {},
    all = [...rules, ...redirects],
    others = all.filter((r) => r.id !== id).flatMap(uses);
  return [...new Set(all.filter((r) => r.id === id).flatMap(uses))]
    .filter((n) => n.startsWith(OURS) && ![...others, ...uses(value)].includes(n))
    .map((key) => ({ op: "remove", collection: "lists", key }));
};

// Which part of the internet a rule is about, on one side of it.
const partOf = (r, side) =>
  side === "dest" && list(r.dest_name).length
    ? "names"
    : r[side + "_list"]
      ? list(listOf(r[side + "_list"]).countries).length
        ? "countries"
        : "list"
      : list(r[side + "_ip"]).length
        ? "addresses"
        : "all";

// Everything, or only websites, countries, a list or addresses. Another kind counts with
// its first entry: until then the rule stays as it is, or it would be for everything.
function Outside({ side, r, patch, label, all, hint, only }) {
  const is = partOf(r, side),
    [how, setHow] = useState(/** @type {string | null} */ (null)),
    now = how || is,
    of = (v) => (is === v ? r[side + (v === "names" ? "_name" : v === "addresses" ? "_ip" : "_list")] : undefined);
  const set = async (key, v, ops) => {
    if (v && !v.length)
      throw new Error(
        side === "src"
          ? tr("Then anybody could come in. Pick “anybody” above if that is meant.")
          : tr("Then it would be for everything. Pick “everything” above if that is meant."),
      );
    await patch({ ...cleared(side), ...(key ? { [side + key]: v } : {}) }, ops);
  };
  return (
    html`
      <${Choice}
        label=${label}
        value=${now}
        options=${[
          ["all", all],
          ["names", tr("websites")],
          ["countries", tr("countries")],
          ["list", tr("a list")],
          ["addresses", tr("addresses")],
        ].filter(([v]) => v === now || !only || only.includes(v))}
        hint=${hint}
        onSave=${async (v) => {
          if (v === "all" && is !== v) await set();
          setHow(v);
        }}
      />
      ${now !== "all" && now !== is && (
        html`<p class="hint">Nothing has changed yet. It counts with the first one you add.</p>`
      )}
      ${now === "names" && (
        html`<${Items}
          label="These websites"
          value=${list(of("names"))}
          placeholder="example.org"
          hint="With everything below them. Sites that share an address are allowed together."
          check=${checkSite}
          onSave=${(l) => set("_name", l)}
        />`
      )}
      ${now === "countries" && (
        html`<${Items}
          label=${side === "src" ? tr("From these countries") : tr("In these countries")}
          value=${list(listOf(of("countries")).countries)}
          show=${country}
          options=${countries}
          placeholder="Pick a country"
          hint="By the address, fetched once a day. A VPN makes anybody come from elsewhere."
          onSave=${(l) => (l.length ? set("_list", ...ofCountries(l)) : set("_list", []))}
        />`
      )}
      ${now === "list" && (
        html`
          ${lists().some((l) => l.url) && (
            html`<${Pick}
              label=${side === "src" ? tr("From this list") : tr("On this list")}
              value=${of("list")}
              options=${[
                ...(of("list") ? [] : [[undefined, tr("choose")]]),
                ...lists()
                  .filter((l) => l.url)
                  .map((l) => [l.name, `${l.title || l.name}, ${l.url.split("/").at(-1)}`]),
              ]}
              onSave=${(v) => v && set("_list", v, fresh[v] ? ofAddress(fresh[v].url)[1] : [])}
            />`
          )}
          <${Field}
            label="Add a list by its web address"
            value=""
            placeholder="https://example.org/list.txt"
            hint="One network or address in each line. Fetched once a day."
            onSave=${(v) => {
              if (!v) return;
              if (!/^https:\/\/[^\s/]+\.[^\s]{2,}$/.test(v))
                throw new Error(tr("A web address that starts with https://."));
              return set("_list", ...ofAddress(v));
            }}
          />
        `
      )}
      ${now === "addresses" && (
        html`<${Items}
          label=${side === "src" ? tr("From these addresses") : tr("At these addresses")}
          value=${list(of("addresses"))}
          show=${shown}
          placeholder="203.0.113.0/24"
          check=${checkIp}
          onSave=${(l) => set("_ip", l)}
        />`
      )}
    `
  );
}
const cleared = (side) =>
  side === "src"
    ? { src_list: undefined, src_ip: undefined }
    : { dest_list: undefined, dest_ip: undefined, dest_name: undefined };

// Whoever is signed in with a name and a password, whatever device it is.
const userNames = () => [
  ...new Set(((store.live || {}).credentials || []).filter((c) => c.kind !== "password").map((c) => c.name)),
];
const peerNames = (zone) => {
  const v = store.doc.vpn;
  return v && (zone === v.name || zone === "*")
    ? list(v.peers).map((p) => ["@vpn:" + p.name, tr`${p.name}, over the VPN`])
    : [];
};

// The networks somebody counts for: where it is, and what it is set up for. A
// rule towards somebody holds the address it is set up for, so only that one.
const homes = (v, to) => {
  if (isMac(v)) {
    const l = ((store.live || {}).clients || []).find((x) => x.mac === v.toLowerCase());
    return l && l.network ? [l.network] : [];
  }
  return String(v).startsWith("@") ? membersOf(v).flatMap((c) => (to ? [c.network] : [netOf(c), c.network])) : [];
};

// Everybody a rule can name on one side: first those in its network, then the
// others with where they are, then whoever is here without having been added.
const people = (zone, { groups = true, to = false } = {}) => {
  const all = [
    ...(groups ? items("groups").map((g) => ["@" + g.name, g.name, homes("@" + g.name, to)]) : []),
    ...items("clients").map((c) => ["@" + c.name, nick(c.name), homes("@" + c.name, to)]),
    ...(!to
      ? strangers().map((l) => [l.mac, tr`${l.hostname || l.mac}, not added`, l.network ? [l.network] : []])
      : []),
  ];
  const inside = ([, , h]) => !zone || zone === "*" || h.includes(zone);
  return [
    ...all.filter(inside).map(([v, l]) => [v, l]),
    ...all.filter((x) => !inside(x)).map(([v, l, h]) => [v, h.length ? `${l} (${netName(h[0])})` : l]),
  ];
};

// The network of a rule follows who is picked: a rule about somebody in another
// one would never match. All of them have to be in one, or it is any network.
export function zoneFor(zone, vals, other, to) {
  const sets = vals.map((v) => homes(v, to)).filter((h) => h.length);
  if (!sets.length || zone === "*" || sets.every((h) => h.includes(zone))) return zone;
  const at = sets.at(-1).find((z) => sets.every((h) => h.includes(z)));
  if (!at) throw new Error(tr("They are in different networks. Pick “Any network” first, then name them."));
  if (at === other)
    throw new Error(tr`Both sides would be in ${netName(at)}, and inside one network the router is not asked.`);
  return at;
}

// The editors of a rule, one for each part of its sentence.
export function RulePart({ part, r, patch, redirect }) {
  const proto = list(r.proto),
    icmp = proto.length > 0 && proto.every((p) => /icmp/.test(p)),
    ports = list(r.dest_port);
  const kind = icmp
    ? "ping"
    : (proto.length && !(proto.includes("tcp") && proto.includes("udp") && !ports.length)) || ports.length
      ? "ports"
      : "all";
  const [asPorts, setAsPorts] = useState(false),
    [ip, setIp] = useState(false);
  const as = asPorts && kind === "all" ? "ports" : kind;
  const days = list(r.weekdays)
    .flatMap((d) =>
      String(d)
        .toLowerCase()
        .split(/[\s,]+/),
    )
    .map((d) => d.slice(0, 3));
  const srcs = [...list(r.src_mac), ...list(r.src_ip)],
    mac = (v) => (v.startsWith("@") && !v.startsWith("@vpn:")) || /^([0-9a-f]{2}:){5}/i.test(v);
  const setSrc = (l) =>
    patch({ src: zoneFor(r.src, l, r.dest), src_mac: one(l.filter(mac)), src_ip: one(l.filter((v) => !mac(v))) });
  if (part === "do")
    return (
      html`<${Choice}
        value=${r.target}
        label="It"
        options=${[
          ["ACCEPT", tr("may")],
          ["REJECT", tr("may not")],
          ["DROP", tr("gets no answer")],
        ]}
        onSave=${(v) => patch({ target: v })}
      />`
    );
  if (part === "from")
    return (
      html`
        <${Choice}
          label="Which network"
          value=${r.src}
          options=${zones(!redirect)}
          onSave=${(v) =>
            patch({ src: v, src_mac: undefined, src_ip: undefined, src_list: undefined, src_user: undefined })
          }
        />
        ${r.src !== "wan" && r.src && !list(r.src_user).length && (
          html`<${Items}
            label=${srcs.length ? tr("Only these") : tr("Everyone there, or only")}
            value=${srcs}
            show=${shown}
            options=${[...peerNames(r.src), ...people(r.src)]}
            placeholder="Pick a client"
            onSave=${setSrc}
          />`
        )}
        ${r.src !== "wan" &&
          r.src &&
          !redirect &&
          r.target === "ACCEPT" &&
          !srcs.length &&
          !r.dest_list &&
          !list(r.dest_name).length &&
          userNames().length > 0 && (
            html`<${Items}
              label=${list(r.src_user).length ? tr("Only who is signed in as") : tr("Or only who is signed in as")}
              value=${list(r.src_user)}
              options=${userNames().map((u) => [u, u])}
              placeholder="Pick a user"
              hint="On whatever device. Up to half a minute after the login."
              onSave=${(l) => patch({ src_user: one(l) })}
            />`
          )}
        ${r.src === "wan" ? (
          html`<${Outside}
            side="src"
            r=${r}
            patch=${patch}
            label="Who from there"
            all=${tr("anybody")}
            only=${["all", "countries", "list", "addresses"]}
          />`
        ) : ip ? (
          html`<${Items}
            label="From these addresses"
            value=${srcs.filter((v) => !v.startsWith("@"))}
            placeholder="10.0.0.0/24"
            check=${checkIp}
            onSave=${(l) => setSrc([...srcs.filter((v) => v.startsWith("@")), ...l])}
          />`
        ) : (
          !list(r.src_user).length && (
            html`<button type="button" class="link" onClick=${() => setIp(true)}>
              By address or range
            </button>`
          )
        )}
      `
    );
  if (part === "to" && redirect)
    return (
      html`
        <${Pick}
          label="Send it to"
          value=${list(r.dest_ip)[0]}
          options=${[[undefined, tr("this router")], ...people(null, { groups: false, to: true })]}
          onSave=${(v) =>
            patch({ dest_ip: v || undefined, dest: v ? (item("clients", who(v)) || {}).network : undefined })
          }
        />
        <${Field}
          label="Port there"
          value=${ports[0]}
          mode="numeric"
          placeholder="the same one"
          onSave=${(v) => patch({ dest_port: v ? checkPort(v) : undefined })}
        />
      `
    );
  if (part === "to")
    return (
      html`
        <${Choice}
          label="Where"
          value=${r.dest}
          options=${zones(true)}
          onSave=${(v) => patch({ dest: v, dest_ip: undefined, dest_name: undefined, dest_list: undefined })}
        />
        ${r.dest !== "wan" && r.dest && (
          html`<${Items}
            label=${list(r.dest_ip).length ? tr("Only these") : tr("Everything there, or only")}
            value=${list(r.dest_ip)}
            show=${shown}
            options=${people(r.dest, { to: true })}
            placeholder="Pick a client"
            onSave=${(l) => patch({ dest: zoneFor(r.dest, l, r.src, true), dest_ip: one(l) })}
          />`
        )}
        ${r.dest === "wan" ? (
          html`<${Outside}
            side="dest"
            r=${r}
            patch=${patch}
            label="Which part of it"
            all=${tr("everything")}
            only=${["all", "names", "countries", "list", "addresses"].filter(
              (v) =>
                (v !== "names" || r.target === "ACCEPT") &&
                (v === "all" || v === "addresses" || !list(r.src_user).length),
            )}
            hint=${
              r.target === "ACCEPT"
                ? ""
                : tr("Websites are blocked in the DNS filter of a client, a group or a network.")
            }
          />`
        ) : ip ? (
          html`<${Items}
            label="These addresses"
            value=${list(r.dest_ip).filter((v) => !v.startsWith("@"))}
            placeholder="10.0.0.0/24"
            check=${checkIp}
            onSave=${(l) => patch({ dest_ip: one([...list(r.dest_ip).filter((v) => v.startsWith("@")), ...l]) })}
          />`
        ) : (
          html`<button type="button" class="link" onClick=${() => setIp(true)}>
            By address or range
          </button>`
        )}
      `
    );
  if (part === "what" && redirect)
    return (
      html`
        <${Field}
          label="Port outside"
          value=${list(r.src_dport)[0]}
          mode="numeric"
          placeholder="443"
          hint="One port, or a range like 8000-8010."
          onSave=${(v) => patch({ src_dport: v ? checkPort(v) : undefined })}
        />
        <${Choice}
          label="Protocol"
          multi
          value=${proto.length ? proto : ["tcp", "udp"]}
          options=${[
            ["tcp", "TCP"],
            ["udp", "UDP"],
          ]}
          onSave=${(v) => {
            if (!v.length) throw new Error(tr("Keep at least one."));
            return patch({ proto: v });
          }}
        />
      `
    );
  if (part === "what")
    return (
      html`
        <${Choice}
          label="For"
          value=${as}
          options=${[
            ["all", tr("everything")],
            ["ports", tr("some ports")],
            ["ping", "ping"],
          ]}
          onSave=${(v) => {
            setAsPorts(v === "ports");
            return patch(
              v === "all"
                ? { proto: undefined, dest_port: undefined, src_port: undefined, icmp_type: undefined }
                : v === "ping"
                  ? { proto: "icmp", dest_port: undefined, src_port: undefined, icmp_type: ["echo-request"] }
                  : { proto: ["tcp", "udp"], icmp_type: undefined },
            );
          }}
        />
        ${as === "ports" && (
          html`
            <${Items}
              label="Ports"
              value=${ports}
              check=${checkPort}
              mode="numeric"
              placeholder="443, or 8000-8010"
              onSave=${(l) => patch({ dest_port: l.length > 1 ? l : l[0] })}
            />
            <${Choice}
              label="Protocol"
              multi
              value=${proto.length ? proto : ["tcp", "udp"]}
              options=${[
                ["tcp", "TCP"],
                ["udp", "UDP"],
              ]}
              onSave=${(v) => {
                if (!v.length) throw new Error(tr("Keep at least one."));
                return patch({ proto: v });
              }}
            />
          `
        )}
        ${as === "ping" && (
          html`<${Items}
            label="ICMP types"
            value=${list(r.icmp_type)}
            placeholder="echo-request"
            onSave=${(l) => patch({ icmp_type: one(l) })}
          />`
        )}
      `
    );
  if (part === "when")
    return (
      html`
        <${Day}
          from=${r.start_time}
          to=${r.stop_time}
          c=${r.target === "ACCEPT" ? "var(--ink)" : "var(--no)"}
          onChange=${(a, b) => patch({ start_time: a, stop_time: b })}
        />
        ${r.start_time || r.stop_time ? (
          html`<button type="button" class="link" onClick=${() => patch({ start_time: undefined, stop_time: undefined })}>
            All day
          </button>`
        ) : (
          html`<p class="hint">Drag across the hours it should count.</p>`
        )}
        <${Choice}
          label=${days.length ? tr("On these days") : tr("Every day, or only on")}
          multi
          value=${days}
          options=${DAYS}
          hint=${days.length && r.start_time > r.stop_time ? tr("The hours after midnight count as the next day.") : ""}
          onSave=${(v) => patch({ weekdays: one(v) })}
        />
      `
    );
  return (
    html`
      <${Field} label="Name" value=${r.name} onSave=${(v) => patch({ name: v || undefined })} />
      <${Choice}
        label="Addresses"
        value=${r.family}
        options=${[
          [undefined, tr("IPv4 and IPv6")],
          ["ipv4", "IPv4"],
          ["ipv6", "IPv6"],
        ]}
        onSave=${(v) => patch({ family: v })}
      />
      ${!redirect && (
        html`
          <${Switch}
            label="Write matches to the router's log"
            on=${!!r.log}
            onSave=${(v) => patch({ log: v ? `${r.id}: ` : undefined, log_limit: v ? "10/minute" : undefined })}
          />
          <${Field}
            label="At most"
            value=${r.limit}
            placeholder="no limit"
            hint="Like 10/second. Past that the rule stops matching."
            onSave=${(v) => patch({ limit: v || undefined })}
          />
        `
      )}
      <div class="two">
        <${Field}
          label="Counts from"
          type="date"
          value=${r.start_date}
          onSave=${(v) => patch({ start_date: v || undefined })}
        />
        <${Field} label="Until" type="date" value=${r.stop_date} onSave=${(v) => patch({ stop_date: v || undefined })} />
      </div>
      <${More} r=${r} patch=${patch} />
    `
  );
}
