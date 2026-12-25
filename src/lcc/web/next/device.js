// One device: its place, who it talks to, its hours.
import {
  Choice,
  Err,
  Field,
  Icon,
  Items,
  Remove,
  act,
  color,
  edit,
  href,
  html,
  iconFor,
  items,
  may,
  netName,
  nick,
  over,
  rate,
  save,
  store,
  toast,
  useSaver,
  gateway,
  turn,
  bytes,
} from "./base.js";
import { WayOut, wayWords } from "./exits.js";
import { Learn, learnWords, useLearned } from "./learn.js";
import { Limits, limitWords, outOfTime } from "./limits.js";
import { asIs, ipOf, liveOf, netOf } from "./map.js";
import { list, off, reach } from "./net.js";
import { Reaches } from "./networks.js";
import { Lines, Sheet } from "./parts.js";
import { Answers, Out, answerWords, isBanned, outWords, pausedTill } from "./people.js";
import { AddressSheet, Elsewhere, checkMac, checkName } from "./place.js";
import { Ask, NewAddresses, ownPassword, learnedOf, movable } from "./moves.js";
import { AddRule, Line, ruleSheet, whenWords } from "./rules.js";
import { useLately } from "./span.js";
import { Past } from "./usage.js";
import { Strip, Way } from "./viz.js";
import { tr } from "./lang.js";

// The hours a device is kept off the internet, from the rules that say so.
const hours = (c) =>
  items("rules").filter(
    (r) =>
      !off(r) &&
      [c.network, netOf(c), "*"].includes(r.src) &&
      r.dest === "wan" &&
      list(r.src_mac).includes("@" + c.name) &&
      (r.start_time || r.stop_time),
  );

function Now({ c, l }) {
  const s = useSaver(),
    gw = gateway().name;
  const ping = async () => {
    const o = await act(gw, "ping", { host: ipOf(c, l) }),
      ms = (o.match(/= [\d.]+\/([\d.]+)/) || [])[1];
    toast(ms ? tr`Answers in ${ms} ms` : o.startsWith("(demo") ? tr("Simulated: nothing was sent") : tr("No answer"));
  };
  return (
    html`
      <div class="row">
        ${l && (
          html`<button type="button" class="btn small" disabled=${s.busy} onClick=${() => s.run(ping)}>
            Ping
          </button>`
        )}
        ${l && l.via && l.via.ssid && (
          html`<button
            type="button"
            class="btn small"
            disabled=${s.busy}
            onClick=${() =>
              s.run(async () => {
                await act(l.via.device, "kick", { mac: l.mac });
                toast(tr("Disconnected. It joins again by itself."));
              })
            }
          >
            Reconnect
          </button>`
        )}
        ${store.live && !l && store.doc.wake_on_lan && (
          html`<button
            type="button"
            class="btn small"
            disabled=${s.busy}
            onClick=${() =>
              s.run(async () => {
                await act(gw, "wake", { client: c.name });
                toast(tr("Wake packet sent"));
              })
            }
          >
            Wake
          </button>`
        )}
      </div>
      <${Err} onReset=${s.clear}>${s.error}<//>
    `
  );
}

// How it gets to the internet, how far, and how much went that way today.
function Where({ c, l, is, net }) {
  const got = useLately(24),
    u = got && got.clients[c.name],
    gw = gateway().name,
    via = l && l.via;
  return (
    html`<div class="where-is">
      ${via && (
        html`<${Way}
          c=${color(is)}
          steps=${[
            { t: nick(c.name), s: via.ssid ? `${via.signal} dBm` : tr("cable") },
            via.device !== gw && { t: via.device, s: via.ssid || via.port },
            { t: gw, s: via.device === gw ? via.ssid || via.port : netName(is) },
            { t: net ? tr("Internet") : tr("No internet"), cut: !net },
          ].filter(Boolean)}
        />`
      )}
      ${u && (
        html`<${Strip}
          h=${44}
          c=${color(is)}
          label="Traffic"
          data=${u.by}
          since=${got.since}
          step=${got.step}
          say=${(v) => bytes(v)}
        />`
      )}
      <dl class="kv">
        <dt>IP address</dt>
        <dd>${ipOf(c, l) || tr("none yet")}</dd>
        <dt>Network</dt>
        <dd>
          <a class="link" href=${href("networks", is)}>
            ${netName(is)}
          </a>
        </dd>
        ${u && (
          html`
            <dt>Last 24 hours</dt>
            <dd>
              ${bytes(u.down)} in, ${bytes(u.up)} out
            </dd>
          `
        )}
      </dl>
    </div>`
  );
}

function Itself({ c }) {
  return (
    html`<${Sheet} c=${color(c.network)}>
      <${Field}
        label="Display name"
        value=${c.title}
        placeholder=${c.name}
        hint="Anything you like. Only for these pages."
        onSave=${(v) => edit("clients", c.name, { title: v || undefined })}
      />
      <${Field}
        label="Note"
        value=${c.note}
        placeholder="Who bought it, where it stands"
        onSave=${(v) => edit("clients", c.name, { note: v || undefined })}
      />
      <${Field}
        label="Name"
        value=${c.name}
        hint=${tr`Also what you type to reach it: ${c.name}.${(store.doc.dns || {}).domain || "lan"}`}
        onSave=${async (v) => {
          checkName(v);
          await save([{ op: "rename", collection: "clients", key: c.name, to: v }], `Rename ${c.name} to ${v}`);
          turn(href("devices", v) + "?itself");
        }}
      />
      <${Field} label="MAC address" value=${c.mac} onSave=${(v) => edit("clients", c.name, { mac: checkMac(v) })} />
      <${Items}
        label="Further MAC addresses"
        value=${c.macs}
        placeholder="02:1a:2b:3c:4d:5e"
        check=${checkMac}
        hint="For a phone that changed its private address, or a laptop with cable and Wi-Fi."
        onSave=${(v) => edit("clients", c.name, { macs: v.length ? v : undefined })}
      />
      <${Items}
        label="DHCP options"
        value=${c.options}
        placeholder="3,10.0.0.9"
        hint="3 is another router, 6 another DNS server, 66 where to boot from."
        check=${(v) => {
          if (!/^(option:[\w-]+|\d+),.+/.test(v)) throw new Error(tr("Number, comma, value: 3,10.0.0.9"));
          return v;
        }}
        onSave=${(v) => edit("clients", c.name, { options: v.length ? v : undefined })}
      />
      <${Remove}
        label=${tr`Forget ${c.name}`}
        sure="Its reservation and the rules that are only about it go. It can still join and gets any free address."
        onDo=${async () => {
          await save([{ op: "remove", collection: "clients", key: c.name }], `Remove ${c.name}`);
          turn(href("devices"));
        }}
      />
    <//>`
  );
}

function Rules({ c, mine, fwd }) {
  return (
    html`
      ${mine.length + fwd.length > 0 ? (
        html`<div class="rules">
          ${mine.map((r) => (
            html`<${Line} r=${r} key=${r.id} />`
          ))}
          ${fwd.map((r) => (
            html`<${Line} r=${r} collection="redirects" key=${r.id} />`
          ))}
        </div>`
      ) : (
        html`<p class="hint">No rule applies to it alone.</p>`
      )}
      <${AddRule} open=${["new-rule", netOf(c), "wan", c.name]} label="Rule" />
      <${AddRule} open=${["new-forward", c.name]} label="Port forward" />
    `
  );
}

export function Device({ c, open }) {
  const l = liveOf(c),
    is = netOf(c, l),
    via = l && l.via,
    at = "@" + c.name,
    col = color(is),
    night = hours(c),
    me = { net: is, name: c.name },
    doc = asIs();
  const mine = items("rules").filter((r) => [r.src_mac, r.src_ip, r.dest_ip].some((v) => list(v).includes(at))),
    fwd = items("redirects").filter((r) => list(r.dest_ip).includes(at)),
    k = mine.length + fwd.length;
  const macs = [c.mac, ...(c.macs || []), ...learnedOf(c).map((x) => x.mac)].map((m) => m.toLowerCase()),
    [learned, relearn] = useLearned(macs),
    groups = items("groups").filter((g) => g.members.includes(c.name)),
    theirs = groups.flatMap((g) =>
      items("rules")
        .filter((r) => !off(r) && [r.src_mac, r.dest_ip].some((v) => list(v).includes("@" + g.name)))
        .map((r) => [g, r]),
    );
  const to = [
    "wan",
    ...items("networks")
      .map((x) => x.name)
      .filter((x) => x !== is),
  ]
    .filter((x) => reach(doc, me, { net: x }).ok)
    .map((x) => (x === "wan" ? tr("the internet") : netName(x)));
  return (
    html`<div class="page" style=${`--c:${col}`}>
      <header class="title">
        <a class="round" href=${href("devices")} aria-label="All clients">
          <${Icon} name="back" />
        </a>
        <h1>${nick(c.name)}</h1>
        <p>
          ${c.note ? (
            html`
              ${c.note}
              <br />
            `
          ) : (
            ""
          )}
          ${isBanned(macs) ? tr("banned, ") : ""}
          ${outOfTime(c.name) ? tr("internet time used up, ") : ""}
          ${l && l.login ? tr`signed in as ${l.login.name}, ` : ""}
          ${!store.live
            ? tr("no live data")
            : !l
              ? tr("not connected")
              : via
                ? `${via.ssid ? tr`on ${via.ssid}, ${via.signal} dBm` : tr`cable, ${via.device} ${via.port}`}${l.down_bps > 1e4 ? `, ${rate(l.down_bps)}` : ""}`
                : tr("connected")}
        </p>
        <${Now} c=${c} l=${l} />
      </header>
      <${Elsewhere} c=${c} l=${l} />
      <${Ask} c=${c} l=${l} />
      <${Where}
        c=${c}
        l=${l}
        is=${is}
        net=${reach(doc, me, { net: "wan" }).ok && !isBanned(macs) && !pausedTill(macs) && !outOfTime(c.name)}
      />
      <${Lines}
        open=${open}
        groups=${[
          {
            rows: [
              {
                id: "usage",
                label: tr("Usage and history"),
                icon: "chart",
                c: col,
                says: tr("traffic, times online, DNS queries"),
                body: (day) => html`<${Past} c=${c} day=${day} />`,
              },
              {
                id: "out",
                label: tr("Pause, disconnect, ban"),
                icon: "pause",
                c: col,
                warn: isBanned(macs) || !!pausedTill(macs),
                says: outWords(macs),
                body: () => html`<${Out} macs=${macs} name=${nick(c.name)} l=${l} net=${c.network} />`,
              },
            ],
          },
          {
            title: tr("What it may do"),
            rows: [
              {
                id: "talks",
                label: tr("Firewall access"),
                icon: "net",
                c: col,
                says: to.length ? tr`reaches ${to.join(", ")}` : tr("reaches nothing"),
                body: () => html`<${Reaches} me=${me} c=${col} icon=${iconFor(c.name)} />`,
              },
              {
                id: "hours",
                label: tr("Internet schedule"),
                icon: "clock",
                c: col,
                says: night.length ? whenWords(night[0]) : tr("none"),
                body: () => (
                  html`<div>
                    ${ruleSheet(night.length ? ["rule", "rules", night[0].id] : ["new-rule", netOf(c), "wan", c.name])}
                  </div>`
                ),
              },
              {
                id: "limits",
                label: tr("Speed and time limits"),
                icon: "watch",
                c: col,
                says: limitWords(at),
                body: () => html`<${Limits} who=${at} />`,
              },
              {
                id: "answers",
                label: tr("DNS filter"),
                icon: "shield",
                c: col,
                says: answerWords(at),
                body: () => html`<${Answers} who=${at} />`,
              },
              may("everything") && {
                id: "learn",
                label: tr("Only what it needs"),
                icon: "eye",
                c: col,
                says: learnWords(learned),
                body: () => html`<${Learn} c=${c} x=${learned} again=${relearn} />`,
              },
              store.doc.exits && {
                id: "way",
                label: tr("Internet through"),
                icon: "globe",
                c: col,
                says: wayWords(at),
                body: () => html`<${WayOut} who=${at} />`,
              },
            ],
          },
          {
            title: tr("Setup"),
            rows: [
              {
                id: "address",
                label: tr("IP address"),
                icon: "map",
                c: col,
                says: tr`${ipOf(c, l) || tr("no address yet,")} in ${is}`,
                body: () => html`<${AddressSheet} c=${c} />`,
              },
              {
                id: "groups",
                label: tr("Groups"),
                icon: "people",
                c: col,
                says: groups.map((g) => g.name).join(", ") || tr("in none"),
                body: () => (
                  html`
                    ${items("groups").length > 0 && (
                      html`<${Choice}
                        label="Member of"
                        multi
                        value=${groups.map((g) => g.name)}
                        options=${items("groups").map((g) => [g.name, g.name])}
                        onSave=${(v) =>
                          save(
                            (doc) =>
                              doc.groups
                                .filter((g) => v.includes(g.name) !== g.members.includes(c.name))
                                .map((g) => ({
                                  op: "put",
                                  collection: "groups",
                                  key: g.name,
                                  value: {
                                    ...g,
                                    members: v.includes(g.name)
                                      ? [...g.members, c.name]
                                      : g.members.filter((x) => x !== c.name),
                                  },
                                })),
                            `Groups of ${c.name}`,
                          )
                        }
                      />`
                    )}
                    <a class="btn small" href=${over("add-group")}>
                      New group
                    </a>
                  `
                ),
              },
              {
                id: "rules",
                label: tr("Firewall rules"),
                icon: "book",
                c: col,
                says:
                  [k && `${k}`, theirs.length && tr`${theirs.length} through ${groups.map((g) => g.name).join(", ")}`]
                    .filter(Boolean)
                    .join(", ") || tr("none"),
                body: () => (
                  html`
                    <${Rules} c=${c} mine=${mine} fwd=${fwd} />
                    ${theirs.length > 0 && (
                      html`<div>
                        <h4>Through its groups</h4>
                        <div class="rules">
                          ${theirs.map(([, r]) => (
                            html`<${Line} r=${r} key=${r.id} />`
                          ))}
                        </div>
                      </div>`
                    )}
                  `
                ),
              },
              (movable(c) || learnedOf(c).length > 0) && {
                id: "moves",
                label: tr("Changing MAC address"),
                icon: "phone",
                c: col,
                says: ownPassword(c)
                  ? tr`recognised by the password “${ownPassword(c).name}”`
                  : tr("a new address is a stranger"),
                body: () => html`<${NewAddresses} c=${c} l=${l} />`,
              },
              {
                id: "itself",
                label: tr("Name and MAC"),
                icon: "gear",
                c: col,
                says: [c.mac, ...(c.macs || [])].length > 1 ? tr`${1 + c.macs.length} MAC addresses` : c.mac,
                body: () => html`<${Itself} c=${c} />`,
              },
            ],
          },
        ]}
      />
    </div>`
  );
}
