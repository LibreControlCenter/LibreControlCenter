// What wants a look, how the site is plugged together, and what goes through it.
import {
  Net,
  bytes,
  color,
  href,
  html,
  item,
  items,
  lasted,
  line,
  may,
  netName,
  nick,
  rate,
  store,
  tint,
  useApi,
  useState,
} from "./base.js";
import { place, seen } from "./log.js";
import { netOf, strangers } from "./map.js";
import { Page } from "./parts.js";
import { Span, minute, span, useLately } from "./span.js";
import { firmwareOf } from "./states.js";
import { Flow, Spark, Strip, Topo } from "./viz.js";
import { fromServer, loc, tr } from "./lang.js";

const ago = (t) => lasted(Date.now() / 1000 - t);
const dflt = (v, d) => (v === undefined || v === null ? d : v);

// Told once, and worth a look afterwards. How the line and the devices are now
// is asked of them, not of what was written down about them.
const ONCE = ["login", "air", "outside", "applied", "dhcp", "agree"];

function useWants() {
  const live = store.live,
    [advice] = useApi(may("everything") ? "advice" : null, [store.doc]),
    [events] = useApi("events?limit=60", [minute()]),
    al = store.doc.alerts || {},
    out = [];
  // `bad`: true is broken, false wants a look, null can wait.
  const say = (bad, what, how, to) => out.push({ bad, what, how, to });
  if ((Array.isArray(advice) ? advice : []).some((a) => a.collection === "second"))
    say(true, tr("Second controller needs a look"), "", line("partner"));
  const held = (store.pending || {}).agree;
  if (held && held.asked && held.may && !held.said.some((x) => x.user === store.me.name))
    say(false, tr`${held.asked.user} asks for a second person`, "", href("review"));
  if (!live) return [...out, { bad: false, what: tr("No live data"), how: "", to: href("hardware") }];
  if (live.standing) say(true, tr`${live.standing} stands in for the router`, "", line("spare"));
  const wan = live.wan;
  if (wan && wan.reachable !== false && (!wan.up || wan.online === false))
    say(true, tr("Internet is down"), wan.up ? tr("the line is up, nothing answers") : "", line("internet"));
  else if (wan && wan.reachable !== false && wan.lines && !wan.lines.wan)
    say(true, tr("On the second internet line"), tr("nobody answers through the first"), line("internet"));
  else if (wan && wan.reachable !== false && wan.lines && !wan.lines.wan2)
    say(false, tr("The second internet line is down"), "", line("second"));
  for (const d of store.doc.devices) {
    const l = live.devices[d.name],
      r = (l && l.resources) || {};
    if (!l || !l.polled) continue;
    for (const x of Object.values(l.ports || {}))
      if (x.cables && Object.values(x.cables).includes(false))
        say(
          false,
          tr`A cable of several is out at ${d.name}`,
          Object.keys(x.cables)
            .filter((c) => !x.cables[c])
            .join(", "),
          line("box", d.name),
        );
    if (l.replaced) say(true, tr`Another device answers as ${d.name}`, "", line("box", d.name));
    else if (!l.reachable)
      say(true, tr`${d.name} does not answer`, l.offline_since ? ago(l.offline_since) : "", line("box", d.name));
    if (r.temperature >= dflt(al.hot, 88))
      say(false, tr`${d.name} is hot`, `${Math.round(r.temperature)} °C`, line("box", d.name));
    if (r.storage && 1 - r.storage.free / r.storage.total >= dflt(al.full, 95) / 100)
      say(false, tr`${d.name}: storage full`, "", line("box", d.name));
    if (l.clock_off) {
      const m = Math.round(Math.abs(l.clock_off) / 60);
      say(
        false,
        tr`The clock of ${d.name} is wrong`,
        l.clock_off < 0 ? tr`${m} min behind` : tr`${m} min ahead`,
        line("box", d.name),
      );
    }
  }
  for (const [name, x] of Object.entries(live.ddns || {}))
    if (x.error) say(false, tr`${name} cannot be updated`, x.error, line("ddns"));
  for (const p of (store.doc.links || {}).peers || []) {
    const x = ((live.tunnels || {})[store.doc.links.name] || {})[p.name];
    if (x && !x.up) say(false, tr`The connection to ${p.name} is down`, "", line("links"));
  }
  for (const x of store.doc.exits || []) {
    const l = (live.exits || {})[x.name];
    if (l && !l.up && (x.who || []).length)
      say(true, tr`The way out through ${x.name} is down`, tr("Whoever uses it has no internet"), line("exits"));
  }
  const cut = new Map();
  for (const x of live.uncarried || [])
    cut.set(`${x.at} ${x.port}`, { ...x, nets: [...(cut.get(`${x.at} ${x.port}`) || { nets: [] }).nets, x.network] });
  for (const x of cut.values())
    say(
      true,
      tr`No ${[...new Set(x.nets)].join(", ")} at ${x.device}`,
      x.port ? tr`port ${x.port} of ${x.at} does not carry it` : tr`none of its ports carries it`,
      line("box", x.at),
    );
  for (const e of (events || []).filter((x) => x.id > seen() && x.level === "bad" && ONCE.includes(x.kind)).slice(0, 3))
    say(true, fromServer(e.text), ago(e.at), place(e) || href("log"));
  const odd = strangers().filter((l) => !l.login),
    wait = odd.filter((l) => l.waiting).length;
  if (odd.length)
    say(
      false,
      odd.length === 1 ? tr("1 unknown device") : tr`${odd.length} unknown devices`,
      wait ? tr`${wait} waiting` : "",
      href("devices") + "?by:state:unknown",
    );
  for (const a of Array.isArray(advice) ? advice : [])
    if (a.collection === "backup")
      say(
        a.what === "late",
        a.what === "late" ? tr("Backup is overdue") : tr("No backup of the controller"),
        "",
        href("log"),
      );
    else if (a.collection !== "second")
      say(
        false,
        a.collection === "wlans"
          ? `${(item("wlans", a.id) || {}).ssid}: ${a.what === "key" ? tr("weak password") : tr("weak encryption")}`
          : a.what === "unused"
            ? tr("A rule nobody uses")
            : a.collection === "rules"
              ? tr("A rule does not count for everybody it names")
              : a.collection === "networks"
                ? tr`Devices in ${a.id} may still reach each other`
                : tr("Weak setting"),
        "",
        a.collection === "wlans"
          ? line("wifi", a.id)
          : a.collection === "rules" || a.collection === "redirects"
            ? line(a.collection === "rules" ? "rules" : "ports", "rule", a.collection, a.id)
            : a.collection === "networks"
              ? href("networks", a.id)
              : href("wifi"),
      );
  const old = store.doc.devices.filter((d) => firmwareOf(d.name).new);
  if (old.length === 1)
    say(null, tr`New firmware for ${old[0].name}`, firmwareOf(old[0].name).new, line("firmware", old[0].name));
  else if (old.length)
    say(null, tr`New firmware for ${old.length} devices`, firmwareOf(old[0].name).new, href("hardware"));
  // Only the first ones are shown.
  const rank = (x) => (x.bad ? 0 : x.bad === false ? 1 : 2);
  return out.sort((a, b) => rank(a) - rank(b));
}

const Wants = () => {
  const l = useWants(),
    [all, setAll] = useState(false);
  return (
    html`<div class="att">
      ${l.length > 0 ? (
        l.slice(0, all || l.length === 7 ? l.length : 6).map((x) => (
          html`<a href=${x.to} key=${x.what}>
            <i class=${x.bad ? "bad" : x.bad === null ? "later" : ""}></i>
            <b>${x.what}</b>
            <span>${x.how}</span>
          </a>`
        ))
      ) : (
        html`<a href=${href("log")}>
          <i class="ok"></i>
          <b>All well</b>
          <span>Events</span>
        </a>`
      )}
      ${!all && l.length > 7 && (
        html`<button type="button" class="link" onClick=${() => setAll(true)}>${tr`${l.length - 6} more`}</button>`
      )}
    </div>`
  );
};

// What hangs on the router: the networks with who is in them there, and every access point.
function branches() {
  const live = store.live || { devices: {}, clients: [] },
    gw = store.doc.devices.find((d) => d.role === "gateway"),
    row = (id, name, l, rest) => ({
      id,
      name,
      n: l.length,
      bps: l.reduce((a, c) => a + (c.down_bps || 0) + (c.up_bps || 0), 0),
      ...rest,
    }),
    at = (d) => live.clients.filter((c) => c.via && c.via.device === d.name);
  return {
    hub: { name: gw.name, href: line("box", gw.name), off: (live.devices[gw.name] || {}).reachable === false },
    rows: [
      ...items("networks").map((n) =>
        row(
          "net " + n.name,
          netName(n.name),
          at(gw).filter((c) => c.network === n.name),
          { c: color(n.name), href: href("devices") + "?by:net:" + encodeURIComponent(n.name) },
        ),
      ),
      ...store.doc.devices
        .filter((d) => d !== gw)
        .map((d) => {
          const l = live.devices[d.name] || {};
          return row(d.name, d.name, at(d), {
            off: !!l.polled && !l.reachable,
            href: href("devices") + "?by:at:" + encodeURIComponent(d.name),
          });
        }),
    ],
  };
}

// The traffic of each network, from what its clients had. [[network, values], …]
function byNet(got) {
  const l = (store.live && store.live.clients) || [],
    sums = {};
  for (const [name, u] of Object.entries(got.clients)) {
    const c = item("clients", name),
      n = c ? netOf(c) : (l.find((x) => x.mac === name) || {}).network;
    if (item("networks", n)) sums[n] = u.by.map((v, i) => v + ((sums[n] || [])[i] || 0));
  }
  return items("networks")
    .filter((n) => sums[n.name])
    .map((n) => [n, sums[n.name]]);
}

function Traffic({ got }) {
  const live = store.live,
    h = (live && live.history) || [],
    gone = ((got && got.gone) || {})[""] || [];
  if (span() === 1) {
    if (h.length < 3) return html`<p class="hint">Fills up from now on.</p>`;
    const since = h[0][0],
      step = (h.at(-1)[0] - since) / (h.length - 1);
    return (
      html`<${Strip}
        line
        h=${96}
        label="Internet traffic"
        data=${h.map((p) => p[1])}
        since=${since}
        step=${step}
        gone=${gone.filter(([, b]) => !b || b > since)}
        say=${(v, i) => tr`${rate(v)} in, ${rate(h[i][2])} out`}
      />`
    );
  }
  if (!got) return html`<div style="height:116px"></div>`;
  if (!got.down.some(Boolean)) return html`<p class="hint">Nothing counted yet.</p>`;
  // Those without a colour of their own stay the grey that is left open.
  const all = byNet(got),
    nets = all.filter(([n]) => tint(n.name) && color(n.name) !== "var(--ink)"),
    plain = all.length - nets.length;
  return (
    html`
      <${Strip}
        h=${96}
        label="Internet traffic"
        data=${got.down.map((v, i) => v + got.up[i])}
        parts=${nets.map(([n, l]) => [color(n.name), l])}
        since=${got.since}
        step=${got.step}
        gone=${gone}
        say=${(_, i) => tr`${bytes(got.down[i])} in, ${bytes(got.up[i])} out`}
      />
      <p class="nets-key">
        ${nets.map(([n]) => (
          html`<a href=${href("networks", n.name)}>
            <${Net} name=${n.name} />
          </a>`
        ))}
        ${plain > 0 && (
          html`<a href=${href("networks")}>
            <span class="of-net" style="--c:var(--mark)">${tr`${plain} more`}</span>
          </a>`
        )}
      </p>
    `
  );
}

export function Overview() {
  const live = store.live,
    wan = live && live.wan,
    down = wan && (!wan.up || wan.online === false),
    got = useLately(),
    [log] = useApi(may("everyday") ? `log/firewall?limit=1&seconds=${span() * 3600}` : null, [minute()]),
    top = Object.entries((got && got.clients) || {})
      .sort((a, b) => b[1].down + b[1].up - a[1].down - a[1].up)
      .slice(0, 6),
    nets = (x) => (x === "wan" ? tr("Internet") : x === "router" ? tr("Router") : netName(x) || "?");
  return (
    html`<${Page} title="Overview" side=${html`<${Span} />`}>
      <div class="stage">
        <${Wants} />
        <${Topo} ...${branches()} more=${href("networks")} off=${!!down} />
      </div>
      <p class="speed">
        <a href=${line("internet")}>
          <b>${wan && wan.up ? rate(wan.down_bps) || "…" : "0"}</b> in,${" "}
          <b>${wan && wan.up ? rate(wan.up_bps) || "…" : "0"}</b> out
        </a>
        ${wan && wan.up && wan.ms && html`<span>${Math.round(wan.ms)} ms</span>`}
      </p>
      <${Traffic} got=${got} />
      <div class="cols">
        <section>
          <h2>
            Most traffic <a href=${href("devices") + (span() > 24 ? "?week" : "?today")}>All</a>
          </h2>
          <div class="tbl">
            ${top.map(([name, u]) => {
              const c = item("clients", name),
                l = ((live && live.clients) || []).find((x) => x.mac === name);
              return (
                html`<a
                  class="tr one"
                  href=${c ? href("devices", name) : href("devices") + "?add-device:" + encodeURIComponent(name)}
                  key=${name}
                >
                  <b>${c ? nick(name) : (l && l.hostname) || name}</b>
                  <${Spark} v=${u.by} w=${110} h=${20} c=${color(c ? c.network : l && l.network)} />
                  <span class="r">${bytes(u.down + u.up)}</span>
                </a>`
              );
            })}
            ${got && !top.length && html`<p class="hint none">Nothing counted yet.</p>`}
          </div>
        </section>
        ${log && log.pairs && (
          html`<section>
            <h2>
              Refused <a href=${href("fwlog")}>${log.packets.toLocaleString(loc)}</a>
            </h2>
            ${log.on ? (
              html`<${Flow}
                pairs=${log.pairs}
                name=${nets}
                tint=${tint}
                h=${132}
                onPick=${(f, t) => (location.hash = "#/fwlog?by" + (f ? `:net:${f}` : "") + (t ? `:dest:${t}` : ""))}
              />`
            ) : (
              html`<p class="hint">
                The firewall log is off.${" "}
                <a class="link" href=${href("fwlog")}>
                  Switch it on
                </a>
              </p>`
            )}
          </section>`
        )}
      </div>
    <//>`
  );
}
