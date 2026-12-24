// What the firewall refused, and what the devices themselves wrote down.
import {
  Err,
  editSection,
  href,
  html,
  item,
  line,
  may,
  netName,
  tint,
  nick,
  useApi,
  useSaver,
  useState,
} from "./base.js";
import { Find, setBy, useBy } from "./filter.js";
import { Narrow, Page, useWide } from "./parts.js";
import { Span, minute, span } from "./span.js";
import { Flow, Strip, Way } from "./viz.js";
import { loc, told, tr } from "./lang.js";

const clock = (t) => new Date(t * 1000).toLocaleTimeString(loc);
const when = (t) => {
  const d = new Date(t * 1000);
  return d.toDateString() === new Date().toDateString()
    ? clock(t).slice(0, 5)
    : d.toLocaleDateString(loc, { day: "numeric", month: "short" }) + " " + clock(t).slice(0, 5);
};
const zone = (x) => (x === "wan" ? tr("Internet") : x === "router" ? tr("Router") : netName(x) || x || "?");
const PORTS = {
  21: "FTP",
  22: "SSH",
  23: "Telnet",
  25: "SMTP",
  53: "DNS",
  80: "HTTP",
  123: "NTP",
  139: "SMB",
  443: "HTTPS",
  445: "SMB",
  853: tr("DNS over TLS"),
  1883: "MQTT",
  1900: "SSDP",
  3389: "RDP",
  5060: "SIP",
  5353: "mDNS",
  5900: "VNC",
  8123: "Home Assistant",
};
const service = (r) =>
  r.dport ? `${PORTS[r.dport] ? PORTS[r.dport] + ", " : ""}${r.proto.toUpperCase()} ${r.dport}` : r.proto.toUpperCase();
const person = (name, ip) => (name ? (item("clients", name) ? nick(name) : name) : ip);
const ACT = { drop: tr("Dropped"), reject: tr("Refused"), accept: tr("Allowed") };

// The three logs are one place on a phone; on a wide screen the menu has them.
export const Logs = ({ at }) =>
  !useWide() && (
    html`<nav class="seg logs" aria-label="Which log">
      ${[
        ["fwlog", tr("Firewall")],
        ["devlog", tr("Devices")],
        ["log", tr("Events")],
      ].map(([k, t]) => (
        html`<a href=${href(k)} aria-current=${k === at}>
          ${t}
        </a>`
      ))}
    </nav>`
  );

// What was asked for last with another end of the address stays until the new answer is there.
const ask = (o) =>
  Object.entries(o)
    .filter(([, v]) => v)
    .map(([k, v]) => `${k}=${encodeURIComponent(v)}`)
    .join("&");
const laidOut = (got, n) => {
  const out = new Array(Math.ceil((got.until - got.since) / got.step)).fill(0);
  for (const g of got.graph) if (g[0] >= 0 && g[0] < out.length) out[g[0]] += g[n];
  return out;
};

// The time picked on the strip, forgotten when the span is another one.
function usePicked() {
  const [p, setP] = useState([0, null]);
  return [p[0] === span() ? p[1] : null, (x) => setP([span(), x])];
}

function useLog(what, q, by) {
  const [picked, setPicked] = usePicked(),
    [limit, setLimit] = useState(100),
    base = { ...by, q: q.trim() },
    mine = may("everyday"),
    [all, err] = useApi(mine ? `log/${what}?${ask({ ...base, seconds: span() * 3600, limit })}` : null, [minute()]),
    [part] = useApi(picked ? `log/${what}?${ask({ ...base, since: picked[0], until: picked[1], limit })}` : null);
  return {
    all,
    err: mine ? err : tr("Your account may not read the logs."),
    got: picked ? part || all : all,
    picked,
    setPicked,
    limit,
    more: () => setLimit(limit + 200),
  };
}

function Off() {
  const s = useSaver();
  return (
    html`<div class="acts">
      <p class="hint">The firewall log is switched off.</p>
      <button
        type="button"
        class="btn"
        disabled=${s.busy}
        onClick=${() => s.run(() => editSection("firewall.log", undefined))}
      >
        Switch on
      </button>
      <${Err} onReset=${s.clear}>${s.error}<//>
    </div>`
  );
}

function Packet({ id, back }) {
  const [got, err] = useApi(may("everyday") ? `log/firewall?key=${encodeURIComponent(id)}&seconds=90000000` : null),
    r = got && got.rows[0];
  if (!r)
    return got || err ? (
      html`<${Page} title="Firewall log" back=${back}>
        <p class="hint">${err || tr("This entry is not kept any more.")}</p>
      <//>`
    ) : null;
  const cut = r.act !== "accept",
    who = item("clients", r.who),
    whom = item("clients", r.whom),
    rule = r.id
      ? line(item("rules", r.id) ? "rules" : "ports", "rule", item("rules", r.id) ? "rules" : "redirects", r.id)
      : "";
  const side = (name, ip) => (
    html`<dd>
      ${name ? (
        html`
          <a class="link" href=${href("devices", name)}>
            ${nick(name)}
          </a>${" "}
        `
      ) : (
        ""
      )}
      ${ip}
    </dd>`
  );
  return (
    html`<${Page} title=${tr`${person(r.who, r.src)} to ${person(r.whom, r.dst)}`} back=${back}>
      <${Way}
        c=${tint(r.net) || "var(--ink)"}
        steps=${[
          { t: person(r.who, r.src), s: zone(r.net) },
          { t: cut ? ACT[r.act] : r.device, s: r.rule || tr("by default"), cut },
          { t: person(r.whom, r.dst), s: r.dest === "router" ? service(r) : zone(r.dest) },
        ]}
      />
      <dl class="kv">
        <dt>From</dt>
        ${side(who && who.name, r.src)}
        <dt>To</dt>
        ${side(whom && whom.name, r.dst)}
        <dt>Service</dt>
        <dd>${service(r)}</dd>
        <dt>Rule</dt>
        <dd>
          ${rule ? (
            html`<a class="link" href=${rule}>
              ${r.rule}
            </a>`
          ) : (
            r.rule || tr("none, the default")
          )}
        </dd>
        <dt>${r.n > 1 ? tr("Last") : tr("Time")}</dt>
        <dd>
          ${when(r.last)}:${clock(r.last).slice(6)}
        </dd>
        ${r.n > 1 && (
          html`
            <dt>Times</dt>
            <dd>
              ${r.n}, since ${when(r.at)}
            </dd>
          `
        )}
        <dt>Device</dt>
        <dd>${r.device}</dd>
      </dl>
      <div class="acts">
        ${cut && r.net !== "wan" && !!item("networks", r.net) && (
          html`<a
            class="btn"
            href=${line(
              "rules",
              "new-rule",
              r.net,
              r.dest,
              who ? who.name : "",
              r.proto,
              r.dport || "",
              whom ? whom.name : "",
            )}
          >
            Allow this
          </a>`
        )}
        <a class="btn" href=${href("fwlog") + "?by:who:" + encodeURIComponent(r.who || r.src)}>
          All from here
        </a>
      </div>
      <p class="raw">${r.line}</p>
    <//>`
  );
}

export function FirewallLog({ route }) {
  const wide = useWide(),
    sel = route[1],
    by = useBy(),
    [q, setQ] = useState(""),
    { all, err, got, picked, setPicked, more } = useLog("firewall", q, by),
    query = location.hash.includes("?") ? "?" + location.hash.split("?")[1] : "",
    back = [href("fwlog") + query, tr("Back")];
  const tally = (n) => {
    const m = {};
    for (const p of (got && got.pairs) || []) m[p[n]] = (m[p[n]] || 0) + p[2];
    return Object.entries(m)
      .sort((a, b) => b[1] - a[1])
      .map(([k, v]) => [k, zone(k), v]);
  };
  const facets = got && [
    ["who", tr("From"), got.who.map(([k, n]) => [k, person(k, k), n])],
    ["net", tr("From network"), tally(0)],
    ["dest", tr("To"), tally(1)],
    ["dport", tr("Port"), got.ports.map(([k, n]) => [String(k), PORTS[k] ? `${k} ${PORTS[k]}` : String(k), n])],
    ["rule", tr("Rule"), got.rules],
  ];
  const list = (
    html`<${Page} title="Firewall log" side=${html`<${Span} />`}>
      <${Logs} at="fwlog" />
      ${err && html`<p class="err">${err}</p>`}
      ${got && !got.on && html`<${Off} />`}
      ${got && (
        html`
          <div class=${sel && wide ? "" : "log-top"}>
            <div class="lead">
              <${Strip}
                h=${72}
                label="Refused over time"
                data=${laidOut(all || got, 2)}
                since=${(all || got).since}
                step=${(all || got).step}
                picked=${picked}
                onPick=${setPicked}
                say=${(v) => tr`${v} refused`}
              />
            </div>
            ${!sel && got.pairs.length > 1 && (
              html`<${Flow}
                pairs=${got.pairs}
                name=${zone}
                tint=${tint}
                h=${110}
                onPick=${(f, t) => (location.hash = "#/fwlog?by" + (f ? `:net:${f}` : "") + (t ? `:dest:${t}` : ""))}
              />`
            )}
          </div>
          <${Find}
            label="Find in the firewall log"
            q=${q}
            onQ=${setQ}
            by=${by}
            facets=${facets}
            count=${got.packets.toLocaleString(loc)}
          />
          <div class=${"tbl" + (sel && wide ? " less" : "")}>
            ${got.rows.map((r) => {
              const to = href("fwlog", String(r.key)) + query,
                from = person(r.who, r.src),
                dest = r.dest === "router" ? tr("Router") : person(r.whom, r.dst);
              return wide ? (
                html`<a class=${"tr pk" + (String(r.key) === sel ? " on" : "")} href=${to} key=${r.key}>
                  <time>${when(r.last)}</time>
                  <b>${from}</b>
                  <span>${dest}</span>
                  <span>${service(r)}</span>
                  ${!sel && (
                    html`
                      <span class="dim">${r.act === "accept" ? tr("Allowed") : r.rule || tr("default")}</span>
                      <span class="r dim">${r.n > 1 ? `×${r.n}` : ""}</span>
                    `
                  )}
                </a>`
              ) : (
                html`<a class="tr pk" href=${to} key=${r.key}>
                  <span>
                    <b>${from}</b>
                    <span class="to">to</span>
                    ${dest}
                  </span>
                  <time>${when(r.last)}</time>
                  <small>
                    ${service(r)}
                    ${r.rule ? `, ${r.rule}` : ""}
                  </small>
                  <small class="r">${r.n > 1 ? `×${r.n}` : ""}</small>
                </a>`
              );
            })}
            ${!got.rows.length && html`<p class="hint none">Nothing was refused.</p>`}
          </div>
          ${got.total > got.rows.length && (
            html`<button type="button" class="btn" onClick=${more}>
              Show more
            </button>`
          )}
        `
      )}
    <//>`
  );
  if (!sel) return list;
  const one = html`<${Packet} id=${sel} back=${back} key=${sel} />`;
  if (!wide) return one;
  return (
    html`<div class="lines two-up beside">
      ${list}
      <section class="pane" aria-label="Entry">
        <${Narrow.Provider} value=${true}>${one}<//>
      </section>
    </div>`
  );
}

// One thing that happened, or the same several times. Behind it is what the
// device wrote, word for word.
function Told({ r, device }) {
  const got = { ...r.with };
  if (got.sta) got.sta = person(got.sta, got.sta);
  if (got.ip) got.ip = person(got.ip, got.ip);
  const text = r.lines.at(-1)[2].replace(/^\[\s*\d+\.\d+\]\s*/, ""),
    more = [
      r.say ? told(r.more, got) : r.source,
      told(r.why),
      r.n > 1 && tr`${r.n.toLocaleString(loc)} times since ${when(r.since)}`,
      device && r.device,
    ].filter(Boolean);
  return (
    html`<details class=${"happened " + r.bad}>
      <summary>
        <time>${clock(r.at).slice(0, 5)}</time>
        <span>
          ${r.say ? html`<b>${told(r.say, got)}</b>` : html`<b translate="no">${text}</b>`}
          ${more.length > 0 && html`<small>${more.join(", ")}</small>`}
        </span>
      </summary>
      <pre class="raw">
        ${r.lines.map(([at, source, x]) => `${clock(at)}  ${source ? source + ": " : ""}${x}`).join("\n")}
      </pre>
    </details>`
  );
}

export function DeviceLog() {
  const by = useBy(),
    [q, setQ] = useState(""),
    { all, err, got, picked, setPicked, more } = useLog("told", q, by),
    show = (what) => setBy({ ...by, show: by.show === what ? "" : what });
  let day = "";
  return (
    html`<${Page} title="Device log" side=${html`<${Span} />`}>
      <${Logs} at="devlog" />
      ${err && html`<p class="err">${err}</p>`}
      ${got && (
        html`
          <div class="lead">
            <${Strip}
              h=${56}
              label="Lines over time"
              data=${laidOut(all || got, 1)}
              since=${(all || got).since}
              step=${(all || got).step}
              picked=${picked}
              onPick=${setPicked}
              say=${(v) => `${v} ${v === 1 ? tr("line") : tr("lines")}`}
            />
          </div>
          <${Find}
            label="Find in the device log"
            q=${q}
            onQ=${setQ}
            by=${by}
            facets=${[
              ["device", tr("Device"), got.devices.map(([k, n]) => [k, k, n])],
              ["source", tr("Program"), got.sources.map(([k, n]) => [k, k, n])],
            ]}
            count=${got.total.toLocaleString(loc)}
          />
          <div class="choice">
            <button type="button" aria-pressed=${by.show === "look"} onClick=${() => show("look")}>
              Needs a look (${got.look.toLocaleString(loc)})
            </button>
            <button type="button" aria-pressed=${by.show === "all"} onClick=${() => show("all")}>
              Routine lines (${got.routine.toLocaleString(loc)})
            </button>
          </div>
          ${got.rows.map((r) => {
            const d = new Date(r.at * 1000).toLocaleDateString(loc, { weekday: "long", day: "numeric", month: "long" }),
              first = d !== day;
            day = d;
            return (
              html`
                ${first && (
                  html`<h3 class="date" key=${d}>
                    ${d}
                  </h3>`
                )}
                ${r.routine ? (
                  html`<div class="usual" key=${r.key}>
                    <time>${clock(r.at).slice(0, 5)}</time>
                    <pre>
                      ${r.source ? r.source + ": " : ""}
                      ${r.lines[0][2]}
                    </pre>
                  </div>`
                ) : (
                  html`<${Told} r=${r} device=${got.devices.length > 1} key=${r.key} />`
                )}
              `
            );
          })}
          ${!got.rows.length && (
            html`<p class="hint none">${by.show === "look" ? tr("Nothing needs a look.") : tr("Nothing happened.")}</p>`
          )}
          ${got.total > got.rows.length && (
            html`<button type="button" class="btn" onClick=${more}>
              Show more
            </button>`
          )}
        `
      )}
    <//>`
  );
}
