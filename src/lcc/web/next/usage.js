// What the controller remembers about devices: their week in one picture, who
// used how much, and the names they looked up.
import {
  Choice,
  Err,
  Remove,
  Switch,
  api,
  bytes,
  color,
  dflt,
  editSection,
  get,
  href,
  html,
  netName,
  nick,
  items,
  may,
  me,
  over,
  readAgain,
  store,
  toast,
  useApi,
  useEffect,
  useSaver,
  useState,
} from "./base.js";
import { netOf } from "./map.js";
import { Sheet } from "./parts.js";
import { loc, tr } from "./lang.js";

const DAY = 86400e3,
  midnight = (t) => {
    const d = new Date(t);
    d.setHours(0, 0, 0, 0);
    return d;
  };
export const dayName = (d) => {
  const n = Math.round((+midnight(Date.now()) - +midnight(d)) / DAY);
  return n === 0
    ? tr("Today")
    : n === 1
      ? tr("Yesterday")
      : new Date(d).toLocaleDateString(loc, n < 7 ? { weekday: "long" } : { day: "numeric", month: "short" });
};
export const history = (k) => get(store.doc, "history." + k) ?? dflt("History", k);
const days = () =>
  [...Array(7).keys()].map((i) => {
    const d = midnight(Date.now());
    d.setDate(d.getDate() - 6 + i);
    return d;
  });

// Seven days of 24 hours. Tinted: it was here. The bar: how much it used, on a
// scale where ten times as much is one step, or a film would flatten the rest.
export function Week({ h, c, to, sel }) {
  const at = new Map(h.hours.map(([t, d, u]) => [t, d + u])),
    here = new Map(h.here.map(([t, m]) => [t, m])),
    top = Math.max(1e6, ...at.values());
  const tall = (v) => (v ? Math.max(6, (100 * Math.log10(1 + v / 1e4)) / Math.log10(1 + top / 1e4)) : 0);
  return (
    html`<div class="week" style=${`--c:${c}`}>
      ${days().map((d) => {
        const ts = [...Array(24).keys()].map((i) => {
            const x = new Date(d);
            x.setHours(i);
            return +x / 1000;
          }),
          sum = ts.reduce((s, t) => s + (at.get(t) || 0), 0);
        return (
          html`<a class=${"wk" + (sel === +d ? " on" : "")} href=${to(d)} aria-label=${`${dayName(d)}: ${bytes(sum)}`}>
            <span>${dayName(d) === tr("Today") ? tr("Today") : d.toLocaleDateString(loc, { weekday: "short" })}</span>
            <div>
              ${ts.map((t) => (
                html`<i
                  class=${here.get(t) ? "here" : ""}
                  style=${here.get(t) ? `--m:${Math.min(1, 0.35 + here.get(t) / 90)}` : ""}
                >
                  <u style=${`height:${tall(at.get(t))}%`}></u>
                </i>`
              ))}
            </div>
            <b>${sum ? bytes(sum) : here.size && ts.some((t) => here.get(t)) ? tr("here") : ""}</b>
          </a>`
        );
      })}
      <div class="hours">
        ${[0, 6, 12, 18, 24].map((x) => (
          html`<span>${x}</span>`
        ))}
      </div>
    </div>`
  );
}

// How well it was heard, hour by hour. Only of the ones on Wi-Fi.
/** @type {[number, string][]} */
const HEARD = [
    [-60, tr("strong")],
    [-70, tr("good")],
    [-80, tr("weak")],
    [-200, tr("hardly there")],
  ],
  heardWords = (s) => (HEARD.find(([v]) => s >= v) || HEARD[HEARD.length - 1])[1];
function Signal({ h, c }) {
  const l = h.here.filter(([, , s]) => s !== null && s !== undefined),
    W = 640,
    H = 190,
    P = 520,
    d0 = +days()[0] / 1000,
    x = (t) => ((t + 1800 - d0) / (7 * 86400)) * P,
    y = (s) => 8 + ((-35 - Math.max(-90, Math.min(-35, s))) / 55) * (H - 16);
  if (l.length < 2) return null;
  const runs = [];
  for (const p of l) {
    const r = runs.at(-1);
    if (r && p[0] - r.at(-1)[0] <= 7200) r.push(p);
    else runs.push([p]);
  }
  const avg = Math.round(l.reduce((s, p) => s + p[2], 0) / l.length),
    low = l.reduce((a, b) => (b[2] < a[2] ? b : a)),
    when = new Date(low[0] * 1000);
  return (
    html`<div>
      <h4>Wi-Fi signal</h4>
      <p>
        ${heardWords(avg)[0].toUpperCase() + heardWords(avg).slice(1)}, −${-avg} dBm on average.${" "}
        ${low[2] < avg - 3
          ? tr`Weakest −${-low[2]} dBm, ${dayName(when)} at ${String(when.getHours()).padStart(2, "0")}:00.`
          : ""}
      </p>
      <svg
        class="signal"
        style=${`--c:${c}`}
        viewBox=${`0 0 ${W} ${H + 20}`}
        role="img"
        aria-label=${tr`Signal over 7 days, ${avg} dBm on average`}
      >
        ${[
          [-60, tr("strong")],
          [-70, tr("good")],
          [-80, tr("weak")],
        ].map(([v, w]) => (
          html`
            <line x1="0" x2=${P} y1=${y(v)} y2=${y(v)} />
            <text class="r" x=${W} y=${y(v) + 6}>
              ${w}, ${v}
            </text>
          `
        ))}
        ${runs.map((r) =>
          r.length > 1 ? (
            html`<polyline points=${r.map(([t, , s]) => `${x(t).toFixed(1)},${y(s).toFixed(1)}`).join(" ")} />`
          ) : (
            html`<circle cx=${x(r[0][0])} cy=${y(r[0][2])} r="2.5" />`
          ),
        )}
        ${days().map((d, i) => (
          html`<text x=${((i + 0.5) * P) / 7} y=${H + 16}>
            ${d.toLocaleDateString(loc, { weekday: "short" })}
          </text>`
        ))}
      </svg>
    </div>`
  );
}

const Count = () => (
  html`<${Switch}
    label="Count traffic per client"
    sub="With nlbwmon on the router"
    on=${false}
    onSave=${() => editSection("history.usage", true).then(() => toast(tr("Counts once it is applied")))}
  />`
);

// One device: its week, and under it the names of the day that is picked.
export function Past({ c, day }) {
  const is = netOf(c),
    at = +day || +midnight(Date.now()),
    end = new Date(at);
  end.setDate(end.getDate() + 1);
  const path = `clients/${encodeURIComponent(c.name)}/history`,
    [h, err] = useApi(path, [c.name, history("usage")]),
    [n] = useApi(`${path}?since=${at / 1000}&until=${+end / 1000}`, [c.name, at]);
  if (!h) return err ? html`<p class="err">${err}</p>` : html`<p class="hint">…</p>`;
  const sum = (x) => x[0] + x[1],
    any = h.hours.length > 0,
    on = history("names").includes(is),
    keep = (v) =>
      editSection("history.names", v ? [...history("names"), is] : history("names").filter((x) => x !== is));
  return (
    html`
      <p>
        ${[
          any && tr`${bytes(sum(h.today))} today`,
          any && tr`${bytes(sum(h.month))} this month`,
          any && sum(h.last) > 0 && tr`${bytes(sum(h.last))} last month`,
          h.first &&
            tr`here since ${new Date(h.first * 1000).toLocaleDateString(loc, { day: "numeric", month: "long", year: "numeric" })}`,
        ]
          .filter(Boolean)
          .join(", ") || tr("Fills up from now on")}
      </p>
      <${Week} h=${h} c=${color(is)} sel=${at} to=${(d) => over("usage", String(+d))} />
      ${!h.on && html`<${Count} />`}
      <${Signal} h=${h} c=${color(is)} />
      <div>
        <h4>
          DNS queries, ${[tr("Today"), tr("Yesterday")].includes(dayName(at)) ? dayName(at).toLowerCase() : dayName(at)}
        </h4>
        ${n && n.names.length > 0 && (
          html`
            <p class="hint">Tap a name to block or allow it for every client.</p>
            <div class="names">
              ${n.names.map((x) => (
                html`<${Name} n=${x} top=${n.names[0][1]} key=${x[0]} />`
              ))}
            </div>
          `
        )}
        ${n && !n.names.length && (
          html`<p class="hint">${on ? tr("Nothing that day.") : tr`Names from ${is} are not kept.`}</p>`
        )}
      </div>
      <${Switch}
        label=${tr`Keep DNS queries of ${is}`}
        sub="Everybody with more than the right to look can read them."
        on=${on}
        onSave=${keep}
      />
      ${may("everything") && html`<${Known} c=${c} />`}
    `
  );
}

// All that is kept about one client: to give to whoever it belongs to, or to delete.
function Known({ c }) {
  const s = useSaver(),
    path = `sites/${store.site}/clients/${encodeURIComponent(c.name)}/about`;
  const take = () =>
    s.run(async () => {
      const a = document.createElement("a");
      a.href = URL.createObjectURL(
        new Blob([JSON.stringify(await api("GET", path), null, 2)], { type: "application/json" }),
      );
      a.download = `${c.name}.json`;
      a.click();
    });
  return (
    html`<div class="opt-in">
      <button type="button" class="btn" disabled=${s.busy} onClick=${take}>
        Save all that is known
      </button>
      <${Err}>${s.error}<//>
      <${Remove}
        label="Delete all that is known"
        sure="When it was there, its traffic, names, events and log lines. Its settings stay."
        onDo=${async () => {
          await api("DELETE", path);
          toast(tr("Deleted"));
          await readAgain();
        }}
      />
    </div>`
  );
}

const YEARS = [
  [365, tr("a year")],
  [730, tr("2 years")],
  [1825, tr("5 years")],
  [0, tr("for ever")],
];

function RecordKept() {
  const [days, setDays] = useState(null);
  useEffect(() => {
    api("GET", "record/keep").then(
      (x) => setDays(x.days),
      () => {},
    );
  }, []);
  return (
    days !== null && (
      html`<${Choice}
        label="Who changed what, kept for"
        value=${days}
        options=${YEARS.some(([d]) => d === days) ? YEARS : [[days, tr`${days} days`], ...YEARS]}
        onSave=${async (d) => setDays((await api("PUT", "record/keep", { days: d })).days)}
      />`
    )
  );
}

// --- names ---------------------------------------------------------------------------

function Name({ n: [name, times, blocked], top }) {
  const s = useSaver(),
    a = store.doc.ad_blocking || {},
    always = (a.blocked || []).includes(name),
    never = (a.allowed || []).includes(name),
    cut = always || (blocked > 0 && !never);
  const flip = () =>
    s.run(async () => {
      const without = (l) => (l || []).filter((x) => x !== name),
        next = { ...a, blocked: without(a.blocked), allowed: without(a.allowed) };
      if (cut && !always) next.allowed = [...next.allowed, name];
      if (!cut && !never) next.blocked = [...next.blocked, name];
      if (!next.enabled) Object.assign(next, { enabled: true, lists: a.lists || [] });
      await editSection("ad_blocking", next);
      toast(cut ? tr`${name} goes through` : tr`${name} is cut for every device`);
    });
  return (
    html`<div class=${"asked" + (cut ? " cut" : "")}>
      <button type="button" role="switch" aria-checked=${!cut} aria-label=${name} disabled=${s.busy} onClick=${flip}>
        <i class=${"jack" + (cut ? " cut" : " full")}></i>
        <span class="t">
          <b>${name}</b>
          <i style=${`width:${Math.max(1.5, (100 * times) / top)}%`}></i>
        </span>
        <span class="n">${times}</span>
      </button>
      <${Err}>${s.error}<//>
    </div>`
  );
}

function Forget() {
  const s = useSaver(),
    [sure, setSure] = useState(false);
  return sure ? (
    html`
      <div class="row">
        <button type="button" class="btn" onClick=${() => setSure(false)}>
          Keep them
        </button>
        <button
          type="button"
          class="btn danger"
          disabled=${s.busy}
          onClick=${() =>
            s.run(async () => {
              await api("DELETE", `sites/${store.site}/names`);
              toast(tr("Deleted"));
              setSure(false);
              location.reload();
            })
          }
        >
          Delete them all
        </button>
      </div>
      <${Err}>${s.error}<//>
    `
  ) : (
    html`<button type="button" class="link" onClick=${() => setSure(true)}>
      Delete all DNS queries kept so far
    </button>`
  );
}

// --- everybody ------------------------------------------------------------------------

export function Memory() {
  return (
    html`<${Sheet} sub="Only on this controller, never in the site's files.">
      <${Switch}
        label="Traffic per client"
        sub="With nlbwmon on the router"
        on=${history("usage")}
        onSave=${(v) => editSection("history.usage", v)}
      />
      <${Switch}
        label="When a client was there"
        sub="By the hour, with its signal"
        on=${history("presence")}
        onSave=${(v) => editSection("history.presence", v ? undefined : false)}
      />
      <div class="f">
        <span class="l">DNS queries of</span>
        <div class="choice">
          ${items("networks").map((n) => {
            const on = history("names").includes(n.name);
            return (
              html`<button
                type="button"
                class="net"
                style=${`--c:${color(n.name)}`}
                aria-pressed=${on}
                onClick=${() =>
                  editSection(
                    "history.names",
                    on ? history("names").filter((x) => x !== n.name) : [...history("names"), n.name],
                  ).catch((e) => toast(e.message))
                }
              >
                ${n.name}
              </button>`
            );
          })}
        </div>
        <p class="hint">Everybody with more than the right to look can read them. Tell the people it is about.</p>
      </div>
      <div class="f">
        <span class="l">Kept for</span>
        <div class="choice">
          ${[
            [30, tr("a month")],
            [90, tr("3 months")],
            [365, tr("a year")],
            [1100, tr("3 years")],
          ].map(([d, l]) => (
            html`<button type="button" aria-pressed=${history("days") === d} onClick=${() => editSection("history.days", d)}>
              ${l}
            </button>`
          ))}
        </div>
      </div>
      ${me().controller && me().accounts && html`<${RecordKept} />`}
      ${history("names").length > 0 && html`<${Forget} />`}
    <//>`
  );
}

export function TopNames() {
  const [u] = useApi("usage?period=week", []);
  return (
    u &&
    u.top.length > 0 && (
      html`<div>
        <h4>Most queried in 7 days</h4>
        <p class="hint">Tap a name to block or allow it for every client.</p>
        <div class="names">
          ${u.top.slice(0, 15).map((n) => (
            html`<${Name} n=${n} top=${u.top[0][1]} key=${n[0]} />`
          ))}
        </div>
      </div>`
    )
  );
}

export function Used({ period }) {
  const [u, err] = useApi(`usage?period=${period}`, [period]),
    [all, setAll] = useState(false),
    list = (u || {}).clients || [],
    total = (l) => l.reduce((s, r) => s + r.down + r.up, 0),
    sum = total(list),
    top = list.length ? list[0].down + list[0].up : 1,
    rows = all ? list : list.slice(0, 20),
    rest = list.slice(rows.length),
    nets = items("networks")
      .map((n) => [n.name, total(list.filter((r) => r.network === n.name))])
      .filter(([, v]) => v)
      .sort((a, b) => b[1] - a[1]);
  if (!u) return err ? html`<p class="err">${err}</p>` : null;
  return (
    html`
      ${!u.on && html`<${Count} />`}
      <h2 class="total">${sum ? bytes(sum) : tr("Nothing counted yet")}</h2>
      ${sum > 0 && (
        html`
          <div class="tbl">
            ${nets.map(([n, v]) => (
              html`<div class="tr used" key=${n}>
                <b>${netName(n)}</b>
                <i style=${`--p:${(100 * v) / sum}%`}></i>
                <span class="r">${bytes(v)}</span>
              </div>`
            ))}
          </div>
          <h2 class="total">Clients</h2>
          <div class="tbl">
            ${rows.map((r) => (
              html`<a
                class="tr used"
                href=${r.name ? href("devices", r.name) : over("add-device", r.mac)}
                key=${r.name || r.mac}
              >
                <b>${r.name ? nick(r.name) : r.hostname || r.mac}</b>
                <i
                  style=${`--p:${Math.max(1, (100 * (r.down + r.up)) / top)}%`}
                  title=${tr`${bytes(r.down)} in, ${bytes(r.up)} out`}
                ></i>
                <span class="r">${bytes(r.down + r.up)}</span>
              </a>`
            ))}
            ${rest.length > 0 && (
              html`<button type="button" class="link" onClick=${() => setAll(true)}>
                ${rest.length} more, ${bytes(total(rest))} together
              </button>`
            )}
          </div>
        `
      )}
    `
  );
}
