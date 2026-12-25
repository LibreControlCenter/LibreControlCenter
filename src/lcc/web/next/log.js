// What happened, day by day, and what of it goes to a phone.
import {
  copy,
  Choice,
  Items,
  Pick,
  whoName,
  whos,
  Err,
  Field,
  Icon,
  Num,
  api,
  dflt,
  editSection,
  get,
  href,
  html,
  item,
  items,
  may,
  saveSecret,
  Switch,
  store,
  toast,
  useApi,
  useEffect,
  useSaver,
  useState,
  line,
} from "./base.js";
import { Find, counted, useBy } from "./filter.js";
import { Logs } from "./fwlog.js";
import { Page } from "./parts.js";
import { Day, Sheet } from "./parts.js";
import { dayName } from "./usage.js";
import { LANGS, fromServer, loc, tr } from "./lang.js";

const KINDS = [
  ["new", tr("New devices"), "help", tr("When something joins that was never here")],
  ["away", tr("Coming and going"), "people", tr("Of the devices you pick below")],
  ["line", tr("Internet connection"), "globe", tr("Gone, and back again")],
  ["box", tr("Router, access points, switches"), "router", tr("One stops responding")],
  ["load", tr("Heat and full storage"), "heat", tr("Above the limits below")],
  ["firmware", tr("New firmware"), "up", tr("Looked for once a day")],
  ["applied", tr("Changes"), "check", tr("Applied, or gone back")],
  [
    "attack",
    tr("Known attacks"),
    "shield",
    tr("Found by the router, on the way to a blocked address, or trying one door after the other"),
  ],
  ["login", tr("Logins"), "lock", tr("Several that failed, or the first one from somewhere new")],
  ["air", tr("Foreign access points"), "wifi", tr("One that is not yours uses the name of your Wi-Fi")],
  [
    "outside",
    tr("Changed past the controller"),
    "help",
    tr("Settings that somebody changed on a device itself. Looked for once a day"),
  ],
  [
    "dhcp",
    tr("Foreign DHCP server"),
    "nas",
    tr("Something else hands out addresses in your networks. Looked for once an hour"),
  ],
  [
    "blind",
    tr("Detection does not work"),
    "shield",
    tr("Nobody looks for attacks, a blocklist is missing or old, or messages do not get through"),
  ],
  ["agree", tr("Second person"), "people", tr("Somebody asks for one, what they said, and changes that went without")],
  ["backup", tr("Backup of the controller"), "nas", tr("When the next one is late")],
];
const alerts = (k) => get(store.doc, "alerts." + k) ?? dflt("Alerts", k);
export const seen = () => +(localStorage.getItem("lcc.seen." + store.site) || 0);

// Where an event leads.
export const place = (e) => {
  const c =
    e.who && (item("clients", e.who) || items("clients").find((x) => [x.mac, ...(x.macs || [])].includes(e.who)));
  return c
    ? href("devices", c.name)
    : e.kind === "new"
      ? href("log") + `?add-device:${encodeURIComponent(e.who)}`
      : e.kind === "firmware" && e.level === "info"
        ? line("firmware", e.who)
        : e.kind === "load" || e.kind === "box" || e.kind === "outside" || (e.kind === "login" && e.who)
          ? item("devices", e.who)
            ? line("box", e.who)
            : href("hardware")
          : (e.kind === "attack" || e.kind === "blind") && may("everyday")
            ? href("findings")
            : e.kind === "line"
              ? line("internet")
              : e.kind === "applied"
                ? line("history")
                : null;
};

const HOOK = (id) => `alias: Network alerts
triggers:
  - trigger: webhook
    webhook_id: ${id}
    allowed_methods: [POST]
    local_only: true
actions:
  - action: notify.notify
    data:
      title: "{{ trigger.json.title }}"
      message: "{{ trigger.json.message }}"`;

export const alerting = () => !!alerts("webhook") || !!alerts("mail");
export const mailWords = () => (alerts("mail") || { to: [] }).to.join(", ") || tr("not set up");
const Test = ({ s, stop }) => (
  html`<div class="row">
    <button
      type="button"
      class="btn go"
      disabled=${s.busy}
      onClick=${() =>
        s.run(async () => {
          const r = await api("POST", `sites/${store.site}/alerts/test`);
          toast(r.demo ? tr("Simulated: nothing was sent") : tr("Sent"));
        })
      }
    >
      Send a test
    </button>
    <button type="button" class="btn" disabled=${s.busy} onClick=${() => s.run(() => editSection(stop, undefined))}>
      Stop sending
    </button>
  </div>`
);
const ADDRESS = /^[^\s@<>,;"]+@[^\s@<>,;"]+$/;
export function ByMail() {
  const s = useSaver(),
    has = alerts("mail"),
    [v, setV] = useState(() => ({ port: 587, security: "starttls", to: [], ...(has || {}), password: "" })),
    up = (p) => setV({ ...v, ...p }),
    mail = (x) => {
      if (x && !ADDRESS.test(x)) throw new Error(tr("A mail address, as name@example.com."));
      return x;
    };
  const keep = () =>
    s.run(async () => {
      if (!v.server || !v.sender || !v.to.length) throw new Error(tr("Server, sender and who gets it are needed."));
      if (v.user && !v.password && !(has && has.password)) throw new Error(tr("This user needs a password."));
      const { user, password, ...rest } = v;
      if (user && password) await saveSecret("alerts_mail", password);
      await editSection("alerts.mail", { ...rest, ...(user ? { user, password: { $secret: "alerts_mail" } } : {}) });
      up({ password: "" });
      toast(tr("Saved"));
    });
  return (
    html`<${Sheet}>
      <${Items} label="To" value=${v.to} placeholder="it@example.com" check=${mail} onSave=${(to) => up({ to })} />
      <${Field} label="From" value=${v.sender} placeholder="network@example.com" onSave=${(x) => up({ sender: mail(x) })} />
      <div class="two">
        <${Field}
          label="Mail server"
          value=${v.server}
          placeholder="mail.example.com"
          onSave=${(server) => up({ server })}
        />
        <${Num} label="Port" min="1" max="65535" value=${v.port} onSave=${(port) => up({ port })} />
      </div>
      <${Pick}
        label="Encryption"
        value=${v.security}
        options=${[
          ["starttls", "STARTTLS (587)"],
          ["tls", tr("TLS from the start (465)")],
          ["none", tr("None")],
        ]}
        onSave=${(security) => up({ security, port: { starttls: 587, tls: 465, none: 25 }[security] })}
      />
      <div class="two">
        <${Field} label="User" value=${v.user} onSave=${(user) => up({ user })} />
        <${Field}
          label="Password"
          type="password"
          value=${v.password}
          placeholder=${has && has.password ? tr("saved") : ""}
          onSave=${(password) => up({ password })}
        />
      </div>
      <${Err} onReset=${s.clear}>${s.error}<//>
      <button type="button" class="btn go wide" disabled=${s.busy} onClick=${keep}>
        Save
      </button>
      ${has && html`<${Test} s=${s} stop="alerts.mail" />`}
    <//>`
  );
}
export function Phone() {
  const s = useSaver(),
    has = !!alerts("webhook"),
    ha = get(store.doc, "integrations.homeassistant.client"),
    [id] = useState(
      () =>
        "lcc-" + [...crypto.getRandomValues(new Uint8Array(12))].map((x) => x.toString(16).padStart(2, "0")).join(""),
    ),
    [base, setBase] = useState(""),
    [other, setOther] = useState("");
  const keep = (url) =>
    s.run(async () => {
      if (!/^https?:\/\/\S+$/.test(url)) throw new Error("A web address, starting with http:// or https://");
      await saveSecret("alerts_webhook", url);
      await editSection("alerts.webhook", { $secret: "alerts_webhook" });
      toast(tr("Saved"));
    });
  return (
    html`<${Sheet}
      sub=${
        has
          ? tr("Set up. The address is a password, so it is not shown.")
          : tr("Alerts are posted as JSON to a web address (webhook). Home Assistant can pass them on to a phone.")
      }
    >
      <${Field}
        label="Home Assistant's address"
        value=${base}
        placeholder=${ha ? `http://${ha}:8123` : "http://homeassistant.local:8123"}
        onSave=${(v) => setBase(v.replace(/\/+$/, ""))}
      />
      <div class="f">
        <span class="l">New automation there, as YAML</span>
        <pre class="out">${HOOK(id)}</pre>
        <div class="row">
          <button
            type="button"
            class="btn small"
            onClick=${() =>
              copy(HOOK(id)).then(
                () => toast(tr("Copied")),
                (e) => toast(e.message),
              )
            }
          >
            Copy it
          </button>
          <button
            type="button"
            class="btn small go"
            disabled=${s.busy || !base}
            onClick=${() => keep(`${base}/api/webhook/${id}`)}
          >
            Use this one
          </button>
        </div>
      </div>
      <div class="also">
        <h4>Another address</h4>
        <${Field} label="Gets every alert as JSON" value=${other} placeholder="https://…" onSave=${setOther} />
        <button type="button" class="btn small" disabled=${s.busy || !other} onClick=${() => keep(other)}>
          Use this one
        </button>
      </div>
      <${Err} onReset=${s.clear}>${s.error}<//>
      ${has && html`<${Test} s=${s} stop="alerts.webhook" />`}
    <//>`
  );
}

export const tellWords = () => {
  const w = (alerts("watch") || []).length,
    q = alerts("quiet");
  return [
    tr`${alerts("kinds").length} of ${KINDS.length} kinds`,
    w && tr`${w} watched`,
    q && tr`quiet ${q.start} to ${q.stop}`,
  ]
    .filter(Boolean)
    .join(", ");
};
export function Tell() {
  const watch = alerts("watch") || [],
    q = alerts("quiet"),
    setW = (l) => editSection("alerts.watch", l.length ? l : undefined),
    change = (w, p) => setW(watch.map((x) => (x === w ? { ...x, ...p } : x)));
  const limit = (k, a, b) => (v) => {
    if (!(+v >= a && +v <= b)) throw new Error(tr`From ${a} to ${b}.`);
    return editSection("alerts." + k, +v);
  };
  return (
    html`
      ${!alerting() && (
        html`<p class="hint">
          These show up in the log.${" "}
          <a class="link" href=${line("alerts")}>
            Send them somewhere too
          </a>
          .
        </p>`
      )}
      <div>
        ${KINDS.map(([k, t, , says]) => (
          html`<${Switch}
            label=${t}
            sub=${says}
            on=${alerts("kinds").includes(k)}
            onSave=${(v) =>
              editSection(
                "alerts.kinds",
                KINDS.map(([x]) => x).filter((x) => (x === k ? v : alerts("kinds").includes(x))),
              )
            }
            key=${k}
          />`
        ))}
      </div>
      <${Choice}
        label="Messages in"
        value=${alerts("language")}
        options=${Object.entries(LANGS)}
        onSave=${(v) => editSection("alerts.language", v)}
      />
      <div class="also">
        <h4>Watched clients</h4>
        ${watch.map((w) => (
          html`<div class="watched" key=${w.who}>
            <div class="opt">
              <span>
                <b>${whoName(w.who)}</b>
              </span>
              <button
                type="button"
                class="more"
                aria-label=${tr`Stop watching ${whoName(w.who)}`}
                onClick=${() => setW(watch.filter((x) => x !== w)).catch((e) => toast(e.message))}
              >
                <${Icon} name="x" size="20" />
              </button>
            </div>
            <${Choice}
              multi
              value=${[w.back !== false && "back", w.gone !== false && "gone"].filter(Boolean)}
              options=${[
                ["back", tr("when it comes")],
                ["gone", tr("when it goes")],
              ]}
              onSave=${(v) => {
                if (!v.length) throw new Error(tr("Keep one, or take it off the list."));
                return change(w, { back: v.includes("back"), gone: v.includes("gone") });
              }}
            />
            <${Field}
              label="Gone after"
              suffix="minutes"
              mode="numeric"
              value=${w.minutes ?? 10}
              hint="Phones drop off the Wi-Fi for a few minutes while they sleep."
              onSave=${(v) => {
                if (!(+v >= 1 && +v <= 10080)) throw new Error(tr("From 1 to 10080."));
                return change(w, { minutes: +v });
              }}
            />
          </div>`
        ))}
        <${Pick}
          label="Watch"
          value=""
          options=${[
            ["", tr("Pick a client or group")],
            ...whos(false).filter(([v]) => !watch.some((w) => w.who === v)),
          ]}
          onSave=${(v) => v && setW([...watch, { who: v }])}
        />
      </div>
      <div class="also">
        <h4>Quiet hours</h4>
        <${Day}
          from=${q && q.start}
          to=${q && q.stop}
          onChange=${(start, stop) => editSection("alerts.quiet", { ...(q || {}), start, stop })}
        />
        ${q ? (
          html`
            <${Switch}
              label="Let failures through"
              on=${q.urgent !== false}
              onSave=${(v) => editSection("alerts.quiet", { ...q, urgent: v })}
            />
            <button type="button" class="link" onClick=${() => editSection("alerts.quiet", undefined)}>
              No quiet hours
            </button>
          `
        ) : (
          html`<p class="hint">Drag across the hours in which messages should wait.</p>`
        )}
      </div>
      <div class="also">
        <h4>Foreign access points</h4>
        <${Switch}
          label="Listen every night"
          sub="Wi-Fi stutters for a few seconds while it does"
          on=${!!alerts("listen")}
          onSave=${(v) => editSection("alerts.listen", v || undefined)}
        />
        <${Items}
          label="Not foreign, although not run from here"
          value=${get(store.doc, "wifi.also_ours") || []}
          placeholder="a4:2b:b0:11:22:33"
          check=${(v) => {
            if (!/^([0-9a-f]{2}:){5}[0-9a-f]{2}$/i.test(v))
              throw new Error(tr("A MAC address like a4:2b:b0:11:22:33."));
            return v.toLowerCase();
          }}
          onSave=${(v) => editSection("wifi.also_ours", v.length ? v : undefined)}
        />
      </div>
      <div class="also">
        <h4>Limits</h4>
        <div class="two">
          <${Field} label="Hot from" suffix="°C" mode="numeric" value=${alerts("hot")} onSave=${limit("hot", 40, 120)} />
          <${Field} label="Full from" suffix="%" mode="numeric" value=${alerts("full")} onSave=${limit("full", 50, 100)} />
        </div>
        <${Items}
          label="The internet is there while one of these answers"
          value=${alerts("probe")}
          placeholder="9.9.9.9"
          check=${(v) => {
            if (!/^\d+(\.\d+){3}$/.test(v)) throw new Error(tr("An address like 9.9.9.9."));
            return v;
          }}
          onSave=${(v) => editSection("alerts.probe", v)}
        />
      </div>
    `
  );
}

export function Log() {
  const [more, setMore] = useState([]),
    [first, err] = useApi("events?limit=60", [store.live && Math.round(store.live.time / 60)]),
    s = useSaver(),
    was = useState(seen)[0],
    by = useBy(),
    [q, setQ] = useState(""),
    words = q.trim().toLowerCase().split(/\s+/).filter(Boolean),
    fits = (e) => words.every((w) => fromServer(e.text).toLowerCase().includes(w)),
    l = [...(first || []), ...more];
  useEffect(() => {
    if (first && first.length)
      localStorage.setItem("lcc.seen." + store.site, String(Math.max(seen(), ...first.map((e) => e.id))));
  }, [first]);
  const byDay = [];
  for (const e of l.filter((x) => !by.kind || x.kind === by.kind)) {
    const d = dayName(e.at * 1000);
    if (!byDay.length || byDay.at(-1)[0] !== d) byDay.push([d, []]);
    byDay.at(-1)[1].push(e);
  }
  return (
    html`<${Page}
      title="Events"
      side=${
        html`<a class="btn small" href=${line("alerts")}>
          Notifications
        </a>`
      }
    >
      <${Logs} at="log" />
      ${err && html`<p class="err">${err}</p>`}
      <${Find}
        label="Find in the events"
        q=${q}
        onQ=${setQ}
        by=${by}
        facets=${[
          [
            "kind",
            tr("Kind"),
            counted(
              l,
              (e) => e.kind,
              (k) => (KINDS.find((x) => x[0] === k) || [k, k])[1],
            ),
          ],
        ]}
        count=${byDay.reduce((n, d) => n + d[1].filter(fits).length, 0)}
      />
      <div>
        ${byDay
          .map(([d, es]) => [d, es.filter(fits)])
          .filter(([, es]) => es.length)
          .map(([d, es]) => (
            html`
              <h3 class="sub">${d}</h3>
              <div class="tbl">
                ${es.map((e) => {
                  const to = place(e),
                    cls = `tr evt ${e.level}${e.id > was ? " fresh" : ""}`,
                    body = (
                      html`
                        <b>${fromServer(e.text)}</b>
                        <time>
                          ${new Date(e.at * 1000).toLocaleTimeString(loc, { hour: "2-digit", minute: "2-digit" })}
                        </time>
                      `
                    );
                  return to ? (
                    html`<a class=${cls} href=${to} key=${e.id}>
                      ${body}
                    </a>`
                  ) : (
                    html`<div class=${cls} key=${e.id}>
                      ${body}
                    </div>`
                  );
                })}
              </div>
            `
          ))}
        ${first && !l.length && html`<p class="hint">No events yet. New devices, outages and heat turn up here.</p>`}
        ${l.length >= 60 && (
          html`<button
            type="button"
            class="btn"
            disabled=${s.busy}
            onClick=${() =>
              s.run(async () =>
                setMore([
                  ...more,
                  ...(await api(
                    "GET",
                    `sites/${store.site}/events?limit=60&before=${Math.min(...l.map((e) => e.id))}`,
                  )),
                ]),
              )
            }
          >
            Older
          </button>`
        )}
      </div>
    <//>`
  );
}
