// The boxes themselves: line, ports, names, time, access, and what the
// controller does when it applies something.
import {
  Card,
  Choice,
  Err,
  Field,
  Switch,
  Items,
  Num,
  Pick,
  Secret,
  api,
  dflt,
  editSection,
  get,
  href,
  html,
  item,
  kindOf,
  lasted,
  line,
  me,
  put,
  save,
  store,
  toast,
  useEffect,
  useSaver,
  useState,
  waitJob,
} from "./base.js";
import { Accounts, signOut } from "./accounts.js";
import { AgreeRule } from "./agree.js";
import { Mine } from "./mine.js";
import { Box, BoxSettings, Face, FaceKey, Tools } from "./box.js";
import { Ddns, ddnsWords } from "./ddns.js";
import { Inside } from "./inside.js";
import { Internet, SecondLine, Shaping, Spare, spare, ip, lineWords, shape, useZones } from "./internet.js";
import { ByMail, Phone, Tell, mailWords, tellWords } from "./log.js";
import { Look, lookWords } from "./looks.js";
import { use } from "./map.js";
import { ipAt, suggest } from "./net.js";
import { Find } from "./filter.js";
import { NewSite } from "./newsite.js";
import { Lines, Page, useWide } from "./parts.js";
import { useLately } from "./span.js";
import { sv } from "./security.js";
import { Backup, Firmware, States, firmwareOf } from "./states.js";
import { Memory, history } from "./usage.js";
import { Strip, Uptime } from "./viz.js";
import { Paper, Report } from "./paper.js";
import { Follow } from "./sites.js";
import { low, many, tr } from "./lang.js";

function Adopt() {
  const mgmt = item("networks", store.doc.management_network),
    [v, setV] = useState({
      role: "ap",
      device: "",
      address: ipAt(mgmt, suggest(store.doc, mgmt) || 2),
      host: "192.168.1.1",
    }),
    s = useSaver();
  return (
    html`<${Card} id="adopt">
      <p class="hint">
        Flash it with OpenWrt and plug it in. The controller reads its hardware and sets it up with the networks
        ${v.role === "ap" ? tr(" and Wi-Fis") : ""} of this site.
      </p>
      <${Choice}
        label="Kind"
        value=${v.role}
        options=${["ap", "switch"].map((r) => [r, kindOf({ role: r })])}
        onSave=${(r) => setV({ ...v, role: r })}
      />
      <${Field}
        label="Name"
        value=${v.device}
        placeholder=${v.role === "ap" ? "ap-hall" : "switch-cellar"}
        onSave=${(x) => setV({ ...v, device: x })}
      />
      <div class="two">
        <${Field} label="New address" value=${v.address} onSave=${(x) => setV({ ...v, address: ip(x) })} />
        <${Field} label="Current address" value=${v.host} onSave=${(x) => setV({ ...v, host: ip(x) })} />
      </div>
      ${v.role === "switch" && (
        html`<p class="hint">
          At first every port carries all networks, so any of them can lead to the router. Set the ports people plug into to one network afterwards.
        </p>`
      )}
      <${Err} onReset=${s.clear}>${s.error}<//>
      <button
        type="button"
        class="btn go wide"
        disabled=${s.busy}
        onClick=${() =>
          s.run(async () => {
            if (!v.device) throw new Error(tr("It needs a name."));
            const j = await waitJob(await api("POST", `sites/${store.site}/adopt`, v));
            if (j.state !== "ok") throw new Error(j.error);
            toast(tr`${v.device} added`);
          })
        }
      >
        ${s.busy ? tr("Connecting…") : tr`Add ${low(kindOf(v))}`}
      </button>
    <//>`
  );
}

function Leave() {
  const s = useSaver();
  return (
    html`<div class="card">
      <button type="button" class="btn go wide" disabled=${s.busy} onClick=${() => s.run(signOut)}>
        Sign out
      </button>
      <${Err} onReset=${s.clear}>${s.error}<//>
    </div>`
  );
}

function System({ part }) {
  const zones = useZones(),
    d = store.doc,
    sys = d.system || {},
    acc = d.access || {},
    ap = d.apply || {},
    def = (o, D, k) => o[k] ?? dflt(D, k),
    zone = sys.zonename || "UTC";
  if (part === "time")
    return (
      html`<${Card} id="time" title="Time">
        <${Pick}
          label="Time zone"
          value=${zone}
          options=${Object.keys(zones).map((z) => [z, z.replaceAll("_", " ")])}
          onSave=${(z) =>
            save((doc) => {
              put(doc, "system.zonename", z);
              put(doc, "system.timezone", zones[z]);
              return [{ op: "section", section: "system", value: doc.system }];
            }, "Change time zone")
          }
        />
        <${Items}
          label="Time servers"
          value=${def(sys, "SystemSettings", "ntp_servers")}
          placeholder="0.pool.ntp.org"
          onSave=${(v) => editSection("system.ntp_servers", v)}
        />
        <${Num}
          label="Log buffer"
          suffix="KiB"
          min="16"
          max="4096"
          value=${def(sys, "SystemSettings", "log_size")}
          onSave=${(v) => editSection("system.log_size", v)}
        />
        <${Num}
          label="Logs kept here for"
          suffix="days"
          min="1"
          max="1100"
          value=${(d.history || {}).log_days ?? dflt("History", "log_days")}
          onSave=${(v) => editSection("history.log_days", v)}
        />
        <${Switch}
          label="Log refused connections"
          sub="By the firewall, with source, destination and rule"
          on=${(d.firewall || {}).log !== false}
          onSave=${(v) => editSection("firewall.log", v ? undefined : false)}
        />
        <${Field}
          label="Log server"
          value=${sys.log_server ? `${sys.log_server.host}:${sys.log_server.port ?? 514}` : ""}
          placeholder="10.0.0.5:514"
          hint="Gets every line of every device, the events and who changed what, as syslog. Empty: none."
          onSave=${(v) => {
            const m = /^([^\s:]+)(?::(\d+))?$/.exec(v.trim());
            if (v.trim() && !m) throw new Error(tr("An address, and a port if it is not 514."));
            return editSection(
              "system.log_server",
              m && v.trim() ? { ...(sys.log_server || {}), host: m[1], port: +(m[2] || 514) } : undefined,
            );
          }}
        />
        ${sys.log_server && (
          html`<${Switch}
            label="Send over TCP"
            on=${sys.log_server.proto === "tcp"}
            onSave=${(v) => editSection("system.log_server.proto", v ? "tcp" : "udp")}
          />`
        )}
      <//>`
    );
  if (part === "keys")
    return (
      html`<${Card} id="access" title="SSH">
        <${Items}
          label="SSH keys"
          value=${acc.ssh_keys}
          show=${(k) => k.split(" ").slice(2).join(" ") || k.slice(0, 28) + "…"}
          placeholder="ssh-ed25519 AAAA… name"
          check=${(v) => {
            if (!/^(ssh-|ecdsa-|sk-)\S+ \S{40,}/.test(v))
              throw new Error(tr("A whole public key: ssh-ed25519 AAAA… name"));
            return v;
          }}
          onSave=${(v) => {
            if (!v.length) throw new Error(tr("Keep at least one, or nobody gets in any more."));
            return editSection("access.ssh_keys", v);
          }}
        />
        <${Secret}
          label="Root password"
          hashed
          node=${acc.root_password_hash}
          name="root_password_hash"
          onName=${(v) => editSection("access.root_password_hash", v)}
          hint="For the device's own page and its console. Only its hash is kept; one starting with $ is taken as it is."
        />
      <//>`
    );
  if (part === "safety")
    return (
      html`<${Card} id="safety" title="Rollback protection">
        <p class="hint">
          After an apply, each device restores its previous configuration unless the controller still reaches it.
        </p>
        <div class="two">
          <${Num}
            label="Roll back after"
            suffix="s"
            min="60"
            max="3600"
            value=${def(ap, "ApplySettings", "deadman_seconds")}
            onSave=${(v) => editSection("apply.deadman_seconds", v)}
          />
          <${Num}
            label="Keep trying for"
            suffix="s"
            min="30"
            max="3600"
            value=${def(ap, "ApplySettings", "confirm_seconds")}
            onSave=${(v) => editSection("apply.confirm_seconds", v)}
          />
        </div>
        <${Field}
          label="Internet check URL"
          value=${def(ap, "ApplySettings", "internet_check_url")}
          onSave=${(v) => {
            if (!/^https?:\/\//.test(v)) throw new Error(tr("A web address."));
            return editSection("apply.internet_check_url", v);
          }}
        />
      <//>`
    );
  return (
    html`<${Card} id="packages" title="Packages">
      ${["gateway", "ap", ...(d.devices.some((x) => x.role === "switch") ? ["switch"] : [])].map((r) => (
        html`
          <h4>${{ gateway: tr("Router"), ap: tr("Access points"), switch: tr("Switches") }[r]}</h4>
          ${["install", "remove"].map((k) => (
            html`<${Items}
              label=${k === "install" ? tr("Installed") : tr("Removed")}
              value=${get(d, `packages.${r}.${k}`)}
              placeholder="package name"
              onSave=${(v) => editSection(`packages.${r}.${k}`, v)}
            />`
          ))}
        `
      ))}
    <//>`
  );
}

const insideWords = (d) => {
  const n =
    Object.values(d.extra || {})
      .flat()
      .reduce((m, e) => m + Object.keys(e.options || {}).length, 0) +
    (d.files || []).length +
    Object.keys(d.services || {}).length;
  return n ? tr`${n} set by hand` : tr("options, services, files, packages");
};

// One router or access point, as the lines its page has.
const linesOf = (d) => {
  const l = ((store.live || {}).devices || {})[d.name] || {},
    r = l.resources || {},
    f = firmwareOf(d.name);
  return [
    {
      id: "box:" + d.name,
      label: tr("Ports and load"),
      warn: l.polled && !l.reachable,
      says: !l.polled
        ? d.address
        : l.reachable
          ? `${use(r)}${r.temperature ? `, ${Math.round(r.temperature)} °C` : ""}`
          : l.replaced
            ? tr("another device answers")
            : tr("not answering"),
      body: (port) => html`<${Box} d=${d} port=${port} />`,
    },
    {
      id: "firmware:" + d.name,
      label: tr("Firmware"),
      says: f.new ? tr`${f.now}, ${f.new} is new` : f.now ? `OpenWrt ${f.now}` : tr("not checked yet"),
      body: () => html`<${Firmware} name=${d.name} key=${d.name} />`,
    },
    {
      id: "tools:" + d.name,
      label: tr("Diagnostics"),
      says: tr("log, ping, trace, restart"),
      body: () => html`<${Tools} d=${d} />`,
    },
    {
      id: "config:" + d.name,
      label: tr("Configuration"),
      says: tr("running, and what an apply changes"),
      to: href("config", d.name),
    },
    {
      id: "inside:" + d.name,
      label: tr("All options (UCI)"),
      says: insideWords(d),
      body: () => html`<${Inside} d=${d} key=${d.name} />`,
    },
    {
      id: "setup:" + d.name,
      label: tr("Host name and SSH"),
      says: d.hostname || d.address,
      body: () => html`<${BoxSettings} d=${d} />`,
    },
  ];
};

const up = (t) => (t >= 172800 ? tr`${Math.floor(t / 86400)} days` : lasted(t));

// What one box is and how it is, before its settings.
function OneBox({ d, open }) {
  const live = ((store.live || {}).devices || {})[d.name] || {},
    st = ((store.status || {}).devices || []).find((x) => x.name === d.name) || {},
    got = useLately(24),
    on = clientsAt(d.name),
    load = (live.load_history || []).slice(-120);
  return (
    html`<${Page}
      title=${d.name}
      back=${[href("hardware"), tr("All devices")]}
      sub=${[kindOf(d), st.model || d.hardware].filter(Boolean).join(", ")}
    >
      <${Lines}
        open=${open}
        lead=${
          html`<div class="where-is">
            ${live.polled && !live.reachable && (
              html`<p class="err">
                ${live.replaced
                  ? tr("Another device answers at its address.")
                  : tr`Does not answer${live.offline_since ? tr`, for ${lasted(Date.now() / 1000 - live.offline_since)}` : ""}.`}
              </p>`
            )}
            <${Face} d=${d} to=${(p) => line("box", d.name, p)} on=${open[0] === "box" ? open[2] : ""} />
            <${FaceKey} d=${d} />
            ${load.length > 5 && (
              html`<div>
                <h4>CPU</h4>
                <${Strip}
                  h=${44}
                  line
                  label="CPU"
                  data=${load.map((x) => x[1])}
                  since=${load[0][0]}
                  step=${(load.at(-1)[0] - load[0][0]) / (load.length - 1)}
                  say=${(v) => `${Math.round(v * 100)} %`}
                />
              </div>`
            )}
            <dl class="kv">
              <dt>IP address</dt>
              <dd>${d.address}</dd>
              <dt>Last 24 hours</dt>
              <dd class="right">
                ${got && (
                  html`<${Uptime}
                    since=${got.since}
                    until=${got.since + got.n * got.step}
                    gone=${got.gone[d.name] || []}
                    w=${170}
                  />`
                )}
              </dd>
              ${live.uptime && (
                html`
                  <dt>Running for</dt>
                  <dd>${up(live.uptime)}</dd>
                `
              )}
              <dt>Clients</dt>
              <dd>
                <a class="link" href=${href("devices") + "?by:at:" + encodeURIComponent(d.name)}>
                  ${on}
                </a>
              </dd>
              <dt>Log</dt>
              <dd>
                <a class="link" href=${href("devlog") + "?by:device:" + encodeURIComponent(d.name)}>
                  Show
                </a>
              </dd>
            </dl>
          </div>`
        }
        groups=${[{ rows: linesOf(d) }]}
      />
    <//>`
  );
}

const clientsAt = (name) => ((store.live || {}).clients || []).filter((c) => c.via && c.via.device === name).length;

export function Hardware({ route, open }) {
  const wide = useWide(),
    got = useLately(24),
    [q, setQ] = useState(""),
    one = item("devices", route[1]);
  if (one) return html`<${OneBox} d=${one} open=${open} key=${one.name} />`;
  if (open[0] === "adopt")
    return (
      html`<${Page} title="Add a device" back=${[href("hardware"), tr("All devices")]}>
        <${Adopt} />
      <//>`
    );
  const words = q.trim().toLowerCase(),
    all = store.doc.devices,
    rows = all.filter((d) => `${d.name} ${d.address} ${d.hardware || ""}`.toLowerCase().includes(words));
  return (
    html`<${Page}
      title="Devices"
      side=${
        html`<a class="btn small" href=${line("adopt")}>
          Add device
        </a>`
      }
    >
      ${all.length > 8 && html`<${Find} label="Find a device" q=${q} onQ=${setQ} by=${{}} facets=${[]} count=${rows.length} />`}
      <div class="tbl boxes">
        ${wide && (
          html`<div class="th">
            ${[tr("Name"), tr("Address"), tr("Firmware"), tr("Clients"), tr("Load"), tr("Last 24 hours")].map((t) => (
              html`<span>${t}</span>`
            ))}
          </div>`
        )}
        ${rows.map((d) => {
          const l = ((store.live || {}).devices || {})[d.name] || {},
            f = firmwareOf(d.name),
            gone = l.polled && !l.reachable,
            time = got && (
              html`<${Uptime}
                since=${got.since}
                until=${got.since + got.n * got.step}
                gone=${got.gone[d.name] || []}
                w=${wide ? 170 : 120}
              />`
            ),
            word = gone ? (
              html`<em class="bad">${l.replaced ? tr("Another device answers") : tr("No answer")}</em>`
            ) : (
              f.new && html`<em class="new">Update</em>`
            );
          return wide ? (
            html`<a class="tr" href=${href("hardware", d.name)} key=${d.name}>
              <span>
                <b>${d.name}</b> ${word}
              </span>
              <span>${d.address}</span>
              <span>${f.now || ""}</span>
              <span>${clientsAt(d.name)}</span>
              <span>${gone ? "" : use(l.resources)}</span>
              <span>${time}</span>
            </a>`
          ) : (
            html`<a class="tr" href=${href("hardware", d.name)} key=${d.name}>
              <span>
                <b>${d.name}</b> ${word}
              </span>
              <span class="r">${time}</span>
              <small>
                ${kindOf(d)}, ${d.address}
              </small>
              <small class="r">${many(clientsAt(d.name), "client", "clients")}</small>
            </a>`
          );
        })}
      </div>
    <//>`
  );
}

const secondWords = (share) => {
  const l = (store.live || {}).wan || {};
  if (!l.lines) return share ? `, ${share} %` : "";
  if (l.line === "wan2") return tr(", in use");
  return !l.lines.wan2 ? tr(", nobody answers") : share ? `, ${share} %` : tr(", ready");
};

export function Wan({ open }) {
  const gw = store.doc.devices.find((d) => d.role === "gateway"),
    w = gw.wan;
  return (
    html`<${Page} title="Internet">
      <${Lines}
        open=${open}
        groups=${[
          {
            rows: [
              {
                id: "internet",
                label: tr("Connection (WAN)"),
                says: lineWords(w),
                body: () => html`<${Internet} gw=${gw} />`,
              },
              {
                id: "second",
                label: tr("Second line"),
                says: gw.wan2 ? `${lineWords(gw.wan2)}${secondWords(gw.wan2.share)}` : tr("none"),
                body: () => html`<${SecondLine} gw=${gw} />`,
              },
              {
                id: "spare",
                label: tr("If the router fails"),
                says: spare() ? tr`${spare().name} takes over` : tr("nobody takes over"),
                body: () => html`<${Spare} />`,
              },
              {
                id: "sqm",
                label: tr("Traffic shaping (SQM)"),
                says: w.sqm
                  ? tr`${Math.round(w.sqm.download_kbit / 1000)} down, ${Math.round(w.sqm.upload_kbit / 1000)} up, in Mbit/s`
                  : tr("off"),
                on: !!(w.sqm && w.sqm.enabled),
                body: () => html`<${Shaping} gw=${gw} />`,
                flip: (v) => shape(gw, "wan", v),
              },
              sv("ways"),
              { id: "ddns", label: tr("Dynamic DNS"), says: ddnsWords(), body: () => html`<${Ddns} />` },
            ],
          },
        ]}
      />
    <//>`
  );
}

function Other() {
  const [it, setIt] = useState(null),
    s = useSaver();
  useEffect(() => {
    const look = () => s.run(async () => setIt(await api("GET", "second")));
    look();
    const t = setInterval(look, 10000);
    return () => clearInterval(t);
  }, []);
  return (
    html`<div class="card">
      <${Err} onReset=${s.clear}>${s.error}<//>
      ${it && (
        html`
          <dl class="kv">
            <dt>Last heard of</dt>
            <dd>${it.seen ? tr`${lasted(Date.now() / 1000 - it.seen)} ago` : tr("never")}</dd>
          </dl>
          ${it.problems.length ? (
            html`
              <p class="strong">It could not take over fully:</p>
              <ul class="odd">
                ${it.problems.map((p) => (
                  html`<li>${p}</li>`
                ))}
              </ul>
            `
          ) : (
            it.seen && html`<p class="hint">It has a copy of everything, and every device lets it in.</p>`
          )}
          <p class="hint">To hand over to it, open its page.</p>
          <a class="btn wide" href=${it.at}>
            Open the second one
          </a>
        `
      )}
    </div>`
  );
}

const About = () => (
  html`<div class="card">
    <dl class="kv">
      <dt>Version</dt>
      <dd>${store.schema.version}</dd>
      <dt>Licence</dt>
      <dd>AGPL 3.0 or later</dd>
    </dl>
    <div class="opts">
      ${[
        ["CHANGELOG.md", tr("What is new")],
        ["docs/using.md", tr("Using this page")],
        ["docs/operating.md", tr("Running a controller")],
        ["SECURITY.md", tr("Report a security fault")],
        ["", tr("Source code")],
      ].map(([file, label]) => (
        html`<a
          class="opt-row"
          href=${`https://github.com/LibreControlCenter/LibreControlCenter${file && "/blob/main/" + file}`}
          target="_blank"
          rel="noreferrer"
        >
          <span>
            <b>${label}</b>
          </span>
        </a>`
      ))}
    </div>
  </div>`
);

export function Settings({ open }) {
  const doc = store.doc,
    sys = doc.system || {},
    pk = Object.values(doc.packages || {}).reduce((n, r) => n + ((r || {}).install || []).length, 0),
    keys = ((doc.access || {}).ssh_keys || []).length,
    row = (id, label, says) => ({ id, label, says, body: () => html`<${System} part=${id} />` });
  return (
    html`<${Page} title="Settings">
      <${Lines}
        open=${open}
        groups=${[
          {
            title: tr("Notifications"),
            rows: [
              {
                id: "alerts",
                label: tr("To a phone or a program"),
                says: get(doc, "alerts.webhook") ? tr("on") : tr("not set up"),
                body: () => html`<${Phone} />`,
              },
              { id: "mail", label: tr("By mail"), says: mailWords(), body: () => html`<${ByMail} />` },
              { id: "tell", label: tr("What to report"), says: tellWords(), body: () => html`<${Tell} />` },
            ],
          },
          {
            title: tr("Records and backup"),
            rows: [
              {
                id: "history",
                label: tr("Configuration history"),
                says: tr("every change, to restore"),
                body: () => html`<${States} />`,
              },
              { id: "paper", label: tr("Network on paper"), says: tr("to save or print"), body: () => html`<${Paper} />` },
              {
                id: "report",
                label: tr("Report for help"),
                says: tr("without names and passwords"),
                body: () => html`<${Report} />`,
              },
              { id: "backup", label: tr("Backup"), says: tr("encrypted file"), body: () => html`<${Backup} />` },
              me().second && {
                id: "partner",
                label: tr("Second controller"),
                says: tr("takes over when this one is gone"),
                body: () => html`<${Other} />`,
              },
              {
                id: "memory",
                label: tr("Data retention"),
                says:
                  [
                    history("presence") && tr("presence"),
                    history("usage") && tr("traffic"),
                    history("names").length && tr("DNS queries"),
                  ]
                    .filter(Boolean)
                    .join(", ") || tr("nothing kept"),
                body: () => html`<${Memory} />`,
              },
            ],
          },
          {
            title: tr("Access"),
            rows: [
              me().controller && {
                id: "accounts",
                label: tr("Accounts"),
                says: me().accounts ? tr`signed in as ${me().name}` : tr("nobody has to sign in"),
                body: () => html`<${Accounts} />`,
              },
              me().controller &&
                me().accounts && {
                  id: "agree",
                  label: tr("Second person"),
                  says: tr("agrees to changes"),
                  body: () => html`<${AgreeRule} />`,
                },
              me().password && {
                id: "mine",
                label: tr("Your sign-in"),
                says: me().passkeys ? tr("passkey") : me().factor ? tr("password and second factor") : "password",
                body: () => html`<${Mine} />`,
              },
              me().accounts && { id: "signout", label: tr("Sign out"), says: me().name, body: () => html`<${Leave} />` },
              row("keys", tr("SSH keys and root password"), keys === 1 ? tr("1 SSH key") : tr`${keys} SSH keys`),
            ],
          },
          {
            title: tr("All devices"),
            rows: [
              row(
                "safety",
                tr("Rollback protection"),
                tr`after ${(doc.apply || {}).deadman_seconds ?? dflt("ApplySettings", "deadman_seconds")} s without contact`,
              ),
              row("time", tr("Time and log"), (sys.zonename || "UTC").replace("_", " ")),
              row("software", tr("Packages"), tr`${pk} added`),
              sv("ha"),
              sv("wake"),
              store.sites.length > 1 && {
                id: "follow",
                label: tr("Settings from another site"),
                says: doc.follows
                  ? (store.sites.find((x) => x.id === doc.follows.site) || { name: doc.follows.site }).name
                  : tr("none"),
                body: () => html`<${Follow} />`,
              },
              me().controller &&
                store.sites.length === 1 && {
                  id: "another",
                  label: tr("New site"),
                  says: tr("another place, with this controller"),
                  body: () => html`<${NewSite} />`,
                },
            ],
          },
          {
            title: tr("This page"),
            rows: [
              { id: "look", label: tr("Appearance"), says: lookWords(), body: () => html`<${Look} />` },
              { id: "about", label: tr("About"), says: tr`version ${store.schema.version}`, body: () => html`<${About} />` },
            ],
          },
        ]}
      />
    <//>`
  );
}
