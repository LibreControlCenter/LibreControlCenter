// The frame: one picture you go into, one line to find or ask for anything, and
// the page where changes are looked over and sent.
import {
  Component,
  Err,
  api,
  discard,
  href,
  html,
  loadSite,
  me,
  refreshLive,
  render,
  runJob,
  set,
  setToken,
  store,
  useEffect,
  useRef,
  useOpen,
  useRoute,
  useSaver,
  useState,
  useStore,
  line,
} from "./base.js";
import { SignIn, cameBack, comeIn } from "./accounts.js";
import { Needed } from "./mine.js";
import { Copy, Looked, copyState } from "./ended.js";
import { Ask } from "./ask.js";
import { Config } from "./config.js";
import { Devices, NewDevice } from "./devices.js";
import { Log } from "./log.js";
import { Overview } from "./overview.js";
import { NewGroup } from "./groups.js";
import { NewNetwork, Networks, Wlans } from "./networks.js";
import { Pull } from "./pull.js";
import { Hardware, Settings, Wan } from "./router.js";
import { Blocked, Dns, Firewall, Forwards, Users, Vpn } from "./security.js";
import { DeviceLog, FirewallLog } from "./fwlog.js";
import { Menu, Tabs } from "./menu.js";
import { title, val } from "./words.js";
import { Stolen } from "./stolen.js";
import { FirstSite } from "./newsite.js";
import { Findings } from "./findings.js";
import { Later, Sites } from "./sites.js";
import { Agree, held, heldWords, useAnswer } from "./agree.js";
import { tr, wrong } from "./lang.js";

const PAGES = {
  map: Overview,
  devices: Devices,
  hardware: Hardware,
  networks: Networks,
  wifi: Wlans,
  internet: Wan,
  dns: Dns,
  vpn: Vpn,
  rules: Firewall,
  ports: Forwards,
  blocked: Blocked,
  findings: Findings,
  users: Users,
  fwlog: FirewallLog,
  devlog: DeviceLog,
  log: Log,
  settings: Settings,
  config: Config,
  stolen: Stolen,
  sites: Sites,
  menu: AllPages,
  review: Review,
};
function AllPages() {
  return (
    html`<div class="page all">
      <h1>Menu</h1>
      <${Menu} at="" />
    </div>`
  );
}

const OP = { added: tr("new"), removed: tr("deleted"), changed: "", reordered: "" };
const target = (c) => {
  const w = c.collection === "wlans" && ((store.doc.wifi || {}).wlans || []).find((x) => x.id === c.key),
    sv = {
      vpn: "vpn",
      ad_blocking: "ads",
      dns: "names",
      routes: "ways",
      ddns: "ddns",
      links: "links",
      exits: "exits",
      wake_on_lan: "wake",
      integrations: "ha",
      threat_blocking: "attackers",
      intrusion: "attacks",
      detection: "detection",
      system: "time",
      title: "look",
      follows: "follow",
      mdns_reflector: "",
      apply: "safety",
      access: "keys",
      packages: "software",
      alerts: "tell",
      history: "memory",
      radius: "radius",
      wifi: "radios",
    }[c.section];
  return c.collection === "networks"
    ? href("networks", c.key)
    : c.collection === "clients"
      ? href("devices", c.key)
      : c.collection === "groups"
        ? href("devices", "@" + c.key)
        : c.section === "banned"
          ? line("door")
          : c.section === "limits"
            ? href("devices")
            : w
              ? line("wifi", w.id)
              : c.collection === "rules" || c.collection === "redirects"
                ? line(
                    c.collection === "redirects" ? "ports" : "rules",
                    ...(c.key ? ["rule", c.collection, c.key] : []),
                  )
                : c.section === "firewall"
                  ? href("rules")
                  : sv
                    ? line(sv)
                    : href("settings");
};

function Change({ c }) {
  const s = useSaver();
  const back = c.secret
    ? { secret: c.secret }
    : c.section
      ? { section: c.section }
      : { collection: c.collection, ...(c.key ? { key: c.key } : {}) };
  return (
    html`<li class="change">
      <div>
        <b>${title(c)}</b>
        ${OP[c.op] && (
          html`
            ${" "}
            <em>${OP[c.op]}</em>
          `
        )}
        ${c.op === "changed" &&
          (c.fields || []).map((f) => (
            html`<p>
              <span>${f.field.replace(/[._]/g, " ")}</span> <s>${val(f.old)}</s> ${val(f.new)}
            </p>`
          ))}
        ${c.op === "removed" ? (
          ""
        ) : (
          html`<a class="link" href=${target(c)}>
            Go there
          </a>`
        )}
      </div>
      <button type="button" class="btn small" disabled=${s.busy} onClick=${() => s.run(() => discard([back]))}>
        Undo
      </button>
      <${Err}>${s.error}<//>
    </li>`
  );
}

function Files({ result, applied }) {
  return (
    html`<div class="card">
      <header>
        <h3>${applied ? tr("Written") : tr("Files to be written")}</h3>
      </header>
      ${Object.entries(result).map(([d, r]) => (
        html`
          <h4>${d}</h4>
          ${r.write && r.write.length ? (
            html`
              <ul class="files">
                ${r.write.map((f) => (
                  html`<li>${f}</li>`
                ))}
              </ul>
              <p class="hint">
                ${r.reload.length ? tr`Reloads ${r.reload.join(", ")}.` : tr("Nothing has to be reloaded.")}
              </p>
            `
          ) : (
            html`<p class="hint">Nothing to do.</p>`
          )}
          ${!applied && (
            html`<a class="link" href=${href("config", d) + "?diff"}>
              See every line
            </a>`
          )}
        `
      ))}
    </div>`
  );
}

function Review() {
  const p = store.pending,
    job = store.job,
    s = useSaver();
  const running = job && job.state === "running",
    n = p.changes.length;
  return (
    html`<div class="page review">
      <header class="title">
        <h1>
          ${n
            ? tr("Not applied yet")
            : p.never_applied
              ? tr("Nothing has been applied yet")
              : tr("Everything is applied")}
        </h1>
      </header>
      <${Copy} />
      ${n > 0 && (
        html`<ul class="changes">
          ${p.changes.map((c) => (
            html`<${Change} c=${c} key=${JSON.stringify([c.collection, c.key, c.section, c.secret])} />`
          ))}
        </ul>`
      )}
      <${Agree} />
      <${Err}>${s.error}<//>
      ${(n > 0 || p.never_applied) && (
        html`<div class="row">
          <button type="button" class="btn" disabled=${running} onClick=${() => runJob("plan")}>
            Check first
          </button>
          ${n > 0 && (
            html`<button type="button" class="btn" disabled=${running} onClick=${() => s.run(() => discard())}>
              Undo all
            </button>`
          )}
        </div>`
      )}
      ${n > 0 && !held() && html`<${Later} disabled=${running} />`}
      ${job && !running && job.kind === "apply" && (
        html`
          ${job.resumed && (
            html`<p class="hint gap">
              The controller was stopped in the middle of this one. The devices went on without it, and this is how it ended.
            </p>`
          )}
          <${Looked} result=${job.result} />
        `
      )}
      ${job && job.state === "ok" && (
        html`
          <${Files} result=${job.result} applied=${job.kind === "apply"} />
          ${job.kind === "apply" && (
            html`<a class="link" href=${line("history")}>
              Restore an earlier state
            </a>`
          )}
        `
      )}
      ${job && job.log && (
        html`<details open=${job.state === "failed"}>
          <summary>Log</summary>
          <pre>${job.log}</pre>
        </details>`
      )}
    </div>`
  );
}

// A page that breaks says so and can be opened again, instead of just not
// answering any more. Nothing is lost: every change is saved when it is made.
class Guard extends Component {
  constructor() {
    super();
    this.state = { broke: null, at: null };
  }
  static getDerivedStateFromError(e) {
    return { broke: e };
  }
  static getDerivedStateFromProps(p, s) {
    return p.at === s.at ? null : { broke: null, at: p.at };
  }
  componentDidCatch(e) {
    console.error(e);
    setTimeout(() => {
      throw e;
    });
  }
  render() {
    const broke = /** @type {any} */ (this.state).broke;
    return broke ? (
      html`<div class="page">
        <h1>This page broke</h1>
        <p class="hint">What was saved is still there. The mistake is in LibreControlCenter: ${broke.message}</p>
        <button type="button" class="btn go" onClick=${() => this.setState({ broke: null })}>
          Open it again
        </button>
      </div>`
    ) : (
      this.props.children
    );
  }
}

const BACK = new Set(["back"]);

// Whatever is saved but not on the devices, on every page, with the button that sends it.
function ApplyBar({ here }) {
  const p = store.pending,
    job = store.job,
    n = p.changes.length,
    running = job && job.state === "running",
    failed = job && job.state === "failed",
    both = copyState().state === "both",
    wait = held() && heldWords(held());
  const [, tick] = useState(0);
  useAnswer();
  useEffect(() => {
    if (!running) return;
    const t = setInterval(() => tick((x) => x + 1), 1000);
    return () => clearInterval(t);
  }, [running]);
  if (!n && !p.never_applied && !running && !failed && !both) return null;
  const secs = running ? Math.max(0, Math.round(Date.now() / 1000 - job.started)) : 0;
  const text = running
    ? [
        job.kind === "plan"
          ? tr("Asking the devices")
          : BACK.has((job.step || {}).name)
            ? tr("Going back")
            : tr("Applying"),
        job.step && job.kind === "apply"
          ? `${job.step.text.replace(/^Going back: (.)/, (_, x) => x.toUpperCase())}. ${secs} s`
          : `${secs} s. ${job.kind === "plan" ? tr("Nothing is changed.") : tr("Goes back by itself if the connection breaks.")}`,
      ]
    : failed
      ? [
          job.kind === "plan"
            ? tr("The check failed")
            : Object.values(job.result || {}).some((r) => r.ok && r.write)
              ? tr("Not everywhere")
              : tr("Not applied"),
          wrong(job.error || "") || tr("It did not work."),
        ]
      : both
        ? [tr("Changed in two places"), here ? "" : tr("Choose which one counts")]
        : n
          ? [
              tr`${n} ${n === 1 ? tr("change") : tr("changes")} not applied yet`,
              wait ? wait[0] : here ? "" : tr("See what changes"),
            ]
          : [tr("Not applied yet"), wait ? wait[0] : tr("Nothing was sent from here so far.")];
  return (
    html`<aside class=${"apply" + (running ? " runs" : failed ? " bad" : "")} aria-label="Not applied">
      <a href=${href("review")} role=${running || failed ? "status" : undefined}>
        <b>${text[0]}</b>
        ${text[1] && html`<small>${text[1]}</small>`}
      </a>
      ${!running &&
        !both &&
        (wait ? (
          !here && (
            html`<a class="btn go" href=${href("review")}>
              ${wait[1]}
            </a>`
          )
        ) : (
          html`<button type="button" class="btn go" onClick=${() => runJob("apply")}>
            ${failed ? tr("Try again") : tr("Apply")}
          </button>`
        ))}
    </aside>`
  );
}

function Locked() {
  const [t, setT] = useState("");
  return (
    html`<div class="locked">
      <h2>This controller wants its token</h2>
      <p class="hint">It stands in the token file the controller was started with.</p>
      <span class="box">
        <input type="password" value=${t} aria-label="Token" onInput=${(e) => setT(e.target.value)} />
      </span>
      <button
        type="button"
        class="btn go wide"
        onClick=${() => {
          setToken(t);
          location.reload();
        }}
      >
        Open
      </button>
    </div>`
  );
}

// A new session comes with the page around this one. By itself once, not over
// and over when that does not help.
const around = () => {
  sessionStorage.setItem("lcc.around", String(Date.now()));
  try {
    (top || window).location.reload();
  } catch {
    location.reload();
  }
};

function Ended() {
  useEffect(() => {
    if (Date.now() - Number(sessionStorage.getItem("lcc.around") || 0) > 60_000) around();
  }, []);
  return (
    html`<div class="locked">
      <h2>Home Assistant ended this session</h2>
      <p class="hint">That happens when it restarts. If this stays, open the page from the sidebar again.</p>
      <button type="button" class="btn go wide" onClick=${around}>
        Open again
      </button>
    </div>`
  );
}

function App() {
  const s = useStore(),
    route = useRoute(),
    open = useOpen();
  // Another page: its name for the browser, and the focus on its heading, or a
  // screen reader stays on the link in the menu and says nothing.
  const at = route.join("/"),
    was = useRef(at);
  useEffect(() => {
    const h = document.querySelector("main h1");
    document.title = [h && h.textContent, s.doc && (s.doc.title || s.doc.name), "LibreControlCenter"]
      .filter(Boolean)
      .join(", ");
    if (was.current === at) return;
    was.current = at;
    if (h && !document.querySelector(".sheet")) /** @type {HTMLElement} */ (h).focus({ preventScroll: true });
  }, [at, !!s.doc, s.site]);
  if (s.locked === "session") return html`<${Ended} />`;
  if (s.locked === "factor") return html`<${Needed} />`;
  if (s.locked) return s.locked === "account" ? html`<${SignIn} />` : html`<${Locked} />`;
  if (s.sites && s.schema && !s.sites.length)
    return me().controller ? (
      html`<${FirstSite} />`
    ) : (
      html`<div class="locked">
        <h2>No site is yours yet</h2>
        <p class="hint">Whoever looks after the accounts can let you see one.</p>
      </div>`
    );
  if (s.fatal)
    return (
      html`<div class="locked">
        <h2>That did not load</h2>
        <p class="hint">${s.fatal}</p>
        <button type="button" class="btn go" onClick=${() => location.reload()}>
          Try again
        </button>
      </div>`
    );
  if (!s.doc)
    return (
      html`<div class="locked">
        <p class="hint">Loading…</p>
      </div>`
    );
  const Page = PAGES[route[0]] || Overview,
    wan = s.live && s.live.wan;
  return (
    html`
      <header class="top">
        ${s.sites.length > 1 ? (
          html`<span class="site">
            <select
              aria-label="Site"
              value=${s.site}
              onChange=${async (e) => {
                await loadSite(e.target.value);
                location.hash = "#/map";
              }}
            >
              ${s.sites.map((x) => (
                html`<option value=${x.id} selected=${x.id === s.site}>
                  ${x.name}
                </option>`
              ))}
            </select>
          </span>`
        ) : (
          html`<b class="site">${s.doc.title || s.doc.name}</b>`
        )}
        <span class="right">
          ${s.toast ? (
            html`<span class="toast">${s.toast}</span>`
          ) : (
            html`<a
              class=${"net-st" + (wan && wan.up && wan.online !== false ? "" : " no")}
              href=${href(wan && wan.up && wan.online !== false ? "devices" : "log")}
            >
              ${!s.live
                ? tr("no live data")
                : wan && wan.up && wan.online !== false
                  ? tr`${s.live.clients.length} connected`
                  : tr("internet down")}
            </a>`
          )}
          <${Ask} />
        </span>
      </header>
      <div class="told" role="status">
        ${s.toast || ""}
      </div>
      <${Menu} at=${route[0]} />
      <${Pull} />
      <main class=${"at-" + route[0]} key=${s.site}>
        <${Guard} at=${location.hash}>
          <${Page} route=${route} open=${open} />
          ${open[0] === "add-device" && html`<${NewDevice} mac=${open[1]} key=${open[1]} />`}
          ${open[0] === "add-group" && html`<${NewGroup} />`}
          ${open[0] === "add-network" && html`<${NewNetwork} name=${open[1]} key=${open[1]} />`}
        <//>
      </main>
      <${ApplyBar} here=${route[0] === "review"} />
      <${Tabs} at=${route[0]} />
    `
  );
}

render(html`<${App} />`, /** @type {HTMLElement} */ (document.getElementById("root")));
(async () => {
  /** @type {Promise<any> | undefined} */
  let asked;
  try {
    if (cameBack) await comeIn();
    asked = api("GET", "me");
    const [sites, schema, who] = await Promise.all([api("GET", "sites"), api("GET", "schema"), asked]);
    set({ sites, schema, me: who });
    const last = localStorage.getItem("lcc.site");
    if (sites.length) await loadSite((sites.find((s) => s.id === last) || sites[0]).id);
    setInterval(refreshLive, 10000);
    document.addEventListener("visibilitychange", refreshLive);
  } catch (/** @type {any} */ e) {
    const who = asked && (await asked.catch(() => null));
    if (who && who.factor_needed) set({ me: who, locked: "factor" });
    else if (!store.locked) set({ fatal: e.message });
  }
})();
