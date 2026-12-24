// Several sites at once: which one follows which, what waits where, and the same
// step on many of them, some at a time.
import {
  Choice,
  Err,
  Items,
  Pick,
  api,
  editSection,
  go,
  html,
  items,
  line,
  loadSite,
  me,
  store,
  toast,
  useEffect,
  useSaver,
  useState,
} from "./base.js";
import { Lines, Page } from "./parts.js";
import { NewSite } from "./newsite.js";
import { title, val } from "./words.js";
import { loc, many, tr } from "./lang.js";

const nameOf = (id) => (store.sites.find((s) => s.id === id) || { name: id }).name;
const clock = (t) => {
  const d = new Date(t * 1000),
    today = d.toDateString() === new Date().toDateString();
  return d.toLocaleString(loc, {
    ...(today ? {} : { weekday: "short", day: "numeric", month: "short" }),
    hour: "2-digit",
    minute: "2-digit",
  });
};
const PARTS = {
  wlans: tr("All Wi-Fis"),
  rules: tr("All rules"),
  dns: tr("DNS servers"),
  ad_blocking: tr("Ad blocking"),
  threat_blocking: tr("Threat blocking"),
  intrusion: tr("Known attacks"),
  wifi: tr("RADIUS servers and country"),
  alerts: tr("Notifications"),
  history: tr("Data retention"),
  system: tr("Time and log"),
  packages: tr("Packages"),
  apply: tr("Rollback protection"),
};
const NOW = new Set(["waiting", "running", "watching"]);

// Both answers again after something was done, and by themselves while one is under way.
function useSites() {
  const [got, setGot] = useState({ across: null, rollouts: [], error: null }),
    [n, again] = useState(0);
  useEffect(() => {
    let on = true;
    Promise.all([api("GET", "across"), api("GET", "rollouts")]).then(
      ([across, rollouts]) => on && setGot({ across: across.sites, rollouts, error: null }),
      (e) => on && setGot((x) => ({ ...x, error: e.message })),
    );
    return () => {
      on = false;
    };
  }, [n, store.read]);
  const busy = got.rollouts.some((r) => NOW.has(r.state) || Object.values(r.sites).some((s) => s.state === "running"));
  useEffect(() => {
    if (!busy) return;
    const t = setInterval(() => !document.hidden && again((x) => x + 1), 3000);
    return () => clearInterval(t);
  }, [busy]);
  return { ...got, again: () => again((x) => x + 1) };
}

// --- a rollout --------------------------------------------------------------------

const STATE = {
  waiting: tr("waits"),
  running: tr("under way"),
  ok: tr("done"),
  failed: tr("failed"),
  unknown: tr("not known"),
  held: tr("left alone"),
  skipped: tr("left out"),
};

// Every wave as a block of its sites, in the order they go.
const Waves = ({ waves, sites = {}, now }) => (
  html`<ol class="waves" aria-label="Waves">
    ${waves.map((w, i) => (
      html`<li class=${i === now ? "now" : ""} key=${i}>
        ${w.map((n) => {
          const st = (sites[n] || {}).state || "waiting";
          return html`<i class=${st} role="img" aria-label=${`${nameOf(n)} ${STATE[st]}`} title=${nameOf(n)} key=${n}></i>`;
        })}
      </li>`
    ))}
  </ol>`
);

const where = (r) =>
  r.state === "waiting"
    ? r.at
      ? tr`Starts ${clock(r.at)}`
      : tr("Starts now")
    : r.state === "running"
      ? r.waves.length > 1
        ? tr`Wave ${r.wave + 1} of ${r.waves.length}`
        : tr("Under way")
      : r.state === "watching"
        ? r.until
          ? tr`Watching until ${clock(r.until)}`
          : tr("Looking at how it went")
        : r.state === "done"
          ? tr`Done ${clock(r.finished)}`
          : tr`Stopped ${clock(r.finished)}`;

export function Rollout({ r, again }) {
  const s = useSaver(),
    done = (path, body) =>
      s.run(async () => {
        await api("POST", `rollouts/${r.id}/${path}`, body || {});
        again();
      });
  const odd = Object.entries(r.sites).filter(([, x]) => x.error || (x.off || []).length),
    going = Object.values(r.sites).some((x) => x.state === "running"),
    left = Object.values(r.sites).filter((x) => x.state === "waiting").length,
    bad = Object.values(r.sites).some((x) => ["failed", "unknown", "held", "skipped"].includes(x.state));
  return (
    html`<section class=${"rollout " + r.state} aria-label=${r.what === "firmware" ? tr("New firmware") : tr("Changes")}>
      <header>
        <b>${r.what === "firmware" ? tr("New firmware") : tr("Changes")}</b>
        <small>${where(r)}</small>
      </header>
      <${Waves} waves=${r.waves} sites=${r.sites} now=${NOW.has(r.state) ? r.wave : -1} />
      ${r.why && html`<p class="hint strong">${r.why}</p>`}
      ${odd.length > 0 && (
        html`<ul class="odd">
          ${odd.map(([n, x]) => (
            html`<li key=${n}>
              <b>${nameOf(n)}</b> ${x.error || tr`without ${x.off.join(", ")}, not there at the time`}
            </li>`
          ))}
        </ul>`
      )}
      <${Err} onReset=${s.clear}>${s.error}<//>
      ${NOW.has(r.state) && (
        html`<button type="button" class="btn small" disabled=${s.busy} onClick=${() => done("stop")}>
          ${r.state === "waiting" ? tr("Cancel") : tr("Stop")}
        </button>`
      )}
      ${r.state === "stopped" && !going && (left > 0 || bad) && (
        html`<div class="row">
          <button type="button" class="btn small" disabled=${s.busy} onClick=${() => done("go-on", { again: true })}>
            ${bad ? tr("Try those again") : tr("Go on")}
          </button>
          ${bad && left > 0 && (
            html`<button type="button" class="btn small" disabled=${s.busy} onClick=${() => done("go-on", { again: false })}>
              Go on without them
            </button>`
          )}
        </div>`
      )}
    </section>`
  );
}

// --- the same step on many --------------------------------------------------------

const SIZES = [
  ["1,5,25", tr("1, then 5, then 25")],
  ["1", tr("One by one")],
  ["1000", tr("All at once")],
];
const cut = (sites, sizes) => {
  const out = [];
  for (let i = 0; i < sites.length;) {
    const n = sizes[Math.min(out.length, sizes.length - 1)];
    out.push(sites.slice(i, i + n));
    i += n;
  }
  return out;
};
const stamp = (d) => new Date(d - d.getTimezoneOffset() * 60000).toISOString().slice(0, 16);
const tonight = () => {
  const d = new Date();
  if (d.getHours() >= 3) d.setDate(d.getDate() + 1);
  d.setHours(3, 0, 0, 0);
  return stamp(d);
};

export const When = ({ value, onSave }) => (
  html`
    <${Choice}
      label="When"
      value=${value ? "at" : "now"}
      options=${[
        ["now", tr("Now")],
        ["at", tr("At a set time")],
      ]}
      onSave=${(x) => onSave(x === "now" ? "" : tonight())}
    />
    ${value && (
      html`<label class="f">
        <span class="l">Time</span>
        <span class="box">
          <input
            type="datetime-local"
            aria-label="Time"
            value=${value}
            min=${stamp(new Date())}
            onChange=${(e) => e.target.value && onSave(e.target.value)}
          />
        </span>
      </label>`
    )}
  `
);
export const at = (when) => (when ? Math.round(new Date(when).getTime() / 1000) : null);

function Send({ what, across, again }) {
  const can = Object.entries(across).filter(([, x]) => x.seen),
    due = can.filter(([, x]) => (what === "firmware" ? x.firmware > 0 : x.waiting !== 0)).map(([n]) => n);
  const [pick, setPick] = useState(due),
    [sizes, setSizes] = useState("1,5,25"),
    [pause, setPause] = useState(10),
    [when, setWhen] = useState(""),
    s = useSaver();
  const start = () =>
    s.run(async () => {
      const seen = Object.fromEntries(pick.map((n) => [n, across[n].seen]));
      await api("POST", "rollouts", {
        what,
        sites: pick,
        sizes: sizes.split(",").map(Number),
        pause,
        at: at(when),
        seen,
      });
      toast(when ? tr("Set") : tr("Started"));
      again();
      go("sites");
    });
  return (
    html`
      <${Choice}
        label="Sites"
        multi
        value=${pick}
        options=${can.map(([n]) => [n, nameOf(n)])}
        onSave=${setPick}
        hint=${
          due.length
            ? ""
            : what === "firmware"
              ? tr("No site knows of new firmware.")
              : tr("Nothing waits on any site.")
        }
      />
      ${pick.length > 1 && (
        html`
          <${Choice} label="How many at a time" value=${sizes} options=${SIZES} onSave=${setSizes} />
          <${Waves} waves=${cut(pick, sizes.split(",").map(Number))} />
          ${sizes !== "1000" && (
            html`<${Pick}
              label="Watch after each wave"
              value=${pause}
              options=${[
                [0, tr("not at all")],
                [10, tr("10 minutes")],
                [60, tr("1 hour")],
                [1440, tr("1 day")],
              ]}
              onSave=${setPause}
            />`
          )}
        `
      )}
      <${When} value=${when} onSave=${setWhen} />
      <p class="hint">Stops at the first site that fails, or where a device is gone afterwards.</p>
      <${Err} onReset=${s.clear}>${s.error}<//>
      <button type="button" class="btn go wide" disabled=${s.busy || !pick.length} onClick=${start}>
        ${what === "firmware" ? tr("Update") : tr("Apply on")} ${many(pick.length, "site", "sites")}
      </button>
    `
  );
}

// --- taking over ------------------------------------------------------------------

function useBring(again) {
  const s = useSaver();
  const bring = (names) =>
    s.run(async () => {
      const { sites } = await api("POST", "across/bring", { sites: names });
      again();
      if (names.includes(store.site)) await loadSite(store.site);
      const no = Object.entries(sites).filter(([, x]) => x.error);
      if (no.length) throw new Error(no.map(([n, x]) => `${nameOf(n)}: ${x.error}`).join("\n"));
      toast(tr`Taken over on ${many(names.length, "site", "sites")}`);
    });
  return { s, bring };
}

function Site({ id, x, again }) {
  const { s, bring } = useBring(again),
    visit = async (hash) => {
      await loadSite(id);
      location.hash = hash;
    },
    // This one setting stays as it is here, now and later.
    ours = (keep) =>
      s.run(async () => {
        const own = [...new Set([...(x.follows.own || []), ...[keep].flat()])];
        await api("PUT", `sites/${id}/sections/follows`, { ...x.follows, own });
        if (id === store.site) await loadSite(id);
        again();
      });
  const Ours = ({ keep }) => (
    html`<button type="button" class="link" disabled=${s.busy} onClick=${() => ours(keep)}>
      Keep ours
    </button>`
  );
  return (
    html`
      ${x.error && html`<${Err}>${x.error}<//>`}
      ${x.state === "hidden" && html`<p class="hint">It follows ${nameOf(x.follows.site)}, which you may not see.</p>`}
      ${x.gone.length > 0 && (
        html`<p class="hint warn">
          Deleted at ${nameOf(x.follows.site)}, still here: ${x.gone.map((g) => g.split(":")[1]).join(", ")}
        </p>`
      )}
      ${x.changes.length > 0 && (
        html`
          <ul class="changes">
            ${x.changes.map((c) => (
              html`<li class="change" key=${JSON.stringify([c.collection, c.key, c.section, c.secret])}>
                <div>
                  <b>${title(c)}</b> ${c.op === "added" && html`<em>new</em>`}
                  ${c.op === "changed" &&
                    (c.fields || []).map((f) => (
                      html`<p>
                        <span>${f.field.replace(/[._]/g, " ")}</span> <s>${val(f.old)}</s> ${val(f.new)}${" "}
                        ${f.keep && html`<${Ours} keep=${f.keep} />`}
                      </p>`
                    ))}
                  ${c.keep.length > 0 && (
                    html`<p>
                      <${Ours} keep=${c.keep} />
                    </p>`
                  )}
                </div>
              </li>`
            ))}
          </ul>
          <button type="button" class="btn go wide" disabled=${s.busy} onClick=${() => bring([id])}>
            Take over from ${nameOf(x.follows.site)}
          </button>
        `
      )}
      <${Err} onReset=${s.clear}>${s.error}<//>
      <div class="row">
        <button type="button" class="btn" onClick=${() => visit("#/map")}>
          Open this site
        </button>
        ${x.waiting !== 0 && (
          html`<button type="button" class="btn" onClick=${() => visit("#/review")}>
            See what waits
          </button>`
        )}
        <button type="button" class="btn" onClick=${() => visit(line("follow"))}>
          What it follows
        </button>
      </div>
    `
  );
}

function Take({ across, again }) {
  const behind = Object.entries(across)
    .filter(([, x]) => x.state === "behind")
    .map(([n]) => n);
  const [pick, setPick] = useState(behind),
    { s, bring } = useBring(again),
    now = pick.filter((n) => behind.includes(n));
  return behind.length ? (
    html`
      <${Choice} label="Sites" multi value=${now} options=${behind.map((n) => [n, nameOf(n)])} onSave=${setPick} />
      <p class="hint">What was changed there in these parts is written over. Nothing is sent to a device yet.</p>
      <${Err} onReset=${s.clear}>${s.error}<//>
      <button type="button" class="btn go wide" disabled=${s.busy || !now.length} onClick=${() => bring(now)}>
        Take over on ${many(now.length, "site", "sites")}
      </button>
    `
  ) : (
    html`
      <${Err}>${s.error}<//>
      <p class="hint">Every site has what it follows.</p>
    `
  );
}

// What one line can say about a site: the first thing somebody has to do there.
const says = (x) =>
  x.error
    ? [tr("cannot take over"), true]
    : x.state === "behind"
      ? [tr`${x.changes.length} new from ${nameOf(x.follows.site)}`]
      : x.waiting === null && x.seen
        ? [tr("never applied")]
        : x.waiting
          ? [tr`${many(x.waiting, "change", "changes")} not applied`]
          : x.firmware
            ? [tr("new firmware")]
            : [tr("up to date")];

export function Sites({ open }) {
  const { across, rollouts, error, again } = useSites();
  if (!across) return html`<${Page} title="Sites">${error ? html`<${Err}>${error}<//>` : html`<p class="hint">Loading…</p>`}<//>`;
  const all = Object.entries(across),
    count = (f) => all.filter(([, x]) => f(x)).length,
    behind = count((x) => x.state === "behind"),
    waits = count((x) => x.waiting),
    old = count((x) => x.firmware),
    shown = rollouts.filter((r, i) => NOW.has(r.state) || (i < 3 && r.state === "stopped") || i === 0);
  return (
    html`<${Page} title="Sites">
      <${Err}>${error}<//>
      <${Lines}
        open=${open}
        lead=${shown.map((r) => (
          html`<${Rollout} r=${r} again=${again} key=${r.id} />`
        ))}
        groups=${[
          {
            rows: all.map(([id, x]) => {
              const [text, warn] = says(x);
              return {
                id: `site:${id}`,
                label: nameOf(id),
                says: text,
                warn,
                body: () => html`<${Site} id=${id} x=${x} again=${again} />`,
              };
            }),
          },
          {
            title: tr("On several sites"),
            rows: [
              {
                id: "take",
                label: tr("Take over settings"),
                says: behind ? many(behind, "site", "sites") : tr("nothing new"),
                body: () => html`<${Take} across=${across} again=${again} />`,
              },
              {
                id: "send",
                label: tr("Apply changes"),
                says: waits ? many(waits, "site", "sites") : tr("nothing waits"),
                body: () => html`<${Send} what="apply" across=${across} again=${again} />`,
              },
              {
                id: "update",
                label: tr("New firmware"),
                says: old ? many(old, "site", "sites") : tr("none known"),
                body: () => html`<${Send} what="firmware" across=${across} again=${again} />`,
              },
              me().controller && { id: "newsite", label: tr("New site"), says: "", body: () => html`<${NewSite} />` },
            ],
          },
        ]}
      />
    <//>`
  );
}

// --- on the page of one site ------------------------------------------------------

// Whom this site follows, and in what.
export function Follow() {
  const f = store.doc.follows || {},
    parts = f.parts || [],
    [there, setThere] = useState(null),
    [error, setError] = useState(null);
  useEffect(() => {
    setThere(null);
    if (f.site) api("GET", `sites/${f.site}`).then(setThere, (e) => setError(e.message));
  }, [f.site]);
  const from = store.sites.filter((s) => s.id !== store.site),
    // What stays ours goes with the part it is of.
    save = (site, list, own = f.own || []) => {
      const left = own.filter((o) => list.some((p) => o.startsWith(p + ".") || o.startsWith(p + ":")));
      return editSection(
        "follows",
        site && list.length ? { site, parts: list, ...(left.length ? { own: left } : {}) } : undefined,
      );
    },
    nameIn = (coll, id) => {
      const i = items(coll).find((x) => x.id === id) || {};
      return i.ssid || i.name || id;
    },
    one = (coll) => (there ? items(coll, there) : []).map((i) => [`${coll}:${i.id}`, i.ssid || i.name || i.id]),
    // All of them, or some of them: both at once says the same twice.
    some = (coll) => async (list) => {
      const all = list.includes(coll) && !parts.includes(coll),
        rest = parts.filter((p) => p.split(":")[0] !== coll);
      await save(f.site, [...rest, ...(all ? [coll] : list.filter((p) => p !== coll))]);
    };
  return (
    html`
      <${Pick}
        label="Follows"
        value=${f.site || ""}
        options=${[["", tr("no other site")], ...from.map((s) => [s.id, s.name])]}
        onSave=${(x) => save(x, parts.length ? parts : ["ad_blocking"])}
        hint=${f.site ? "" : tr("Then settings made there can be taken over here.")}
      />
      <${Err}>${error}<//>
      ${f.site && (
        html`
          <${Choice}
            label="Wi-Fi"
            multi
            value=${parts}
            options=${[["wlans", PARTS.wlans], ...one("wlans")]}
            onSave=${some("wlans")}
          />
          <${Choice}
            label="Rules"
            multi
            value=${parts}
            options=${[["rules", PARTS.rules], ...one("rules")]}
            onSave=${some("rules")}
          />
          <${Choice}
            label="Settings"
            multi
            value=${parts}
            options=${Object.entries(PARTS).slice(2)}
            onSave=${(list) =>
              save(f.site, [
                ...parts.filter((p) => /^(wlans|rules)/.test(p)),
                ...list.filter((p) => !/^(wlans|rules)/.test(p)),
              ])
            }
          />
          ${(f.own || []).length > 0 && (
            html`<${Items}
              label="Stay as they are here"
              value=${f.own}
              show=${(o) => {
                const [, part, field] = o.match(/^(.*)\.(.*)$/),
                  [coll, id] = part.split(":");
                return `${id ? nameIn(coll, id) : PARTS[coll]}, ${field.replace(/_/g, " ")}`;
              }}
              options=${[]}
              onSave=${(own) => save(f.site, parts, own)}
            />`
          )}
          <p class="hint">
            Access points, channels, names and networks stay this site's own. Taking over is on the page${" "}
            <a class="link" href="#/sites">
              Sites
            </a>
            .
          </p>
        `
      )}
    `
  );
}

// The changes of this site at a set time, on the page where they are looked over.
export function Later({ disabled }) {
  const { across, rollouts, again } = useSites(),
    s = useSaver(),
    [when, setWhen] = useState("");
  const mine = rollouts.filter((r) => r.state === "waiting" && r.sites[store.site]),
    seen = across && across[store.site] && across[store.site].seen;
  const set = () =>
    s.run(async () => {
      await api("POST", "rollouts", { sites: [store.site], pause: 0, at: at(when), seen: { [store.site]: seen } });
      setWhen("");
      again();
    });
  return (
    html`
      ${mine.map((r) => (
        html`<${Rollout} r=${r} again=${again} key=${r.id} />`
      ))}
      ${!mine.length &&
        seen &&
        (when ? (
          html`<div class="opt-in">
            <${When} value=${when} onSave=${setWhen} />
            <${Err} onReset=${s.clear}>${s.error}<//>
            <button type="button" class="btn go" disabled=${s.busy || disabled} onClick=${set}>
              Apply then
            </button>
          </div>`
        ) : (
          html`<button type="button" class="link" disabled=${disabled} onClick=${() => setWhen(tonight())}>
            Apply at a set time
          </button>`
        ))}
    `
  );
}
