// Going back: every earlier state of the site, a backup of it, and the
// firmware, which is the one thing that does not go back by itself.
import {
  Err,
  api,
  href,
  html,
  item,
  loadSite,
  set,
  store,
  toast,
  useApi,
  useSaver,
  useState,
  waitJob,
} from "./base.js";
import { changeWords } from "./words.js";
import { dayName } from "./usage.js";
import { loc, record, tr, wrong } from "./lang.js";

const clock = (t) => new Date(t).toLocaleTimeString(loc, { hour: "2-digit", minute: "2-digit" });

function State({ c, open, onOpen, newest }) {
  const s = useSaver(),
    [diff] = useApi(open ? `history/${c.commit}` : null, [open, c.commit]);
  const back = () =>
    s.run(async () => {
      await api("POST", `sites/${store.site}/history/${c.commit}/restore`);
      await loadSite(store.site);
      toast(tr("Noted, not applied yet"));
      location.hash = href("review").slice(1);
    });
  return (
    html`<li class=${c.applied ? "ran" : ""}>
      <button type="button" class="st" aria-expanded=${open} onClick=${onOpen}>
        <i class=${"jack" + (c.applied ? " full" : "")}></i>
        <span>
          <b>${record(c.subject)}</b>
          <small>
            ${clock(c.date)}
            ${c.applied ? tr`, on the devices since ${clock(c.applied * 1000)}` : ""}
          </small>
        </span>
      </button>
      ${open &&
        (newest ? (
          html`<p class="hint">This is the current state.</p>`
        ) : !diff ? (
          html`<p class="hint">…</p>`
        ) : !diff.length ? (
          html`<p class="hint">The same as now.</p>`
        ) : (
          html`<div class="back-to">
            <p class="hint">Restoring it would change:</p>
            <ul>
              ${diff.map((x) => (
                html`<li>${changeWords(x)}</li>`
              ))}
            </ul>
            <button type="button" class="btn small go" disabled=${s.busy} onClick=${back}>
              Restore
            </button>
            <${Err}>${s.error}<//>
          </div>`
        ))}
    </li>`
  );
}

export function States() {
  const [l, err] = useApi("history?limit=80", [store.doc]),
    [open, setOpen] = useState(null),
    [all, setAll] = useState(false),
    list = (l || []).filter((c, i) => all || c.applied || i < 6),
    days = [];
  for (const c of list) {
    const d = dayName(c.date);
    if (!days.length || days.at(-1)[0] !== d) days.push([d, []]);
    days.at(-1)[1].push(c);
  }
  return (
    html`
      <p class="hint">
        A filled dot was applied to the devices. Restoring one notes it as a change; the devices get it when you apply.
      </p>
      ${err && html`<p class="err">${err}</p>`}
      ${days.map(([d, cs]) => (
        html`
          <h4>${d}</h4>
          <ul class="states">
            ${cs.map((c) => (
              html`<${State}
                c=${c}
                newest=${l[0] === c}
                open=${open === c.commit}
                onOpen=${() => setOpen(open === c.commit ? null : c.commit)}
                key=${c.commit}
              />`
            ))}
          </ul>
        `
      ))}
      ${l && list.length < l.length && (
        html`<button type="button" class="btn" onClick=${() => setAll(true)}>
          ${l.length - list.length} more in between
        </button>`
      )}
    `
  );
}

export function Backup() {
  const [pw, setPw] = useState(""),
    [file, setFile] = useState(null),
    [pw2, setPw2] = useState(""),
    s = useSaver(),
    r = useSaver();
  const out = () =>
    s.run(async () => {
      const token = localStorage.getItem("lcc.token"),
        x = await fetch(new URL(`../api/sites/${store.site}/backup`, new URL(".", location.href)), {
          method: "POST",
          headers: { "Content-Type": "application/json", ...(token ? { Authorization: `Bearer ${token}` } : {}) },
          body: JSON.stringify({ password: pw }),
        });
      if (!x.ok)
        throw new Error(wrong(((await x.json().catch(() => null)) || {}).detail || "") || tr("It did not work."));
      const a = document.createElement("a");
      a.href = URL.createObjectURL(await x.blob());
      a.download = `${store.site}-${new Date().toISOString().slice(0, 10)}.lcc`;
      a.click();
      setPw("");
      toast(tr("Saved"));
    });
  const back = () =>
    r.run(async () => {
      const data = await new Promise((ok, no) => {
        const f = new FileReader();
        f.onload = () => ok(String(f.result).split(",")[1]);
        f.onerror = no;
        f.readAsDataURL(file);
      });
      await api("POST", `sites/${store.site}/backup/restore`, { password: pw2, data });
      await loadSite(store.site);
      toast(tr("Noted, not applied yet"));
      location.hash = href("review").slice(1);
    });
  const box = (label, v, on, go) => (
    html`<div class="f">
      <label>
        <span class="l">${label}</span>
        <span class="box">
          <input
            type="password"
            aria-label=${label}
            value=${v}
            autocomplete="new-password"
            onInput=${(e) => on(e.target.value)}
            onKeyDown=${(e) => e.key === "Enter" && go()}
          />
        </span>
      </label>
    </div>`
  );
  return (
    html`
      <h3>Save</h3>
      <p class="hint">
        Networks, clients, rules and every password, in one encrypted file. Without its password nobody can open it, you neither.
      </p>
      ${box(tr("Password for the file"), pw, setPw, out)}
      <button type="button" class="btn go wide" disabled=${s.busy || pw.length < 8} onClick=${out}>
        ${pw.length && pw.length < 8 ? tr("At least 8 characters") : tr("Save the backup")}
      </button>
      <${Err}>${s.error}<//>
      <h3>Restore</h3>
      <label class="btn wide drop">
        ${file ? file.name : tr("Choose the file")}
        <input
          type="file"
          onChange=${(e) => {
            setFile(e.target.files[0]);
            r.clear();
          }}
        />
      </label>
      ${file && (
        html`
          ${box(tr("Its password"), pw2, setPw2, back)}
          <button type="button" class="btn go wide" disabled=${r.busy || !pw2} onClick=${back}>
            Restore
          </button>
        `
      )}
      <${Err}>${r.error}<//>
    `
  );
}

// --- firmware ----------------------------------------------------------------------------

const STEPS = [
  ["check", tr("Look")],
  ["backup", tr("Copy settings")],
  ["build", tr("Build")],
  ["install", tr("Write")],
  ["restart", tr("Restart")],
  ["look", tr("Look again")],
];
export const firmwareOf = (name) => {
  const got = (store.firmware || {})[name],
    st = ((store.status || {}).devices || []).find((x) => x.name === name) || {};
  return {
    now: (got || {}).now || (String(st.firmware || "").match(/\d+\.\d+(\.\d+)?/) || [])[0],
    new: got && !got.downgrade ? got.new : null,
    got,
  };
};

export function Firmware({ name }) {
  const f = firmwareOf(name),
    d = item("devices", name),
    s = useSaver(),
    [job, setJob] = useState(null),
    [sure, setSure] = useState(false),
    running = job && job.state === "running",
    i = job && job.step ? STEPS.findIndex(([k]) => k === job.step.name) : -1,
    done = job && job.state === "ok";
  const ask = () => s.run(async () => set({ firmware: await api("POST", `sites/${store.site}/firmware/ask`) }));
  const go = () =>
    s.run(async () => {
      setSure(false);
      const j = await waitJob(await api("POST", `sites/${store.site}/firmware`, { devices: [name] }), setJob);
      if (j.state !== "ok") throw new Error((j.error || tr("It did not work.")).replace(/^RuntimeError: /, ""));
      await loadSite(store.site);
      toast(tr`${name} is up to date`);
    });
  return (
    html`
      <div class="ver">
        <div>
          <small>Installed</small>
          <b>${f.now || "?"}</b>
        </div>
        ${f.new && (
          html`
            <i></i>
            <div>
              <small>Available</small>
              <b>${f.new}</b>
            </div>
          `
        )}
      </div>
      ${job ? (
        html`
          <ol class="steps-to" aria-label="How far it is">
            ${STEPS.map(([, l], n) => (
              html`<li class=${done || n < i ? "done" : n === i ? "at" : ""}>
                <i></i>
                <span>${l}</span>
              </li>`
            ))}
          </ol>
          ${running && (
            html`<p class="strong" role="status">
              ${(job.step || {}).text || tr("Starting")}
            </p>`
          )}
        `
      ) : f.new ? (
        html`
          <p class="hint">
            ${f.got.packages} packages are newer. OpenWrt's server builds it with exactly the programs this device has, and the settings stay. A copy of them is kept here first.
          </p>
          <p class="hint strong">
            ${d.role === "gateway"
              ? tr("The whole network is gone for about three minutes.")
              : d.role === "switch"
                ? tr("Whatever is plugged into it is cut off for about three minutes.")
                : tr("Its Wi-Fi is gone for about three minutes.")}${" "}
            If the new system does not start, it does not go back by itself: then somebody has to go to it with a cable.
          </p>
        `
      ) : (
        html`<p class="hint">${f.got ? f.got.problem || tr("This is the newest of its series.") : tr("Not checked yet.")}</p>`
      )}
      <${Err}
        onReset=${() => {
          s.clear();
          setJob(null);
        }}
      >
        ${s.error}
      <//>
      ${!running && (
        html`<div class="row">
          <button type="button" class="btn" disabled=${s.busy} onClick=${ask}>
            ${s.busy ? tr("Asking…") : tr("Check for updates")}
          </button>
          ${f.new &&
            (sure ? (
              html`<button type="button" class="btn danger" onClick=${go}>
                Yes, install ${f.new} on ${name}
              </button>`
            ) : (
              html`<button type="button" class="btn go" onClick=${() => setSure(true)}>
                Install ${f.new}
              </button>`
            ))}
        </div>`
      )}
      ${job && job.log && (
        html`<details open=${job.state === "failed"}>
          <summary>Log</summary>
          <pre>${job.log}</pre>
        </details>`
      )}
    `
  );
}
