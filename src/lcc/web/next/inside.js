// Everything a box really has: each option of each configuration, its services,
// its packages and files of your own. For whatever has no page here.
import {
  Choice,
  Err,
  Field,
  Icon,
  Items,
  Remove,
  Secret,
  Switch,
  get,
  html,
  item,
  save,
  store,
  toast,
  useApi,
  useSaver,
  useState,
} from "./base.js";
import { tr } from "./lang.js";

const words = (v) =>
  v === null || v === undefined
    ? tr("nothing")
    : v.$hidden || v.$secret
      ? "hidden"
      : Array.isArray(v)
        ? v.join(", ")
        : v === ""
          ? tr("empty")
          : String(v);
const titleOf = (s) => (s.name ? `${s.type} ${s.name}` : tr`${s.type}, number ${(s.index || 0) + 1}`);
const isIt = (e, s) => e.type === s.type && (s.name ? e.name === s.name : !e.name && (e.index || 0) === (s.index || 0));
const own = (d, config, s) => (((d.extra || {})[config] || []).find((e) => isIt(e, s)) || {}).options || {};

// One option laid over what is there; undefined takes yours back.
const setOption = (d, config, s, k, v) =>
  save(
    (doc) => {
      const x = item("devices", d.name, doc),
        all = (x.extra ||= {}),
        l = (all[config] ||= []);
      let e = l.find((q) => isIt(q, s));
      if (!e) l.push((e = { type: s.type, ...(s.name ? { name: s.name } : { index: s.index || 0 }), options: {} }));
      if (v === undefined) delete e.options[k];
      else (e.options ||= {})[k] = v;
      all[config] = l.filter((q) => Object.keys(q.options || {}).length);
      if (!all[config].length) delete all[config];
      if (!Object.keys(all).length) delete x.extra;
      return [{ op: "put", collection: "devices", key: d.name, value: x }];
    },
    `${v === undefined ? tr("Leave") : tr("Set")} ${config} ${k} on ${d.name}`,
  );

const secretName = (d, config, s, k) =>
  [d.name, config, s.name || s.type, k]
    .join("_")
    .replace(/[^A-Za-z0-9_]/g, "_")
    .toLowerCase();

function Option({ d, config, s, k, v }) {
  const [open, setOpen] = useState(false),
    mine = own(d, config, s),
    set = k in mine,
    now = set ? mine[k] : v,
    hidden = (v && v.$hidden) || (now && now.$secret),
    save1 = (x) => setOption(d, config, s, k, x);
  return (
    html`<div class=${"uci" + (set ? " set" : "")}>
      <button type="button" class="uci-h" aria-expanded=${open} onClick=${() => setOpen(!open)}>
        <b>${k}</b>
        <span>${set && now === null ? tr("removed") : words(now)}</span>
      </button>
      ${open && (
        html`<div class="opt-in">
          ${hidden ? (
            html`<${Secret}
              label="A new one"
              node=${now && now.$secret ? now : null}
              name=${secretName(d, config, s, k)}
              onName=${save1}
              hint="Kept with the other passwords, never shown."
            />`
          ) : Array.isArray(now) ? (
            html`<${Items} label="Values" value=${now} placeholder="Add one" onSave=${(l) => save1(l.length ? l : null)} />`
          ) : (
            html`<${Field} label="Value" value=${now === null ? "" : now} onSave=${(x) => save1(x)} />`
          )}
          ${set && v !== undefined && html`<p class="hint">Default: ${words(v)}</p>`}
          <div class="row">
            ${set && (
              html`<button
                type="button"
                class="btn small"
                onClick=${() =>
                  save1(undefined).then(
                    () => setOpen(false),
                    (e) => toast(e.message),
                  )
                }
              >
                ${v === undefined ? tr("Remove") : tr("Use the default")}
              </button>`
            )}
            ${now !== null && v !== undefined && (
              html`<button type="button" class="btn small" onClick=${() => save1(null).catch((e) => toast(e.message))}>
                Remove option
              </button>`
            )}
          </div>
        </div>`
      )}
    </div>`
  );
}

function AddOption({ d, config, s }) {
  const [v, setV] = useState(null),
    t = useSaver();
  if (!v)
    return (
      html`<button type="button" class="link" onClick=${() => setV({ k: "", x: "", l: false })}>
        Add an option
      </button>`
    );
  return (
    html`<div class="opt-in">
      <div class="two">
        <${Field}
          label="Option"
          value=${v.k}
          onSave=${(k) => {
            if (k && !/^[A-Za-z0-9_]+$/.test(k)) throw new Error(tr("Letters, digits and _."));
            setV({ ...v, k });
          }}
        />
        <${Field} label="Value" value=${v.x} onSave=${(x) => setV({ ...v, x })} />
      </div>
      <${Switch} label="It is a list" on=${v.l} onSave=${(l) => setV({ ...v, l })} />
      <${Err}>${t.error}<//>
      <div class="row">
        <button type="button" class="btn small" onClick=${() => setV(null)}>
          Cancel
        </button>
        <button
          type="button"
          class="btn small go"
          disabled=${t.busy}
          onClick=${() =>
            t.run(async () => {
              if (!v.k) throw new Error(tr("Which option?"));
              await setOption(d, config, s, v.k, v.l ? [v.x] : v.x);
              setV(null);
            })
          }
        >
          Set
        </button>
      </div>
    </div>`
  );
}

const Part = ({ d, config, s, only }) => {
  const mine = own(d, config, s),
    keys = [...new Set([...Object.keys(s.options), ...Object.keys(mine)])].filter(
      (k) => !only || only(k, s.options[k]),
    );
  return (
    html`<div class="uci-s">
      <h4>
        ${titleOf(s)}
        ${s.fresh ? tr(", new") : ""}
      </h4>
      ${keys.map((k) => (
        html`<${Option} d=${d} config=${config} s=${s} k=${k} v=${s.options[k]} key=${k} />`
      ))}
      ${!only && html`<${AddOption} d=${d} config=${config} s=${s} />`}
    </div>`
  );
};
// What is there and what you add that is not there yet.
const partsOf = (d, got, config) => {
  const there = got.configs[config] || [],
    mine = (d.extra || {})[config] || [];
  return [
    ...there,
    ...mine
      .filter((e) => !there.some((s) => isIt(e, s)))
      .map((e) => ({ type: e.type, name: e.name, index: e.index, options: {}, fresh: true })),
  ];
};

function Options({ d, got, q }) {
  const names = [...new Set([...Object.keys(got.configs), ...Object.keys(d.extra || {})])].sort(),
    [pick, setPick] = useState(null),
    [add, setAdd] = useState({ type: "", name: "" }),
    s = useSaver();
  if (q) {
    const found = names.flatMap((c) =>
      partsOf(d, got, c)
        .map((x) => ({
          c,
          x,
          only: (k, v) =>
            [c, x.type, x.name, k, v && !v.$hidden && words(v)].filter(Boolean).join(" ").toLowerCase().includes(q),
        }))
        .filter(({ x, only }) => Object.entries({ ...x.options, ...own(d, c, x) }).some(([k, v]) => only(k, v))),
    );
    return (
      html`
        ${found.slice(0, 12).map(({ c, x, only }) => (
          html`<div key=${c + titleOf(x)}>
            <p class="where">/etc/config/${c}</p>
            <${Part} d=${d} config=${c} s=${x} only=${only} />
          </div>`
        ))}
        ${found.length > 12 && html`<p class="hint">${found.length - 12} more places. Type a bit more.</p>`}
        ${!found.length && html`<p class="hint">No match.</p>`}
      `
    );
  }
  return (
    html`
      <div class="choice">
        ${names.map((c) => (
          html`<button type="button" aria-pressed=${pick === c} onClick=${() => setPick(pick === c ? null : c)}>
            ${c}
            ${(d.extra || {})[c] ? " •" : ""}
          </button>`
        ))}
      </div>
      ${pick && (
        html`
          <p class="hint">
            ${got.ours.includes(pick)
              ? tr("Written by the controller. What you set here overrides it and stays.")
              : tr(
                  "Not written by the controller. Only what you set here is touched, and it goes back when you remove it.",
                )}
          </p>
          ${partsOf(d, got, pick).map((x) => (
            html`<${Part} d=${d} config=${pick} s=${x} key=${pick + titleOf(x)} />`
          ))}
          <div class="also">
            <h4>Another section in ${pick}</h4>
            <div class="two">
              <${Field} label="Type" value=${add.type} onSave=${(type) => setAdd({ ...add, type })} />
              <${Field} label="Name" value=${add.name} onSave=${(name) => setAdd({ ...add, name })} />
            </div>
            ${add.type && add.name && (
              html`<${AddOption} d=${d} config=${pick} s=${{ type: add.type, name: add.name }} key=${add.type + add.name} />`
            )}
            <${Err}>${s.error}<//>
          </div>
        `
      )}
    `
  );
}

function Services({ d, got, q }) {
  const set = (n, v) =>
    save(
      (doc) => {
        const x = item("devices", d.name, doc);
        x.services = { ...(x.services || {}), [n]: v };
        if (v === undefined) delete x.services[n];
        if (!Object.keys(x.services).length) delete x.services;
        return [{ op: "put", collection: "devices", key: d.name, value: x }];
      },
      `${v === undefined ? tr("Leave") : v ? tr("Start") : tr("Stop")} ${n} on ${d.name}`,
    );
  return (
    html`
      <p class="hint">Off: stopped and disabled at boot.</p>
      <div>
        ${got.services
          .filter((s) => !q || s.name.includes(q))
          .map((s) => {
            const mine = (d.services || {})[s.name];
            return (
              html`
                <${Switch}
                  label=${s.name}
                  key=${s.name}
                  on=${mine ?? s.enabled}
                  sub=${`${s.running ? "running" : tr("not running")}${mine === undefined ? "" : tr(", set by you")}`}
                  onSave=${(v) => set(s.name, v)}
                />
                ${mine !== undefined && (
                  html`<button
                    type="button"
                    class="link"
                    onClick=${() => set(s.name, undefined).catch((e) => toast(e.message))}
                  >
                    Do not decide about ${s.name}
                  </button>`
                )}
              `
            );
          })}
      </div>
    `
  );
}

const FILES = [
  [
    "/etc/crontabs/root",
    tr("Cron jobs"),
    "# minute hour day month weekday  command\n0 4 * * 1  logger 'monday morning'\n",
  ],
  ["/etc/rc.local", tr("Startup script"), "# Runs once after every start.\n\nexit 0\n"],
  ["/etc/nftables.d/50-own.nft", tr("nftables rules"), "# Lands inside table inet fw4.\n"],
];
function File({ d, f, onDone }) {
  const [v, setV] = useState({ path: f.path, content: f.content, executable: !!f.executable }),
    s = useSaver(),
    old = (d.files || []).some((x) => x.path === f.path),
    changed = old ? v.content !== f.content || v.path !== f.path || v.executable !== !!f.executable : true;
  const write = (l, msg) =>
    save((doc) => {
      const x = item("devices", d.name, doc);
      x.files = l(x.files || []);
      if (!x.files.length) delete x.files;
      return [{ op: "put", collection: "devices", key: d.name, value: x }];
    }, msg);
  return (
    html`<div class="opt-in">
      <${Field} label="Path" value=${v.path} placeholder="/etc/…" onSave=${(path) => setV({ ...v, path })} />
      <label>
        <span class="l">Content</span>
        <textarea
          rows="10"
          class="code"
          spellcheck=${false}
          autocapitalize="off"
          value=${v.content}
          onInput=${(e) => setV({ ...v, content: e.target.value })}
        ></textarea>
      </label>
      <${Switch} label="Executable" on=${v.executable} onSave=${(executable) => setV({ ...v, executable })} />
      <${Err}>${s.error}<//>
      ${changed && (
        html`<div class="row">
          <button type="button" class="btn small" onClick=${onDone}>
            Cancel
          </button>
          <button
            type="button"
            class="btn small go"
            disabled=${s.busy}
            onClick=${() =>
              s.run(async () => {
                const n = {
                  path: v.path,
                  content: v.content.endsWith("\n") ? v.content : v.content + "\n",
                  ...(v.executable ? { executable: true } : {}),
                };
                await write(
                  (l) => [...l.filter((x) => x.path !== f.path && x.path !== v.path), n],
                  `${old ? tr("Change") : tr("Add")} ${v.path}`,
                );
                toast(tr("Noted, not applied yet"));
                onDone();
              })
            }
          >
            ${old ? tr("Change") : tr("Add")}
          </button>
        </div>`
      )}
      ${old && (
        html`<${Remove}
          label="Delete"
          sure="It is removed from the device, and the original comes back."
          onDo=${async () => {
            await write((l) => l.filter((x) => x.path !== f.path), tr`Remove ${f.path}`);
            onDone();
          }}
        />`
      )}
    </div>`
  );
}
function Files({ d, q }) {
  const l = d.files || [],
    [open, setOpen] = useState(null),
    start = FILES.filter(([p]) => !l.some((f) => f.path === p));
  const Row = ({ f, label }) => (
    html`<div>
      <button
        type="button"
        class=${"opt-row" + (open === f.path ? " on" : "")}
        aria-expanded=${open === f.path}
        onClick=${() => setOpen(open === f.path ? null : f.path)}
      >
        <span>
          <b>${label || f.path}</b>
          <small>${label ? f.path || tr("any path") : tr`${f.content.split("\n").length - 1} lines`}</small>
        </span>
        <i class="chev"></i>
      </button>
      ${open === f.path && html`<${File} d=${d} f=${f} key=${f.path} onDone=${() => setOpen(null)} />`}
    </div>`
  );
  return (
    html`
      ${l.length > 0 && (
        html`<div class="opts">
          ${l
            .filter((f) => !q || f.path.includes(q))
            .map((f) => (
              html`<${Row} f=${f} key=${f.path} />`
            ))}
        </div>`
      )}
      <div>
        <h4>${l.length ? tr("Another one") : tr("None yet")}</h4>
        <div class="opts">
          ${start.map(([path, label, content]) => (
            html`<${Row} f=${{ path, content }} label=${label} key=${path} />`
          ))}
          <${Row} f=${{ path: "", content: "" }} label="Any other file" key="any" />
        </div>
      </div>
    `
  );
}

function Packages({ d, got, q }) {
  const found = useApi(
      q.length > 1 ? `devices/${encodeURIComponent(d.name)}/packages?q=${encodeURIComponent(q)}` : null,
    )[0],
    role = d.role,
    want = get(store.doc, `packages.${role}`) || {},
    s = useSaver();
  const set = (n, what) =>
    s.run(() =>
      save(
        (doc) => {
          const p = ((doc.packages ||= {})[role] ||= {});
          for (const k of ["install", "remove"]) p[k] = (p[k] || []).filter((x) => x !== n);
          if (what) p[what].push(n);
          return [{ op: "section", section: "packages", value: doc.packages }];
        },
        `${what === "install" ? tr("Install") : what ? tr("Remove") : tr("Leave")} ${n}`,
      ),
    );
  const has = (n) => got.packages.includes(n),
    state = (n) => ((want.install || []).includes(n) ? "install" : (want.remove || []).includes(n) ? "remove" : null),
    l = q
      ? [...new Set([...(found || []), ...got.packages.filter((n) => n.includes(q))])].sort()
      : [...new Set([...(want.install || []), ...(want.remove || [])])].sort();
  return (
    html`
      <p class="hint">
        ${role !== "gateway"
          ? tr`Counts for every ${role === "ap" ? tr("access point") : tr("switch")}.`
          : tr`${got.packages.length} are on it.`}${" "}
        Type above to find any package OpenWrt has.
      </p>
      <div>
        ${l.slice(0, 60).map((n) => {
          const st = state(n);
          return (
            html`<div class="opt" key=${n}>
              <span>
                <b>${n}</b>
                <small>
                  ${st === "install"
                    ? has(n)
                      ? tr("on it, wanted by you")
                      : tr("comes with the next apply")
                    : st === "remove"
                      ? has(n)
                        ? tr("goes with the next apply")
                        : tr("kept off by you")
                      : has(n)
                        ? tr("on it")
                        : tr("not on it")}
                </small>
              </span>
              ${st ? (
                html`<button type="button" class="btn small" disabled=${s.busy} onClick=${() => set(n, null)}>
                  ${st === "install" ? tr("Not wanted any more") : tr("Do not decide")}
                </button>`
              ) : (
                html`<button
                  type="button"
                  class="btn small"
                  disabled=${s.busy}
                  onClick=${() => set(n, has(n) ? "remove" : "install")}
                >
                  ${has(n) ? tr("Remove") : tr("Install")}
                </button>`
              )}
            </div>`
          );
        })}
      </div>
      ${l.length > 60 && html`<p class="hint">${tr`${l.length - 60} more. Type a bit more.`}</p>`}
      ${q.length > 1 && !found && html`<p class="hint">Asking OpenWrt…</p>`}
      <${Err} onReset=${s.clear}>${s.error}<//>
    `
  );
}

// What was changed by hand, so that nothing here is forgotten.
function Mine({ d }) {
  const l = Object.entries(d.extra || {}).flatMap(([c, ss]) =>
    ss.flatMap((s) => Object.entries(s.options || {}).map(([k, v]) => ({ c, s, k, v }))),
  );
  return (
    l.length > 0 && (
      html`<div>
        <h4>Set by hand</h4>
        ${l.map(({ c, s, k, v }) => (
          html`<div class="opt" key=${c + titleOf(s) + k}>
            <span>
              <b>
                ${k} ${v === null ? tr("removed") : words(v)}
              </b>
              <small>
                ${c}, ${titleOf(s)}
              </small>
            </span>
            <button
              type="button"
              class="more"
              aria-label=${tr`Undo ${k}`}
              onClick=${() => setOption(d, c, s, k, undefined).catch((e) => toast(e.message))}
            >
              <${Icon} name="x" size="20" />
            </button>
          </div>`
        ))}
      </div>`
    )
  );
}

export function Inside({ d }) {
  const [part, setPart] = useState("options"),
    [typed, setTyped] = useState(""),
    [again, setAgain] = useState(0),
    [got, bad] = useApi(`devices/${encodeURIComponent(d.name)}/inside`, [again]),
    q = typed.trim().toLowerCase(),
    P = { options: Options, services: Services, files: Files, packages: Packages }[part];
  return (
    html`
      <${Mine} d=${d} />
      <${Choice}
        value=${part}
        options=${[
          ["options", tr("Options")],
          ["services", tr("Services")],
          ["files", tr("Files")],
          ["packages", tr("Packages")],
        ]}
        onSave=${(v) => {
          setPart(v);
          setTyped("");
        }}
      />
      ${part !== "files" && (
        html`<span class="box">
          <${Icon} name="search" size="20" />
          <input
            value=${typed}
            placeholder=${
              {
                options: tr("Find an option or a value"),
                services: tr("Find a service"),
                packages: tr("Find a package"),
              }[part]
            }
            aria-label="Find on this device"
            autocapitalize="off"
            autocomplete="off"
            spellcheck=${false}
            onInput=${(e) => setTyped(e.target.value)}
          />
        </span>`
      )}
      ${got ? (
        html`<${P} d=${d} got=${got} q=${q} key=${part} />`
      ) : bad ? (
        html`
          <p class="err">${bad}</p>
          <div>
            <button type="button" class="btn small" onClick=${() => setAgain(again + 1)}>
              Ask again
            </button>
          </div>
        `
      ) : (
        html`<p class="hint">Reading it…</p>`
      )}
    `
  );
}
