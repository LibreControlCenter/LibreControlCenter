// The configuration as text: what runs on a device, what an apply would write,
// the lines that differ, and the site file it is all made from. To read, with
// each section leading to the place where it is set.
import {
  Icon,
  color,
  copy,
  href,
  html,
  item,
  items,
  over,
  store,
  toInt,
  toast,
  useApi,
  useEffect,
  useMemo,
  useRef,
  useState,
  gateway,
  line,
} from "./base.js";
import { subnet } from "./net.js";
import { tr } from "./lang.js";

const DOTS = "••••••••",
  VIEWS = [
    ["running", tr("Running")],
    ["after", tr("After apply")],
    ["diff", tr("Changes")],
    ["source", tr("Site file")],
  ];
const bare = (v) => v.replace(/^['"]|['"]$/g, "");

// Which network a word belongs to: by name, by VLAN, or by an address in it.
function nets() {
  const l = [...items("networks"), ...(store.doc.vpn ? [store.doc.vpn] : [])].map((n) => ({
    name: n.name,
    vlan: n.vlan,
    sub: subnet(n),
  }));
  const ssid = Object.fromEntries(items("wlans").map((w) => [w.ssid, w.network]));
  const by = (key, raw) => {
    const v = bare(raw),
      named = l.find((n) => n.name === v);
    if (named) return named.name;
    if (key === "ssid" && ssid[v]) return ssid[v];
    if (/vlan|^vid$/.test(key)) {
      const n = l.find((x) => x.vlan && String(x.vlan) === v);
      if (n) return n.name;
    }
    const dot = v.match(/^br-[\w]+\.(\d+)$/);
    if (dot) {
      const n = l.find((x) => String(x.vlan) === dot[1]);
      if (n) return n.name;
    }
    const ip = v.match(/^(\d{1,3}(?:\.\d{1,3}){3})(?:\/\d+)?$/),
      i = ip && toInt(ip[1]);
    if (i === null || i === undefined || !ip) return null;
    const n = l.find((x) => i >= x.sub.base && i < x.sub.base + x.sub.size);
    return n ? n.name : null;
  };
  return by;
}

// --- a file taken apart -----------------------------------------------------------------

const HEAD = /^config\s+(\S+)(?:\s+(\S+))?/,
  OPT = /^(\s*)(option|list)(\s+)(\S+)(\s+)(.*)$/;
// Sections with the line they start at. What is no uci file is one section.
function sections(path, text) {
  const lines = text.replace(/\n+$/, "").split("\n"),
    uci = path.startsWith("/etc/config/"),
    yaml = path.endsWith(".yml"),
    out = [];
  /** @type {any} */
  let cur = null;
  lines.forEach((l, i) => {
    const h = uci ? l.match(HEAD) : yaml ? l.match(/^([a-z_]+):/) : null;
    if (h || !cur) {
      cur = { at: i, lines: [], type: h ? h[1] : "", name: h && h[2] ? bare(h[2]) : "", opts: {} };
      out.push(cur);
    }
    cur.lines.push(l);
    const o = uci && l.match(OPT);
    if (o) (cur.opts[o[4]] ||= []).push(bare(o[6]));
  });
  return out;
}

// Where a section is set on these pages.
function placeOf(file, s, dev) {
  const o = (k) => (s.opts[k] || [])[0],
    net = (n, open) => (item("networks", n) ? href("networks", n) + "?" + open : null),
    sec = (x) => line(...x.split(":")),
    sys = sec,
    client = (n) => (n && item("clients", n) ? href("devices", n) : null);
  const wlan = () => {
    const w = items("wlans").find((x) => x.ssid === o("ssid"));
    return w && line("wifi", w.id);
  };
  const to = {
    network: () =>
      s.type === "interface"
        ? /^wan2?6?$/.test(s.name)
          ? sys("internet")
          : store.doc.vpn && s.name === store.doc.vpn.name
            ? sec("vpn")
            : store.doc.links && s.name === store.doc.links.name
              ? sec("links")
              : net(s.name, "details")
        : /^route/.test(s.type)
          ? sys("ways")
          : /^wireguard/.test(s.type)
            ? sec(store.doc.links && s.type === `wireguard_${store.doc.links.name}` ? "links" : "vpn")
            : s.type === "bridge-vlan"
              ? sys("box:" + dev)
              : null,
    wireless: () => (s.type === "wifi-device" ? sys("radios") : s.name === "mesh" ? sys("mesh") : wlan()),
    dhcp: () =>
      s.type === "dnsmasq" || s.type === "domain"
        ? sys("names")
        : s.type === "dhcp"
          ? net(s.name, "addresses")
          : s.type === "host"
            ? client(o("name"))
            : null,
    firewall: () =>
      s.type === "zone"
        ? net(o("name"), "router")
        : s.type === "forwarding"
          ? net(o("src"), "talks")
          : s.type === "rule"
            ? item("rules", s.name)
              ? sec(`rules:rule:rules:${encodeURIComponent(s.name)}`)
              : sec("rules")
            : s.type === "redirect"
              ? sec("ports")
              : null,
    system: () => sys("time"),
    dropbear: () => sys("keys"),
    sqm: () => sys("sqm"),
  }[file];
  return (
    (to && to()) || (/^adblock/.test(file) ? sec("ads") : /^banip/.test(file) ? sec("attackers") : sys("inside:" + dev))
  );
}
const netOf = (s, by) => {
  const o = (k) => (s.opts[k] || [])[0];
  for (const [k, v] of [
    ["name", s.name],
    ["name", o("name")],
    ["network", o("network")],
    ["interface", o("interface")],
    ["src", o("src")],
    ["vlan", o("vlan")],
    ["vlan", o("vid")],
    ["ip", o("ip")],
    ["ssid", o("ssid")],
  ]) {
    const n = v && by(k, v);
    if (n) return n;
  }
  return null;
};

// --- one line ------------------------------------------------------------------------------

const mark = (t, q) => {
  if (!q) return t;
  const i = t.toLowerCase().indexOf(q);
  return i < 0 ? (
    t
  ) : (
    html`
      ${t.slice(0, i)}
      <mark>${t.slice(i, i + q.length)}</mark>
      ${mark(t.slice(i + q.length), q)}
    `
  );
};
const Value = ({ k, v, by, q }) => {
  const n = by(k, v);
  return v.includes(DOTS) ? (
    html`<i class="sec">${v}</i>`
  ) : n ? (
    html`<b style=${`--c:${color(n)}`}>${mark(v, q)}</b>`
  ) : (
    html`<b class="v">${mark(v, q)}</b>`
  );
};
function Text({ path, t, by, q, to }) {
  if (path.startsWith("/etc/config/")) {
    const h = t.match(/^(config\s+)(\S+)(\s*)(.*)$/),
      o = t.match(OPT);
    if (h)
      return (
        html`
          <i>${h[1]}</i>
          ${to ? html`<a href=${to}>${mark(h[2] + h[3] + h[4], q)}</a>` : html`<b class="h">${mark(h[2] + h[3] + h[4], q)}</b>`}
        `
      );
    if (o)
      return (
        html`
          ${o[1]}
          <i>${o[2]}</i>
          ${o[3]}
          <span class="k">${mark(o[4], q)}</span>
          ${o[5]}
          <${Value} k=${o[4]} v=${o[6]} by=${by} q=${q} />
        `
      );
  } else if (/\.yml$/.test(path)) {
    const m = t.match(/^(\s*(?:- )?)([\w.-]+)(:)(\s*)(.*)$/),
      l = !m && t.match(/^(\s*- )(.*)$/);
    if (m)
      return (
        html`
          ${m[1]}
          <span class=${m[1] ? "k" : "h"}>${mark(m[2], q)}</span>
          <i>${m[3]}</i>
          ${m[4]}
          ${m[5] && html`<${Value} k=${m[2]} v=${m[5]} by=${by} q=${q} />`}
        `
      );
    if (l)
      return (
        html`
          <i>${l[1]}</i>
          <${Value} k="" v=${l[2]} by=${by} q=${q} />
        `
      );
  }
  return /^\s*(#|\/\/)/.test(t) ? html`<i>${mark(t, q)}</i>` : t.includes(DOTS) ? html`<i class="sec">${t}</i>` : mark(t, q);
}

// What a network is made of first, then the rest by name.
const FIRST = ["network", "wireless", "dhcp", "firewall", "system"],
  rank = (f) => {
    const i = FIRST.indexOf(f.path.replace("/etc/config/", ""));
    return i < 0 ? 9 : i;
  };
const WHAT = { same: "", changed: tr("will change"), new: tr("will be added"), other: tr("not managed here") };
const id = (path) => "f-" + path.replace(/[^\w]+/g, "-");
const Head = ({ f, words }) => (
  html`<header id=${id(f.path)}>
    <b>${f.path}</b>
    ${words && html`<small>${words}</small>`}
  </header>`
);

function File({ f, text, by, q, dev, words }) {
  const parts = useMemo(() => sections(f.path, text), [f.path, text]),
    file = f.path.split("/").pop(),
    uci = f.path.startsWith("/etc/config/");
  const show = q
    ? parts.filter((s) => f.path.toLowerCase().includes(q) || s.lines.some((l) => l.toLowerCase().includes(q)))
    : parts;
  return (
    show.length > 0 && (
      html`<section class="cfg-f">
        <${Head} f=${f} words=${words} />
        ${show.map((s) => {
          const n = uci && netOf(s, by),
            to = uci && s.type && placeOf(file, s, dev);
          return (
            html`<div
              class="cfg-s"
              style=${`counter-reset:ln ${s.at}${n ? `;--c:${color(n)}` : ""}`}
              data-net=${n || undefined}
              key=${s.at}
            >
              ${s.lines.map((l) => (
                html`<p>
                  <code>
                    <${Text} path=${f.path} t=${l} by=${by} q=${q} to=${to} />
                  </code>
                </p>`
              ))}
            </div>`
          );
        })}
      </section>`
    )
  );
}
const Diff = ({ f, by, q }) => {
  const l = f.diff.filter(([, t]) => !q || t.toLowerCase().includes(q) || f.path.includes(q));
  return (
    l.length > 0 && (
      html`<section class="cfg-f diff">
        <${Head} f=${f} words=${WHAT[f.state]} />
        <div class="cfg-s">
          ${l.map(([s, t]) =>
            s === "@" ? (
              html`<p class="gap">
                <code>line ${t}</code>
              </p>`
            ) : (
              html`<p class=${s === "+" ? "add" : s === "-" ? "del" : ""}>
                <code>
                  <${Text} path=${f.path} t=${t} by=${by} q=${q} />
                </code>
              </p>`
            ),
          )}
        </div>
      </section>`
    )
  );
};

// --- the page -------------------------------------------------------------------------------

export function Config({ route, open }) {
  const gw = gateway().name,
    dev = item("devices", route[1]) ? route[1] : gw,
    view = (VIEWS.find(([k]) => k === open[0]) || VIEWS[0])[0],
    src = view === "source";
  const [turn, setTurn] = useState(0),
    [typed, setTyped] = useState(""),
    [got, bad] = useApi(`devices/${encodeURIComponent(dev)}/config`, [turn, dev, store.doc]),
    [site, bad2] = useApi(src ? "source" : null, [src, store.doc]);
  const by = useMemo(nets, [store.doc]),
    q = typed.trim().toLowerCase(),
    fresh = got && got.device === dev ? got : null,
    ref = useRef(null),
    [at, setAt] = useState("");
  const all = useMemo(() => (fresh ? [...fresh.files].sort((a, b) => rank(a) - rank(b)) : []), [fresh]),
    reached = all.some((f) => f.state),
    changed = all.filter((f) => f.diff && f.diff.length),
    now = (f) => f.running ?? (f.state === "same" ? f.after : undefined);
  const files = src
    ? site
      ? [{ path: site.path, text: site.text }]
      : []
    : view === "diff"
      ? changed
      : all.map((f) => ({ ...f, text: view === "running" ? now(f) : f.after })).filter((f) => f.text !== undefined);
  const whole = () =>
    files
      .map((f) =>
        src
          ? f.text
          : `# ${f.path}\n${view === "diff" ? f.diff.map(([s, t]) => (s === "@" ? tr`@@ line ${t}` : s + t)).join("\n") + "\n" : f.text}`,
      )
      .join("\n");
  const keep = () => {
    const a = document.createElement("a");
    a.href = URL.createObjectURL(new Blob([whole()], { type: "text/plain" }));
    a.download = src ? "site.yml" : `${store.site}-${dev}-${view}.txt`;
    a.click();
  };
  const jump = (p) => {
    const el = document.getElementById(id(p));
    el?.parentElement?.scrollIntoView({ block: "start" });
  };
  // The file that is being read, for the list beside it.
  useEffect(() => {
    const f = () => {
      const l = [...(ref.current ? ref.current.querySelectorAll(".cfg-f") : [])],
        cur = l.filter((x) => x.getBoundingClientRect().top < 180).at(-1) || l[0];
      setAt(cur ? cur.querySelector("header b").textContent : "");
    };
    f();
    addEventListener("scroll", f, { passive: true });
    return () => removeEventListener("scroll", f);
  }, [view, fresh, site, q]);
  const conf = files.filter((f) => f.path.startsWith("/etc/config/")),
    rest = files.filter((f) => !f.path.startsWith("/etc/config/")),
    short = (p) => p.replace("/etc/config/", ""),
    err = src ? bad2 : bad,
    wait = src ? !site : !fresh,
    words = (f) =>
      src
        ? ""
        : view === "running" && f.state === "other"
          ? WHAT.other
          : view === "after"
            ? WHAT[f.state] || ""
            : view === "running" && f.state === "changed"
              ? tr("an apply changes it")
              : "";
  const list = (l, title) =>
    l.length > 0 && (
      html`
        ${title && html`<h4>${title}</h4>`}
        ${l.map((f) => (
          html`<button type="button" aria-current=${at === f.path} onClick=${() => jump(f.path)} key=${f.path}>
            ${short(f.path)}
            ${f.diff && f.diff.length > 0 && html`<i></i>`}
          </button>`
        ))}
      `
    );
  return (
    html`<div class="page cfg-page">
      <header class="title">
        <a class="round" href=${href("hardware", dev)} aria-label="Back">
          <${Icon} name="back" />
        </a>
        <h1>Configuration</h1>
      </header>
      <div class="cfg-bar">
        <nav class="seg fit-in" aria-label="Which one">
          ${VIEWS.map(([k, l]) => (
            html`<a href=${over(k)} aria-current=${view === k}>
              ${l}
              ${k === "diff" && changed.length > 0 ? ` (${changed.length})` : ""}
            </a>`
          ))}
        </nav>
        ${!src && store.doc.devices.length > 1 && (
          html`<div class="choice">
            ${store.doc.devices.map((d) => (
              html`<a href=${href("config", d.name) + "?" + view} aria-current=${dev === d.name}>
                ${d.name}
              </a>`
            ))}
          </div>`
        )}
        <span class="box">
          <${Icon} name="search" size="20" />
          <input
            value=${typed}
            placeholder="Find a word, an address, a network"
            aria-label="Find in the configuration"
            autocapitalize="off"
            autocomplete="off"
            spellcheck=${false}
            onInput=${(e) => setTyped(e.target.value)}
          />
        </span>
        <div class="row">
          <button
            type="button"
            class="btn small"
            disabled=${!files.length}
            onClick=${() =>
              copy(whole()).then(
                () => toast(tr("Copied")),
                (e) => toast(e.message),
              )
            }
          >
            Copy
          </button>
          <button type="button" class="btn small" disabled=${!files.length} onClick=${keep}>
            <${Icon} name="down" size="18" />
            Save
          </button>
          ${!src && (
            html`<button type="button" class="btn small" onClick=${() => setTurn(turn + 1)}>
              Read again
            </button>`
          )}
        </div>
      </div>
      ${err && html`<p class="err">${err}</p>`}
      ${!src && fresh && fresh.error && (
        html`<p class="err">
          ${dev} did not answer: ${fresh.error}
        </p>`
      )}
      ${view !== "running" && files.length > 0 && fresh && fresh.note && html`<p class="hint strong">${fresh.note}</p>`}
      ${wait && !err && html`<p class="hint">${src ? "…" : tr`Reading ${dev}…`}</p>`}
      ${!wait && !files.length && (
        html`<p class="hint">
          ${view === "diff"
            ? !reached
              ? tr("Cannot compare while the device does not answer.")
              : fresh.note || tr("Nothing differs. What runs is what the site says.")
            : view === "running"
              ? tr("Nothing to show while the device does not answer.")
              : ""}
        </p>`
      )}
      ${files.length > 0 && (
        html`
          <div class=${"cfg" + (src ? " one" : "")}>
            ${!src && (
              html`
                <nav class="cfg-list" aria-label="Files">
                  ${list(conf)}
                  ${list(rest, tr("Other files"))}
                </nav>
                <label class="box cfg-pick">
                  <select aria-label="Go to a file" value=${at} onChange=${(e) => jump(e.target.value)}>
                    ${files.map((f) => (
                      html`<option value=${f.path} selected=${at === f.path}>
                        ${short(f.path)}
                      </option>`
                    ))}
                  </select>
                  <${Icon} name="down" size="18" />
                </label>
              `
            )}
            <div class="cfg-doc" ref=${ref}>
              ${files.map((f) =>
                view === "diff" ? (
                  html`<${Diff} f=${f} by=${by} q=${q} key=${f.path} />`
                ) : (
                  html`<${File} f=${f} text=${f.text} by=${by} q=${q} dev=${dev} words=${words(f)} key=${f.path} />`
                ),
              )}
              ${q &&
                !files.some(
                  (f) =>
                    (view === "diff" ? f.diff.map((x) => x[1]).join("\n") : f.text).toLowerCase().includes(q) ||
                    f.path.toLowerCase().includes(q),
                ) && html`<p class="hint">No match.</p>`}
            </div>
          </div>
          <p class="hint">Passwords and keys are never shown here.</p>
        `
      )}
    </div>`
  );
}
