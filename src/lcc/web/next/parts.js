// What the pages are drawn with: the sheet a setting opens in, rows that say
// how something is set, the address plan, the patch panel and the day.
import { createContext } from "preact";
import { useContext, useLayoutEffect } from "preact/hooks";
import {
  Err,
  Icon,
  closeSheet,
  color,
  html,
  over,
  split,
  turn,
  useEffect,
  useRef,
  useSaver,
  useState,
} from "./base.js";
import { ipAt, isFree, pool, subnet, taken, toInt } from "./net.js";
import { tr } from "./lang.js";

export function useWidth(ref) {
  const [w, setW] = useState(0);
  useEffect(() => {
    const o = new ResizeObserver(([e]) => setW(e.contentRect.width));
    o.observe(ref.current);
    return () => o.disconnect();
  }, []);
  return w;
}

// Inside a page a setting opens under its own line. Only what does not exist yet
// (a new device, a new network) comes up as a sheet over it.
const Inside = createContext(null);
export function Sheet(p) {
  return useContext(Inside) ? html`<${InPlace} ...${p} />` : html`<${Over} ...${p} />`;
}
const InPlace = ({ sub, c, children }) => (
  html`<div class="in-sheet" style=${c ? `--c:${c}` : ""}>
    ${sub && html`<p class="hint">${sub}</p>`}
    ${children}
  </div>`
);
function Over({ title, sub, c, children }) {
  const ref = useRef(null);
  useEffect(() => {
    const key = (e) => e.key === "Escape" && closeSheet(),
      from = /** @type {HTMLElement} */ (document.activeElement);
    addEventListener("keydown", key);
    document.body.classList.add("with-sheet");
    ref.current.focus({ preventScroll: true });
    return () => {
      removeEventListener("keydown", key);
      document.body.classList.remove("with-sheet");
      if (from && from.isConnected) from.focus({ preventScroll: true });
    };
  }, []);
  return (
    html`
      <div class="scrim" onClick=${closeSheet}></div>
      <aside class="sheet" role="dialog" aria-label=${title} tabindex="-1" ref=${ref} style=${c ? `--c:${c}` : ""}>
        <header>
          <div>
            <h2>${title}</h2>
            ${sub && html`<p>${sub}</p>`}
          </div>
          <button type="button" class="round" aria-label="Close" onClick=${closeSheet}>
            <${Icon} name="x" />
          </button>
        </header>
        <div class="in-sheet">${children}</div>
      </aside>
    `
  );
}

// One band of a page: a heading that states the thing, and its picture.
export const Band = ({ title, says, to, act = tr("Change"), children, id }) => (
  html`<section class="band" id=${id}>
    <header>
      <div>
        <h3>${title}</h3>
        ${says && html`<p>${says}</p>`}
      </div>
      ${to && (
        html`<a class="act" href=${to}>
          ${act}
        </a>`
      )}
    </header>
    ${children}
  </section>`
);

// --- a page of settings -------------------------------------------------------------

export function useWide() {
  const q = "(min-width:900px)",
    [w, setW] = useState(() => matchMedia(q).matches);
  useEffect(() => {
    const m = matchMedia(q),
      f = () => setW(m.matches);
    m.addEventListener("change", f);
    return () => m.removeEventListener("change", f);
  }, []);
  return w;
}

// What stands at the top of a page: its name, and what belongs to all of it.
export const Page = ({ title, sub, back, side, c, children }) => (
  html`<div class="page" style=${c ? `--c:${c}` : ""}>
    <header class="title">
      ${back && (
        html`<a class="round" href=${back[0]} aria-label=${back[1]}>
          <${Icon} name="back" />
        </a>`
      )}
      <h1 tabindex="-1">${title}</h1>
      ${side}
      ${sub && html`<p>${sub}</p>`}
    </header>
    ${children}
  </div>`
);

const Flip = ({ r, s }) => (
  html`<button
    type="button"
    class="flip"
    role="switch"
    aria-checked=${r.on}
    aria-label=${r.label}
    disabled=${s.busy}
    onClick=${() => s.run(() => r.flip(!r.on))}
  >
    <i class="knob"></i>
  </button>`
);

// Every setting of a page as a line that says how it is. On a wide screen what
// it opens stands beside the list; on a phone it takes the list's place, with
// the way back above it. A page with only a few things (`tabs`) shows one of
// them right away.
// Beside a list there is as little room as on a phone.
export const Narrow = createContext(false);

// `lead` stands above the list and goes with it.
export function Lines({ groups, open, tabs, lead }) {
  const beside = useContext(Narrow),
    wide = useWide() && !beside,
    s = useSaver(),
    left = useRef(0),
    [at, edit] = split(open),
    key = at.join(":"),
    all = groups.flatMap((g) => g.rows).filter(Boolean);
  const hit = all
    .filter((r) => !r.to && (key === r.id || key.startsWith(r.id + ":")))
    .sort((a, b) => b.id.length - a.id.length)[0];
  const cur = hit || (tabs ? all[0] : null),
    alone = cur && !wide && !tabs;
  // Back on the list it stands where it was left.
  useLayoutEffect(() => {
    if (wide || tabs || beside) return;
    if (alone) scrollTo(0, 0);
    else if (left.current) scrollTo(0, left.current);
  }, [alone && cur.id]);
  // Whoever cannot see it is taken along: into what opened, and back to its line.
  const box = useRef(null),
    was = useRef(hit && hit.id);
  useEffect(() => {
    const before = was.current;
    was.current = hit && hit.id;
    if (tabs || before === was.current || !box.current) return;
    const to = hit ? box.current.querySelector(".pane h2") : box.current.querySelector(`[data-line="${before}"]`);
    if (to) to.focus({ preventScroll: true });
  }, [hit && hit.id]);
  // On a phone a row of tabs may be wider than the screen: the open one is in it.
  const row = useRef(null);
  useEffect(() => {
    const on = row.current && row.current.querySelector('[aria-pressed="true"]');
    if (on) row.current.scrollLeft = on.offsetLeft - (row.current.clientWidth - on.offsetWidth) / 2;
  }, [cur && cur.id]);
  const args = cur && hit === cur ? at.slice(cur.id.split(":").length) : [],
    base = cur ? (hit === cur ? at : cur.id.split(":")) : [];
  const pick = (r) => {
    if (!alone) left.current = scrollY;
    if (r === cur && !tabs) closeSheet();
    else turn(over(...r.id.split(":")));
  };
  const pane = cur && (
    html`<section class="pane" key=${cur.id} aria-label=${cur.label}>
      ${!tabs && (
        html`<header>
          ${!wide && (
            html`<button type="button" class="round" aria-label="Back" onClick=${closeSheet}>
              <${Icon} name="back" />
            </button>`
          )}
          <h2 tabindex="-1">${cur.label}</h2>
          ${cur.flip && !wide && html`<${Flip} r=${cur} s=${s} />`}
          ${wide && (
            html`<button type="button" class="round" aria-label="Close" onClick=${closeSheet}>
              <${Icon} name="x" />
            </button>`
          )}
        </header>`
      )}
      ${tabs && cur.flip && (
        html`<div class="ln only">
          <span class="ln-h">
            <b>${cur.label}</b> <small>${cur.says}</small>
          </span>
          <${Flip} r=${cur} s=${s} />
        </div>`
      )}
      <${Inside.Provider} value=${{ base, edit }}>${cur.body(...args)}<//>
      ${alone && html`<${Err} onReset=${s.clear}>${s.error}<//>`}
    </section>`
  );
  if (alone)
    return (
      html`<div class="lines alone" ref=${box}>
        ${pane}
      </div>`
    );
  if (tabs)
    return (
      html`<div class="lines tabbed">
        ${all.length > 1 && (
          html`<nav class="seg" aria-label="On this page" ref=${row}>
            ${all.map((r) => (
              html`<button type="button" aria-pressed=${r === cur} onClick=${() => pick(r)} key=${r.id}>
                ${r.tab || r.label}
              </button>`
            ))}
          </nav>`
        )}
        ${pane}
        <${Err} onReset=${s.clear}>${s.error}<//>
      </div>`
    );
  return (
    html`<div class=${"lines" + (cur ? " two-up" : "")} ref=${box}>
      <div class="list">
        ${lead}
        ${groups.map((g) => (
          html`
            ${g.title && html`<h3 class="sub">${g.title}</h3>`}
            ${g.rows.filter(Boolean).map((r) => {
              const words = (
                html`
                  <b>${r.label}</b> ${r.art} <small class=${r.warn ? "warn" : ""}>${r.says}</small>
                `
              );
              return (
                html`<div class=${"ln" + (r === cur ? " on" : "") + (r.sub ? " under" : "")} key=${r.id}>
                  ${r.to ? (
                    html`<a class="ln-h" href=${r.to}>
                      ${words}
                    </a>`
                  ) : (
                    html`<button
                      type="button"
                      class="ln-h"
                      data-line=${r.id}
                      aria-expanded=${r === cur}
                      onClick=${() => pick(r)}
                    >
                      ${words}
                    </button>`
                  )}
                  ${r.flip && html`<${Flip} r=${r} s=${s} />`}
                </div>`
              );
            })}
          `
        ))}
        <${Err} onReset=${s.clear}>${s.error}<//>
      </div>
      ${pane}
    </div>`
  );
}

// Rules open in the list they stand in. `spot` is where that list is.
export const useSpot = () => useContext(Inside) || { base: [], edit: null };
export const Here = ({ children }) => html`<div class="edit-here">${children}</div>`;

// --- the address plan: every address of a network as a cell -----------------------

export function Plan({ n, doc, live = [], me, pick, range, onPick, onRange, small }) {
  const ref = useRef(null),
    s = subnet(n),
    per = Math.max(1, s.size / 256),
    cells = Math.min(256, s.size),
    p = pool(n),
    t = taken(doc, n),
    whose = new Map([...t].map(([o, w]) => [Math.floor(o / per), w]));
  const moved = useRef(false),
    [drag, setDrag] = useState(null),
    cur = drag || range || (p && [p.first, p.last]);
  // A cell of a large network is several addresses.
  const cell = (o) => (o === null || o === undefined ? -1 : Math.floor(o / per)),
    seen = new Set(live.map((l) => cell(Number(toInt(l.ip)) - s.base))),
    at = (e) => {
      const el = /** @type {HTMLElement} */ (document.elementFromPoint(e.clientX, e.clientY)),
        o = el && el.dataset && el.dataset.o;
      return o === undefined ? null : +o;
    };
  const near = (o) => cur && Math.min(Math.abs(o - cur[0]), Math.abs(o - cur[1])) <= per;
  const tap = (e) => {
    const o = at(e);
    if (moved.current) moved.current = false;
    else if (o !== null && onPick) {
      const all = [...Array(per).keys()].map((i) => o + i);
      onPick(all.find((x) => isFree(doc, n, x, undefined, t)) ?? all.find((x) => t.has(x)) ?? Math.max(o, 1));
    }
  };
  const kind = (o) => {
    const who = whose.get(cell(o));
    const inside = cur && o + per - 1 >= cur[0] && o <= cur[1];
    if ((o === 0 && per === 1) || o === s.size - 1) return "void";
    return [
      who ? (who.kind === "client" ? "fixed" : "sys") : inside ? "pool" : "free",
      inside && who ? "clash" : "",
      seen.has(cell(o)) ? "live" : "",
      cell(o) === cell(me) ? "me" : "",
      cell(o) === cell(pick) ? "pick" : "",
      cur && per === 1 && (o === cur[0] || o === cur[1]) ? "edge" : "",
      onRange && near(o) ? "grab" : "",
    ].join(" ");
  };
  const down = (e) => {
    const o = at(e);
    moved.current = false;
    if (o === null || (onPick && !near(o))) return;
    e.preventDefault();
    let r = [...cur],
      end = Math.abs(o - r[0]) <= Math.abs(o - r[1]) ? 0 : 1;
    const go = (q) => {
      if (q === null) return;
      r = [...r];
      r[end] = end ? Math.min(q + per - 1, s.size - 2) : Math.max(q, 1);
      moved.current = true;
      if (r[0] > r[1]) {
        r.reverse();
        end = 1 - end;
      }
      setDrag(r);
    };
    const move = (ev) => go(at(ev)),
      up = async () => {
        removeEventListener("pointermove", move);
        removeEventListener("pointerup", up);
        removeEventListener("pointercancel", up);
        try {
          if (moved.current) await onRange(r);
        } finally {
          setDrag(null);
        }
      };
    if (!onPick) go(o);
    addEventListener("pointermove", move);
    addEventListener("pointerup", up);
    addEventListener("pointercancel", up);
  };
  return (
    html`
      <div
        class=${"plan" + (small ? " small" : "") + (onRange && !onPick ? " drag" : "")}
        ref=${ref}
        style=${`--c:${color(n.name)}`}
        role="img"
        aria-label=${tr`Addresses of ${n.name}`}
        onPointerDown=${onRange ? down : undefined}
        onClick=${onPick ? tap : undefined}
      >
        ${[...Array(cells).keys()].map((i) => (
          html`<i data-o=${i * per} class=${kind(i * per)}></i>`
        ))}
      </div>
      ${drag && (
        html`<p class="read">
          <b>${ipAt(n, drag[0])}</b> ${tr("to^range")} <b>${ipAt(n, drag[1])}</b>, ${drag[1] - drag[0] + 1} addresses
        </p>`
      )}
    `
  );
}
export const Key = ({ n }) => (
  html`<p class="key" style=${`--c:${color(n.name)}`}>
    <span>
      <i class="sys"></i>router
    </span>
    <span>
      <i class="fixed"></i>reserved
    </span>
    <span>
      <i class="fixed live"></i>connected
    </span>
    <span>
      <i class="pool"></i>DHCP pool
    </span>
    <span>
      <i class="free"></i>free
    </span>
  </p>`
);

// Who has an address, in words.
export function whoAt(doc, n, o, live = []) {
  const w = taken(doc, n).get(o),
    p = pool(n),
    ip = ipAt(n, o),
    l = live.find((x) => x.ip === ip);
  return {
    ip,
    client: w && w.kind === "client" ? w.name : null,
    mac: l && !l.known ? l.mac : null,
    free: isFree(doc, n, o),
    says: w
      ? w.name
      : l
        ? tr`${l.hostname || tr("an unknown device")}, for now`
        : p && o >= p.first && o <= p.last
          ? tr("in the DHCP pool")
          : tr("free"),
  };
}

// --- the patch panel ------------------------------------------------------------------

const H = 58;
export function Panel({ left, right, state, sel, onSel, onFlip, to, back }) {
  const ref = useRef(null),
    w = useWidth(ref),
    s = useSaver(),
    rows = Math.max(left.length, right.length),
    y = (i, n) => (i + 0.5) * ((rows * H) / n);
  const one = left.length === 1,
    cur = one ? left[0].id : sel;
  const cable = (a, b) => {
    const m = w * 0.5;
    return `M0 ${a}C${m} ${a} ${w - m} ${b} ${w} ${b}`;
  };
  return (
    html`
      <div class=${"panel" + (back ? " back" : "")} style=${`--h:${rows * H}px`}>
        <div class="ends l">
          ${left.map((l) => (
            html`<button
              type="button"
              class=${"end" + (cur === l.id ? " on" : "")}
              style=${`--c:${l.c}`}
              aria-pressed=${cur === l.id}
              disabled=${one}
              onClick=${() => onSel && onSel(l.id)}
            >
              <span class="nm">${l.label}</span>
              <i class="jack full"></i>
            </button>`
          ))}
        </div>
        <div class="cables" ref=${ref}>
          ${w > 0 && (
            html`<svg width=${w} height=${rows * H} aria-hidden="true">
              ${left.flatMap((l, i) =>
                right.map((r, j) => {
                  const g = state(l.id, r.id);
                  if (!g || g.self) return null;
                  const d = cable(y(i, left.length), y(j, right.length)),
                    k = l.id + ">" + r.id;
                  return (
                    html`<g key=${k} class=${(cur === l.id ? "cur" : "") + (g.ok ? " in" : "")} style=${`--c:${l.c}`}>
                      <path class="shade" d=${d} pathLength="1" />
                      <path class="wire" d=${d} pathLength="1" />
                      ${g.ex > 0 && html`<path class="part" d=${d} />`}
                    </g>`
                  );
                }),
              )}
            </svg>`
          )}
        </div>
        <div class="ends r">
          ${right.map((r) => {
            const g = state(cur, r.id);
            return !g || g.self ? (
              html`<div class="end self">
                <span class="nm">${r.label}</span>
              </div>`
            ) : (
              html`<div class="end" style=${`--c:${(left.find((l) => l.id === cur) || {}).c}`}>
                <button
                  type="button"
                  role="switch"
                  aria-checked=${g.ok}
                  aria-label=${g.name || r.label}
                  disabled=${s.busy}
                  onClick=${() => s.run(() => onFlip(cur, r.id, !g.ok))}
                >
                  <i class=${"jack" + (g.ok ? " full" : g.ex ? " some" : "")}></i>
                  <span class="nm">
                    ${r.label}
                    <small>${g.says || (g.ok ? tr("allowed") : tr("blocked"))}</small>
                  </span>
                </button>
                ${to && (
                  html`<a class="round" href=${to(cur, r.id)} aria-label=${tr`Exceptions: ${r.label}`}>
                    <${Icon} name="more" />
                  </a>`
                )}
              </div>`
            );
          })}
        </div>
      </div>
      <${Err} onReset=${s.clear}>${s.error}<//>
    `
  );
}

// --- a day, drawn as 24 hours ----------------------------------------------------------

const hm = (m) => `${String(Math.floor(m / 60) % 24).padStart(2, "0")}:${String(m % 60).padStart(2, "0")}`;
export const mins = (t) => {
  const [h, m] = String(t || "").split(":");
  return t ? +h * 60 + +(m || 0) : null;
};
export function Day({ from, to, onChange, c = "var(--ink)", off }) {
  const ref = useRef(null),
    [d, setD] = useState(null),
    [a, b] = d || [mins(from), mins(to)],
    set = a !== null && b !== null;
  const pct = (m) => (m / 1440) * 100,
    spans = !set
      ? []
      : a < b
        ? [[a, b]]
        : [
            [a, 1440],
            [0, b],
          ];
  const down = (e) => {
    if (!onChange) return;
    e.preventDefault();
    const box = ref.current.getBoundingClientRect(),
      at = (ev) => Math.max(0, Math.min(1440, Math.round(((ev.clientX - box.left) / box.width) * 48) * 30));
    const m = at(e),
      far = (x) => Math.min(Math.abs(x - m), 1440 - Math.abs(x - m));
    let r = set ? [a, b] : [m, (m + 60) % 1440],
      end = set ? (far(a) <= far(b) ? 0 : 1) : 1;
    const go = (x) => {
      r = [...r];
      r[end] = x % 1440;
      if (r[0] !== r[1]) setD(r);
    };
    if (set) go(m);
    else setD(r);
    const move = (ev) => go(at(ev)),
      up = async () => {
        removeEventListener("pointermove", move);
        removeEventListener("pointerup", up);
        removeEventListener("pointercancel", up);
        try {
          if (r[0] !== r[1]) await onChange(hm(r[0]), hm(r[1]));
        } finally {
          setD(null);
        }
      };
    addEventListener("pointermove", move);
    addEventListener("pointerup", up);
    addEventListener("pointercancel", up);
  };
  const now = new Date(),
    key = (i) => (e) => {
      const k = { ArrowLeft: -30, ArrowRight: 30 }[e.key];
      if (!k) return;
      e.preventDefault();
      const r = [a, b];
      r[i] = (r[i] + k + 1440) % 1440;
      if (r[0] !== r[1]) onChange(hm(r[0]), hm(r[1]));
    };
  return (
    html`<div class=${"day" + (off ? " off" : "") + (onChange ? " drag" : "")} style=${`--c:${c}`}>
      <div class="track" ref=${ref} onPointerDown=${down}>
        ${spans.map(([x, y]) => (
          html`<i class="span" style=${`left:${pct(x)}%;width:${pct(y - x)}%`}></i>`
        ))}
        <i class="now" style=${`left:${pct(now.getHours() * 60 + now.getMinutes())}%`}></i>
        ${onChange &&
          set &&
          [a, b].map((m, i) => (
            html`<button
              type="button"
              class="grip"
              role="slider"
              aria-label=${i ? tr("Until") : tr("From")}
              aria-valuemin="0"
              aria-valuemax="1439"
              aria-valuenow=${m}
              aria-valuetext=${hm(m)}
              style=${`left:${pct(m)}%`}
              onKeyDown=${key(i)}
            >
              <b>${hm(m)}</b>
            </button>`
          ))}
      </div>
      <div class="hours">
        ${[0, 6, 12, 18, 24].map((x) => (
          html`<span>${x}</span>`
        ))}
      </div>
    </div>`
  );
}

export const Meter = ({ label, part, text, warn }) => (
  html`<div class=${"meter" + (warn ? " warn" : "")}>
    <span>${label}</span>
    <b>${text}</b>
    <i>
      <u style=${`width:${Math.round(Math.min(1, part) * 100)}%`}></u>
    </i>
  </div>`
);
