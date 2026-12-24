// Finding in a list: type, or pick what it should be narrowed to. What is
// picked stands in the address, so Back and a link bring it along.
import { Icon, here, html, turn, useOpen, useRef, useState } from "./base.js";
import { tr } from "./lang.js";

// ?by:net:lan:at:ap-hall is {net: "lan", at: "ap-hall"}
export const useBy = () => {
  const open = useOpen();
  if (open[0] !== "by") return {};
  /** @type {Record<string, string>} */
  const by = {};
  for (let i = 1; i + 1 < open.length; i += 2) by[open[i]] = open[i + 1];
  return by;
};
export const setBy = (by) => {
  const l = Object.entries(by).filter(([, v]) => v);
  turn(here() + (l.length ? "?by:" + l.flat().map(encodeURIComponent).join(":") : ""));
};

// facets: [[key, "Network", [[value, label, count], …]], …]
export function Find({ q, onQ, by, facets, count, label }) {
  const [open, setOpen] = useState(false),
    ref = useRef(null),
    words = q.trim().toLowerCase(),
    picked = facets.filter(([k]) => by[k]),
    offers = facets
      .filter(([k]) => !by[k])
      .flatMap(([k, t, l]) =>
        l
          .filter(([, x]) => !words || `${t} ${x}`.toLowerCase().includes(words))
          .slice(0, words ? 6 : 5)
          .map((x) => [k, t, ...x]),
      )
      .slice(0, 16),
    pick = (k, v) => {
      onQ("");
      setOpen(false);
      ref.current.blur();
      setBy({ ...by, [k]: v });
    };
  return (
    html`<div class="find" onFocusOut=${(e) => !e.currentTarget.contains(e.relatedTarget) && setOpen(false)}>
      ${picked.map(([k, t, l]) => {
        const x = l.find(([v]) => v === by[k]);
        return (
          html`<button
            type="button"
            class="tok"
            key=${k}
            aria-label=${tr`Without ${t} ${x ? x[1] : by[k]}`}
            onClick=${() => setBy({ ...by, [k]: "" })}
          >
            <span>${t}</span> ${x ? x[1] : by[k]}
            <${Icon} name="x" size="14" />
          </button>`
        );
      })}
      <input
        ref=${ref}
        value=${q}
        aria-label=${label}
        placeholder=${picked.length ? "" : tr("Find or filter")}
        autocomplete="off"
        autocapitalize="off"
        spellcheck=${false}
        onFocus=${() => setOpen(true)}
        onInput=${(e) => {
          onQ(e.target.value);
          setOpen(true);
        }}
        onKeyDown=${(e) => {
          if (e.key === "Escape") setOpen(false);
          if (e.key === "Backspace" && !q && picked.length) setBy({ ...by, [picked.at(-1)[0]]: "" });
        }}
      />
      <span class="dim">${count}</span>
      ${open && offers.length > 0 && (
        html`<div class="offers">
          ${offers.map(([k, t, v, x, n]) => (
            html`<button type="button" key=${k + v} onPointerDown=${(e) => e.preventDefault()} onClick=${() => pick(k, v)}>
              <span>${t}</span>
              <b>${x}</b>
              <span>${n}</span>
            </button>`
          ))}
        </div>`
      )}
    </div>`
  );
}

// The values a facet has among these things, the most common first.
export const counted = (l, value, name = (x) => x) => {
  const m = new Map();
  for (const x of l) {
    const v = value(x);
    if (v) m.set(v, (m.get(v) || 0) + 1);
  }
  return [...m].sort((a, b) => b[1] - a[1]).map(([v, n]) => [v, name(v), n]);
};
