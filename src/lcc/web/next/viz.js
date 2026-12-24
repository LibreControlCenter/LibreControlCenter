// The drawings. Ink for what is, a network's own colour for what is in it, red for what is broken, amber for what wants a
// look. Each is drawn from what the devices or the records say; what is not
// known is not drawn.
import { html, useRef, useState } from "./base.js";
import { useWidth } from "./parts.js";
import { loc, tr } from "./lang.js";

// Something that fills the width there is, drawn at the size it has on the screen.
export function Fit({ children, label, h, cls = "", role }) {
  const ref = useRef(null),
    w = useWidth(ref);
  return (
    html`<div class=${"fit " + cls} ref=${ref} style=${h ? `min-height:${h}px` : ""}>
      ${w > 0 && (
        html`<${Draw} w=${w} h=${h} label=${label} role=${role}>
          ${children(w)}
        <//>`
      )}
    </div>`
  );
}
const Draw = ({ w, h, label, role = "img", children }) => (
  html`<svg width=${w} height=${h} viewBox=${`0 0 ${w} ${h}`} role=${role} aria-label=${label}>
    ${children}
  </svg>`
);

const curve = (v, w, h) => {
  const m = Math.max(...v) || 1;
  return v.map((x, i) => `${((i / (v.length - 1)) * w).toFixed(1)},${(h - 1 - (x / m) * (h - 3)).toFixed(1)}`);
};
export function Spark({ v, w = 72, h = 18, c, label = tr("last 24 hours") }) {
  if (!v || !v.some(Boolean)) return html`<svg width=${w} height=${h} aria-hidden="true"></svg>`;
  const p = curve(v, w, h);
  return (
    html`<${Draw} w=${w} h=${h} label=${label}>
      <g class=${c ? "spark-c" : ""} style=${c ? `--c:${c}` : ""}>
        <path class="v-soft" d=${`M0,${h} L${p.join(" L")} L${w},${h}Z`} />
        <polyline class="v-line" points=${p.join(" ")} />
      </g>
    <//>`
  );
}

// How well it is heard, in four bars.
export const Bars = ({ dbm }) => {
  const n = dbm > -58 ? 4 : dbm > -67 ? 3 : dbm > -75 ? 2 : 1,
    tone = n === 1 ? "v-bad" : n === 2 ? "v-warn" : "v-ink";
  return (
    html`<${Draw} w="19" h="14" label=${`${dbm} dBm`}>
      ${[0, 1, 2, 3].map((i) => (
        html`<rect x=${i * 5} y=${10 - i * 3.3} width="3.4" height=${4 + i * 3.3} rx="1" class=${i < n ? tone : "v-off"} />`
      ))}
    <//>`
  );
};

// The bands a Wi-Fi is sent on.
export const Bands = ({ on, all, c = "var(--ink)" }) => (
  html`<${Draw} w=${all.length * 22} h="16" label=${on.join(", ") + " GHz"}>
    ${all.map((x, i) => (
      html`
        <rect
          x=${i * 22 + 0.5}
          y=".5"
          width="20"
          height="15"
          rx="3"
          style=${`--c:${c}`}
          class=${on.includes(x) ? "v-c" : "v-line0"}
        />
        <text x=${i * 22 + 10.5} y="12" text-anchor="middle" class=${on.includes(x) ? "v-rev" : "v-dimt small"}>
          ${x}
        </text>
      `
    ))}
  <//>`
);

// How strong a sign-in is: one is weak, two is good, three is strong.
export const Strong = ({ n }) => (
  html`<${Draw} w="31" h="8" label=${["none", tr("weak"), tr("good"), tr("strong")][n]}>
    ${[0, 1, 2].map((i) => (
      html`<rect x=${i * 11} width="9" height="8" rx="2" class=${i < n ? (n === 1 ? "v-warn" : "v-ink") : "v-off"} />`
    ))}
  <//>`
);

// When something was there and when it was gone: [[from, to], …] in seconds.
export function Uptime({ since, until, gone, w = 150 }) {
  const n = 48,
    d = (until - since) / n,
    out = (i) => gone.some(([a, b]) => a < since + (i + 1) * d && (b ?? until) > since + i * d);
  return (
    html`<${Draw} w=${w} h="12" label=${gone.length ? tr("with gaps") : tr("without a gap")}>
      ${[...Array(n).keys()].map((i) => (
        html`<rect x=${(i * w) / n} width=${w / n - 1} height="12" rx="1" class=${out(i) ? "v-bad" : "v-mark"} />`
      ))}
    <//>`
  );
}

const cutTo = (t, px) =>
  String(t).length * 7.6 > px ? String(t).slice(0, Math.max(3, Math.floor(px / 7.6) - 1)) + "…" : t;

// One way through the network, step by step, and where it ends.
export const Way = ({ steps, c = "var(--ink)" }) => (
  html`<${Fit} h=${62} label=${steps.map((s) => s.t).join(", ")} cls="way">
    ${(W) => {
      const n = steps.length,
        x = (i) => 10 + (i * (W - 20)) / (n - 1),
        end = (i) => (i === 0 ? "start" : i === n - 1 ? "end" : "middle"),
        at = (i) => (i === 0 ? 0 : i === n - 1 ? W : x(i)),
        cut = steps.findIndex((s) => s.cut),
        past = (i) => cut >= 0 && i > cut;
      return (
        html`
          ${steps.slice(1).map((_, i) => (
            html`<line
              x1=${x(i)}
              x2=${x(i + 1)}
              y1="14"
              y2="14"
              style=${`--c:${c}`}
              class=${"v-way" + (past(i + 1) ? " v-cut" : cut === i + 1 || cut < 0 ? " c" : "")}
            />`
          ))}
          ${steps.map((s, i) =>
            s.cut ? (
              html`
                <circle cx=${x(i)} cy="14" r="10" class="v-bad" />
                <path d=${`M${x(i) - 4},10 l8,8 m0,-8 l-8,8`} class="v-x" />
              `
            ) : (
              html`<circle
                cx=${x(i)}
                cy="14"
                r="6"
                style=${`--c:${c}`}
                class=${past(i) ? "v-line0 v-page" : i === 0 ? "v-c" : "v-ink"}
              />`
            ),
          )}
          ${steps.map((s, i) => (
            html`
              <text x=${at(i)} y="41" text-anchor=${end(i)} class=${s.cut ? "v-badt" : i === 0 ? "v-b" : ""}>
                ${cutTo(s.t, W / n + 12)}
              </text>
              <text x=${at(i)} y="57" text-anchor=${end(i)} class="v-dimt">
                ${cutTo(s.s || "", W / n + 12)}
              </text>
            `
          ))}
        `
      );
    }}
  <//>`
);

// The site as it is plugged together. A thicker line is more traffic, a bigger
// dot more clients. `rows`: {id, name, n, off, bps, href}, `hub` the router.
export function Topo({ hub, rows, off, small }) {
  const rowH = 30,
    H = Math.max(86, rows.length * rowH + 14);
  return (
    html`<${Fit} h=${H} label="The network" cls="topo" role="group">
      ${(W) => {
        const narrow = small || W < 480,
          cy = H / 2,
          x0 = narrow ? 34 : W * 0.24,
          x1 = narrow ? W * 0.44 : W * 0.6,
          top = (H - rows.length * rowH) / 2,
          y = (i) => top + i * rowH + rowH / 2,
          most = Math.max(1, ...rows.map((r) => r.bps || 0)),
          bend = (a, b, c, d) => `M${a},${b} C${(a + c) / 2},${b} ${(a + c) / 2},${d} ${c},${d}`;
        return (
          html`
            <path class=${"v-link" + (off ? " v-cut" : "")} stroke-width=${off ? 2 : 6} d=${`M0,${cy} L${x0},${cy}`} />
            ${!narrow && (
              html`<text x="0" y=${cy - 12} class=${off ? "v-badt" : "v-dimt"}>
                ${off ? tr("Internet down") : tr("Internet")}
              </text>`
            )}
            ${rows.map((r, i) => (
              html`<path
                key=${r.id}
                class=${"v-link" + (r.off ? " v-cut" : r.c ? " c" : "")}
                style=${r.c ? `--c:${r.c}` : ""}
                stroke-width=${r.off ? 1.5 : 1.5 + 5 * Math.sqrt((r.bps || 0) / most)}
                d=${bend(x0, cy, x1, y(i))}
              />`
            ))}
            <a href=${hub.href} class="v-node">
              <rect x=${x0 - 22} y=${cy - 22} width="44" height="44" class="v-hit" />
              <rect x=${x0 - 11} y=${cy - 11} width="22" height="22" rx="5" class=${hub.off ? "v-bad" : "v-ink"} />
              <text x=${x0} y=${cy + 29} text-anchor="middle">
                ${cutTo(hub.name, narrow ? 76 : 140)}
              </text>
            </a>
            ${rows.map((r, i) => (
              html`<a href=${r.href} class="v-node" key=${"n" + r.id}>
                <rect x=${x1 - 14} y=${y(i) - rowH / 2} width=${W - x1 + 14} height=${rowH} class="v-hit" />
                <circle
                  cx=${x1}
                  cy=${y(i)}
                  r=${r.off ? 5 : Math.min(12, 3 + Math.sqrt(r.n) * 1.55)}
                  style=${r.c ? `--c:${r.c}` : ""}
                  class=${r.off ? "v-bad" : r.c ? "v-c" : r.n ? "v-ink" : "v-mark"}
                />
                <text x=${x1 + 19} y=${y(i) + 5} class=${r.off ? "v-badt" : ""}>
                  ${cutTo(r.name, W - x1 - 54)}
                </text>
                <text x=${W} y=${y(i) + 5} text-anchor="end" class=${r.off ? "v-badt" : "v-dimt"}>
                  ${r.off ? tr("off") : r.n}
                </text>
              </a>`
            ))}
          `
        );
      }}
    <//>`
  );
}

// Who was refused on the way to where, as streams. pairs: [[from, to, times], …]
export function Flow({
  pairs,
  h = 124,
  onPick,
  name = (x) => x,
  tint = /** @type {(n: string) => string} */ (() => ""),
}) {
  if (!pairs.length) return html`<p class="hint">Nothing was refused.</p>`;
  const sum = pairs.reduce((a, p) => a + p[2], 0),
    side = (k) => {
      const m = {};
      pairs.forEach((p) => (m[p[k]] = (m[p[k]] || 0) + p[2]));
      const l = Object.entries(m).sort((a, b) => b[1] - a[1]),
        gap = 8,
        room = h - gap * (l.length - 1),
        min = 14,
        big = l.filter(([, v]) => (v / sum) * room > min),
        left = room - min * (l.length - big.length),
        all = big.reduce((a, [, v]) => a + v, 0) || 1;
      let y = 0;
      /** @type {Record<string, any>} */
      const out = {};
      for (const [n, v] of l) {
        const t = (v / sum) * room > min ? (v / all) * left : min;
        out[n] = { y, h: t, v, used: 0 };
        y += t + gap;
      }
      return [out, y - gap];
    };
  /** @type {any} */
  const [from, h1] = side(0);
  /** @type {any} */
  const [to, h2] = side(1);
  const H = Math.ceil(Math.max(h1, h2, 30)),
    press = (f, t) => (onPick ? { onClick: () => onPick(f, t) } : {});
  return (
    html`<${Fit} h=${H} label="Who was refused on the way to where" cls="flow">
      ${(W) => {
        const x1 = 84,
          x2 = W - 84,
          mid = (x1 + x2) / 2;
        Object.values({ ...from }).forEach((r) => (r.used = 0));
        Object.values({ ...to }).forEach((r) => (r.used = 0));
        const sorted = [...pairs].sort((a, b) => from[a[0]].y - from[b[0]].y || to[a[1]].y - to[b[1]].y);
        return (
          html`
            ${sorted.map(([f, t, v]) => {
              const a = from[f],
                b = to[t],
                d1 = (v / a.v) * a.h,
                d2 = (v / b.v) * b.h,
                y1 = a.y + a.used,
                y2 = b.y + b.used;
              a.used += d1;
              b.used += d2;
              return (
                html`<path
                  class=${"v-flow" + (tint(f) ? " c" : "")}
                  style=${tint(f) ? `--c:${tint(f)}` : ""}
                  key=${f + ">" + t}
                  ...${press(f, t)}
                  d=${`M${x1},${y1} C${mid},${y1} ${mid},${y2} ${x2},${y2} L${x2},${y2 + d2} C${mid},${y2 + d2} ${mid},${y1 + d1} ${x1},${y1 + d1}Z`}
                >
                  <title>
                    ${name(f)} to ${name(t)}: ${v.toLocaleString(loc)} refused
                  </title>
                </path>`
              );
            })}
            ${[
              [from, x1 - 4, x1 - 11, "end", 0],
              [to, x2, x2 + 11, "start", 1],
            ].map(([l, x, tx, end, k]) =>
              Object.entries(l).map(([n, r]) => (
                html`<g class="v-node" key=${k + n} ...${press(k ? null : n, k ? n : null)}>
                  <rect x=${k ? x : 0} y=${r.y - 4} width="84" height=${r.h + 8} class="v-hit" />
                  <rect
                    x=${x}
                    y=${r.y}
                    width="4"
                    height=${r.h}
                    rx="1"
                    style=${`--c:${tint(n) || "var(--ink)"}`}
                    class="v-c"
                  />
                  <text x=${tx} y=${r.y + r.h / 2 + 5} text-anchor=${end}>
                    ${cutTo(name(n), 76)}
                  </text>
                </g>`
              )),
            )}
          `
        );
      }}
    <//>`
  );
}

const hm = (t) => new Date(t * 1000).toLocaleTimeString(loc, { hour: "2-digit", minute: "2-digit" });
const day = (t) => new Date(t * 1000).toLocaleDateString(loc, { weekday: "short", day: "numeric" });

// A strip of time. `data` are the values from `since` in steps; with `onPick` a
// part of it can be marked, by dragging along it. `parts` are [colour, values]
// and lie on each other in the columns; what they leave open is grey. What goes up and down belongs
// to the page: only sideways means the strip.
export function Strip({ data, parts = [], c = "", since, step, h = 60, line, gone = [], say, picked, onPick, label }) {
  const ref = useRef(null),
    [at, setAt] = useState(null),
    [drag, setDrag] = useState(null),
    n = data.length,
    until = since + n * step,
    top = Math.max(1, ...data) * 1.05,
    long = until - since > 2 * 86400,
    spot = (e) => {
      const b = ref.current.getBoundingClientRect();
      return Math.max(0, Math.min(n - 1, Math.floor(((e.clientX - b.left) / b.width) * n)));
    },
    mark = drag ? [Math.min(...drag), Math.max(...drag) + 1] : picked ? picked.map((t) => (t - since) / step) : null;
  const move = (e) => {
    const i = spot(e);
    setAt(i);
    if (drag) setDrag([drag[0], i]);
  };
  const up = () => {
    if (drag && onPick)
      onPick(drag[0] === drag[1] ? null : [since + Math.min(...drag) * step, since + (Math.max(...drag) + 1) * step]);
    setDrag(null);
  };
  return (
    html`<div class="time">
      <div
        ref=${ref}
        style=${`height:${h}px`}
        onPointerMove=${move}
        onPointerDown=${(e) => {
          if (!onPick) return setAt(spot(e));
          e.currentTarget.setPointerCapture(e.pointerId);
          const i = spot(e);
          setAt(i);
          setDrag([i, i]);
        }}
        onPointerUp=${up}
        onPointerCancel=${() => setDrag(null)}
        onPointerLeave=${() => setAt(null)}
      >
        <${Fit} h=${h} label=${label}>
          ${(W) => {
            const x = (i) => (i / n) * W,
              y = (v) => h - (v / top) * (h - 2),
              t = (s) => Math.max(0, Math.min(W, ((s - since) / (until - since)) * W)),
              pts = data.map((v, i) => `${(x(i) + W / n / 2).toFixed(1)},${y(v).toFixed(1)}`);
            return (
              html`
                ${line ? (
                  html`
                    <path
                      class="v-soft"
                      d=${`M${pts[0].split(",")[0]},${h} L${pts.join(" L")} L${pts.at(-1).split(",")[0]},${h}Z`}
                    />
                    <polyline class="v-line" points=${pts.join(" ")} />
                  `
                ) : (
                  data.map((v, i) => (
                    html`<rect
                      x=${x(i) + 0.5}
                      width=${Math.max(1, W / n - 1)}
                      y=${y(v)}
                      height=${v ? Math.max(1.5, h - y(v)) : 0}
                      class=${c ? "v-c" : "v-mark"}
                      style=${c ? `--c:${c}` : ""}
                    />`
                  ))
                )}
                ${data.map((v, i) => {
                  let sum = 0;
                  return parts.map(([tone, l]) => {
                    const from = y(sum);
                    sum += l[i];
                    const tall = from - y(sum);
                    return (
                      tall > 0.3 && (
                        html`<rect
                          x=${x(i) + 0.5}
                          width=${Math.max(1, W / n - 1)}
                          y=${y(sum)}
                          height=${tall}
                          class="v-c"
                          style=${`--c:${tone}`}
                        />`
                      )
                    );
                  });
                })}
                <line x1="0" x2=${W} y1=${h - 0.5} y2=${h - 0.5} class="v-grid" />
                ${gone.map(([a, b]) => (
                  html`<rect x=${t(a)} width=${Math.max(3, t(b ?? until) - t(a))} y=${h - 5} height="5" class="v-bad" />`
                ))}
                ${mark && (
                  html`<rect x=${x(mark[0])} width=${Math.max(2, x(mark[1]) - x(mark[0]))} y="0" height=${h} class="v-picked" />`
                )}
                ${at !== null && html`<line x1=${x(at + 0.5)} x2=${x(at + 0.5)} y1="0" y2=${h} class="v-hair" />`}
              `
            );
          }}
        <//>
      </div>
      ${at !== null && at < n && (
        html`<p class="tip" style=${`left:${Math.max(16, Math.min(84, ((at + 0.5) / n) * 100))}%`}>
          <b>${say(data[at], at)}</b>
          <br />
          ${long ? day(since + at * step) + " " : ""}
          ${hm(since + at * step)} ${tr("to^range")} ${hm(since + (at + 1) * step)}
        </p>`
      )}
      <p class="ax">
        ${[0, 0.25, 0.5, 0.75]
          .map((f) => (long ? day : hm)(since + f * (until - since)))
          .map((x, i, l) => (
            html`<span>${x === l[i - 1] ? "" : x}</span>`
          ))}
        <span>now</span>
      </p>
    </div>`
  );
}
