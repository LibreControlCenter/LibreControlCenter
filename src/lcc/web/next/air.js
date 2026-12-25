// What the radios hear. One picture per band: along it the channels, on it
// every Wi-Fi around, as wide as it is and as tall as it is loud.
import { Err, api, edit, editSection, html, items, lasted, store, useApi, useSaver, useState } from "./base.js";
import { tr } from "./lang.js";

const PARTS = {
  "2g": [[2400, 2485]],
  "5g": [
    [5170, 5330],
    [5490, 5730],
    [5735, 5835],
  ],
  "6g": [[5945, 6425]],
};
const FROM = -92,
  TO = -35;
export const crowdWords = (x) => (x < 0.3 ? tr("free") : x < 1 ? tr("light") : x < 2.5 ? tr("busy") : tr("crowded"));
const mhz = (band, ch) => ({ "2g": 2407, "5g": 5000, "6g": 5950 })[band] + 5 * ch;
const loud = (s) => Math.max(0.06, Math.min(1, (s - FROM) / (TO - FROM)));
const count = (n, a, b) => `${n} ${n === 1 ? a : b}`;

function Picture({ r }) {
  const [sel, setSel] = useState(null),
    W = 640,
    H = 262,
    top = 34,
    base = 206,
    gap = 14;
  const heard = r.neighbours,
    parts = PARTS[r.band].filter(
      ([a, b]) =>
        r.channels.some((c) => mhz(r.band, c.channel) > a && mhz(r.band, c.channel) < b) ||
        heard.some((n) => n.span[0] < b && n.span[1] > a),
    );
  const sum = parts.reduce((s, [a, b]) => s + b - a, 0),
    k = (W - gap * (parts.length - 1)) / sum;
  const at = (f) => {
    let x = 0;
    for (const [a, b] of parts) {
      if (f <= b || b === parts.at(-1)[1]) return x + (Math.max(a, Math.min(b, f)) - a) * k;
      x += (b - a) * k + gap;
    }
    return x;
  };
  const hump = ([a, b], s) => {
    const x = at(a),
      y = at(b),
      h = base - loud(s) * (base - top),
      e = Math.min(16, (y - x) / 5);
    return `M${x} ${base}C${x + e / 2} ${base} ${x + e / 2} ${h} ${x + e} ${h}H${y - e}C${y - e / 2} ${h} ${y - e / 2} ${base} ${y} ${base}Z`;
  };
  // Names only where they have room: the loudest of each place.
  const named = [];
  for (const n of heard) {
    const x = (at(n.span[0]) + at(n.span[1])) / 2,
      y = base - loud(n.signal) * (base - top) - 6;
    if (
      y < base - 12 &&
      !named.some((o) => Math.abs(o.x - x) < 200 && Math.abs(o.y - y) < 26) &&
      named.filter((o) => Math.abs(o.x - x) < 200).length < 3
    )
      named.push({ n, x, y });
  }
  // Several lie on top of each other: tapping again goes on to the next.
  const tap = (e) => {
    const l = /** @type {HTMLElement[]} */ (document.elementsFromPoint(e.clientX, e.clientY))
      .filter((x) => x.dataset && x.dataset.n && e.currentTarget.contains(x))
      .map((x) => Number(x.dataset.n));
    setSel(l.length ? l[(l.indexOf(sel) + 1) % l.length] : null);
  };
  const [mx, my] = [at(r.span[0]), at(r.span[1])],
    one = heard[sel];
  return (
    html`<div class="air">
      <svg
        onClick=${tap}
        viewBox=${`0 0 ${W} ${H}`}
        role="img"
        aria-label=${tr`Channel ${r.channel}, ${count(heard.length, tr("other Wi-Fi"), tr("other Wi-Fis"))}`}
      >
        <rect class="own" x=${mx} y="6" width=${my - mx} height=${base - 6} />
        ${parts.map(([a, b]) => (
          html`<line class="floor" x1=${at(a)} x2=${at(a) + (b - a) * k} y1=${base} y2=${base} />`
        ))}
        ${heard.map((n, i) => (
          html`<path
            class=${"hump" + (n.ours ? " ours" : "") + (sel === i ? " on" : "")}
            d=${hump(n.span, n.signal)}
            data-n=${i}
          />`
        ))}
        ${named.map(({ n, x, y }) => (
          html`<text class="who" x=${Math.max(95, Math.min(W - 95, x))} y=${Math.max(20, y)}>
            ${n.ours ? "yours: " : n.foreign ? tr("not yours: ") : ""}
            ${(n.ssid || "hidden").slice(0, 18)}
          </text>`
        ))}
        ${r.channels.map((c) => {
          const f = mhz(r.band, c.channel) - 10,
            x = at(r.band === "2g" ? f + 10 : f + Math.max(20, r.width) / 2);
          return (
            html`<g class=${"ch" + (c.channel === r.suggest ? " best" : "")}>
              <text x=${x} y=${base + 24}>
                ${c.channel}
              </text>
              <text class="w" x=${x} y=${base + 47}>
                ${crowdWords(c.crowd)}
              </text>
            </g>`
          );
        })}
      </svg>
      <p class="hint">
        ${one
          ? `${one.ssid || tr("Hidden name")}: channel ${one.channel}, −${-one.signal} dBm${one.open ? tr(", without a password") : ""}${one.ours ? tr(", one of your access points") : ""}${one.foreign ? tr`, not one of yours (${one.bssid})` : ""}`
          : heard.length
            ? tr`${count(heard.length, tr("Wi-Fi"), tr("Wi-Fis"))} around. Tap one to see which, again for the one below it. The lit part is yours.`
            : tr`No other Wi-Fi heard. The lit part is yours.`}
      </p>
    </div>`
  );
}

function Radio({ r, d, many }) {
  const s = useSaver(),
    best = r.channels.find((c) => c.channel === r.suggest),
    set = store.doc.wifi.radios[r.band] || {},
    own = ((d.radio_settings || {})[r.band] || {}).channel,
    wants = own ?? set.channel ?? "auto",
    weak = best && best.power && r.power && best.power - r.power >= 6;
  const use = () =>
    s.run(() =>
      many
        ? edit("devices", d.name, { [`radio_settings.${r.band}.channel`]: r.suggest })
        : editSection(`wifi.radios.${r.band}.channel`, r.suggest),
    );
  return (
    html`
      <${Picture} r=${r} />
      <p class="strong">
        Channel ${r.channel} is ${crowdWords(r.crowd)}
        ${r.busy !== null && r.busy !== undefined ? tr`, in use ${Math.round(r.busy * 100)} % of the time` : ""}.${" "}
        ${weak
          ? tr`It may only send with ${Math.round(r.power)} dBm there, on ${best.channel} with ${Math.round(best.power)}.` +
            " "
          : ""}
        ${wants === r.suggest
          ? tr`${r.suggest} is chosen and counts once you apply.`
          : best
            ? tr`${best.channel} is ${best.crowd < r.crowd && crowdWords(best.crowd) === crowdWords(r.crowd) ? tr("less so") : crowdWords(best.crowd)}${best.radar ? tr(", but shares the air with weather radar") : ""}.`
            : r.crowd < 0.3
              ? ""
              : tr("No other is clearly better.")}
      </p>
      ${best && wants !== r.suggest && (
        html`<div class="row">
          <button type="button" class="btn" disabled=${s.busy} onClick=${use}>
            Use channel ${r.suggest}
          </button>
        </div>`
      )}
      <${Err} onReset=${s.clear}>${s.error}<//>
      ${r.error && html`<p class="err">This radio could not listen: ${r.error}</p>`}
    `
  );
}

// `band`: its part under that band's settings. Without: the button for all.
export function useAir() {
  const [n, setN] = useState(0),
    [got] = useApi("air", [n]),
    s = useSaver();
  const boxes = items("devices").filter((d) => {
    const l = ((store.live || {}).devices || {})[d.name];
    return Object.keys(d.radios || {}).length || (l && (l.wifi || []).length) || (got || {})[d.name];
  });
  const scan = () =>
    s.run(async () => {
      const r = await Promise.allSettled(
          boxes.map((d) => api("POST", `sites/${store.site}/devices/${encodeURIComponent(d.name)}/air`)),
        ),
        bad = r.map((x, i) => x.status === "rejected" && `${boxes[i].name}: ${x.reason.message}`).filter(Boolean);
      setN((x) => x + 1);
      if (bad.length) throw new Error(bad.join("\n"));
    });
  return { got: got || {}, boxes, scan, s };
}
export function Scan({ air: { got, boxes, scan, s } }) {
  const last = Math.max(0, ...Object.values(got).map((x) => x.at));
  return (
    html`
      <div class="row">
        <button type="button" class="btn" disabled=${s.busy || !boxes.length} onClick=${scan}>
          ${s.busy ? tr("Listening…") : last ? tr("Scan again") : tr("Scan for other Wi-Fis")}
        </button>
      </div>
      <p class="hint">
        ${s.busy
          ? tr("Up to 10 seconds for each band.")
          : last
            ? tr`Last scan ${lasted(Date.now() / 1000 - last)} ago.`
            : tr("Shows who else is on the air and which channel is the emptiest.")}${" "}
        Wi-Fi can stutter while it runs.
      </p>
      <${Err} onReset=${s.clear}>${s.error}<//>
    `
  );
}
export function Air({ air: { got, boxes }, band }) {
  return boxes.flatMap((d) =>
    ((got[d.name] || {}).radios || [])
      .filter((r) => r.band === band)
      .map((r) => (
        html`<div class="heard" key=${d.name}>
          ${boxes.length > 1 && html`<h4>Heard by ${d.title || d.name}</h4>`}
          <${Radio} r=${r} d=${d} many=${boxes.length > 1} />
        </div>`
      )),
  );
}
