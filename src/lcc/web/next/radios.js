// The radios the Wi-Fis share.
import { Choice, Field, Pick, Switch, editSection, get, html, item, save, store, useState } from "./base.js";
import { Air, Scan, useAir } from "./air.js";
import { BAND } from "./join.js";
import { Sheet } from "./parts.js";
import { tr } from "./lang.js";

const WIDTHS = {
  "2g": ["HE20", "HE40", "EHT20", "EHT40", "HT20", "HT40"],
  "5g": ["HE20", "HE40", "HE80", "HE160", "EHT80", "EHT160", "VHT80"],
  "6g": ["HE80", "HE160", "EHT160", "EHT320"],
  "60g": ["NOHT"],
};

const EVERY = {
  "2g": [1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13],
  "5g": [
    36, 40, 44, 48, 52, 56, 60, 64, 100, 104, 108, 112, 116, 120, 124, 128, 132, 136, 140, 144, 149, 153, 157, 161, 165,
  ],
  "6g": [...Array(24).keys()].map((i) => 1 + i * 4),
  "60g": [1, 2, 3, 4],
};

const POWER = [
  [undefined, tr("As much as is allowed")],
  [20, tr("20 dBm, a lot")],
  [17, tr("17 dBm, half of that")],
  [14, tr("14 dBm, a quarter")],
  [10, tr("10 dBm, a tenth")],
  [5, tr("5 dBm, one room")],
];

export const CHANNELS = { "2g": [1, 6, 11], "5g": [36, 52, 100, 116, 132, 149], "6g": [5, 37, 69], "60g": [2] };

export const radioWords = (r) =>
  tr`channel ${r.channel ?? "auto"}, ${String(r.htmode || "").replace(/\D/g, "") || "?"} MHz`;

export { BAND };

export function RadioSheet({ band }) {
  const r = store.doc.wifi.radios[band];
  return (
    html`<${Sheet} title=${tr`${BAND[band]} radio`}>
      <${Choice}
        label="Channel"
        value=${r.channel ?? "auto"}
        options=${[...new Set(["auto", ...CHANNELS[band], r.channel ?? "auto"])].map((c) => [
          c,
          c === "auto" ? tr("Automatic") : String(c),
        ])}
        onSave=${(v) => editSection(`wifi.radios.${band}.channel`, v)}
      />
      <${Pick}
        label="Any other channel"
        value=""
        options=${[
          ["", tr("Pick one")],
          ...EVERY[band].filter((c) => !CHANNELS[band].includes(c)).map((c) => [c, String(c)]),
        ]}
        onSave=${(v) => v && editSection(`wifi.radios.${band}.channel`, v)}
        hint=${
          band === "5g"
            ? tr(
                "52 and up share the air with weather radar, so the Wi-Fi can take minutes to come up. From 149 on, much of Europe allows a tenth of the power.",
              )
            : ""
        }
      />
      <${Pick}
        label="Standard and width"
        value=${r.htmode}
        options=${WIDTHS[band].map((w) => [
          w,
          `${/EHT/.test(w) ? "Wi-Fi 7" : /HE/.test(w) ? "Wi-Fi 6" : /VHT/.test(w) ? "Wi-Fi 5" : "Wi-Fi 4"}, ${w.replace(/\D/g, "") || "?"} MHz`,
        ])}
        onSave=${(v) => editSection(`wifi.radios.${band}.htmode`, v)}
      />
      <${Pick} label="Power" value=${r.power} options=${POWER} onSave=${(v) => editSection(`wifi.radios.${band}.power`, v)} />
      ${store.doc.devices
        .filter((d) => d.role !== "switch" && (!Object.keys(d.radios || {}).length || d.radios[band]))
        .map((d) => (
          html`<${Own} d=${d} band=${band} key=${d.name} />`
        ))}
    <//>`
  );
}

// One box that does it differently from the others.
function Own({ d, band }) {
  const o = get(d, `radio_settings.${band}`) || {},
    many = store.doc.devices.length > 1,
    [open, setOpen] = useState(["channel", "htmode", "power"].some((k) => o[k] !== undefined && o[k] !== null));
  const set = (p) =>
    save((doc) => {
      const x = item("devices", d.name, doc),
        all = (x.radio_settings ||= {}),
        v = { ...(all[band] || {}), ...p };
      for (const k of Object.keys(v)) if (v[k] === undefined || v[k] === false) delete v[k];
      if (Object.keys(v).length) all[band] = v;
      else delete all[band];
      if (!Object.keys(all).length) delete x.radio_settings;
      return [{ op: "put", collection: "devices", key: d.name, value: x }];
    }, `${BAND[band]} on ${d.name}`);
  return (
    html`<div class="also">
      <${Switch} label=${tr`${BAND[band]} on ${d.name}`} on=${!o.off} onSave=${(v) => set({ off: !v })} />
      ${many && !o.off && !open && (
        html`<div class="row">
          <button type="button" class="btn small" onClick=${() => setOpen(true)}>
            Other settings than the rest
          </button>
        </div>`
      )}
      ${many && !o.off && open && (
        html`
          <div class="two">
            <${Pick}
              label="Its channel"
              value=${o.channel}
              options=${[
                [undefined, tr("Like the others")],
                ["auto", tr("Automatic")],
                ...EVERY[band].map((c) => [c, String(c)]),
              ]}
              onSave=${(v) => set({ channel: v })}
            />
            <${Pick}
              label="Its power"
              value=${o.power}
              options=${[[undefined, tr("Like the others")], ...POWER.slice(1)]}
              onSave=${(v) => set({ power: v })}
            />
          </div>
          <${Pick}
            label="Its standard and width"
            value=${o.htmode}
            options=${[[undefined, tr("Like the others")], ...WIDTHS[band].map((w) => [w, w])]}
            onSave=${(v) => set({ htmode: v })}
          />
        `
      )}
    </div>`
  );
}

export function Radios() {
  const air = useAir(),
    l = Object.keys(store.doc.wifi.radios),
    [band, setBand] = useState(l[0]);
  return (
    html`
      <div class="seg fit-in" role="group" aria-label="Band">
        ${l.map((b) => (
          html`<button type="button" aria-pressed=${b === band} onClick=${() => setBand(b)}>
            ${BAND[b]}
          </button>`
        ))}
      </div>
      <${Air} air=${air} band=${band} />
      <${Scan} air=${air} />
      <${RadioSheet} band=${band} key=${band} />
      <${Country} />
    `
  );
}

export const Country = () => (
  html`<${Field}
    label="Country"
    value=${store.doc.wifi.country}
    hint="Two letters. Decides which channels and how much power are allowed."
    onSave=${(v) => {
      if (!/^[A-Za-z]{2}$/.test(v)) throw new Error(tr("Two letters, like DE."));
      return editSection("wifi.country", v.toUpperCase());
    }}
  />`
);
