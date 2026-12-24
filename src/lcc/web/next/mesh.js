// Access points that hang on the others by radio instead of a cable.
import { Choice, Items, Switch, editSection, html, save, saveSecret, store, useSaver } from "./base.js";
import { BAND } from "./join.js";
import { random } from "./radius.js";
import { tr } from "./lang.js";

const link = () => (store.doc.wifi || {}).mesh || null;
const boxes = () => store.doc.devices.filter((d) => d.role !== "switch");
const inIt = (m) => boxes().filter((d) => !(m.devices || []).length || m.devices.includes(d.name));
const heard = (name) => (((store.live || {}).devices || {})[name] || {}).mesh;

export function meshWords() {
  const m = link();
  if (!m) return tr("off");
  const l = inIt(m),
    alone = l.filter((d) => heard(d.name) && !heard(d.name).length);
  return alone.length && l.length > 1
    ? tr`${alone[0].name} hears nobody`
    : tr`${l.length} devices, ${BAND[m.band || "5g"]}`;
}

// Everybody has to meet on one channel, and none a radar can chase them from.
const FIXED = { "2g": 6, "5g": 36, "6g": 37 };
const stays = (band, c) => typeof c === "number" && !(band === "5g" && c >= 52 && c <= 144);

const put = (patch, words) =>
  save((doc) => {
    const w = doc.wifi;
    w.mesh = { ...(w.mesh || { key: { $secret: "mesh_key" } }), ...patch };
    if (!(w.mesh.devices || []).length) delete w.mesh.devices;
    const band = w.mesh.band || "5g",
      r = w.radios[band];
    if (r && !stays(band, r.channel ?? "auto")) r.channel = FIXED[band];
    return [{ op: "section", section: "wifi", value: w }];
  }, words);

export function Mesh() {
  const m = link(),
    s = useSaver(),
    band = (m && m.band) || "5g",
    radios = Object.keys(store.doc.wifi.radios).filter((b) => FIXED[b]);
  const turn = async (on) => {
    if (!on) return editSection("wifi.mesh", null);
    await saveSecret("mesh_key", random());
    return put(radios.includes("5g") ? {} : { band: radios[0] }, tr("Link access points by radio"));
  };
  return (
    html`
      <p class="hint">
        For an access point no cable leads to. Set it up on a cable and apply, then put it where it is to stay.
      </p>
      <${Switch} label="Link access points by radio" on=${!!m} onSave=${turn} />
      ${m && (
        html`
          <${Choice}
            label="Band"
            value=${band}
            options=${radios.map((b) => [b, BAND[b]])}
            hint=${tr`Channel ${store.doc.wifi.radios[band].channel}, the same on all of them.`}
            onSave=${(v) => put({ band: v }, tr("Band of the link by radio"))}
          />
          <${Items}
            label="Only these"
            value=${m.devices}
            options=${boxes().map((d) => [d.name, d.name])}
            placeholder="Everybody"
            onSave=${(devices) => put({ devices }, tr("Who is linked by radio"))}
          />
          <div class="also">
            <h4>Now</h4>
            <div class="opts">
              ${inIt(m).map((d) => (
                html`<div class="opt-row" key=${d.name}>
                  <span>
                    <b>${d.name}</b>
                    <small>${hears(heard(d.name))}</small>
                  </span>
                </div>`
              ))}
            </div>
          </div>
          <div class="row">
            <button
              type="button"
              class="btn small"
              disabled=${s.busy}
              onClick=${() => s.run(() => saveSecret("mesh_key", random()))}
            >
              New key for the link
            </button>
          </div>
        `
      )}
    `
  );
}

const hears = (l) =>
  !l
    ? tr("Not known yet")
    : !l.length
      ? tr("Hears nobody")
      : l
          .map(
            (x) =>
              `${x.device} ${x.signal} dBm${x.signal > -65 ? "" : x.signal > -75 ? tr(", weak") : tr(", too weak")}`,
          )
          .join(", ");
