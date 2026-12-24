// How a client gets into a Wi-Fi, and when the Wi-Fi is on.
import {
  Choice,
  Err,
  Pick,
  Secret,
  Switch,
  api,
  color,
  dflt,
  edit,
  html,
  item,
  save,
  saveSecret,
  store,
  toast,
  useSaver,
  useState,
  gateway,
  line,
} from "./base.js";
import { hasLogins, loginLink, loginTitle, loginsOf } from "./logins.js";
import { disturbed, isEnterprise, isWpa2 } from "./net.js";
import { Day } from "./parts.js";
import { NewServer, servers, withRadius } from "./radius.js";
import { DAYS } from "./rulepart.js";
import { tr } from "./lang.js";

export const BAND = { "2g": tr("2.4 GHz"), "5g": "5 GHz", "6g": "6 GHz", "60g": "60 GHz" };

// What a client has to show, and the protocols each way can use.
export const AUTH = [
  ["personal", tr("Password")],
  ["enterprise", "802.1X"],
  ["owe", tr("Enhanced open")],
  ["open", tr("Open^auth")],
];

export const WHAT = {
  personal: tr("WPA-Personal: a password for everybody, and one of their own for some if you like."),
  enterprise: tr("WPA-Enterprise: a certificate or a user name for each, checked by a RADIUS server."),
  owe: tr("No password, but encrypted (OWE). Older devices cannot join."),
  open: tr("No password and no encryption. Anybody nearby can read along."),
};

const PROTOCOL = {
  personal: [
    ["sae", "WPA3"],
    ["sae-mixed", tr("WPA3 and WPA2")],
    ["psk2+ccmp", "WPA2"],
    ["psk2", tr("WPA2, also with TKIP")],
    ["psk-mixed", tr("WPA2 and WPA, for very old devices")],
  ],
  enterprise: [
    ["wpa3", "WPA3"],
    ["wpa3-mixed", tr("WPA3 and WPA2")],
    ["wpa2+ccmp", "WPA2"],
  ],
};

export const authOf = (w) =>
  w.encryption === "owe" ? "owe" : w.encryption === "none" ? "open" : isEnterprise(w) ? "enterprise" : "personal";

export const securityWords = (w) => {
  const a = authOf(w),
    p = (PROTOCOL[a] || []).find(([k]) => k === (w.encryption || dflt("Wlan", "encryption")));
  return a === "open"
    ? "open"
    : a === "owe"
      ? tr("enhanced open")
      : `${p ? p[1].split(",")[0] : ""} ${a === "enterprise" ? "Enterprise" : "Personal"}`;
};

export const checkKey = (v) => {
  const n = new TextEncoder().encode(v).length;
  if ((n < 8 || n > 63) && !/^[0-9a-f]{64}$/i.test(v)) throw new Error(tr("8 to 63 characters."));
  return v;
};

export const makeKey = () => {
  const abc = "abcdefghijkmnpqrstuvwxyz23456789",
    r = crypto.getRandomValues(new Uint8Array(16));
  return [...r].map((x, i) => (i && i % 4 === 0 ? "-" : "") + abc[x % 32]).join("");
};

export const checkSsid = (v) => {
  const b = new TextEncoder().encode(v).length;
  if (!b || b > 32) throw new Error(tr("1 to 32 characters."));
  return v;
};

export const bands = () => Object.keys((store.doc.wifi || {}).radios || {});

// How a client proves who it is.
export function Join({ w }) {
  const s = useSaver(),
    [got, setGot] = useState(null);
  if (got)
    return (
      html`<div class="qr">
        <p class="strong">Scan this with the camera to join ${got.ssid}.</p>
        <div dangerouslySetInnerHTML=${{ __html: got.qr }}></div>
        ${got.password && (
          html`<p>
            or type <b class="pass">${got.password}</b>
          </p>`
        )}
        <button type="button" class="btn small" onClick=${() => setGot(null)}>
          Done
        </button>
      </div>`
    );
  return (
    html`
      <div class="row">
        <button
          type="button"
          class="btn small"
          disabled=${s.busy}
          onClick=${() => s.run(async () => setGot(await api("POST", `sites/${store.site}/wlans/${w.id}/join`)))}
        >
          QR code to join
        </button>
      </div>
      <${Err} onReset=${s.clear}>${s.error}<//>
    `
  );
}

// --- when it is on --------------------------------------------------------------------

export const hoursWords = (w) =>
  (w.hours || [])
    .map(
      (h) =>
        `${h.start === h.stop ? tr("all day") : tr`${h.start} to ${h.stop}^time`}${
          (h.days || []).length && h.days.length < 7
            ? tr` on ${DAYS.filter(([k]) => h.days.includes(k))
                .map(([, l]) => l)
                .join(", ")}`
            : ""
        }`,
    )
    .join(tr(" and "));

export const Disturbs = ({ w }) => {
  const l = disturbed(store.doc, w);
  return (
    l.length > 0 && (
      html`<p class="hint">
        Each time it goes on or off, WPA3 and 802.1X clients on ${l.join(tr(" and "))} have to join again. They do that by themselves, within half a minute.
      </p>`
    )
  );
};

export function Hours({ w }) {
  const l = w.hours || [],
    s = useSaver(),
    put = (hours) =>
      edit(
        "wlans",
        w.id,
        hours.length ? { hours, toggle: undefined, initially_disabled: undefined } : { hours: undefined },
      ),
    at = (i, p) =>
      put(
        l.map((h, k) => {
          if (k !== i) return h;
          const x = { ...h, ...p };
          if (!(x.days || []).length || x.days.length === 7) delete x.days;
          return x;
        }),
      );
  const zone = ((store.doc.system || {}).zonename || "UTC").replace("_", " ");
  return (
    html`<div class="also">
      <h4>Schedule</h4>
      <${Switch}
        label="Only at certain hours"
        sub=${
          l.length
            ? tr`Off outside of them. The access point's clock counts (${zone})`
            : w.toggle
              ? tr`Instead of the MQTT switch ${w.toggle}`
              : tr("Goes on and off by itself")
        }
        on=${l.length > 0}
        onSave=${(v) => {
          return put(v ? [{ start: "07:00", stop: "22:00" }] : []);
        }}
      />
      ${l.map((h, i) => (
        html`<div class="window" key=${i}>
          <${Day}
            from=${h.start}
            to=${h.start === h.stop ? "24:00" : h.stop}
            c=${color(w.network)}
            onChange=${(start, stop) => at(i, { start, stop })}
          />
          <${Choice}
            label=${(h.days || []).length ? tr("On these days") : tr("Every day, or only on")}
            multi
            value=${h.days || []}
            options=${DAYS}
            onSave=${(days) => at(i, { days })}
            hint=${
              (h.days || []).length && h.start > h.stop ? tr("The hours after midnight belong to the day before.") : ""
            }
          />
          <div class="row">
            ${h.start !== h.stop && (
              html`<button
                type="button"
                class="btn small"
                onClick=${() => s.run(() => at(i, { start: "00:00", stop: "00:00" }))}
              >
                All day
              </button>`
            )}
            ${l.length > 1 && (
              html`<button type="button" class="btn small" onClick=${() => s.run(() => put(l.filter((_, k) => k !== i)))}>
                Remove these hours
              </button>`
            )}
          </div>
        </div>`
      ))}
      ${l.length > 0 && html`<${Disturbs} w=${w} />`}
      ${l.length > 0 && (
        html`<div class="row">
          <button
            type="button"
            class="btn small"
            onClick=${() => s.run(() => put([...l, { start: "09:00", stop: "23:00", days: ["sat", "sun"] }]))}
          >
            More hours
          </button>
        </div>`
      )}
      <${Err} onReset=${s.clear}>${s.error}<//>
    </div>`
  );
}

export function Login({ w }) {
  const s = useSaver(),
    auth = authOf(w),
    [adding, setAdding] = useState(false),
    set = (p) => edit("wlans", w.id, p),
    have = w.ppsk || isEnterprise(w) ? loginsOf(w).length : 0,
    six = w.bands.includes("6g");
  const drop = { ppsk: undefined, radius: undefined, assign_network: undefined };
  const change = async (to) => {
    if (to === "open" || to === "owe") return set({ ...drop, encryption: to === "open" ? "none" : "owe" });
    if (to === "personal") {
      if (!w.key) await saveSecret(`wifi_${w.id}`, makeKey());
      await set({ ...drop, encryption: "sae-mixed", ...(w.key ? {} : { key: { $secret: `wifi_${w.id}` } }) });
      return w.key ? undefined : toast(tr("A random password is set. Pick your own below"));
    }
    const add = await withRadius();
    return save((doc) => {
      const ops = add(doc),
        x = item("wlans", w.id, doc);
      delete x.ppsk;
      delete x.radius;
      delete x.ieee80211w;
      x.encryption = "wpa3-mixed";
      return [...ops, { op: "put", collection: "wlans", key: w.id, value: x }];
    }, `${w.ssid}: 802.1X`);
  };
  const own = (on) => {
    const bands = w.bands.filter((b) => b !== "6g");
    if (on && !bands.length)
      throw new Error(tr("This Wi-Fi is on 6 GHz only, which has no WPA2. Give it another band first."));
    return set(
      on
        ? { ppsk: true, ...(isWpa2(w) ? {} : { encryption: "psk2+ccmp" }), ...(six ? { bands } : {}) }
        : { ppsk: undefined, assign_network: undefined },
    );
  };
  const swap = [
    !isWpa2(w) && tr("WPA2, because WPA3 knows only one password"),
    six && tr("no 6 GHz, which has WPA3 only"),
  ].filter(Boolean);
  return (
    html`
      <${Choice} label="Authentication" value=${auth} options=${AUTH} onSave=${change} hint=${WHAT[auth]} />
      ${PROTOCOL[auth] && (
        html`<${Pick}
          label="Protocol"
          value=${w.encryption || dflt("Wlan", "encryption")}
          options=${PROTOCOL[auth]}
          onSave=${(v) => set({ encryption: v })}
        />`
      )}
      ${auth === "personal" && (
        html`
          <${Secret}
            label="Password"
            node=${w.key}
            name=${`wifi_${w.id}`}
            check=${checkKey}
            make=${makeKey}
            onName=${(key) => set({ key })}
            hint="Everyone on it has to type the new one after you apply."
          />
          <${Switch}
            label="Individual passwords (PPSK)"
            sub="More passwords beside this one, each for a person or a device and each to be revoked alone"
            on=${w.ppsk}
            onSave=${own}
            hint=${
              w.ppsk
                ? have
                  ? tr`Switching it off stops ${have > 1 ? tr`all ${have}` : tr("the one there is")}.`
                  : ""
                : swap.length
                  ? tr`It changes this Wi-Fi to ${swap.join(tr(", and "))}.`
                  : ""
            }
          />
        `
      )}
      ${auth === "enterprise" && (
        html`
          <${Pick}
            label="RADIUS server"
            value=${w.radius || ""}
            options=${[
              ["", tr`Built in, on ${gateway().name}`],
              ...servers().map((r) => [r.name, `${r.name}, ${r.address}`]),
              ["+", tr("Another one…")],
            ]}
            onSave=${async (v) => {
              if (v === "+") {
                setAdding(true);
                throw new Error(tr("Fill in the server below."));
              }
              if (v) return set({ radius: v });
              const add = await withRadius();
              return save((doc) => {
                const ops = add(doc),
                  x = item("wlans", w.id, doc);
                delete x.radius;
                return [...ops, { op: "put", collection: "wlans", key: w.id, value: x }];
              }, `${w.ssid}: built-in RADIUS`);
            }}
            hint=${
              w.radius ? tr("Users and certificates are kept there.") : tr("Installs FreeRADIUS there, about 2 MB.")
            }
          />
          ${adding && (
            html`<${NewServer}
              onDone=${(name) => {
                setAdding(false);
                s.run(() => set({ radius: name }));
              }}
            />`
          )}
          <a class="link" href=${line("radius")}>
            Servers and certificate authority
          </a>
        `
      )}
      ${(w.ppsk || auth === "enterprise") && (
        html`<${Switch}
          label="Network per user (dynamic VLAN)"
          sub=${
            w.radius
              ? tr("The RADIUS server can send a VLAN with each login")
              : tr`${auth === "enterprise" ? tr("A user") : tr("A password")} can lead to another network than this Wi-Fi's`
          }
          on=${w.assign_network}
          onSave=${(v) => set({ assign_network: v || undefined })}
        />`
      )}
      ${hasLogins(w) && (
        html`<a class="btn" href=${loginLink(w)}>
          ${loginTitle(w)}
          ${have ? `, ${have}` : ""}
        </a>`
      )}
      <${Err} onReset=${s.clear}>${s.error}<//>
    `
  );
}
