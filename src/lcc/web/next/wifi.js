// The sheets of a Wi-Fi: the one there is, and a new one.
import {
  Choice,
  Err,
  Field,
  Items,
  Remove,
  Switch,
  closeSheet,
  color,
  edit,
  href,
  html,
  item,
  items,
  netOpts,
  nick,
  over,
  save,
  saveSecret,
  store,
  switchWifi,
  toast,
  useApi,
  useSaver,
  useState,
  whoName,
  whos,
  line,
  turn,
} from "./base.js";
import { AUTH, BAND, Disturbs, Hours, Join, Login, WHAT, bands, checkKey, checkSsid, makeKey } from "./join.js";
import { isEnterprise, onAir, slug } from "./net.js";
import { Sheet } from "./parts.js";
import { withRadius } from "./radius.js";
import { fromServer, tr } from "./lang.js";

// One with a switch of its own goes on and off on the spot, and shows what the
// devices do. The others are part of the site and wait for an apply.
function OnOff({ w, count }) {
  const [want, setWant] = useState(null),
    air = onAir(store.live, w);
  if (!w.toggle || w.enabled === false)
    return (
      html`<${Switch}
        label="On"
        on=${w.enabled !== false}
        sub=${
          w.enabled !== false && (w.hours || []).length && air === false ? tr("Off right now by its schedule") : count
        }
        onSave=${(v) => edit("wlans", w.id, { enabled: v ? undefined : false })}
      />`
    );
  const flip = async (v) => {
    setWant(v);
    try {
      await switchWifi(w, v);
    } finally {
      setWant(null);
    }
  };
  return (
    html`
      <${Switch}
        label="On"
        on=${want ?? air === true}
        sub=${
          want !== null
            ? want
              ? tr("Switching on…")
              : tr("Switching off…")
            : air === null
              ? tr("No device answers, so nobody knows")
              : count
        }
        hint="Counts at once, without an apply."
        onSave=${flip}
      />
      <${Disturbs} w=${w} />
    `
  );
}

// Who may join it, how many, and where it is sent.
function Door({ w, set }) {
  const boxes = store.doc.devices.filter((d) => d.role !== "switch").map((d) => d.name),
    door = (w.only || []).length ? "only" : (w.never || []).length ? "never" : "all",
    [pick, setPick] = useState(null),
    how = pick || door,
    listed = (how === "only" ? w.only : w.never) || [];
  return (
    html`<div class="also">
      <h4>Access list (MAC)</h4>
      <${Choice}
        label="Which devices may join"
        value=${how}
        options=${[
          ["all", tr("All")],
          ["only", tr("Allow list")],
          ["never", tr("Deny list")],
        ]}
        onSave=${async (v) => {
          setPick(v);
          if (v === "all") {
            await set({ only: undefined, never: undefined });
            setPick(null);
          }
        }}
        hint=${
          how === "only" ? tr("A device that makes up a new address does not get in until you add that one too.") : ""
        }
      />
      ${how !== "all" && (
        html`<${Items}
          label=${how === "only" ? tr("Allowed") : tr("Denied")}
          value=${listed}
          show=${whoName}
          options=${whos(false)}
          placeholder="Pick a client or group"
          onSave=${async (v) => {
            await set({
              only: how === "only" && v.length ? v : undefined,
              never: how === "never" && v.length ? v : undefined,
            });
            setPick(v.length ? null : how);
          }}
        />`
      )}
      <${Field}
        label="Client limit"
        value=${w.max_clients}
        mode="numeric"
        placeholder="no limit"
        hint="Per radio."
        onSave=${(v) => {
          if (v && !(+v >= 1 && +v <= 512)) throw new Error(tr("A number from 1 to 512."));
          return set({ max_clients: v ? +v : undefined });
        }}
      />
      ${boxes.length > 1 && (
        html`<${Choice}
          label="Access points"
          multi
          value=${(w.devices || []).length ? w.devices : boxes}
          options=${boxes.map((b) => [b, b])}
          onSave=${(v) => {
            if (!v.length) throw new Error(tr("At least one has to send it. To have none, switch the Wi-Fi off."));
            return set({ devices: v.length === boxes.length ? undefined : v });
          }}
        />`
      )}
    </div>`
  );
}

// How it behaves on the air.
function OnAir({ w, set }) {
  return (
    html`<div class="also">
      <h4>Radio and roaming</h4>
      <${Choice}
        label="Protected management frames (802.11w)"
        value=${w.ieee80211w ?? null}
        options=${[
          [null, tr("Automatic")],
          [0, tr("Off")],
          [1, tr("If possible")],
          [2, tr("Required")],
        ].filter(([v]) => v !== 0 || !/^wpa3|^sae|^owe/.test(w.encryption || "sae-mixed"))}
        hint=${
          /^wpa3|^sae|^owe/.test(w.encryption || "sae-mixed")
            ? tr("WPA3 needs them.")
            : tr("Some old devices only join when they are off.")
        }
        onSave=${(v) => set({ ieee80211w: v ?? undefined })}
      />
      <${Switch}
        label="Client isolation"
        sub="Clients on this Wi-Fi cannot reach each other"
        on=${w.isolate}
        onSave=${(v) => set({ isolate: v || undefined })}
      />
      <${Switch}
        label="Fast roaming"
        sub=${
          isEnterprise(w) ? tr("802.11k and v. Not r, so that a revoked user cannot roam on") : tr("802.11r, k and v")
        }
        on=${w.fast_roaming}
        onSave=${(v) => set({ fast_roaming: v || undefined })}
      />
      <${Field}
        label="MQTT switch"
        value=${w.toggle}
        placeholder="none"
        hint=${
          (w.hours || []).length
            ? tr("A switch replaces the schedule below.")
            : tr("A name under which this Wi-Fi can be switched on and off over MQTT, e.g. from Home Assistant.")
        }
        onSave=${(v) =>
          set({
            toggle: v || undefined,
            ...(v ? { hours: undefined } : {}),
            ...(v ? {} : { initially_disabled: undefined }),
          })
        }
      />
      ${w.toggle && html`<${Disturbs} w=${w} />`}
      ${w.toggle && (
        html`<${Switch}
          label="Starts switched off"
          on=${w.initially_disabled}
          onSave=${(v) => set({ initially_disabled: v || undefined })}
        />`
      )}
    </div>`
  );
}

// Allowed, and still not a good idea. Only for who may see how it is secured.
function Advice({ w }) {
  const [got] = useApi("advice", [JSON.stringify(w)]);
  return (Array.isArray(got) ? got : [])
    .filter((x) => x.collection === "wlans" && x.id === w.id)
    .map((x) => (
      html`<p class="hint warn" key=${x.what}>
        ${fromServer(x.text)}
      </p>`
    ));
}

export function WlanSheet({ id }) {
  const w = item("wlans", id);
  if (!w)
    return (
      html`<${Sheet} title="Wi-Fi">
        <p class="hint">This Wi-Fi is gone.</p>
      <//>`
    );
  const set = (p) => edit("wlans", w.id, p);
  const on = ((store.live || {}).clients || []).filter((c) => c.via && c.via.ssid === w.ssid).length;
  const here = ((store.live || {}).clients || []).filter((c) => c.via && c.via.ssid === w.ssid);
  return (
    html`<${Sheet} title=${w.ssid} c=${color(w.network)}>
      <${OnOff} w=${w} count=${store.live ? tr`${on} connected right now` : ""} />
      ${here.length > 0 && (
        html`<div class="chips">
          ${here.map((c) => (
            html`<a class="chip link-chip" href=${c.known ? href("devices", c.name) : over("add-device", c.mac)} key=${c.mac}>
              ${c.known ? nick(c.name) : c.hostname || tr("unknown")}
            </a>`
          ))}
        </div>`
      )}
      <${Field} label="Name (SSID)" value=${w.ssid} onSave=${(v) => set({ ssid: checkSsid(v) })} />
      <${Advice} w=${w} />
      <${Login} w=${w} key=${w.id} />
      ${!isEnterprise(w) && html`<${Join} w=${w} key=${w.id + w.ssid + JSON.stringify(w.key)} />`}
      <${Choice}
        label="Network"
        value=${w.network}
        options=${netOpts()}
        onSave=${async (v) => {
          await set({ network: v });
          turn(line("wifi", w.id));
        }}
      />
      <${Choice}
        label="Bands"
        multi
        value=${w.bands}
        options=${bands().map((b) => [b, BAND[b]])}
        onSave=${(v) => {
          if (!v.length) throw new Error(tr("At least one band."));
          return set({ bands: v });
        }}
      />
      <${Switch}
        label="Hidden"
        sub="The name is not broadcast"
        on=${w.hidden}
        onSave=${(v) => set({ hidden: v || undefined })}
      />
      <${Door} w=${w} set=${set} />
      <${OnAir} w=${w} set=${set} />
      <${Hours} w=${w} />
      <${Remove}
        label=${tr`Delete ${w.ssid}`}
        sure="Clients on it lose their connection when you apply this."
        onDo=${async () => {
          closeSheet();
          await save([{ op: "remove", collection: "wlans", key: w.id }], `Remove Wi-Fi ${w.ssid}`);
        }}
      />
    <//>`
  );
}

export function NewWlan({ network }) {
  const [v, setV] = useState({ ssid: "", key: "", auth: "personal", network: network || items("networks")[0].name }),
    s = useSaver(),
    up = (p) => setV({ ...v, ...p });
  const add = () =>
    s.run(async () => {
      checkSsid(v.ssid);
      if (v.auth === "personal") checkKey(v.key);
      let id = slug(v.ssid);
      while (item("wlans", id)) id += "_2";
      const radius = v.auth === "enterprise" ? await withRadius() : () => [];
      if (v.auth === "personal") await saveSecret(`wifi_${id}`, v.key);
      await save(
        (doc) => [
          ...radius(doc),
          {
            op: "put",
            collection: "wlans",
            key: id,
            value: {
              id,
              ssid: v.ssid,
              network: v.network,
              bands: bands(),
              ...{
                personal: { key: { $secret: `wifi_${id}` } },
                enterprise: { encryption: "wpa3-mixed" },
                owe: { encryption: "owe" },
                open: { encryption: "none" },
              }[v.auth],
            },
          },
        ],
        `Add Wi-Fi ${v.ssid}`,
      );
      toast(tr`${v.ssid} added`);
      turn(line("wifi", id));
    });
  return (
    html`<${Sheet} title="New Wi-Fi" c=${color(v.network)}>
      <${Field} label="Name (SSID)" value=${v.ssid} onSave=${(x) => up({ ssid: x && checkSsid(x) })} />
      <${Choice}
        label="Authentication"
        value=${v.auth}
        options=${AUTH}
        onSave=${(auth) => up({ auth })}
        hint=${WHAT[v.auth]}
      />
      ${v.auth === "personal" && (
        html`<${Field} label="Password" value=${v.key} onSave=${(x) => up({ key: x && checkKey(x) })}>
          <div class="row">
            <button type="button" class="btn small" onClick=${() => up({ key: makeKey() })}>
              Generate
            </button>
          </div>
        <//>`
      )}
      <${Choice} label="Network" value=${v.network} options=${netOpts()} onSave=${(x) => up({ network: x })} />
      <${Err}>${s.error}<//>
      <button type="button" class="btn go wide" disabled=${s.busy} onClick=${add}>
        Add Wi-Fi
      </button>
    <//>`
  );
}
