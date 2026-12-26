// A site from nothing, and the first contact with its router.
import {
  Choice,
  Err,
  Field,
  Pick,
  api,
  href,
  html,
  loadSite,
  refreshLive,
  set,
  store,
  toast,
  useSaver,
  useState,
  waitJob,
} from "./base.js";
import { ip, useZones } from "./internet.js";
import { tr } from "./lang.js";

const slug = (s) =>
  s
    .toLowerCase()
    .replace(/ä/g, "ae")
    .replace(/ö/g, "oe")
    .replace(/ü/g, "ue")
    .replace(/ß/g, "ss")
    .normalize("NFD")
    .replace(/[^a-z0-9]+/g, "-")
    .replace(/^-+|-+$/g, "")
    .slice(0, 31);

const setUp = async (site, device, host) => {
  const j = await waitJob(await api("POST", `sites/${site}/bootstrap`, { device, host }));
  if (j.state !== "ok") throw new Error(j.error);
};

export function NewSite() {
  const here = Intl.DateTimeFormat().resolvedOptions().timeZone,
    [v, setV] = useState({
      title: "",
      there: true,
      host: "192.168.1.1",
      address: "192.168.1.1/24",
      zonename: here,
      country: ((navigator.language.match(/-([A-Za-z]{2})\b/) || [])[1] || "").toUpperCase(),
      ssid: "",
      key: "",
      password: "",
    }),
    [made, setMade] = useState(null), // the site is there, its router not set up yet
    s = useSaver(),
    zones = useZones(),
    zone = v.zonename in zones ? v.zonename : "UTC",
    up = (k) => (x) => setV({ ...v, [k]: x });
  const go = () =>
    s.run(async () => {
      let id = made;
      if (!id) {
        id = slug(v.title);
        if (!id) throw new Error(tr("It needs a name."));
        if (v.password.length < 8) throw new Error(tr("The password for the devices has at least 8 characters."));
        const got = await api("POST", "sites", {
          id,
          title: v.title.trim(),
          password: v.password,
          address: v.address,
          country: v.country,
          zonename: zone,
          timezone: zones[zone],
          ssid: v.ssid || null,
          key: v.key || null,
          host: v.there ? v.host : null,
        });
        setMade(id);
        if (got.read) await setUp(id, "router", v.host);
      } else await setUp(id, "router", v.host);
      set({ sites: await api("GET", "sites") });
      await loadSite(id);
      location.hash = href("map").slice(1);
      toast(tr`${v.title} is there`);
    });
  return (
    html`<div class="new-site">
      <${Field} label="Name" value=${v.title} placeholder=${tr("Head office")} onSave=${up("title")} />
      <${Choice}
        label="Router"
        value=${v.there}
        options=${[
          [true, tr("On the cable now")],
          [false, tr("Not here yet")],
        ]}
        onSave=${up("there")}
      />
      <p class="hint">
        ${v.there
          ? tr("Fresh from the box with OpenWrt, one of its LAN ports connected to where this controller runs.")
          : tr("Everything can be prepared. The router is set up later, on its own page.")}
      </p>
      ${v.there && html`<${Field} label="Current address" value=${v.host} onSave=${(x) => up("host")(ip(x))} />`}
      <${Field}
        label="Address from then on"
        value=${v.address}
        hint="With the size of its network. The controller has to reach it there."
        onSave=${up("address")}
      />
      <${Field} label="Wi-Fi name" value=${v.ssid} placeholder=${tr("empty: none yet")} onSave=${up("ssid")} />
      ${v.ssid && (
        html`<${Field} label="Wi-Fi password" value=${v.key} placeholder=${tr("empty: one is made up")} onSave=${up("key")} />`
      )}
      <${Field}
        label="Password for the devices"
        type="password"
        value=${v.password}
        hint="For root on their console. Over SSH only the controller's key counts."
        onSave=${up("password")}
      />
      <div class="two">
        <${Pick}
          label="Time zone"
          value=${zone}
          options=${Object.keys(zones).map((z) => [z, z.replaceAll("_", " ")])}
          onSave=${up("zonename")}
        />
        <${Field}
          label="Country"
          value=${v.country}
          placeholder=${tr("Two letters, like DE.")}
          onSave=${(x) => up("country")(x.trim().toUpperCase())}
        />
      </div>
      <${Err} onReset=${s.clear}>${s.error}<//>
      <button type="button" class="btn go wide" disabled=${s.busy} onClick=${go}>
        ${s.busy ? tr("Connecting…") : made ? tr("Set the router up again") : tr("Create the site")}
      </button>
    </div>`
  );
}

/** Instead of everything else, while there is none. */
export const FirstSite = () => (
  html`<div class="locked first">
    <h2>Your first site</h2>
    <p class="hint">A site is one router with its networks, Wi-Fis, access points and switches.</p>
    <${NewSite} />
  </div>`
);

/** On the page of a device that was never set up: the first contact. */
export function FirstContact({ d }) {
  const s = useSaver(),
    [host, setHost] = useState("192.168.1.1");
  return (
    html`<div class="replaced new-site">
      <h4>Not set up yet</h4>
      <p>Fresh from the box with OpenWrt, one of its LAN ports connected to where this controller runs.</p>
      <${Field} label="Current address" value=${host} onSave=${(x) => setHost(ip(x))} />
      <button
        type="button"
        class="btn"
        disabled=${s.busy}
        onClick=${() =>
          s.run(async () => {
            await setUp(store.site, d.name, host);
            await refreshLive();
            toast(tr`${d.name} is set up`);
          })
        }
      >
        ${s.busy ? tr("Connecting…") : tr("Set it up")}
      </button>
      <${Err} onReset=${s.clear}>${s.error}<//>
    </div>`
  );
}
