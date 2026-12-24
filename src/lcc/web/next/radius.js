// RADIUS: the server built into the router, other people's, and the
// certificate authority the certificates come from.
import {
  Err,
  Field,
  Icon,
  Num,
  Remove,
  Secret,
  dflt,
  editSection,
  html,
  items,
  save,
  saveSecret,
  store,
  toast,
  useApi,
  useSaver,
  useState,
  gateway,
} from "./base.js";
import { isEnterprise, slug } from "./net.js";
import { Table, asksOwn, ownDoors, saveCa } from "./logins.js";
import { tr } from "./lang.js";

export const random = () => {
  const abc = "abcdefghijkmnpqrstuvwxyzABCDEFGHJKLMNPQRSTUVWXYZ23456789";
  return [...crypto.getRandomValues(new Uint8Array(32))].map((x) => abc[x % abc.length]).join("");
};
const address = (v) => {
  if (!/^(\d{1,3}(\.\d{1,3}){3}|[0-9a-f:]*:[0-9a-f:]*)$/i.test(v)) throw new Error(tr("An address like 10.0.0.9."));
  return v;
};
export const servers = (d = store.doc) => (d.wifi || {}).radius_servers || [];
const asking = (name) => items("wlans").filter((w) => isEnterprise(w) && (w.radius || "") === name);
export const radiusWords = () => {
  const own = store.doc.radius ? "built-in" : "",
    l = servers().map((x) => x.name);
  return [own, ...l].filter(Boolean).join(", ") || tr("not used");
};

// Makes the built-in server exist, in the change that first needs it.
export async function withRadius() {
  if (store.doc.radius) return () => [];
  if (!(store.secrets.find((x) => x.name === "radius_secret") || {}).set) await saveSecret("radius_secret", random());
  return (doc) => {
    doc.radius = {
      secret: { $secret: "radius_secret" },
      hostname: `radius.${((doc.dns || {}).domain || dflt("Dns", "domain") || "lan").toLowerCase()}`,
    };
    return [{ op: "section", section: "radius", value: doc.radius }];
  };
}

function Built() {
  const r = store.doc.radius,
    gw = gateway().name,
    s = useSaver(),
    used = items("wlans").filter(asksOwn);
  const [ca] = useApi(r ? "credentials/authority" : null, [!!r]),
    [v, setV] = useState({ name: "", address: "", secret: "" }),
    l = (r || {}).clients || [];
  if (!r)
    return (
      html`
        <p class="hint">
          Checks users and certificates for 802.1X on ${gw} itself. It comes with FreeRADIUS, about 2 MB of storage and 10 MB of memory, and is set up by itself when a Wi-Fi asks for it.
        </p>
        <div>
          <button
            type="button"
            class="btn"
            disabled=${s.busy}
            onClick=${() =>
              s.run(async () => {
                const add = await withRadius();
                await save((doc) => add(doc), "Set up the RADIUS server");
              })
            }
          >
            Set it up now
          </button>
        </div>
        <${Err}>${s.error}<//>
      `
    );
  const add = () =>
    s.run(async () => {
      if (!v.name || !v.address || !v.secret) throw new Error(tr("It needs all three."));
      const name = `radius_client_${slug(v.name)}`;
      await saveSecret(name, v.secret);
      await editSection("radius.clients", [...l, { name: v.name, address: v.address, secret: { $secret: name } }]);
      setV({ name: "", address: "", secret: "" });
    });
  return (
    html`
      <${Table}
        rows=${[
          [tr("Runs on"), gw],
          [tr("Used by"), [...used.map((w) => w.ssid), ...ownDoors()].join(", ") || tr("no Wi-Fi yet")],
          [tr("Methods"), "EAP-TLS, PEAP, TTLS"],
          ca && [tr("Revoked certificates"), String(ca.revoked)],
        ]}
      />
      <${Field}
        label="Server name"
        value=${r.hostname}
        hint="Stands in the server's certificate. Devices compare it, nobody looks it up. After a change every device needs the new name."
        onSave=${(x) => editSection("radius.hostname", x.toLowerCase())}
      />
      <div>
        <h4>Certificate authority</h4>
        ${ca ? (
          html`
            <p class="hint print">SHA-256 ${ca.fingerprint}</p>
            <div class="opts">${saveCa(ca.ca, `${store.site}-ca`)}</div>
          `
        ) : (
          html`<p class="hint">…</p>`
        )}
      </div>
      <div>
        <h4>Other equipment that may ask it</h4>
        <p class="hint">
          Switches with 802.1X ports, access points of another make, a VPN server. The access points here are in by themselves.
        </p>
        ${l.map((c) => (
          html`<div class="opt" key=${c.name}>
            <span>
              <b>${c.name}</b>
              <small>${c.address}</small>
            </span>
            <button
              type="button"
              class="more"
              aria-label=${tr`Remove ${c.name}`}
              onClick=${() =>
                s.run(() =>
                  editSection(
                    "radius.clients",
                    l.filter((x) => x.name !== c.name),
                  ),
                )
              }
            >
              <${Icon} name="x" size="20" />
            </button>
          </div>`
        ))}
        <div class="in-sheet pad">
          <div class="two">
            <${Field} label="Name" value=${v.name} placeholder="switch-1" onSave=${(name) => setV({ ...v, name })} />
            <${Field}
              label="Address"
              value=${v.address}
              placeholder="10.0.0.9"
              onSave=${(x) => setV({ ...v, address: x && address(x) })}
            />
          </div>
          <${Field} label="Shared secret" type="password" value=${v.secret} onSave=${(secret) => setV({ ...v, secret })} />
          <${Err} onReset=${s.clear}>${s.error}<//>
          <div>
            <button type="button" class="btn" disabled=${s.busy || !v.name || !v.address || !v.secret} onClick=${add}>
              Add
            </button>
          </div>
        </div>
      </div>
      <div class="also">
        <${Secret}
          label="Secret between it and the access points"
          node=${r.secret}
          name="radius_secret"
          onName=${(x) => editSection("radius.secret", x)}
          hint="Made up by itself. There is no need to know it."
        />
        ${!used.length && !l.length && (
          html`<${Remove}
            label="Take the server out"
            sure="FreeRADIUS stops. Users and certificates stay on the controller."
            onDo=${() => editSection("radius", undefined)}
          />`
        )}
      </div>
    `
  );
}

const setServer = (name, p) =>
  save((doc) => {
    const l = servers(doc),
      x = l.find((q) => q.name === name);
    for (const [k, v] of Object.entries(p))
      if (v === undefined) delete x[k];
      else x[k] = v;
    return [{ op: "section", section: "wifi", value: doc.wifi }];
  }, `Change RADIUS server ${name}`);
function Outside({ r }) {
  const used = asking(r.name);
  return (
    html`<div class="opt-in">
      <${Field} label="Address" value=${r.address} onSave=${(v) => setServer(r.name, { address: address(v) })} />
      <div class="two">
        <${Num} label="Port" min="1" max="65535" value=${r.port ?? 1812} onSave=${(v) => setServer(r.name, { port: v })} />
        <${Field}
          label="Accounting port"
          value=${r.accounting_port}
          placeholder="off"
          mode="numeric"
          onSave=${(v) => {
            if (v && !(+v >= 1 && +v <= 65535)) throw new Error(tr("1 to 65535. The usual one is 1813."));
            return setServer(r.name, { accounting_port: v ? +v : undefined });
          }}
        />
      </div>
      <${Secret}
        label="Shared secret"
        node=${r.secret}
        name=${`radius_${slug(r.name)}`}
        onName=${(secret) => setServer(r.name, { secret })}
      />
      ${used.length ? (
        html`<p class="hint">Used by ${used.map((w) => w.ssid).join(", ")}.</p>`
      ) : (
        html`<${Remove}
          label="Remove"
          sure="No Wi-Fi uses it."
          onDo=${() =>
            save((doc) => {
              doc.wifi.radius_servers = servers(doc).filter((x) => x.name !== r.name);
              if (!doc.wifi.radius_servers.length) delete doc.wifi.radius_servers;
              return [{ op: "section", section: "wifi", value: doc.wifi }];
            }, `Remove RADIUS server ${r.name}`)
          }
        />`
      )}
    </div>`
  );
}

// A server elsewhere: Active Directory, a cloud directory, another FreeRADIUS.
export function NewServer({ onDone }) {
  const [v, setV] = useState({ name: "", address: "", port: 1812, secret: "" }),
    s = useSaver(),
    up = (p) => setV({ ...v, ...p });
  const add = () =>
    s.run(async () => {
      if (!v.name || !v.address || !v.secret) throw new Error(tr("Name, address and shared secret are needed."));
      if (servers().some((x) => x.name === v.name)) throw new Error(tr`${v.name} is already taken.`);
      const key = `radius_${slug(v.name)}`;
      await saveSecret(key, v.secret);
      await save((doc) => {
        doc.wifi.radius_servers = [
          ...servers(doc),
          { name: v.name, address: v.address, ...(v.port === 1812 ? {} : { port: v.port }), secret: { $secret: key } },
        ];
        return [{ op: "section", section: "wifi", value: doc.wifi }];
      }, `Add RADIUS server ${v.name}`);
      toast(tr`${v.name} added`);
      onDone && onDone(v.name);
    });
  return (
    html`<div class="opt-in">
      <${Field} label="Name" value=${v.name} placeholder="Head office" onSave=${(name) => up({ name })} />
      <div class="two">
        <${Field}
          label="Address"
          value=${v.address}
          placeholder="10.0.0.9"
          onSave=${(x) => up({ address: x && address(x) })}
        />
        <${Num} label="Port" min="1" max="65535" value=${v.port} onSave=${(port) => up({ port })} />
      </div>
      <${Field} label="Shared secret" type="password" value=${v.secret} onSave=${(secret) => up({ secret })} />
      <${Err} onReset=${s.clear}>${s.error}<//>
      <button type="button" class="btn go wide" disabled=${s.busy} onClick=${add}>
        Add server
      </button>
    </div>`
  );
}

export function Radius() {
  const [open, setOpen] = useState(null),
    Row = (id, icon, label, says, body) => (
      html`<div key=${id}>
        <button
          type="button"
          class=${"opt-row" + (open === id ? " on" : "")}
          aria-expanded=${open === id}
          onClick=${() => setOpen(open === id ? null : id)}
        >
          <span>
            <b>${label}</b>
            <small>${says}</small>
          </span>
          <i class="chev"></i>
        </button>
        ${open === id && body()}
      </div>`
    );
  return (
    html`
      <h3>Built-in server</h3>
      <${Built} />
      <div class="also">
        <h3>External servers</h3>
        <p class="hint">For logins that are kept elsewhere: Active Directory, a cloud directory, another FreeRADIUS.</p>
        <div class="opts">
          ${servers().map((r) =>
            Row(
              r.name,
              "nas",
              r.name,
              `${r.address}:${r.port ?? 1812}${
                asking(r.name).length
                  ? `, ${asking(r.name)
                      .map((w) => w.ssid)
                      .join(", ")}`
                  : ""
              }`,
              () => html`<${Outside} r=${r} />`,
            ),
          )}
          ${store.doc.wifi &&
            Row("new", "plus", tr("Add a server"), tr("address and shared secret"), () => (
              html`<${NewServer} onDone=${() => setOpen(null)} />`
            ))}
        </div>
      </div>
    `
  );
}
