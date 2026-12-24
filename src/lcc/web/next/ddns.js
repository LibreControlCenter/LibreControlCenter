// Public names that follow the address of the internet line.
import {
  Choice,
  Err,
  Field,
  Pick,
  Remove,
  Switch,
  editSection,
  gateway,
  html,
  saveSecret,
  store,
  toast,
  useSaver,
  useState,
} from "./base.js";
import { lasted } from "./wear.js";
import { tr } from "./lang.js";

const names = () => store.doc.ddns || [];
const now = (name) => ((store.live || {}).ddns || {})[name];
const OTHER = "other";

const stateWords = (x) => {
  const l = now(x.name);
  return !l
    ? tr("not checked yet")
    : l.error
      ? l.error
      : `${l.ip || tr("address")}${l.ago === null ? "" : tr`, sent ${lasted(l.ago)} ago`}`;
};

export const ddnsWords = () => {
  const l = names(),
    bad = l.filter((x) => (now(x.name) || {}).error);
  return !l.length ? tr("none") : bad.length ? tr`${bad[0].name} cannot be updated` : l.map((x) => x.name).join(", ");
};

function Form({ x, done }) {
  const s = useSaver(),
    gw = gateway(),
    [v, setV] = useState({
      service: "",
      name: "",
      zone: "",
      username: "",
      ...x,
      password: "",
      ...(x && x.url ? { service: OTHER } : {}),
    }),
    up = (p) => setV({ ...v, ...p }),
    how = store.schema.ddns[v.service] || { zone: false, user: true },
    cloudflare = v.service.startsWith("cloudflare");
  const keep = () =>
    s.run(async () => {
      if (!v.name || !v.service) throw new Error(tr("A provider and a name are needed."));
      if (how.zone && !v.zone) throw new Error(tr("This provider needs the domain the name is in."));
      if (!x && names().some((y) => y.name === v.name)) throw new Error(tr`${v.name} is there already.`);
      const secret = `ddns_${v.name.replace(/[^a-z0-9]/g, "_")}`,
        has = v.password || (x && x.password);
      if (v.password) await saveSecret(secret, v.password);
      const next = Object.fromEntries(
        Object.entries({
          name: v.name,
          ...(v.service === OTHER ? { url: v.url } : { service: v.service }),
          zone: how.zone && v.zone,
          username: how.user && v.username,
          password: v.password ? { $secret: secret } : has,
          line: v.line === "wan2" && !v.outside && "wan2",
          outside: v.outside,
          ipv6: v.ipv6,
        }).filter(([, y]) => y),
      );
      await editSection("ddns", x ? names().map((y) => (y.name === x.name ? next : y)) : [...names(), next]);
      toast(tr("Saved"));
      done();
    });
  return (
    html`<div class="opt-in">
      <${Pick}
        label="Provider"
        value=${v.service}
        options=${[
          ["", tr("Choose")],
          ...Object.keys(store.schema.ddns)
            .sort((a, b) => a.localeCompare(b))
            .map((k) => [k, k.replace(/-v\d$/, "")]),
          [OTHER, tr("Another one, by its web address")],
        ]}
        onSave=${(service) => up({ service })}
      />
      <${Field} label="Name" value=${v.name} placeholder="home.example.com" onSave=${(y) => up({ name: y.toLowerCase() })} />
      ${how.zone && (
        html`<${Field}
          label="Domain it is in"
          value=${v.zone}
          placeholder="example.com"
          onSave=${(y) => up({ zone: y.toLowerCase() })}
        />`
      )}
      ${v.service === OTHER && (
        html`<${Field}
          label="Web address"
          value=${v.url}
          placeholder="https://…?host=[DOMAIN]&ip=[IP]"
          hint="[DOMAIN], [IP], [USERNAME] and [PASSWORD] are filled in."
          onSave=${(url) => up({ url })}
        />`
      )}
      ${how.user && !cloudflare && html`<${Field} label="User" value=${v.username} onSave=${(username) => up({ username })} />`}
      <${Field}
        label=${how.zone ? tr("API token") : tr("Password or token")}
        type="password"
        value=${v.password}
        placeholder=${x && x.password ? tr("saved") : ""}
        onSave=${(password) => up({ password })}
      />
      <${Choice}
        label="Address"
        value=${v.outside ? "outside" : v.line || "wan"}
        options=${[
          ["wan", gw.wan2 ? tr("First line") : tr("This router")],
          gw.wan2 && ["wan2", tr("Second line")],
          ["outside", tr("Seen from outside")],
        ].filter(Boolean)}
        hint=${
          v.outside
            ? tr("Asked at checkip.dyndns.com. Right behind another router, or for whichever line is in use.")
            : ""
        }
        onSave=${(a) =>
          up(
            a === "outside" ? { outside: true } : { outside: false, line: a, ...(a === "wan2" ? { ipv6: false } : {}) },
          )
        }
      />
      ${gw.wan.ipv6 !== false && (v.outside || v.line !== "wan2") && (
        html`<${Switch} label="IPv6 as well" on=${!!v.ipv6} sub="The router's own address" onSave=${(ipv6) => up({ ipv6 })} />`
      )}
      <${Err} onReset=${s.clear}>${s.error}<//>
      <button type="button" class="btn go wide" disabled=${s.busy} onClick=${keep}>
        Save
      </button>
      ${x && (
        html`<${Remove}
          label="Delete this name"
          sure="It stays at the provider with the last address."
          onDo=${async () => {
            const left = names().filter((y) => y.name !== x.name);
            await editSection("ddns", left.length ? left : null);
            done();
          }}
        />`
      )}
    </div>`
  );
}

export function Ddns() {
  const l = names(),
    [open, setOpen] = useState(l.length ? null : ""),
    done = () => setOpen(null);
  return (
    html`<div class="card">
      <p class="hint">A public name that always leads to this internet line, for VPN and port forwards.</p>
      <div class="opts">
        ${l.map((x) => (
          html`
            <button
              type="button"
              class=${"opt-row" + (open === x.name ? " on" : "")}
              aria-expanded=${open === x.name}
              onClick=${() => setOpen(open === x.name ? null : x.name)}
            >
              <span>
                <b>${x.name}</b>
                <small>${stateWords(x)}</small>
              </span>
              <i class="chev"></i>
            </button>
            ${open === x.name && html`<${Form} x=${x} done=${done} key=${x.name} />`}
          `
        ))}
      </div>
      ${open === "" ? (
        html`<${Form} done=${done} key="new" />`
      ) : (
        html`<button type="button" class="btn" onClick=${() => setOpen("")}>
          Add a name
        </button>`
      )}
    </div>`
  );
}
