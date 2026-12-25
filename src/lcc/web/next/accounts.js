// Who may come in: the way in, the accounts, and what everybody did.
import {
  Choice,
  Err,
  Field,
  Remove,
  api,
  html,
  me,
  set,
  setToken,
  store,
  toast,
  useEffect,
  useSaver,
  useState,
} from "./base.js";
import { CODE, again, box } from "./mine.js";
import { loc, tr, wrong } from "./lang.js";
import { can, enter } from "./passkey.js";

const ROLES = { look: tr("Only look"), everyday: tr("Everyday"), everything: tr("Everything") };
const WHAT = {
  look: tr("Sees the site and changes nothing."),
  everyday: tr(
    "Devices, groups, bans, logins for people and the hours of a Wi-Fi. Not the firewall, the networks or the router.",
  ),
  everything: tr("The whole site."),
};
const placeName = (id) => (id === "*" ? tr("all sites") : (store.sites.find((s) => s.id === id) || { name: id }).name);
const rightsWords = (r) =>
  Object.entries(r)
    .map(([s, role]) => tr`${ROLES[role]} on ${placeName(s)}`)
    .join(", ");

// Why the company's login did not let somebody in: it comes back in the address.
const refused = location.hash.match(/^#not-in\/(.*)/);
export const cameBack = location.hash === "#in";
if (refused || cameBack) history.replaceState(null, "", location.pathname + location.search);

/** Back from the company's login: the session is waiting, for this browser alone. */
export const comeIn = async () => setToken((await api("POST", "oidc/in", {})).token);

export function SignIn() {
  const [name, setName] = useState(""),
    [password, setPassword] = useState(""),
    [code, setCode] = useState(null),
    [ways, setWays] = useState({ password: true }),
    s = useSaver();
  useEffect(() => {
    api("GET", "login/ways").then(setWays, () => {});
  }, []);
  const go = (e) => {
    e.preventDefault();
    s.run(async () => {
      const got = await api("POST", "login", { name: name.trim(), password, ...(code ? { code } : {}) });
      if (got.code) return setCode("");
      setToken(got.token);
      return again();
    });
  };
  const passkey = ways.passkey && can() && code === null && (
    html`<button
      type="button"
      class="btn wide"
      disabled=${s.busy}
      onClick=${() =>
        s.run(async () => {
          setToken((await enter()).token);
          again();
        })
      }
    >
      Sign in with a passkey
    </button>`
  );
  const company = ways.company && code === null && (
    html`
      <a class="btn go wide" href=${new URL("../api/oidc/login", new URL(".", location.href)).href}>
        ${ways.company}
      </a>
      ${refused && html`<${Err}>${tr`That did not work: ${wrong(decodeURIComponent(refused[1]))}.`}<//>`}
    `
  );
  if (!ways.password)
    return (
      html`<div class="locked">
        <h2>Sign in</h2>
        ${company}
      </div>`
    );
  return (
    html`<form class="locked" onSubmit=${go}>
      <h2>${code === null ? tr("Sign in") : tr("Second factor")}</h2>
      ${company}
      ${code === null ? (
        html`
          ${box(tr("Name"), name, setName, { autocomplete: "username", autocapitalize: "off", spellcheck: false })}
          ${box(tr("Password"), password, setPassword, { type: "password", autocomplete: "current-password" })}
        `
      ) : (
        html`
          ${box(tr("Code"), code, setCode, CODE)}
          <p class="hint">From the app on your phone, or one of your spare codes.</p>
        `
      )}
      <${Err}>${s.error}<//>
      <button
        type="submit"
        class=${"btn wide" + (company ? "" : " go")}
        disabled=${s.busy || !name || !password || code === ""}
      >
        ${s.busy ? tr("Signing in…") : tr("Sign in")}
      </button>
      ${passkey}
    </form>`
  );
}

export async function signOut() {
  await api("POST", "logout", {});
  setToken("");
  again();
}

function Form({ u, onDone }) {
  const mine = me().homeassistant,
    first = !me().accounts,
    was = u ? u.rights : { "*": first ? "everything" : "everyday" };
  const [v, setV] = useState({ name: first && mine ? mine : "", password: "", rights: was }),
    s = useSaver();
  const places = [["*", tr("All sites")], ...store.sites.map((x) => [x.id, x.name])],
    free = places.filter(([id]) => !v.rights[id]),
    changed = JSON.stringify(v.rights) !== JSON.stringify(was);
  const role = (site, x) => {
    const rights = { ...v.rights };
    if (x) rights[site] = x;
    else delete rights[site];
    setV({ ...v, rights });
  };
  const save = () =>
    s.run(async () => {
      const name = u ? u.name : v.name.trim();
      if (!name) throw new Error(tr("It needs a name."));
      if (!u && !v.password && !mine) throw new Error(tr("It needs a password."));
      if (!Object.keys(v.rights).length) throw new Error(tr("It may do nothing anywhere. Delete it instead."));
      await api("PUT", `users/${encodeURIComponent(name)}`, {
        ...(!u || changed ? { rights: v.rights } : {}),
        ...(v.password ? { password: v.password } : {}),
      });
      toast(u ? tr("Saved") : tr`${name} can sign in now`);
      if (first && !mine) return again(); // from now on everybody signs in, here too
      set({ me: await api("GET", "me") });
      return onDone();
    });
  const all = Object.keys(v.rights);
  const drop = u && (
    html`<${Remove}
      label=${tr`Delete ${u.name}`}
      sure="Signed out everywhere at once."
      onDo=${async () => {
        await api("DELETE", `users/${encodeURIComponent(u.name)}`);
        await onDone();
      }}
    />`
  );
  if (u && u.company)
    return (
      html`<div class="opt-in">
        <p class="hint">
          Comes from the company's login. What they may do follows from their groups there, with every sign-in anew.
        </p>
        ${drop}
      </div>`
    );
  return (
    html`<div class="opt-in">
      ${!u && !(first && mine) && html`<${Field} label="Name" value=${v.name} onSave=${(x) => setV({ ...v, name: x })} />`}
      ${first && mine && html`<p class="hint">The first account is your own in Home Assistant: ${mine}.</p>`}
      ${all.map((site) => (
        html`<${Choice}
          key=${site}
          label=${store.sites.length > 1 || site !== "*" ? tr`On ${placeName(site)}` : tr("May do")}
          value=${v.rights[site]}
          options=${[...Object.entries(ROLES), ...(all.length > 1 ? [["", tr("Not at all")]] : [])]}
          onSave=${(x) => role(site, x)}
          hint=${WHAT[v.rights[site]]}
        />`
      ))}
      ${store.sites.length > 1 && free.length > 0 && !first && (
        html`<${Choice} label="Also on" value=${null} options=${free} onSave=${(x) => role(x, "look")} />`
      )}
      <${Field}
        label=${u ? tr("New password") : tr("Password")}
        type="password"
        value=${v.password}
        placeholder=${u ? tr("unchanged") : ""}
        hint=${
          mine
            ? tr("At least 12 characters. Without one it only comes in through Home Assistant.")
            : tr("At least 12 characters.")
        }
        onSave=${(x) => setV({ ...v, password: x })}
      />
      <${Err} onReset=${s.clear}>${s.error}<//>
      <button type="button" class="btn go wide" disabled=${s.busy} onClick=${save}>
        ${u ? tr("Save") : tr("Add account")}
      </button>
      ${u && (u.factor || u.passkeys > 0) && (
        html`<${Remove}
          label="Take off the second factor"
          sure="For a lost phone. Their passkeys go too. Signed out everywhere, and the password alone is enough until they set up a new one."
          onDo=${async () => {
            await api("DELETE", `users/${encodeURIComponent(u.name)}/factor`);
            await onDone();
          }}
        />`
      )}
      ${drop}
    </div>`
  );
}

const DID = {
  "POST /api/login": tr("Sign-in"),
  "POST /api/logout": tr("Sign-out"),
  "POST /api/me/password": tr("Password changed"),
  "GET /api/oidc/back": tr("Company sign-in"),
  "POST /api/oidc/in": tr("Company sign-in"),
  "POST /api/me/factor": tr("Second factor begun"),
  "POST /api/me/factor/confirm": tr("Second factor on"),
  "POST /api/me/factor/off": tr("Second factor off"),
  "POST /api/login/passkey": tr("Sign-in with a passkey"),
  "POST /api/me/passkeys/new": tr("Passkey begun"),
  "POST /api/me/passkeys": tr("Passkey added"),
  "DELETE /api/me/passkeys/{ident}": tr("Passkey deleted"),
  "DELETE /api/users/{name}/factor": tr("Second factor taken off"),
  "POST /api/tokens": tr("Token made"),
  "DELETE /api/tokens/{token}": tr("Token ended"),
  "PUT /api/users/{name}": tr("Account saved"),
  "DELETE /api/users/{name}": tr("Account deleted"),
  "POST /api/sites/{site}/apply": tr("Apply"),
  "PUT /api/record/keep": tr("How long this record is kept"),
  "GET /api/sites/{site}/clients/{who}/about": tr("All about a client saved"),
  "DELETE /api/sites/{site}/clients/{who}/about": tr("All about a client deleted"),
  "DELETE /api/sites/{site}/names": tr("DNS queries deleted"),
  "PUT /api/agree": tr("Rule about a second person changed"),
  "POST /api/sites/{site}/agree": tr("Changes looked at as the second person"),
  "POST /api/sites/{site}/agree/ask": tr("Second person asked"),
  "POST /api/across/bring": tr("Settings taken over from another site"),
  "POST /api/rollouts": tr("Changes or firmware on several sites"),
  "POST /api/rollouts/{rollout}/stop": tr("Several sites stopped"),
  "POST /api/rollouts/{rollout}/go-on": tr("Several sites gone on with"),
  "POST /api/sites/{site}/plan": tr("Preview of an apply"),
  "POST /api/sites/{site}/discard": tr("Changes discarded"),
  "POST /api/sites/{site}/changes": tr("Site changed"),
  "PUT /api/sites/{site}/{collection}/{key}": tr("Site changed"),
  "DELETE /api/sites/{site}/{collection}/{key}": tr("Site changed"),
  "PUT /api/sites/{site}/sections/{section}": tr("Site changed"),
  "POST /api/sites/{site}/exits": tr("VPN provider saved"),
  "POST /api/sites/{site}/links": tr("Connected with another place"),
  "PUT /api/sites/{site}/links/share": tr("Connections to other sites changed"),
  "POST /api/sites/{site}/links/end": tr("Connection to another place ended"),
  "PUT /api/sites/{site}/secrets/{name}": tr("Password set"),
  "DELETE /api/sites/{site}/secrets/{name}": tr("Password removed"),
  "POST /api/sites/{site}/who": tr("Client let in, paused or banned"),
  "POST /api/sites/{site}/moves": tr("Client recognised under a new address, or not"),
  "POST /api/sites/{site}/more": tr("More internet time given"),
  "POST /api/sites/{site}/vouchers": tr("Vouchers made"),
  "DELETE /api/sites/{site}/vouchers/{ident}": tr("Voucher taken back"),
  "POST /api/sites/{site}/credentials": tr("Login made"),
  "POST /api/sites/{site}/credentials/{cid}/show": tr("Login shown"),
  "POST /api/sites/{site}/credentials/{cid}/renew": tr("Login renewed"),
  "PATCH /api/sites/{site}/credentials/{cid}": tr("Login changed"),
  "DELETE /api/sites/{site}/credentials/{cid}": tr("Login revoked"),
  "POST /api/sites/{site}/wlans/{wlan}/join": tr("Wi-Fi password shown"),
  "POST /api/sites/{site}/firmware": tr("Firmware update"),
  "POST /api/sites/{site}/firmware/ask": tr("Asked for firmware"),
  "POST /api/sites/{site}/history/{commit}/restore": tr("Earlier state restored"),
  "POST /api/sites/{site}/backup": tr("Backup"),
  "POST /api/sites/{site}/backup/restore": tr("Backup restored"),
  "POST /api/sites/{site}/devices/{device}/do/{action}": tr("Diagnostics"),
};
const did = (r) => DID[r.what] || r.what.replace("/api/sites/{site}/", "").replace("/api/", "").replace(/[{}]/g, "");
const time = (t) =>
  new Date(t * 1000).toLocaleString(loc, { day: "numeric", month: "short", hour: "2-digit", minute: "2-digit" });

function Did() {
  const [list, setList] = useState(null),
    s = useSaver();
  const more = () =>
    s.run(async () => {
      const last = (list || []).at(-1);
      const got = await api("GET", `record?limit=30${last ? `&before=${last.id}` : ""}`);
      setList([...(list || []), ...got]);
    });
  useEffect(() => {
    more();
  }, []);
  return (
    html`
      <h4>What was done</h4>
      <div class="opts">
        ${(list || []).map((r) => (
          html`<div class="opt-row" key=${r.id}>
            <span>
              <b>
                ${did(r)}
                ${r.status >= 400 ? (r.status === 403 ? tr(", refused") : tr(", failed")) : ""}
              </b>
              <small>
                ${[r.user, Object.values(r.args)[0], r.site && placeName(r.site), time(r.at), r.address]
                  .filter(Boolean)
                  .join(", ")}
              </small>
            </span>
          </div>`
        ))}
      </div>
      <${Err} onReset=${s.clear}>${s.error}<//>
      ${list && list.length >= 30 && list.length % 30 === 0 && (
        html`<button type="button" class="btn wide" disabled=${s.busy} onClick=${more}>
          Earlier
        </button>`
      )}
    `
  );
}

export function Accounts() {
  const [users, setUsers] = useState(null),
    [open, setOpen] = useState(null),
    s = useSaver();
  const load = async () => {
    setUsers(await api("GET", "users"));
    setOpen(null);
  };
  useEffect(() => {
    s.run(load);
  }, []);
  const row = (id, title, says, u) => (
    html`
      <button
        type="button"
        class=${"opt-row" + (open === id ? " on" : "")}
        aria-expanded=${open === id}
        onClick=${() => setOpen(open === id ? null : id)}
        key=${id}
      >
        <span>
          <b>${title}</b>
          <small>${says}</small>
        </span>
        <i class="chev"></i>
      </button>
      ${open === id && html`<${Form} u=${u} onDone=${load} key=${"form " + id} />`}
    `
  );
  return (
    html`<div class="card">
      ${users && !users.length && (
        html`<p class="hint">
          Nobody has to sign in yet. With the first account everybody has to, and the first one may do everything.
        </p>`
      )}
      <${Err} onReset=${s.clear}>${s.error}<//>
      <div class="opts">
        ${(users || []).map((u) =>
          row(
            u.name,
            u.name,
            [
              rightsWords(u.rights),
              u.company && tr("company login"),
              u.factor && tr("second factor"),
              u.passkeys > 0 && tr("passkey"),
            ]
              .filter(Boolean)
              .join(", "),
            u,
          ),
        )}
        ${row(
          "+",
          tr("Add an account"),
          users && users.length ? tr("name, password, and what it may do") : tr("the first one"),
        )}
      </div>
      ${me().accounts && html`<${Did} />`}
    </div>`
  );
}
