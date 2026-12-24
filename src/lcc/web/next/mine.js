// One's own sign-in: the password, the second factor and the passkeys.
import { Err, Remove, api, html, me, set, setToken, toast, useEffect, useSaver, useState } from "./base.js";
import { loc, many, tr } from "./lang.js";
import { can, enter, make } from "./passkey.js";

// The page anew, from its top.
export const again = () => {
  history.scrollRestoration = "manual";
  location.reload();
};

export const box = (label, value, put, more) => (
  html`<label class="f">
    <span class="l">${label}</span>
    <span class="box">
      <input value=${value} aria-label=${label} onInput=${(e) => put(e.target.value)} ...${more} />
    </span>
  </label>`
);
export const CODE = { autocomplete: "one-time-code", autocapitalize: "off", spellcheck: false, inputmode: "numeric" };
const PASSWORD = { type: "password", autocomplete: "current-password" };

/** A few fields and what happens with them. */
function Ask({ fields, label, busy = tr("One moment…"), danger = false, onDo }) {
  const [v, setV] = useState({}),
    s = useSaver();
  const go = (e) => {
    e.preventDefault();
    s.run(() => onDo(v));
  };
  return (
    html`<form class="opt-in" onSubmit=${go}>
      ${fields.map(([id, name, more]) => box(name, v[id] || "", (x) => setV({ ...v, [id]: x }), more))}
      <${Err} onReset=${s.clear}>${s.error}<//>
      <button
        type="submit"
        class=${`btn wide ${danger ? "danger" : "go"}`}
        disabled=${s.busy || fields.some(([id]) => !v[id])}
      >
        ${s.busy ? busy : label}
      </button>
    </form>`
  );
}

/** Password, picture, code, spare codes: one after the other. */
export function SetUp({ onDone }) {
  const [got, setGot] = useState(null),
    [spare, setSpare] = useState(null);
  if (spare)
    return (
      html`<div class="opt-in">
        <p class="strong">Keep these codes, on paper or in a password manager.</p>
        <p class="hint">Each lets you in once when the phone is gone. They are not shown again.</p>
        <ul class="spare">
          ${spare.map((x) => (
            html`<li>${x}</li>`
          ))}
        </ul>
        <button type="button" class="btn go wide" onClick=${onDone}>
          I have kept them
        </button>
      </div>`
    );
  if (!got)
    return (
      html`<${Ask}
        fields=${[["password", tr("Password"), PASSWORD]]}
        label="Set it up"
        onDo=${async (v) => setGot(await api("POST", "me/factor", v))}
        key="password"
      />`
    );
  return (
    html`
      <div class="qr">
        <p class="strong">Scan this with an authenticator app.</p>
        <div dangerouslySetInnerHTML=${{ __html: got.qr }}></div>
        <p>
          or type <b class="pass sm">${got.secret.match(/.{1,4}/g).join(" ")}</b>
        </p>
      </div>
      <${Ask}
        fields=${[["code", tr("Code from the app"), CODE]]}
        label="Switch on"
        onDo=${async (v) => setSpare((await api("POST", "me/factor/confirm", v)).spare)}
        key="code"
      />
    `
  );
}

/** Before anything else, where everybody needs one. */
export const Needed = () => (
  html`<div class="locked">
    ${me().passkeys ? (
      html`
        <h2>Sign in with your passkey</h2>
        <p class="hint">The password alone is not enough here.</p>
        ${can() && (
          html`<${Ask}
            fields=${[]}
            label="Sign in with a passkey"
            onDo=${async () => {
              setToken((await enter()).token);
              again();
            }}
          />`
        )}
        <button
          type="button"
          class="btn wide"
          onClick=${() => {
            setToken("");
            again();
          }}
        >
          Back
        </button>
      `
    ) : (
      html`
        <h2>Set up your second factor</h2>
        <p class="hint">Everybody here signs in with a code from their phone as well.</p>
        <${SetUp} onDone=${again} />
      `
    )}
  </div>`
);

/** The devices that let one in without a password. */
function Passkeys({ onChange }) {
  const [list, setList] = useState([]);
  useEffect(() => {
    api("GET", "me/passkeys").then(setList, () => {});
  }, []);
  const day = (t) => new Date(t * 1000).toLocaleDateString(loc, { day: "numeric", month: "short", year: "numeric" });
  return (
    html`
      <div class="opt-in">
        <p class="hint">This device signs you in with a finger, a face or its PIN. No password, no code.</p>
        ${list.map((p) => (
          html`<div key=${p.id}>
            <p>
              <b>${p.label}</b>
              <br />
              <small>${p.used ? tr`last used ${day(p.used)}` : tr`added ${day(p.made)}`}</small>
            </p>
            <${Remove}
              label=${tr`Delete ${p.label}`}
              sure="It lets nobody in any more. Delete it on the device too."
              onDo=${async () => {
                await api("DELETE", `me/passkeys/${encodeURIComponent(p.id)}`);
                await onChange(tr("Deleted"));
              }}
            />
          </div>`
        ))}
      </div>
      ${can() ? (
        html`<${Ask}
          fields=${[
            ["label", tr("Name of this device"), { maxlength: 60 }],
            ["password", tr("Password"), PASSWORD],
          ]}
          label="Add a passkey"
          onDo=${async (v) => {
            await make(v.password, v.label);
            await onChange(tr("Added. It works from the next sign-in"));
          }}
        />`
      ) : (
        html`<div class="opt-in">
          <p class="hint">To add one, open this page by its name over HTTPS. An address of numbers does not do.</p>
        </div>`
      )}
    `
  );
}

export function Mine() {
  const [open, setOpen] = useState(null);
  const done = async (said) => {
    set({ me: await api("GET", "me") });
    setOpen(null);
    toast(said);
  };
  const row = (id, title, says, body) => (
    html`
      <button
        type="button"
        class=${"opt-row" + (open === id ? " on" : "")}
        aria-expanded=${open === id}
        onClick=${() => setOpen(open === id ? null : id)}
      >
        <span>
          <b>${title}</b>
          <small>${says}</small>
        </span>
        <i class="chev"></i>
      </button>
      ${open === id && body()}
    `
  );
  return (
    html`<div class="card">
      <div class="opts">
        ${row("password", tr("Password"), tr("change it"), () => (
          html`<${Ask}
            fields=${[
              ["old", tr("Password now"), PASSWORD],
              ["new", tr("New password"), { type: "password", autocomplete: "new-password" }],
            ]}
            label="Change password"
            onDo=${async (v) => {
              setToken((await api("POST", "me/password", v)).token);
              await done(tr("Changed. Signed out everywhere else"));
            }}
          />`
        ))}
        ${row(
          "factor",
          tr("Second factor"),
          me().factor ? tr("a code from your phone") : tr("off, the password alone is enough"),
          () =>
            me().factor ? (
              html`<${Ask}
                fields=${[
                  ["password", tr("Password"), PASSWORD],
                  ["code", tr("Code"), CODE],
                ]}
                label="Switch off"
                danger
                onDo=${async (v) => {
                  await api("POST", "me/factor/off", v);
                  await done(tr("Off"));
                }}
              />`
            ) : (
              html`<${SetUp} onDone=${() => done(tr("On from the next sign-in"))} />`
            ),
        )}
        ${row(
          "passkeys",
          tr("Passkeys"),
          me().passkeys ? many(me().passkeys, "device", "devices") : tr("sign in with a finger or a face"),
          () => (
            html`<${Passkeys} onChange=${done} />`
          ),
        )}
      </div>
    </div>`
  );
}
