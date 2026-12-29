// Who gets into a Wi-Fi with something of their own: an individual password
// (PPSK), a user name with a password, or a certificate (802.1X).
import { movable } from "./moves.js";
import {
  Choice,
  Pick,
  Err,
  Field,
  Icon,
  Remove,
  again,
  api,
  color,
  html,
  items,
  netOpts,
  netName,
  nick,
  store,
  toast,
  useApi,
  useEffect,
  useSaver,
  useState,
  line,
} from "./base.js";
import { isEnterprise, onAir } from "./net.js";
import { loc, low, tr } from "./lang.js";

const DAY = 1440,
  VALID = [
    [0, tr("No end date")],
    [DAY, tr("1 day")],
    [3 * DAY, tr("3 days")],
    [7 * DAY, tr("1 week")],
    [30 * DAY, tr("1 month")],
    [365 * DAY, tr("1 year")],
  ];
const KIND = {
  password: [tr("Password"), "lock"],
  login: [tr("User and password"), "people"],
  certificate: [tr("Certificate"), "shield"],
};
const all = () => (store.live || {}).credentials || [];
export const asksOwn = (w) => isEnterprise(w) && !w.radius;
// Ports with a login that ask the built-in server as well.
export const ownDoors = () =>
  items("devices").flatMap((d) =>
    Object.entries(d.ports || {})
      .filter(([, p]) => p.login && !p.radius)
      .map(([n]) => `${d.name} ${n}`),
  );
// A Wi-Fi with passwords has its own; the ones for 802.1X count in every
// Wi-Fi that asks the built-in RADIUS server.
const fits = (w) => (c) => (w && !isEnterprise(w) ? c.kind === "password" && c.wlan === w.id : c.kind !== "password");
export const hasLogins = (w) => w.ppsk || asksOwn(w);
export const loginsOf = (w) => all().filter(fits(w));
export const loginLink = (w, ...more) => line("logins", w.id, ...more);
export const linkFor = (l) => {
  const c = l && l.login && all().find((x) => x.id === l.login.id),
    w = c && c.kind === "password" && items("wlans").find((x) => x.id === c.wlan);
  return !c ? null : w ? loginLink(w, c.id) : line("users", c.id);
};
export const loginTitle = (w) => (isEnterprise(w) ? tr("Users and certificates") : tr("Individual passwords"));

export function endWords(t) {
  if (!t) return tr("no end date");
  const d = new Date(t * 1000),
    h = d.toLocaleTimeString(loc, { hour: "2-digit", minute: "2-digit" }),
    days = (+d - Date.now()) / 864e5;
  if (days <= 0) return tr("expired");
  return d.toDateString() === new Date().toDateString()
    ? tr`until ${h}`
    : days < 6
      ? tr`until ${d.toLocaleDateString(loc, { weekday: "long" })}, ${h}`
      : tr`until ${d.toLocaleDateString(loc, { day: "numeric", month: "long", ...(days > 300 ? { year: "numeric" } : {}) })}`;
}
const ranOut = (g) => g.until > 0 && g.until * 1000 <= Date.now();
const pausedWords = (g) => {
  const d = new Date(g.paused * 1000),
    day = d.toLocaleDateString(loc, {
      day: "numeric",
      month: "long",
      ...(d.getFullYear() !== new Date().getFullYear() ? { year: "numeric" } : {}),
    });
  return ranOut(g) ? tr`ran out, paused since ${day}` : tr`paused since ${day}`;
};
export const loginWords = (w) => {
  const l = loginsOf(w),
    on = l.filter((x) => !x.paused),
    off = l.length - on.length;
  return !l.length
    ? tr("none yet")
    : [on.length && (on.length < 5 ? on.map((x) => x.name).join(", ") : `${on.length}`), off && tr`${off} paused`]
        .filter(Boolean)
        .join(", ");
};
const trouble = (failed, out) =>
  Object.entries(failed || {})
    .map(([d, e]) =>
      /not there yet/.test(e)
        ? tr`${d} can do this once your changes are applied. ${out ? "" : tr("It is saved and works from then on.")}`
        : tr`${d} was not reached, so ${out ? tr("the old one still works there") : tr("it does not work there yet")}. The controller tries again by itself. (${e})`,
    )
    .join("\n");

// --- handing it over ------------------------------------------------------------------

const file = (b64, type) =>
  URL.createObjectURL(new Blob([Uint8Array.from(atob(b64), (c) => c.charCodeAt(0))], { type }));
const safe = (s) => s.replace(/[^A-Za-z0-9._-]+/g, "-");
const Save = ({ name, label, sub, make }) => (
  html`<button
    type="button"
    class="opt-row"
    onClick=${() => {
      const a = document.createElement("a");
      a.href = make();
      a.download = name;
      a.click();
    }}
  >
    <${Icon} name="down" />
    <span>
      <b>${label}</b>
      <small>${sub}</small>
    </span>
  </button>`
);
export const Table = ({ rows }) => (
  html`<dl class="kv">
    ${rows.filter(Boolean).map(([k, v]) => (
      html`
        <dt>${k}</dt>
        <dd>${v}</dd>
      `
    ))}
  </dl>`
);
export const saveCa = (ca, name = "wifi-ca") => (
  html`<${Save}
    name=${name + ".crt"}
    label="CA certificate"
    sub="For Android, Windows and Linux, to check the server"
    make=${() => URL.createObjectURL(new Blob([ca], { type: "application/x-x509-ca-cert" }))}
  />`
);

function Handover({ got }) {
  if (got.kind === "password")
    return (
      html`<div class="qr">
        <p class="strong">Scan this with the camera to join ${got.ssid}.</p>
        ${got.qr && html`<div dangerouslySetInnerHTML=${{ __html: got.qr }}></div>`}
        <p>
          or type <b class="pass">${got.password}</b>
        </p>
      </div>`
    );
  const cert = got.kind === "certificate",
    n = safe(got.name);
  return (
    html`
      ${cert && (
        html`<p class="strong">
          ${got.p12
            ? tr("Save it now. The private key is not kept, so this is the only time.")
            : tr(
                "The private key was handed over when this was issued and is not kept. If it is lost, issue a new one below.",
              )}
        </p>`
      )}
      ${(got.profile || got.ca) && (
        html`<div class="opts">
          ${got.p12 && (
            html`<${Save}
              name=${n + ".p12"}
              label="Certificate with its key (.p12)"
              sub="Android, Windows, Linux"
              make=${() => file(got.p12, "application/x-pkcs12")}
            />`
          )}
          ${got.profile && (
            html`<${Save}
              name=${n + ".mobileconfig"}
              label="Profile (.mobileconfig)"
              sub=${
                cert
                  ? tr("iPhone, iPad, Mac: certificate, CA and Wi-Fi in one")
                  : tr("iPhone, iPad, Mac: user, CA and Wi-Fi in one. Holds the password")
              }
              make=${() => file(got.profile, "application/x-apple-aspen-config")}
            />`
          )}
          ${got.ca && saveCa(got.ca)}
        </div>`
      )}
      <div>
        <h4>Settings on the device</h4>
        <${Table}
          rows=${[
            [tr("Wi-Fi"), got.ssids.join(", ") || tr("none uses it yet")],
            [tr("EAP method"), cert ? "TLS" : tr("PEAP, or TTLS")],
            !cert && [tr("Phase 2"), "MSCHAPv2 (TTLS: PAP)"],
            [tr("Identity"), got.name],
            cert
              ? got.p12 && [tr("Password of the file"), html`<b class="pass sm">${got.password}</b>`]
              : [tr("Password"), html`<b class="pass sm">${got.password}</b>`],
            [tr("CA certificate"), tr("the one above")],
            [tr("Domain"), got.server],
          ]}
        />
      </div>
    `
  );
}

function One({ g, fresh, onMade, onNews, vlans }) {
  const [got, setGot] = useState(fresh || null),
    s = useSaver(),
    url = `sites/${store.site}/credentials/${g.id}`,
    cert = g.kind === "certificate";
  useEffect(() => {
    if (fresh) setGot(fresh);
    else if (!g.paused) s.run(async () => setGot(await api("POST", url + "/show")));
  }, [g.id, g.name, g.paused, fresh]);
  const change = async (body) => {
    const r = await api("PATCH", url, body);
    await again();
    onNews(trouble(r.failed, body.paused));
    return r;
  };
  const resume = async (more) => {
    const r = await change({ paused: false, ...more });
    if (!Object.keys(r.failed).length) toast(tr`${r.name} is resumed`);
  };
  return (
    html`<div class="opt-in">
      ${g.paused > 0 && (
        html`<p class="strong">
          ${cert
            ? tr("Nobody gets in with it now. The certificate is kept and works again once it is resumed.")
            : tr("Nobody gets in with it now. The password is kept: devices that know it are back once it is resumed.")}
        </p>`
      )}
      ${g.paused > 0 &&
        (ranOut(g) ? (
          html`<${Choice} label="Resume, valid for" value=${null} options=${VALID} onSave=${(m) => resume({ minutes: m })} />`
        ) : (
          html`<button type="button" class="btn go wide" disabled=${s.busy} onClick=${() => s.run(() => resume({}))}>
            Resume
          </button>`
        ))}
      ${got && (!g.paused || got.p12) && html`<${Handover} got=${got} />`}
      <${Err} onReset=${s.clear}>${s.error}<//>
      ${!(g.paused && ranOut(g)) && (
        html`<${Choice}
          label="Valid for, counted from now"
          value=${g.until ? null : 0}
          options=${VALID}
          onSave=${(m) => change({ minutes: m })}
          hint=${g.until ? tr`Now ${endWords(g.until)}. Then it is paused.` : ""}
        />`
      )}
      ${(vlans || g.network) && (
        html`<${Choice}
          label="Network"
          value=${g.lost ? null : g.network || ""}
          options=${[["", tr("The Wi-Fi's own")], ...netOpts()]}
          onSave=${(v) => change({ network: v })}
          hint=${g.lost ? tr("Its network does not exist any more, so it lets nobody in. Pick another one.") : ""}
        />`
      )}
      ${g.kind === "password" && items("clients").some(movable) && (
        html`<${Pick}
          label="Belongs to"
          value=${g.client || ""}
          options=${[
            ["", tr("nobody in particular")],
            ...items("clients")
              .filter(movable)
              .map((c) => [c.name, nick(c.name)]),
          ]}
          onSave=${(v) => change({ client: v })}
          hint="Whoever joins with it is this client, whatever its MAC address: with its IP address, rules and limits."
        />`
      )}
      ${!cert && (
        html`<${Field}
          label=${g.kind === "login" ? tr("User name") : tr("Name")}
          value=${g.name}
          onSave=${(v) => change({ name: v })}
        />`
      )}
      <${Remove}
        label=${cert ? tr("Issue a new certificate") : tr("Make a new password")}
        sure=${
          cert
            ? tr("The one in use is revoked and whoever has it is disconnected.")
            : tr("The old one stops working and whoever uses it is disconnected.")
        }
        onDo=${async () => {
          const r = await api("POST", url + "/renew", {});
          setGot(r);
          onMade(r);
          onNews(trouble(r.failed, true));
          await again();
        }}
      />
      ${!g.paused && (
        html`<div class="f">
          <button
            type="button"
            class="btn"
            disabled=${s.busy}
            onClick=${() =>
              s.run(async () => {
                const r = await change({ paused: true });
                if (!Object.keys(r.failed).length) toast(tr`${r.name} is paused`);
              })
            }
          >
            Pause
          </button>
          <p class="hint">
            ${cert
              ? tr("Disconnected at once, and in again with the same certificate when you resume it.")
              : tr("Disconnected at once, and in again with the same password when you resume it.")}
          </p>
        </div>`
      )}
      <${Remove}
        label="Revoke"
        sure=${tr`${g.name} is disconnected at once and cannot join again. Nobody else notices.`}
        onDo=${async () => {
          const r = await api("DELETE", url);
          onNews(trouble(r.failed, true));
          if (!Object.keys(r.failed).length) toast(tr`${r.name} is revoked`);
          await again();
        }}
      />
    </div>`
  );
}

function New({ w, name, minutes, onMade }) {
  const eap = !w || isEnterprise(w),
    [v, setV] = useState({
      kind: eap ? (minutes === "login" ? "login" : "certificate") : "password",
      name,
      network: "",
      minutes: +minutes || 0,
      date: "",
    }),
    [mine, setMine] = useState(""),
    s = useSaver(),
    up = (p) => {
      setV({ ...v, ...p });
      s.clear();
    };
  const vlans =
      (w ? [w] : items("wlans").filter(asksOwn)).some((x) => x.assign_network) || (eap && ownDoors().length > 0),
    long = VALID.some(([m]) => m === v.minutes)
      ? VALID
      : [
          ...VALID,
          [
            v.minutes,
            v.minutes % DAY ? tr`${Math.round(v.minutes / 60)} hours` : tr`${Math.round(v.minutes / DAY)} days`,
          ],
        ];
  const make = () =>
    s.run(async () => {
      const n = v.name.trim();
      if (!n) throw new Error(tr("It needs a name, so the right one can be revoked later."));
      onMade(
        await api("POST", `sites/${store.site}/credentials`, {
          kind: v.kind,
          name: n,
          minutes: v.minutes,
          network: v.network || null,
          ...(v.kind === "password" ? { wlan: w.id } : {}),
          ...(mine && v.kind !== "certificate" ? { password: mine } : {}),
        }),
      );
    });
  return (
    html`<div class="opt-in">
      ${eap && (
        html`<${Choice}
          label="Type"
          value=${v.kind}
          options=${[
            ["certificate", tr("Certificate")],
            ["login", tr("User and password")],
          ]}
          onSave=${(kind) => up({ kind })}
          hint=${
            v.kind === "certificate"
              ? tr("EAP-TLS. Nothing to type in and nothing to pass on.")
              : tr("PEAP or TTLS. For devices that cannot take a certificate.")
          }
        />`
      )}
      <div class="f">
        <label>
          <span class="l">${v.kind === "password" ? tr("Name") : tr("User name")}</span>
          <span class="box">
            <input
              aria-label=${v.kind === "password" ? tr("Name") : tr("User name")}
              value=${v.name}
              maxlength="64"
              placeholder=${v.kind === "password" ? tr("A person or a device") : "anna.meyer"}
              autocapitalize=${v.kind === "password" ? "on" : "off"}
              autocomplete="off"
              spellcheck=${false}
              onInput=${(e) => up({ name: e.target.value })}
              onKeyDown=${(e) => e.key === "Enter" && make()}
            />
          </span>
        </label>
      </div>
      <${Choice} label="Valid for" value=${v.minutes} options=${long} onSave=${(m) => up({ minutes: m })} />
      <${Field}
        label="Or until"
        type="date"
        value=${v.date || ""}
        onSave=${(x) => {
          if (!x) return up({ date: "", minutes: 0 });
          const m = Math.round((+new Date(x + "T23:59:59") - Date.now()) / 60000);
          if (!(m > 0)) throw new Error(tr("A day that is still to come."));
          up({ date: x, minutes: m });
        }}
      />
      ${vlans && (
        html`<${Choice}
          label="Network"
          value=${v.network}
          options=${[["", tr("The Wi-Fi's own")], ...netOpts()]}
          onSave=${(network) => up({ network })}
        />`
      )}
      ${v.kind !== "certificate" && (
        html`<${Field}
          label="Password"
          value=${mine}
          placeholder="A random one"
          onSave=${(x) => {
            if (x && (x.length < 8 || x.length > 63)) throw new Error(tr("8 to 63 characters."));
            setMine(x);
          }}
        />`
      )}
      <${Err}>${s.error}<//>
      <button type="button" class="btn go wide" disabled=${s.busy} onClick=${make}>
        ${s.busy
          ? tr("One moment…")
          : v.kind === "certificate"
            ? tr("Issue certificate")
            : v.kind === "login"
              ? tr("Add user")
              : tr("Create password")}
      </button>
    </div>`
  );
}

// `w`: the ones of a Wi-Fi. Without: every user of the RADIUS server.
export function Logins({ w, first, name = "", minutes }) {
  const [open, setOpen] = useState(first || null),
    [turn, setTurn] = useState(0),
    [news, setNews] = useState(""),
    [made, setMade] = useState({}),
    live = store.live,
    sig = loginsOf(w)
      .map((g) => `${g.id}${g.name}${g.until}${g.network}${g.paused}`)
      .join();
  const [got, err] = useApi("credentials", [turn, sig]),
    list = (got || []).filter(fits(w)),
    net = (w && items("networks").find((n) => n.name === w.network)) || {},
    vlans =
      (w && w.assign_network) ||
      (!w && (items("wlans").some((x) => asksOwn(x) && x.assign_network) || ownDoors().length > 0));
  const here = (g) => ((live || {}).clients || []).filter((c) => c.login && c.login.id === g.id),
    tell = (t) => {
      setNews(t);
      setTurn(turn + 1);
    },
    keep = (r) => setMade((m) => ({ ...m, [r.id]: r }));
  const seen = (g) => {
    const h = here(g);
    return h.length
      ? tr`${h.length > 1 ? tr`${h.length} devices` : h[0].hostname || tr("1 device")} connected`
      : g.seen
        ? tr("not connected")
        : tr("not used yet");
  };
  const silent = w && (w.enabled === false || w.toggle || (w.hours || []).length) && onAir(live, w) === false,
    fresh = open === "new" || (got && !list.length);
  return (
    html`
      ${silent && (
        html`<p class="hint strong">
          ${w.ssid} is switched off right now${w.enabled !== false && !w.toggle ? tr(" by its schedule") : ""}, so nobody can join.
        </p>`
      )}
      ${news && (
        html`<p class="hint strong" role="status" style="white-space:pre-line">
          ${news}
        </p>`
      )}
      <${Err}>${err}<//>
      <div class="opts">
        ${list.map((g) => (
          html`<div key=${g.id}>
            <button
              type="button"
              class=${"opt-row" + (open === g.id ? " on" : "") + (g.paused ? " off" : "")}
              aria-expanded=${open === g.id}
              onClick=${() => setOpen(open === g.id ? null : g.id)}
            >
              <span>
                <b>${g.name}</b>
                <small class=${g.lost ? "warn" : ""}>
                  ${g.lost
                    ? tr("its network is gone")
                    : [
                        !w || isEnterprise(w) ? low(KIND[g.kind][0]) : "",
                        g.network && (
                          html`<i class="tag" style=${`--c:${color(g.network)}`}>
                            ${netName(g.network)}
                          </i>`
                        ),
                        ...(g.paused ? [pausedWords(g)] : [endWords(g.until), seen(g)]),
                      ]
                        .filter(Boolean)
                        .flatMap((x, i) => (i ? [", ", x] : [x]))}
                </small>
              </span>
              <i class="chev"></i>
            </button>
            ${open === g.id && html`<${One} g=${g} fresh=${made[g.id]} onMade=${keep} onNews=${tell} vlans=${vlans} />`}
          </div>`
        ))}
        <button
          type="button"
          class=${"opt-row" + (fresh ? " on" : "")}
          aria-expanded=${fresh}
          onClick=${() => setOpen(open === "new" ? null : "new")}
        >
          <span>
            <b>${!w || isEnterprise(w) ? tr("Add a user or device") : tr("Add a password")}</b>
            <small>
              ${!w || isEnterprise(w)
                ? tr("With a certificate, or a user name and password")
                : tr("For one person or one device")}
            </small>
          </span>
          <i class="chev"></i>
        </button>
        ${fresh && (
          html`<${New}
            w=${w}
            name=${name}
            minutes=${minutes}
            key=${"n" + turn}
            onMade=${async (r) => {
              keep(r);
              tell(trouble(r.failed));
              setOpen(r.id);
              await again();
            }}
          />`
        )}
      </div>
      <p class="hint">
        Takes effect at once, without Apply.
        ${!w || isEnterprise(w) ? tr(" Counts in every Wi-Fi that uses the built-in RADIUS server.") : ""}
        ${net.new_devices === "wait" ? tr(" Devices that join with one of these are approved by themselves.") : ""}
      </p>
      ${w && (
        html`<a class="link" href=${line("wifi", w.id)}>
          Settings of ${w.ssid}
        </a>`
      )}
    `
  );
}
