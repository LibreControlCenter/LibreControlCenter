// Who may be here and what holds for them alone: letting in, pausing, throwing
// out, banning, groups, and different answers about ads and names.
import {
  Choice,
  Err,
  Field,
  Items,
  Pick,
  Remove,
  Switch,
  again,
  api,
  closeSheet,
  color,
  edit,
  html,
  item,
  items,
  netName,
  nick,
  rate,
  save,
  store,
  toast,
  useEffect,
  useSaver,
  useState,
  whoName,
  line,
} from "./base.js";
import { KeepForm } from "./devices.js";
import { checkMac } from "./place.js";
import { linkFor } from "./logins.js";
import { strangers } from "./map.js";
import { adsFor, checkSite, list, members, setFor } from "./net.js";
import { Sheet } from "./parts.js";
import { fromServer, loc, tr } from "./lang.js";

export const macsOf = (c) => [c.mac, ...(c.macs || [])].map((m) => m.toLowerCase());

export const membersOf = (g) =>
  members(store.doc, g)
    .map((n) => item("clients", n))
    .filter(Boolean);

// The second digit tells: an address the phone made up for this Wi-Fi.
const madeUp = (mac) => /^.[26ae]/i.test(mac);

export const at = (t) => {
  const d = new Date(t * 1000),
    h = d.toLocaleTimeString(loc, { hour: "2-digit", minute: "2-digit" });
  return d.toDateString() === new Date().toDateString() ? h : `${d.toLocaleDateString(loc, { weekday: "long" })}, ${h}`;
};

// Counts at once, on every device; nothing to apply.
export async function who(act, macs, name, minutes) {
  const r = await api("POST", `sites/${store.site}/who`, {
    do: act,
    macs,
    ...(name ? { name } : {}),
    ...(minutes ? { minutes } : {}),
  });
  await again();
  const bad = Object.entries(r.failed);
  if (bad.length)
    throw new Error(
      `${act === "ban" || act === "free" ? tr("Noted, but not everywhere yet. Apply sends it again.") + "\n" : ""}${bad.map(([d, e]) => `${d}: ${/not there yet/.test(e) ? tr("it needs one apply before it can do this") : e}`).join("\n")}`,
    );
  toast(fromServer(r.words[0].toUpperCase() + r.words.slice(1)));
}

export const isBanned = (macs) => items("banned").some((b) => macs.includes(b.mac));

export const pausedTill = (macs) => Math.max(0, ...macs.map((m) => ((store.live || {}).paused || {})[m] || 0));

export const outWords = (macs) => {
  const t = pausedTill(macs);
  return isBanned(macs) ? tr("banned") : t ? tr`no internet until ${at(t)}` : tr("allowed");
};

const morning = () => {
  const d = new Date(),
    t = new Date(d);
  t.setHours(6, 0, 0, 0);
  if (t <= d) t.setDate(t.getDate() + 1);
  return Math.round((+t - +d) / 60000);
};

export const Pause = ({ macs, name, s }) => (
  html`<div class="f">
    <span class="l">No internet for</span>
    <div class="choice">
      ${[
        [30, "30 min"],
        [60, tr("1 hour")],
        [180, tr("3 hours")],
        [morning(), tr("until 6:00")],
      ].map(([m, l]) => (
        html`<button type="button" disabled=${s.busy} onClick=${() => s.run(() => who("pause", macs, name, m))}>
          ${l}
        </button>`
      ))}
    </div>
  </div>`
);

const Password = ({ net, l }) => {
  const g = linkFor(l);
  if (g)
    return (
      html`<p class="hint">
        It signed in as ${l.login.name}. To keep it out for good,${" "}
        <a class="link" href=${g}>
          revoke that
        </a>
        .
      </p>`
    );
  const w = items("wlans").find((x) => x.network === net);
  return (
    html`<p class="hint">
      A phone can come back with a new random MAC address.${" "}
      ${w ? (
        html`
          To keep it out for good,${" "}
          <a class="link" href=${line("wifi", w.id)}>
            change how ${w.ssid} is secured
          </a>
          .
        `
      ) : (
        ""
      )}
    </p>`
  );
};

// Pausing, throwing out and banning: a known device, a stranger or a group.
export function Out({ macs, name, l, net }) {
  const s = useSaver(),
    till = pausedTill(macs),
    banned = isBanned(macs),
    wifi = l && l.via && l.via.ssid;
  const b = (act, label, go) => (
    html`<button
      type="button"
      class=${"btn" + (go ? " go" : "")}
      disabled=${s.busy}
      onClick=${() => s.run(() => who(act, macs, name))}
    >
      ${label}
    </button>`
  );
  if (banned)
    return (
      html`
        <p>${name} gets no address, no Wi-Fi and no internet.</p>
        <div>${b("free", tr("Unban"), true)}</div>
        <${Password} net=${net} l=${l} />
        <${Err} onReset=${s.clear}>${s.error}<//>
      `
    );
  return (
    html`
      ${till ? (
        html`
          <p>No internet until ${at(till)}. It ends by itself.</p>
          <div>${b("free", tr("End it now"), true)}</div>
        `
      ) : (
        html`<${Pause} macs=${macs} name=${name} s=${s} />`
      )}
      ${wifi && (
        html`<div class="f">
          <button type="button" class="btn" disabled=${s.busy} onClick=${() => s.run(() => who("kick", macs, name))}>
            Disconnect from Wi-Fi
          </button>
          <p class="hint">It can join again by itself.</p>
        </div>`
      )}
      <${Remove}
        label=${tr`Ban ${name}`}
        sure=${tr`${name} is out at once and stays out: no address, no Wi-Fi, no internet. You can undo it.`}
        onDo=${() => who("ban", macs, name)}
      />
      <${Password} net=${net} l=${l} />
      <${Err} onReset=${s.clear}>${s.error}<//>
    `
  );
}

// Somebody nobody knows yet: who it is, and what to do about it.
// It left while somebody was looking at it.
function Gone({ mac }) {
  return (
    html`<${Sheet} title="Not connected any more" sub=${mac}>
      <p class="hint">You can still add it, or ban it.</p>
      <${KeepForm} mac=${mac} />
      <${Remove}
        label="Ban it"
        sure="It cannot come back with this address."
        onDo=${async () => {
          await who("ban", [mac]);
          closeSheet();
        }}
      />
    <//>`
  );
}

// A new address of a client that is known already, probably.
function Maybe({ l, mac, s }) {
  return (
    html`<button
      type="button"
      class="opt-row go"
      disabled=${s.busy}
      onClick=${() =>
        s.run(async () => {
          const c = item("clients", l.maybe);
          // What the router goes by for this one is in the settings.
          if ((l.rights || []).length) await edit("clients", l.maybe, { macs: [...(c.macs || []), mac] });
          else await api("POST", `sites/${store.site}/moves`, { mac, client: l.maybe });
          if (l.waiting) await who("allow", [mac], l.maybe);
          toast(tr`Noted as ${nick(l.maybe)}`);
          closeSheet();
        })
      }
    >
      <span>
        <b>It is ${nick(l.maybe)}</b>
        <small>
          ${(l.rights || []).length
            ? tr("Same name, new address. It has rules or limits, so check that it is really yours. Takes an apply")
            : tr("Same name, new address. Keep both as one device")}
        </small>
      </span>
    </button>`
  );
}

export function Stranger({ mac }) {
  const l = strangers().find((x) => x.mac === mac) || ((store.live || {}).clients || []).find((x) => x.mac === mac),
    [what, setWhat] = useState(null),
    s = useSaver();
  if (!l) return html`<${Gone} mac=${mac} />`;
  const name = l.hostname || tr("This device"),
    n = item("networks", l.network),
    net = l.network || store.doc.management_network,
    via = l.via || {};
  const Row = (id, icon, label, says) => (
    html`<button
      type="button"
      class=${"opt-row" + (what === id ? " on" : "")}
      aria-expanded=${what === id}
      onClick=${() => setWhat(what === id ? null : id)}
    >
      <span>
        <b>${label}</b>
        <small>${says}</small>
      </span>
      <i class="chev"></i>
    </button>`
  );
  const now = (act, label, icon, says) => (
    html`<button
      type="button"
      class="opt-row"
      disabled=${s.busy}
      onClick=${() =>
        s.run(async () => {
          await who(act, [mac], l.hostname);
          closeSheet();
        })
      }
    >
      <span>
        <b>${label}</b>
        <small>${says}</small>
      </span>
    </button>`
  );
  return (
    html`<${Sheet}
      title=${l.hostname || tr("Unknown device")}
      c=${color(net)}
      sub=${[
        l.ip,
        `in ${netName(net)}`,
        via.ssid ? tr`on ${via.ssid}, ${via.signal} dBm` : via.port && tr`at ${via.device} ${via.port}`,
        l.down_bps > 1e5 && rate(l.down_bps),
      ]
        .filter(Boolean)
        .join(", ")}
    >
      <p class="hint">
        ${l.waiting ? (
          html`
            <b class="strong">It needs approval and reaches nothing.</b>${" "}
          `
        ) : (
          l.passed === false && (
            html`
              <b class="strong">It has not passed the welcome page yet.</b>${" "}
            `
          )
        )}
        ${mac}
        ${madeUp(mac) ? tr(", a random address the device made up") : ""}.
      </p>
      ${l.login && (
        html`<p>
          Signed in as${" "}
          <a class="link" href=${linkFor(l)}>
            ${l.login.name}
          </a>
          .
        </p>`
      )}
      <div class="opts">
        ${l.maybe && html`<${Maybe} l=${l} mac=${mac} s=${s} />`}
        ${Row("keep", "check", tr("Add as a client"), tr("With a name and a reserved address"))}
        ${what === "keep" && (
          html`<div class="opt-in">
            <${KeepForm} mac=${mac} waiting=${l.waiting} />
          </div>`
        )}
        ${l.waiting ? (
          now(
            "allow",
            tr("Approve for now"),
            "clock",
            tr("Until the router restarts or the site is applied. Add it to make that last"),
          )
        ) : (
          html`
            ${Row(
              "pause",
              "pause",
              tr("Pause"),
              pausedTill([mac]) ? tr`No internet until ${at(pausedTill([mac]))}` : tr("No internet for a while"),
            )}
            ${what === "pause" && (
              html`<div class="opt-in">
                ${pausedTill([mac]) ? (
                  html`<button type="button" class="btn go" onClick=${() => s.run(() => who("free", [mac], l.hostname))}>
                    End it now
                  </button>`
                ) : (
                  html`<${Pause} macs=${[mac]} name=${l.hostname} s=${s} />`
                )}
              </div>`
            )}
            ${via.ssid && now("kick", tr("Disconnect"), "back", tr("It can join again by itself"))}
          `
        )}
        ${Row("ban", "x", tr("Ban"), tr("No address, no Wi-Fi, no internet"))}
        ${what === "ban" && (
          html`<div class="opt-in">
            <p>No address, no Wi-Fi, no internet, starting now.</p>
            <${Password} net=${net} l=${l} />
            <button
              type="button"
              class="btn danger wide"
              disabled=${s.busy}
              onClick=${() =>
                s.run(async () => {
                  await who("ban", [mac], l.hostname);
                  closeSheet();
                })
              }
            >
              Ban ${name}
            </button>
          </div>`
        )}
      </div>
      <${Err} onReset=${s.clear}>${s.error}<//>
      ${n && (
        html`<div class="also">
          <${Newcomers} n=${n} />
        </div>`
      )}
    <//>`
  );
}

export const Newcomers = ({ n }) => (
  html`<${Choice}
    label=${tr`Unknown devices in ${netName(n.name)}`}
    value=${n.new_devices || "in"}
    options=${[
      ["in", tr("Allow")],
      ["wait", tr("Need approval")],
    ]}
    hint=${
      n.new_devices === "wait"
        ? tr("They can join and reach nothing until you approve them. Known clients are not affected.")
        : ""
    }
    onSave=${(v) => edit("networks", n.name, { new_devices: v === "wait" ? "wait" : undefined })}
  />`
);

export function BannedList() {
  const l = items("banned"),
    s = useSaver();
  return (
    l.length > 0 && (
      html`<div>
        ${l.map((b) => (
          html`<div class="opt" key=${b.mac}>
            <span>
              <b>${b.name || b.mac}</b>
              <small>${b.name ? b.mac : ""}</small>
            </span>
            <button type="button" class="btn small" disabled=${s.busy} onClick=${() => s.run(() => who("free", [b.mac]))}>
              Unban
            </button>
          </div>`
        ))}
        <${Err} onReset=${s.clear}>${s.error}<//>
      </div>`
    )
  );
}

export const doorWords = () => {
  const w = items("networks")
      .filter((n) => n.new_devices === "wait")
      .map((n) => netName(n.name)),
    b = items("banned").length;
  return `${w.length ? tr`approval needed in ${w.join(", ")}` : tr("unknown devices are allowed")}${b ? tr`, ${b} banned` : ""}`;
};

export function Door() {
  return (
    html`
      ${items("networks").map((n) => (
        html`<${Newcomers} n=${n} key=${n.name} />`
      ))}
      <div>
        <h4>Banned</h4>
        <${BannedList} />
        ${!items("banned").length && html`<p class="hint">None. Open a client to ban it, or type its address.</p>`}
        <${Field}
          label="Ban by MAC address"
          value=""
          placeholder="02:1a:2b:3c:4d:5e"
          onSave=${(v) => v && who("ban", [checkMac(v)])}
        />
      </div>
    `
  );
}

// --- ads and names, for one of them ----------------------------------------------------

const DNS = [
  ["", tr("Same as the site")],
  ["1.1.1.3,1.0.0.3", tr("Cloudflare Family: no adult sites")],
  ["185.228.168.168,185.228.169.168", tr("CleanBrowsing: no adult sites, safe search")],
  ["94.140.14.15,94.140.15.16", tr("AdGuard Family: no adult sites, safe search")],
];

const special = () => (store.doc.dns || {}).special || [];

export const setAnswers = (ref, patch) =>
  save(
    (doc) => {
      setFor(doc, ref, patch);
      return [{ op: "section", section: "dns", value: doc.dns }];
    },
    `DNS filter for ${whoName(ref)}`,
  );

export const answerWords = (ref) => {
  const own = special().find((x) => x.who === ref) || {},
    on = (store.doc.ad_blocking || {}).enabled;
  return [
    !on ? tr("no blocklist") : adsFor(store.doc, ref) ? tr("blocklists on") : tr("blocklists off"),
    holds(own) && tr`${list(own.apps).length + list(own.categories).length + list(own.blocked).length} blocked`,
    list(own.servers).length && tr("own DNS servers"),
  ]
    .filter(Boolean)
    .join(", ");
};

const KINDS = {
  adult: tr("adult"),
  ai: tr("AI"),
  dating: tr("dating"),
  gambling: tr("gambling"),
  gaming: tr("gaming"),
  messenger: tr("messengers"),
  piracy: tr("piracy"),
  shopping: tr("shopping"),
  social: tr("social media"),
  streaming: tr("streaming"),
};
// The apps there are to choose from. Kept once it is there: it is a list of 150.
/** @type {{ apps: any[], why: string }} */
let had = { apps: [], why: "" };
const useApps = () => {
  const [l, set] = useState(had);
  useEffect(() => {
    if (!had.apps.length)
      api("GET", "apps").then(
        (x) => {
          if (x.apps.length) had = x;
          set(x);
        },
        (e) => set({ apps: [], why: e.message }),
      );
  }, []);
  return l;
};
const holds = (e) => !!e && [e.apps, e.categories, e.blocked].some((l) => list(l).length);

// Apps, kinds of websites and names that this one is not to reach.
function Kept({ who: ref }) {
  const own = special().find((x) => x.who === ref) || {},
    { apps, why } = useApps(),
    app = (id) => (apps.find((a) => a.id === id) || {}).name || id,
    c = ref.startsWith("@") && item("clients", ref.slice(1)),
    up =
      c &&
      (special().find(
        (x) => holds(x) && items("groups").some((g) => "@" + g.name === x.who && g.members.includes(c.name)),
      ) ||
        special().find((x) => holds(x) && x.who === c.network)),
    set = (patch) => {
      const next = { ...own, ...patch };
      return setAnswers(ref, holds(next) ? patch : { ...patch, allowed: undefined });
    };
  return (
    html`
      ${up && !holds(own) && (
        html`
          <p class="hint">
            ${tr`From ${up.who.startsWith("@") ? up.who.slice(1) : netName(up.who)}:`}${" "}
            ${[...list(up.apps).map(app), ...list(up.categories).map((k) => KINDS[k]), ...list(up.blocked)].join(", ")}
          </p>
          <${Switch}
            label="Block nothing here all the same"
            on=${!!own.open}
            onSave=${(v) => setAnswers(ref, { open: v || undefined })}
          />
        `
      )}
      ${!own.open && (
        html`
          <${Items}
            label="Blocked apps"
            value=${list(own.apps)}
            show=${app}
            options=${apps.map((a) => [a.id, a.name])}
            placeholder="Pick an app"
            hint=${why && tr`The list of apps is not there: ${fromServer(why)}`}
            onSave=${(l) => set({ apps: l })}
          />
          <${Choice}
            label="Blocked kinds of websites"
            multi
            value=${list(own.categories)}
            options=${Object.entries(KINDS)}
            onSave=${(l) => set({ categories: l })}
          />
          <${Items}
            label="Blocked websites"
            value=${list(own.blocked)}
            placeholder="example.org"
            check=${checkSite}
            onSave=${(l) => set({ blocked: l })}
          />
          ${holds(own) && (
            html`<${Items}
              label="Allowed all the same"
              value=${list(own.allowed)}
              placeholder="example.org"
              check=${checkSite}
              onSave=${(l) => set({ allowed: l })}
              hint="It goes by names. An app that is open goes on for a while, and a VPN that nobody knows gets around it."
            />`
          )}
        `
      )}
    `
  );
}

export function Answers({ who: ref, its = tr("it^for") }) {
  const own = special().find((x) => x.who === ref) || {},
    servers = list(own.servers).join(","),
    [other, setOther] = useState(false),
    known = DNS.some(([k]) => k === servers),
    on = (store.doc.ad_blocking || {}).enabled;
  return (
    html`
      <${Switch}
        label=${tr`Use the blocklists for ${its}`}
        on=${on && adsFor(store.doc, ref)}
        disabled=${!on}
        sub=${on ? "" : tr("Blocklists are off for the whole site")}
        onSave=${(v) => setAnswers(ref, { ads: v })}
      />
      ${!on && (
        html`<a class="btn small" href=${line("ads")}>
          Switch it on for the site
        </a>`
      )}
      <${Kept} who=${ref} />
      <${Pick}
        label="Upstream DNS"
        value=${other || !known ? "own" : servers}
        options=${[...DNS, ["own", tr("Other servers")]]}
        onSave=${(v) => {
          setOther(v === "own");
          return v === "own" ? undefined : setAnswers(ref, { servers: v ? v.split(",") : [] });
        }}
      />
      ${(other || !known) && (
        html`<${Items}
          label="Servers"
          value=${own.servers}
          placeholder="9.9.9.9"
          check=${(v) => {
            if (!/^[\d.]+$|:/.test(v)) throw new Error(tr("An address like 9.9.9.9."));
            return v;
          }}
          onSave=${(v) => setAnswers(ref, { servers: v })}
        />`
      )}
    `
  );
}
