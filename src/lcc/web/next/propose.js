// What was asked for, shown as the setting itself, to change further or approve.
import {
  switchWifi,
  Choice,
  Field,
  Items,
  Switch,
  act,
  clone,
  color,
  edit,
  editSection,
  href,
  html,
  iconFor,
  item,
  items,
  netName,
  nick,
  places,
  save,
  store,
  toast,
  useState,
  whoName,
  whos,
  gateway,
  line,
} from "./base.js";
import { whereIs } from "./menu.js";
import { Place } from "./place.js";
import { at } from "./find.js";
import { asksOwn, hasLogins, loginLink } from "./logins.js";
import { ipOf } from "./map.js";
import {
  adsOnly,
  firewallOps,
  ipAt,
  isFree,
  moveClient,
  newRuleId,
  reach,
  setFor,
  setNetReach,
  setReach,
  suggest,
} from "./net.js";
import { Reaches } from "./networks.js";
import { Day, Plan, whoAt } from "./parts.js";
import { who } from "./people.js";
import { Rack } from "./box.js";
import { Say, beforeGeneral } from "./rules.js";
import { service } from "./services.js";
import { BAND, hoursWords } from "./join.js";
import { CHANNELS } from "./radios.js";
import { tr } from "./lang.js";

// --- what was asked for, shown as the setting itself ---------------------------------------

// Every kind gives: where it lives, its own control on a draft, and how to keep it.
export const KIND = {
  rule: {
    where: (w) => [
      w.r.src_mac ? w.r.src_mac[0].slice(1) : w.r.src,
      w.r.start_time ? tr("Internet schedule") : tr("Firewall rules"),
    ],
    go: (w) => (w.r.src_mac ? href("devices", w.r.src_mac[0].slice(1)) + "?hours" : line("reach", w.r.src)),
    start: (w) => w.r,
    show: (r, set) => (
      html`<${Say}
        r=${r}
        first="when"
        patch=${(p) => {
          const n = clone(r);
          for (const [k, v] of Object.entries(p))
            if (v === undefined) delete n[k];
            else n[k] = v;
          set(n);
        }}
      />`
    ),
    ops: (r) => (doc) => {
      const name = `${r.target === "ACCEPT" ? tr("Allow") : tr("Block")}-${r.src_mac ? r.src_mac[0].slice(1) : r.src}-hours`,
        id = newRuleId(doc, name),
        before = beforeGeneral(doc, r);
      return [{ op: "put", collection: "rules", key: id, value: { id, name, ...r }, ...(before ? { before } : {}) }];
    },
  },
  reach: {
    where: (w) => [w.me.name ? nick(w.me.name) : netName(w.me.net), tr("Firewall access")],
    go: (w) => (w.me.name ? href("devices", w.me.name) : href("networks", w.me.net)) + "?talks",
    c: (w) => color(w.me.net),
    start: (w) => {
      const d = clone(store.doc);
      if (w.me.name) setReach(d, w.me, { net: w.to }, w.on);
      else setNetReach(d, w.me.net, w.to, w.on);
      return { base: store.doc, d };
    },
    show: ({ base, d }, set, w) => (
      html`
        <${Reaches}
          me=${w.me}
          c=${color(w.me.net)}
          icon=${w.me.name && iconFor(w.me.name)}
          draft=${d}
          onDraft=${(x) => set({ base, d: x })}
        />
        ${(w.but || []).length > 0 && (
          html`<p class="hint strong">
            ${w.but.map((e) => nick(e.name)).join(", ")} ${w.on ? tr("still may not") : tr("still may")}. That becomes a rule of its own.
          </p>`
        )}
      `
    ),
    // Only what this proposal turned, so that a second one next to it stays.
    ops:
      ({ base, d }, w) =>
      (doc) => {
        const next = clone(doc),
          set = w.me.name ? setReach : (x, a, b, v) => setNetReach(x, a.net, b.net, v);
        for (const x of [
          { net: "wan" },
          ...places()
            .filter((p) => p.name !== w.me.net)
            .map((p) => ({ net: p.name })),
        ])
          for (const [a, b] of [
            [w.me, x],
            [x, w.me],
          ]) {
            if (a.net === "wan") continue;
            const v = reach(d, a, b).ok;
            if (v !== reach(base, a, b).ok) set(next, a, b, v);
          }
        for (const e of w.but || []) {
          const there = e.net === w.to;
          setReach(next, there ? w.me : e, there ? e : { net: w.to }, !w.on);
        }
        return firewallOps(doc, next);
      },
  },
  place: {
    where: (w) => [nick(w.name), tr("IP address")],
    go: (w) => href("devices", w.name),
    start: (w) => {
      const c = item("clients", w.name),
        n = item("networks", w.net);
      return {
        net: w.net,
        host:
          w.host ??
          (isFree(store.doc, n, c.host, w.net === c.network ? c.name : undefined) ? c.host : suggest(store.doc, n)),
      };
    },
    show: (v, set, w) => {
      const c = item("clients", w.name),
        n = item("networks", v.net),
        o = whoAt(store.doc, n, v.host),
        clash = !isFree(store.doc, n, v.host, w.name),
        pin = (host) => set({ ...v, host });
      return (
        html`
          <p class="was">
            <s>${ipAt(item("networks", c.network), c.host)}</s> <b style=${`--c:${color(v.net)}`}>${ipAt(n, v.host)}</b>
          </p>
          ${clash && (
            html`<p class="err">
              ${o.ip} is ${o.client ? `${o.client}'s` : o.says}. Tap a free one.
            </p>`
          )}
          <${Choice}
            label="Network"
            value=${v.net}
            options=${items("networks").map((x) => [x.name, netName(x.name)])}
            onSave=${(net) => set(KIND.place.start({ name: w.name, net }))}
          />
          <${Place} n=${n} host=${v.host} self=${w.name} onSave=${pin} key=${v.net} />
        `
      );
    },
    ops: (v, w) => (doc) => {
      const next = clone(doc),
        n = item("networks", v.net);
      if (!isFree(doc, n, v.host, w.name)) throw new Error(tr`${ipAt(n, v.host)} is not free. Tap a free cell.`);
      moveClient(next, w.name, v.net, v.host);
      return [
        { op: "put", collection: "clients", key: w.name, value: item("clients", w.name, next) },
        ...firewallOps(doc, next),
      ];
    },
  },
  range: {
    where: (w) => [w.net, tr("DHCP pool")],
    go: (w) => href("networks", w.net) + "?addresses",
    start: (w) => [w.first, w.last],
    show: (r, set, w) => {
      const n = item("networks", w.net);
      return (
        html`
          <p class="was">
            <b style=${`--c:${color(w.net)}`}>${ipAt(n, r[0])}</b> ${tr("to^range")}${" "}
            <b style=${`--c:${color(w.net)}`}>${ipAt(n, r[1])}</b>
          </p>
          <${Plan} n=${n} doc=${store.doc} range=${r} onRange=${async (x) => set(x)} />
        `
      );
    },
    ops: (r, w) => (doc) => {
      const n = item("networks", w.net, doc);
      return [
        {
          op: "put",
          collection: "networks",
          key: w.net,
          value: { ...n, dhcp: { ...(n.dhcp || {}), start: r[0], limit: r[1] - r[0] + 1 } },
        },
      ];
    },
  },
  service: {
    where: (w) => [whereIs(w.id), service(w.id).title],
    go: (w) => {
      return line(w.id);
    },
    start: (w) => w.on,
    show: (on, set, w) => {
      const x = service(w.id);
      return (
        html`<${Rack} rows=${[{ ...x, on, says: on === x.on ? tr`${x.says}, already so` : tr`was ${x.says}`, flip: set }]} />`
      );
    },
    keep: (on, w) => service(w.id).flip(on),
  },
  radio: {
    where: (w) => [tr`${BAND[w.band]} radio${w.device ? tr` on ${w.device}` : ""}`, tr("Channel")],
    go: () => line("radios"),
    start: (w) => w.channel,
    show: (ch, set, w) => (
      html`<${Choice}
        label="Channel"
        value=${ch}
        options=${[...new Set(["auto", ...CHANNELS[w.band], store.doc.wifi.radios[w.band].channel ?? "auto", ch])].map(
          (c) => [c, c === "auto" ? tr("Automatic") : String(c)],
        )}
        hint=${tr`Now ${store.doc.wifi.radios[w.band].channel ?? tr("automatic")}`}
        onSave=${set}
      />`
    ),
    keep: (ch, w) =>
      w.device
        ? edit("devices", w.device, { [`radio_settings.${w.band}.channel`]: ch })
        : editSection(`wifi.radios.${w.band}.channel`, ch),
  },
  wifi: {
    where: (w) => [item("wlans", w.id).ssid, tr("Wi-Fi")],
    go: (w) => line("wifi", w.id),
    c: (w) => color(item("wlans", w.id).network),
    start: (w) => w.on,
    show: (on, set, w) =>
      w.field === "hours" ? (
        html`
          <${Day}
            from=${on[0].start}
            to=${on[0].stop}
            c=${color(item("wlans", w.id).network)}
            onChange=${async (start, stop) => set([{ ...on[0], start, stop }])}
          />
          <p class="hint">
            On ${hoursWords({ hours: on })}, off otherwise.
            ${item("wlans", w.id).toggle ? tr` This replaces the MQTT switch ${item("wlans", w.id).toggle}.` : ""}
          </p>
        `
      ) : (
        html`<${Switch}
          label=${w.field === "hidden" ? tr("Hidden") : tr("On")}
          sub=${w.field === "enabled" && !on ? tr("Clients on it are disconnected") : ""}
          on=${on}
          onSave=${set}
        />`
      ),
    keep: async (on, w) => {
      const wl = item("wlans", w.id);
      if (w.field === "enabled" && wl.toggle && wl.enabled !== false) return switchWifi(wl, on);
      return edit(
        "wlans",
        w.id,
        w.field === "hours"
          ? { hours: on, toggle: undefined, initially_disabled: undefined }
          : w.field === "hidden"
            ? { hidden: on || undefined }
            : { enabled: on ? undefined : false },
      );
    },
  },
  newcomers: {
    where: () => [whereIs("door"), tr("Unknown devices")],
    go: () => line("door"),
    start: (w) =>
      items("networks")
        .map((n) => n.name)
        .filter((n) => (w.nets.includes(n) ? w.wait : item("networks", n).new_devices === "wait")),
    show: (l, set) => (
      html`<${Choice}
        label="Need approval in"
        multi
        value=${l}
        options=${items("networks").map((n) => [n.name, netName(n.name)])}
        hint="Everywhere else they are allowed. Known clients are not affected."
        onSave=${set}
      />`
    ),
    ops: (l) => (doc) =>
      items("networks", doc)
        .filter((n) => (n.new_devices === "wait") !== l.includes(n.name))
        .map((n) => {
          const v = { ...n };
          if (l.includes(n.name)) v.new_devices = "wait";
          else delete v.new_devices;
          return { op: "put", collection: "networks", key: n.name, value: v };
        }),
  },
  ads: {
    where: () => [whereIs("ads"), tr("Ad and tracker blocking")],
    go: () => line("ads"),
    start: (w) => {
      const d = clone(store.doc),
        a = (d.ad_blocking ||= {});
      if (w.only) {
        a.enabled = true;
        if (w.block) adsOnly(d, w.some);
        else {
          delete (d.dns || {}).special;
          for (const x of w.some) setFor(d, x, { ads: false });
        }
      } else if (w.some.length) {
        if (w.block) {
          const was = a.enabled;
          a.enabled = true;
          if (!was) adsOnly(d, w.some);
        }
        for (const x of w.some) setFor(d, x, { ads: w.block });
      } else a.enabled = w.block;
      for (const x of w.but) setFor(d, x, { ads: !w.block });
      return d;
    },
    show: (d, set, w) => {
      const free = ((d.dns || {}).special || []).filter((x) => x.ads === false).map((x) => x.who),
        on = !!(d.ad_blocking || {}).enabled;
      return (
        html`
          <${Switch}
            label="Blocklists"
            sub=${on === !!(store.doc.ad_blocking || {}).enabled ? tr("already so") : on ? tr("was off") : tr("was on")}
            on=${on}
            onSave=${(v) => {
              const n = clone(d);
              n.ad_blocking.enabled = v;
              set(n);
            }}
          />
          ${on && (
            html`<${Items}
              label="Excluded"
              value=${free}
              show=${whoName}
              options=${whos()}
              placeholder="Pick a client, a group or a network"
              onSave=${async (l) => {
                const n = clone(d);
                for (const x of new Set([...free, ...l]))
                  if (l.includes(x) !== free.includes(x)) setFor(n, x, { ads: !l.includes(x) });
                set(n);
              }}
            />`
          )}
          ${!on && w.but.length > 0 && (
            html`<p class="hint strong">
              Blocking for ${w.but.map(whoName).join(", ")} alone needs it on, with everybody else under “Not for”.
            </p>`
          )}
        `
      );
    },
    keep: async (d) => {
      const x = service("ads");
      if (!!d.ad_blocking.enabled !== x.on) await x.flip(d.ad_blocking.enabled);
      await editSection("dns", d.dns || {});
    },
  },
  dns: {
    where: () => [whereIs("names"), tr("Upstream servers")],
    go: (w) =>
      w.who[0]
        ? (w.who[0][0] === "@"
            ? href("devices", item("groups", w.who[0].slice(1)) ? w.who[0] : w.who[0].slice(1))
            : href("networks", w.who[0])) + "?answers"
        : line("names"),
    start: (w) => w,
    show: (v, set) => (
      html`
        <${Items}
          label="Servers"
          value=${v.servers}
          placeholder="9.9.9.9"
          onSave=${async (servers) => set({ ...v, servers })}
        />
        <${Items}
          label=${v.who.length ? tr("Only for") : tr("For everyone, or only for")}
          value=${v.who}
          show=${whoName}
          options=${whos()}
          placeholder="Pick a client, a group or a network"
          onSave=${async (l) => set({ ...v, who: l })}
        />
      `
    ),
    ops: (v) => (doc) => {
      doc.dns ||= {};
      if (v.who.length) for (const x of v.who) setFor(doc, x, { servers: v.servers });
      else doc.dns.servers = v.servers;
      return [{ op: "section", section: "dns", value: doc.dns }];
    },
  },
  forward: {
    where: () => [whereIs("ports"), tr("New port forward")],
    go: () => line("ports"),
    start: (w) => w.r,
    show: (r, set) => (
      html`
        <${Say}
          r=${r}
          redirect
          patch=${(p) => {
            const n = clone(r);
            for (const [k, v] of Object.entries(p))
              if (v === undefined) delete n[k];
              else n[k] = v;
            set(n);
          }}
        />
        <p class="hint">Reachable by anyone on the internet.</p>
      `
    ),
    ops: (r) => (doc) => {
      const name = `Forward-${String(r.dest_ip || "router").replace("@", "")}-${r.src_dport}`,
        id = newRuleId(doc, name);
      return [{ op: "put", collection: "redirects", key: id, value: { id, name, ...r } }];
    },
  },
  names: {
    where: () => [whereIs("ads"), tr("Ad and tracker blocking")],
    go: () => line("ads"),
    start: (w) => w.names,
    show: (l, set, w) => (
      html`
        <${Items}
          label=${w.cut ? tr("Denylist") : tr("Allowlist")}
          value=${l}
          placeholder="example.com"
          onSave=${async (x) => set(x)}
        />
        ${w.cut && !(store.doc.ad_blocking || {}).enabled && html`<p class="hint strong">This switches the blocking on.</p>`}
      `
    ),
    keep: async (l, w) => {
      const x = service("ads");
      if (w.cut && !x.on) await x.flip(true);
      await save(
        (doc) => {
          const a = (doc.ad_blocking ||= {}),
            rest = (k) => (a[k] || []).filter((n) => !l.includes(n));
          if (w.cut) {
            a.blocked = [...rest("blocked"), ...l];
            a.allowed = rest("allowed");
          } else {
            a.blocked = rest("blocked");
            a.allowed = [...rest("allowed"), ...l];
          }
          return [{ op: "section", section: "ad_blocking", value: a }];
        },
        w.cut ? "Block names" : "Let names through",
      );
    },
  },
  title: {
    where: (w) => [w.name, tr("Display name")],
    go: (w) => href("devices", w.name) + "?itself",
    c: (w) => color(item("clients", w.name).network),
    start: (w) => w.title,
    show: (v, set) => html`<${Field} label="Name" value=${v} onSave=${set} />`,
    keep: (v, w) => edit("clients", w.name, { title: v || undefined }),
  },
};

// What happens at once instead of being noted, each with its own button.
const gw = () => gateway().name,
  long = (m) =>
    m % 1440 === 0
      ? `${m / 1440} ${m > 1440 ? tr("days") : "day"}`
      : m >= 60
        ? `${+(m / 60).toFixed(1)} ${m > 60 ? tr("hours") : tr("hour")}`
        : tr`${m} minutes`;

export const DO = {
  restart: (w) => ({
    say: tr`Restart ${w.name}`,
    sub: w.name === gw() ? tr("The network is down for about a minute.") : tr("Its Wi-Fi is down for about a minute."),
    run: async () => {
      await act(w.name, "reboot");
      toast(tr`${w.name} restarts`);
    },
  }),
  ping: (w) => ({
    say: tr`Ping ${nick(w.name)}`,
    sub: tr("Asks from the router."),
    run: async () => {
      const c = item("clients", w.name),
        o = await act(gw(), "ping", { host: ipOf(c) });
      toast(
        o.startsWith("(demo")
          ? tr("Simulated: nothing was sent")
          : / 0% packet loss/.test(o)
            ? tr("It answers")
            : tr("No answer"),
      );
    },
  }),
  wake: (w) =>
    store.doc.wake_on_lan
      ? {
          say: tr`Wake ${nick(w.name)}`,
          run: async () => {
            await act(gw(), "wake", { client: w.name });
            toast(tr("Wake packet sent"));
          },
        }
      : {
          say: tr`Wake ${nick(w.name)}`,
          sub: tr("Wake on LAN is off on this site."),
          to: line("wake"),
          go: tr("Go there"),
        },
  who: (w) => {
    const n = item("clients", w.name)
      ? nick(w.name)
      : item("networks", w.name)
        ? tr`everyone in ${netName(w.name)}`
        : w.name;
    return {
      say: {
        free: tr`Unban ${n}`,
        ban: tr`Ban ${n}`,
        pause: tr`No internet for ${n}, for ${long(w.minutes || 60)}`,
        kick: tr`Disconnect ${n} from the Wi-Fi`,
      }[w.act],
      bad: w.act === "ban",
      sub: `${{ free: "", ban: tr("No address, no Wi-Fi, no internet, until you undo it. "), pause: tr("Ends by itself. "), kick: tr("It can join again by itself. ") }[w.act]}${w.macs.length ? tr("Counts at once.") : tr("There is nobody in it.")}`,
      off: !w.macs.length,
      run: () => who(w.act, w.macs, w.name, w.minutes),
    };
  },
  login: (w) => {
    const all = items("wlans"),
      users = w.of === "certificate" || w.of === "login",
      wl = all.find((x) => (users ? asksOwn(x) : x.ppsk)) || (!users && all.find(hasLogins)),
      to = all.find((x) => /guest|visit|gast/i.test(x.ssid + x.network + x.id)) || all[0],
      what = { certificate: tr("A certificate"), login: tr("A user"), password: tr("A Wi-Fi password") }[w.of];
    return !to
      ? {
          say: tr`${what} for ${w.name}`,
          sub: tr("There is no Wi-Fi on this site yet."),
          to: href("networks"),
          go: tr("Go there"),
        }
      : wl
        ? {
            say: tr`${what} for ${w.name}`,
            sub: tr`For ${wl.ssid}.`,
            to: loginLink(wl, "new", w.name, ...(w.minutes || w.of === "login" ? [String(w.minutes || "login")] : [])),
            go: tr("Go there"),
          }
        : {
            say: tr`${what} for ${w.name}`,
            sub: users
              ? tr`No Wi-Fi uses 802.1X yet. It is set where the settings of ${to.ssid} are.`
              : tr`No Wi-Fi has individual passwords yet. They are switched on where the settings of ${to.ssid} are.`,
            to: line("wifi", to.id),
            go: tr("Go there"),
          };
  },
  network: (w) => ({
    say: tr`New network ${w.name}`,
    to: at(href("networks"), "add-network:" + w.name),
    go: tr("Set it up"),
  }),
  wlan: (w) => ({
    say: item("wlans", w.id).ssid,
    sub: tr("Its password is changed there."),
    to: line("wifi", w.id),
    go: tr("Go there"),
  }),
  go: (w) => ({ say: tr("Ad and tracker blocking"), to: line(...w.to.split(":")), go: tr("Go there") }),
};

export function Proposal({ w, drafts, i }) {
  const k = KIND[w.kind],
    [v, setV] = useState(() => k.start(w)),
    [a, b] = k.where(w);
  drafts.current[i] = async () => {
    if (k.keep) return k.keep(v, w);
    const ops = k.ops(v, w);
    return save((doc) => ops(doc), `${a}, ${b.toLowerCase()}`);
  };
  return (
    html`<section class="prop" style=${`--c:${k.c ? k.c(w) : "var(--ink)"}`}>
      <p class="where">
        <b>${a}</b>
        ${" " + b}
      </p>
      ${k.show(v, setV, w)}
    </section>`
  );
}
