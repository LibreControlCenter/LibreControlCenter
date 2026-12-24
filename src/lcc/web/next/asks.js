// What each kind of sentence looks like, one reader for each. It gets the
// sentence with everything that was found in it (`one` in say.js) and answers
// with what is wished for; one that is not meant answers nothing, and the next
// one is asked. So their order counts: ASKS at the end.
import { subnet, toInt } from "./net.js";
import { AD, DAYS, NO, T, dayList, lasting, span } from "./phrase.js";

const APPS = {
  youtube: ["youtube.com", "googlevideo.com", "ytimg.com"],
  tiktok: ["tiktok.com", "tiktokcdn.com", "tiktokv.com"],
  netflix: ["netflix.com", "nflxvideo.net"],
  instagram: ["instagram.com", "cdninstagram.com"],
  facebook: ["facebook.com", "fbcdn.net"],
  snapchat: ["snapchat.com", "sc-cdn.net"],
  roblox: ["roblox.com", "rbxcdn.com"],
  twitch: ["twitch.tv", "ttvnw.net"],
  reddit: ["reddit.com", "redd.it"],
  discord: ["discord.com", "discord.gg", "discordapp.com"],
  whatsapp: ["whatsapp.com", "whatsapp.net"],
  twitter: ["twitter.com", "x.com", "twimg.com"],
};
export const ref = (e) => (e.kind === "net" ? e.net : "@" + e.name);
const sides = (e) =>
  e.kind === "net"
    ? { src: e.net }
    : e.kind === "group"
      ? { src: "*", src_mac: ["@" + e.name] }
      : { src: e.net, src_mac: ["@" + e.name] };

function restart(it) {
  const { doc, w, of, done, take } = it;
  if (w.has(/ (?:restart|reboot) /) && (of("box").length || w.has(/ (?:everything|all|router) /))) {
    w.take(/ (?:restart|reboot) /);
    const l = of("box").length
      ? take(of("box")).map((e) => e.name)
      : w.take(/ (?:everything|all) /)
        ? doc.devices.map((d) => d.name)
        : (w.take(/ router /), [doc.devices.find((d) => d.role === "gateway").name]);
    return done(l.map((name) => ({ kind: "restart", name })));
  }
}

function network(it) {
  const { doc, w, done } = it;
  const made = w.has(/ (?:new|add|create|make)(?: a)?(?: new)? network (?:called |named )?([a-z][a-z0-9_]*) /);
  if (made && !doc.networks.some((n) => n.name === made[1])) {
    w.take(/ (?:new|add|create|make)(?: a)?(?: new)? network (?:called |named )?([a-z][a-z0-9_]*) /);
    return done([{ kind: "network", name: made[1] }]);
  }
}

function login(it) {
  const { now, text, w, done } = it;
  // The name as it was typed, so Anna does not become anna.
  const WHO =
    "(?:called |named |for )?(?!for |until |till |wait|network |wi-?fi |wlan |devices? )([a-z0-9äöüß][a-z0-9äöüß_.-]*) ";
  const login =
    w.take(
      new RegExp(
        ` (?:new|add|invite|create|issue)(?: an?)?(?: new)? (?:wi-?fi )?(guest|visitor|user|login|certificate) ${WHO}`,
      ),
    ) ||
    w.take(
      new RegExp(` (?:guest |individual |own )?(?:wi-?fi )?password for (?:an? |my |our )?(guest|visitor|user) ${WHO}`),
    );
  if (login) {
    const minutes = lasting(w, now),
      typed = String(text).match(new RegExp(`(?<![\\p{L}\\d])${login[2].replace(/\./g, "\\.")}(?![\\p{L}\\d])`, "iu"));
    return done([
      {
        kind: "login",
        of:
          login[1] === "certificate"
            ? "certificate"
            : /user|login/.test(login[1]) && !/ password /.test(login[0])
              ? "login"
              : "password",
        name: typed ? typed[0] : login[2],
        ...(minutes ? { minutes } : {}),
      },
    ]);
  }
}

function channel(it) {
  const { doc, w, of, done, nothing } = it;
  const chan = w.take(/ channel (\d+|auto(?:matic)?) /);
  if (chan) {
    const g = w.take(/ (2\.4|5|6) ?(?:ghz|g)? /),
      box = of("box")[0],
      band = g && { 2.4: "2g", 5: "5g", 6: "6g" }[g[1]];
    w.take(/ (?:radio|wi-?fi) /);
    if (box) w.mark(box);
    if (band && ((doc.wifi || {}).radios || {})[band])
      return done([
        {
          kind: "radio",
          band,
          channel: /^a/.test(chan[1]) ? "auto" : +chan[1],
          ...(box && doc.devices.length > 1 ? { device: box.name } : {}),
        },
      ]);
    return nothing();
  }
}

function wifi(it) {
  const { doc, w, of, done, take, no, yes, verb } = it;
  const wl =
    of("wlan")[0] ||
    (w.has(/ (?:wi-?fi|wlan) /) &&
      of("net")[0] && {
        ...of("net")[0],
        id: (((doc.wifi || {}).wlans || []).find((q) => q.network === of("net")[0].net) || {}).id,
      });
  if (wl && wl.id) {
    const at = () => {
      w.take(/ (?:wi-?fi|wlan) /);
      take([wl]);
    };
    if (w.take(/ (?:password|key) /)) {
      at();
      return { ...done([{ kind: "wlan", id: wl.id }]), left: [] };
    }
    if (w.has(/ (?:hide|hidden|show|visible) /)) {
      const h = w.take(/ (?:hide|hidden|show|visible) /);
      at();
      return done([{ kind: "wifi", id: wl.id, field: "hidden", on: /hid/.test(h[0]) }]);
    }
    // "off from 22 to 7" is on from 7 to 22. On some days only, that would be
    // a guess about the others.
    const only = w.has(/ only /),
      hrs = (no || yes || only) && span(w);
    if (hrs && hrs[0] && hrs[1] && hrs[0] !== hrs[1]) {
      const days = no ? [] : dayList(w);
      verb();
      w.all(/ (?:turn|switch|only) /);
      at();
      return done([
        {
          kind: "wifi",
          id: wl.id,
          field: "hours",
          on: [
            no
              ? { start: hrs[1], stop: hrs[0] }
              : { start: hrs[0], stop: hrs[1], ...(days.length && days.length < 7 ? { days } : {}) },
          ],
        },
      ]);
    }
    if (no || yes) {
      verb();
      w.all(/ (?:turn|switch) /);
      at();
      return done([{ kind: "wifi", id: wl.id, field: "enabled", on: yes }]);
    }
  }
}

function newcomers(it) {
  const { doc, w, of, done, take, except, no, yes, verb } = it;
  if (
    w.has(/ (?:new|unknown|strange|unfamiliar) (?:devices?|ones?|phones?|people|guests?) /) &&
    (no || yes || w.has(/ (?:wait|ban|ask|approve|approval) /))
  ) {
    w.take(/ (?:new|unknown|strange|unfamiliar) (?:devices?|ones?|phones?|people|guests?) /);
    const wait = no || !!w.has(/ (?:wait|ban|ask|approve|approval) /);
    w.all(/ (?:wait|ban|ask|approve|approval) /);
    verb();
    const nets = take(of("net")).map((e) => e.net),
      but = except()
        .filter((e) => e.kind === "net")
        .map((e) => e.net);
    return done([
      {
        kind: "newcomers",
        nets: (nets.length ? nets : doc.networks.map((n) => n.name)).filter((n) => !but.includes(n)),
        wait,
      },
    ]);
  }
}

// Ban, pause, kick, and back again.
function person(it) {
  const { now, w, done, take, except, no, verb, who, macsOf } = it;
  const act =
    [
      ["free", / (?:unban|unpause|resume) /],
      ["ban", / ban /],
      ["pause", / pause /],
      ["kick", / (?:kick|throw|disconnect) /],
    ].find(([, re]) => w.has(re)) ||
    (no &&
      who.length &&
      w.has(/ (?:for (?:\d|a |an |one |half)|until|till) /) &&
      !w.has(new RegExp(`${AD}|wi-?fi`)) &&
      !w.has(new RegExp(` ${T} ?(?:-|to|until|till|and) ?${T} `)) && ["pause", NO]);
  if (act && who.length) {
    w.take(act[1]);
    if (act[1] === NO) verb();
    const minutes = act[0] === "pause" ? lasting(w, now) || 60 : undefined,
      but = except().flatMap(macsOf);
    return done(
      take(who).map((e) => ({
        kind: "who",
        act: act[0],
        name: e.name || e.net,
        macs: macsOf(e).filter((m) => !but.includes(m)),
        ...(minutes ? { minutes } : {}),
      })),
    );
  }
}

function ads(it) {
  const { w, of, done, take, except, no, yes, verb } = it;
  if (w.has(new RegExp(` ${AD} `))) {
    const off = w.has(/ ad[ -]?block(?:ing|er)? /) ? no && !w.has(/ (?:start|enable) /) : yes;
    w.all(new RegExp(` ${AD} `));
    verb();
    w.all(/ (?:turn|switch|show|see|everywhere|everyone|everybody|all|every|devices?|networks?) /);
    const some = take(of("client", "group", "net")).map(ref),
      but = except().map(ref),
      only = !!w.take(/ only /);
    if (!no && !yes && !some.length) return done([{ kind: "go", to: "ads" }]);
    return done([{ kind: "ads", block: !off, some, but, only }]);
  }
}

function service(it) {
  const { w, done, no, yes, verb } = it;
  for (const [id, re] of [
    ["attackers", / (?:known )?(?:attackers?|attacks?|banip|blocklists?) /],
    ["wake", / (?:wake on lan|wol) /],
  ])
    if (w.has(re) && (no || yes)) {
      w.all(re);
      verb();
      w.all(/ (?:turn|switch) /);
      return done(
        [
          {
            kind: "service",
            id,
            on: id === "wake" ? yes : (no && !w.has(/ (?:off|disable|stop) /)) || !!w.has(/ (?:on|enable|start) /),
          },
        ],
        [],
      );
    }
}

function dns(it) {
  const { w, of, done, take, ips } = it;
  if (ips.length && w.has(/ (?:dns|name ?servers?) /)) {
    w.all(/ (\d+\.\d+\.\d+\.\d+) /);
    w.all(/ (?:dns|name ?servers?|servers?|use|ask) /);
    return done([{ kind: "dns", servers: ips, who: take(of("client", "group", "net")).map(ref) }]);
  }
}

function forward(it) {
  const { w, of, done, no, ips } = it;
  if (w.has(/ (?:port|ports|forward) /) && of("client").length && !no) {
    const p = w.take(/ (?:forward )?ports? (\d{1,5}(?:-\d{1,5})?)(?:\/| )?(tcp|udp)? /),
      to = of("client")[0];
    w.all(/ (?:open|forward|allow|let) /);
    w.take(/ (?:from )?(?:outside|the internet) /);
    w.mark(to);
    const from = ips[0] && w.take(/ (?:only )?from \d+\.\d+\.\d+\.\d+ /);
    if (p)
      return done([
        {
          kind: "forward",
          r: {
            src: "wan",
            proto: p[2] ? [p[2]] : ["tcp"],
            src_dport: /-/.test(p[1]) ? p[1] : +p[1],
            ...(from ? { src_ip: [ips[0]] } : {}),
            dest: to.net,
            dest_ip: "@" + to.name,
            target: "DNAT",
          },
        },
      ]);
  }
}

function names(it) {
  const { w, done, no, yes, verb } = it;
  const app = Object.keys(APPS).filter((k) => w.has(new RegExp(` ${k} `))),
    names = [...w.t.matchAll(/ ([a-z0-9-]+(?:\.[a-z0-9-]+)*\.[a-z]{2,})(?= )/g)].map((m) => m[1]);
  if ((app.length || names.length) && (no || yes)) {
    for (const k of [...app, ...names]) w.all(new RegExp(` ${k.replace(/\./g, "\\.")} `));
    verb();
    w.all(/ (?:everywhere|everyone|everybody|all) /);
    return done([{ kind: "names", names: [...app.flatMap((k) => APPS[k]), ...names], cut: no }]);
  }
}

function title(it) {
  const { text, w, a, c } = it;
  const call = c && String(text).match(/\b(?:rename|call)\b\s+(?:the\s+)?\S+(?:\s+(?:to|as))?\s+(\S.*?)\s*$/i);
  if (call && w.has(/ (?:rename|call) /)) {
    return { wishes: [{ kind: "title", name: c.name, title: call[1] }], unsure: a.unsure, left: [] };
  }
  return null;
}

function wake(it) {
  const { w, done, c } = it;
  if (c && w.has(/ (?:wake|ping|alive|answers?) /)) {
    const k = w.take(/ (?:wake|ping|alive|answers?) /);
    w.mark(c);
    return done([{ kind: /wake/.test(k[0]) ? "wake" : "ping", name: c.name }]);
  }
}

function range(it) {
  const { doc, w, done, nothing, c, n1 } = it;
  if (n1 && !c && w.has(/ (?:dhcp|range|pool|hands?|leases?) /)) {
    const r = w.take(/ \.?(\d{1,3}) ?(?:-|to|until) ?\.?(\d{1,3}) /),
      size = subnet(doc.networks.find((q) => q.name === n1.net) || doc.networks[0]).size;
    w.all(/ (?:dhcp|range|pool|hands?|leases?) /);
    w.mark(n1);
    if (r && +r[1] > 0 && +r[1] < +r[2] && +r[2] < size - 1)
      return done([{ kind: "range", net: n1.net, first: +r[1], last: +r[2] }]);
    return nothing();
  }
}

function move(it) {
  const { w, of, done, take, n1 } = it;
  if (w.has(/ (?:move|put) /) && of("client").length && n1) {
    w.take(/ (?:move|put) /);
    w.mark(n1);
    return done(take(of("client")).map((e) => ({ kind: "place", name: e.name, net: n1.net })));
  }
}

// "give the tv .40"
function fixed(it) {
  const { doc, w, done, no, c } = it;
  const num = c && !no && w.has(/ (?:(\d+\.\d+\.\d+\.\d+)|(?:ip )?\.(\d{1,3})) /);
  if (num) {
    w.take(/ (?:(\d+\.\d+\.\d+\.\d+)|(?:ip )?\.(\d{1,3})) /);
    w.all(/ (?:ip|address|give|gets?) /);
    w.mark(c);
    const n = num[1]
      ? doc.networks.find((q) => {
          const s = subnet(q),
            v = toInt(num[1]);
          return v !== null && v > s.base && v < s.base + s.size - 1;
        })
      : doc.networks.find((q) => q.name === c.net);
    if (n)
      return done([
        { kind: "place", name: c.name, net: n.name, host: num[1] ? Number(toInt(num[1])) - subnet(n).base : +num[2] },
      ]);
  }
}

// Who reaches whom, and when. The last to be asked, and the strictest: a word
// too many here would cut off something nobody spoke of.
function reach(it) {
  const { done, w, x, of, nothing, take, except, no, yes, verb } = it;
  const l = of("client", "group", "net");
  if (!l.length || !(no || yes)) return nothing();
  const from = [],
    to = [];
  l.forEach((e, i) => {
    const gap = i ? w.t.slice(l[i - 1].end - 1, e.i + 1) : "";
    (i && (/^ (?:and |or )*$/.test(gap) ? to.includes(l[i - 1]) : / (?:to|reach|into|from|access|see|use) /.test(gap))
      ? to
      : from
    ).push(e);
  });
  const web = w.take(/ (?:internet|web|online) /),
    hours = span(w),
    days = dayList(w),
    offDays = dayList(x),
    on = yes,
    week = offDays.length ? (days.length ? days : DAYS).filter((d) => !offDays.includes(d)) : days;
  verb();
  w.all(/ (?:turn|switch|reach|access|see|talk|use|connect) /);
  if (days.length) w.take(/ only /);
  take(from);
  take(to);
  const but = except(),
    when = {
      ...(hours && hours[0] && hours[1] && hours[0] !== hours[1] ? { start_time: hours[0], stop_time: hours[1] } : {}),
      ...(week.length && week.length < 7 ? { weekdays: week } : {}),
    };
  if (w.left().length || x.left().length) return nothing();
  const out = [],
    ends = to.length && !web ? to : [null],
    bad = [];
  for (const s of from)
    for (const d of ends) {
      const dest = d ? (d.kind === "group" ? null : d.net) : "wan",
        t = {
          ...sides(s),
          dest,
          ...(d && d.kind === "client" ? { dest_ip: ["@" + d.name] } : {}),
          ...when,
          target: on ? "ACCEPT" : "REJECT",
        };
      if (!dest || (s.kind !== "group" && s.net === dest)) {
        bad.push(`${s.name || s.net} and ${d.name || d.net} are in one network, and the router is not asked in there`);
        continue;
      }
      if (s.kind === "group" || (d && d.kind === "client") || Object.keys(when).length) {
        out.push({ kind: "rule", r: t });
        // The exceptions stand in front of it: somebody on this side, or something on that one.
        for (const e of but) {
          const there = d && e.kind === "client" && e.net === dest;
          if (e.kind === "net" || (!there && s.kind === "client")) return nothing();
          out.unshift({
            kind: "rule",
            r: { ...t, ...(there ? { dest_ip: ["@" + e.name] } : sides(e)), target: on ? "REJECT" : "ACCEPT" },
          });
        }
      } else
        out.push({
          kind: "reach",
          me: { net: s.net, ...(s.name ? { name: s.name } : {}) },
          to: dest,
          on,
          but: but.filter((e) => e.kind === "client").map((e) => ({ net: e.net, name: e.name })),
        });
    }
  return { ...done(out), ...(bad.length ? { why: bad[0] } : {}) };
}

export const ASKS = [
  restart,
  network,
  login,
  channel,
  wifi,
  newcomers,
  person,
  ads,
  service,
  dns,
  forward,
  names,
  title,
  wake,
  range,
  move,
  fixed,
  reach,
];
