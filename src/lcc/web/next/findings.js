// What needs doing: what was found and nobody has dealt with yet, the surest first.
import {
  Err,
  again,
  api,
  bytes,
  dflt,
  get,
  html,
  lasted,
  line,
  may,
  netName,
  store,
  useApi,
  useSaver,
  useState,
  waitJob,
} from "./base.js";
import { Page } from "./parts.js";
import { fromServer, loc, many, tr, wrong } from "./lang.js";

const ago = (t) => tr`${lasted(Math.max(60, Date.now() / 1000 - t))} ago`;
const SURE = { sure: ["bad", tr("Sure")], likely: ["warn", tr("Likely")], look: ["", tr("Worth a look")] };
const RANK = { sure: 0, likely: 1, look: 2 };
const isMac = (v) => /^([0-9a-f]{2}:){5}[0-9a-f]{2}$/i.test(v);
const minutes = (s) => Math.max(1, Math.round(s / 60));

// What each kind is called, how it is known, and what else it can be.
const snort = (e) =>
  tr`Snort knows this traffic: ${e.what}.` +
  (e.whom ? " " + tr`It went to ${e.whom}.` : "") +
  (e.cut ? " " + tr("It was cut off.") : "");
const LOOKER = tr("An app that shows what is in the network does that too.");
/** @type {Record<string, (f: any, e: any, other: string) => [string, string, string]>} */
export const SAYS = {
  malware: (f, e) => [
    tr("Malware traffic"),
    snort(e),
    tr("One sign can be wrong. Two different ones at once rarely are."),
  ],
  attack: (f, e, other) =>
    f.role === "suspect"
      ? [tr("Suspicious traffic"), snort(e), tr("Something this device sent looks like an attack.")]
      : [
          tr("Attack from outside"),
          (other ? tr`${other} tried it.` + " " : "") + snort(e),
          tr("It only works against a program with that fault."),
        ],
  address: (f, e, other) => [
    tr("Address on a blocklist"),
    other
      ? tr`It wanted to reach ${other}, which is on the blocklist ${f.subject}, and was stopped.`
      : tr`It wanted to reach an address on the blocklist ${f.subject}, and was stopped.`,
    tr("An address that many websites share can get onto a list as well. If it goes on, something is on the device."),
  ],
  name: (f, e, other) => [
    tr("Looked up a dangerous name"),
    tr`${other || f.subject} is on a list of dangerous names.` + (e.cut ? " " + tr("It got no answer.") : ""),
    tr("One wrong link is enough for that. If it goes on, something is on the device."),
  ],
  "made-up": (f, e, other) => [
    tr("Looks up made-up names"),
    tr`${e.tried || f.n} names that do not exist, ${other} for one.`,
    tr("Malware searches for its server like that. A program with a wrong setting looks the same."),
  ],
  hidden: (f, e) => [
    tr("Data hidden in names"),
    tr`${e.tried || f.n} long names under ${f.subject}.`,
    tr("Data gets out that way where nothing else is let through. Some virus scanners ask like that as well."),
  ],
  "own-dns": (f, e, other) => [
    tr("Its own encrypted DNS"),
    tr`It asks ${other || f.subject}. What else it looks up is not seen here.`,
    tr("That is no fault. Browsers and phones can be set like that."),
  ],
  calls: (f, e) => [
    tr("Calls an unknown address"),
    tr`Every ${minutes(e.every || 0)} minutes it calls ${f.subject}, port ${e.port}. No name led there.`,
    tr("Malware waits for orders like that. Some cheap cameras and plugs do as well."),
  ],
  many: (f, e) => [
    tr("Tries the same port everywhere"),
    f.subject.startsWith("internet")
      ? tr`Port ${e.port} at ${e.tried} addresses on the internet within an hour.`
      : tr`Port ${e.port} at ${e.tried} addresses in the other networks, and nobody answered.`,
    f.subject.startsWith("internet") ? tr("Malware that spreads does that.") : LOOKER,
  ],
  mail: (f, e) => [
    tr("Brings mail to many servers"),
    tr`It brought mail to ${e.tried} servers itself.`,
    tr("Devices that send spam do that, and mail servers."),
  ],
  scan: (f, e, other) => [
    tr("Tries many doors"),
    f.subject === "addresses"
      ? tr`${e.tried} addresses in the other networks, and all of it was refused.`
      : tr`${e.tried} ports at ${other}, and all of it was refused.`,
    LOOKER,
  ],
  decoy: (f, e, other) => [
    tr("Knocked at a decoy"),
    tr`Nobody has the address ${other}. It is only there to see who tries it.`,
    LOOKER,
  ],
  upload: (f, e) => [
    tr("Sent much more than usual"),
    tr`${bytes(e.sent || 0)} in an hour. At most it was ${bytes(e.most || 0)} until now.`,
    tr("A backup of photos looks like that."),
  ],
  login: (f, e, other) =>
    f.role === "suspect"
      ? [
          tr("Wrong passwords"),
          tr`It tried to sign in at ${f.subject} with a wrong password.`,
          tr("Somebody who has forgotten it looks the same."),
        ]
      : [
          tr("Wrong passwords from outside"),
          tr`${other || tr("Somebody")} tried to sign in here.`,
          tr("That is only possible if its login is open to the internet. Close it if nobody needs that."),
        ],
  access: (f, e) => [
    tr("Login from somewhere new"),
    e.key ? tr`It signed in at ${f.subject} with the key ${e.key}.` : tr`It signed in at ${f.subject} with a password.`,
    tr("If that was nobody who may, change the password and take the key out."),
  ],
  dhcp: (f) => [
    tr("Foreign DHCP server"),
    tr`It hands out addresses in ${netName(f.subject)}.`,
    tr("Mostly that is a router plugged in the wrong way round, or a phone that shares its internet."),
  ],
  router: (f) => [
    tr("Pretends to be the router"),
    tr`In ${netName(f.subject)} it says that the router's address is its own.`,
    tr("Somebody may be reading along. A device that was given the same address by mistake looks the same."),
  ],
  air: (f, e) => [
    tr("Foreign access point"),
    tr`${f.whose} uses the name of your Wi-Fi. ${e.heard_by || ""} hears it.`,
    tr("It may be one of yours that is not set up here. Otherwise somebody waits for people to join it."),
  ],
  opened: (f, e) => [
    tr("Open port"),
    e.new ? tr`Port ${f.subject} is open, and was closed the last time.` : tr`Port ${f.subject} is open.`,
    tr("A new program or an update can open one."),
  ],
  report: (f, e) => [
    tr`Reported by ${e.by || "?"}`,
    `${e.what || f.subject}.`,
    tr("How sure that is, only that program knows."),
  ],
};
const says = (f) =>
  Object.hasOwn(SAYS, f.kind) ? SAYS[f.kind](f, f.evidence, (f.evidence.others || [])[0] || "") : [f.kind, "", ""];

// Of a kind by itself, without anything found.
export const kindTitle = (kind) =>
  kind === "report"
    ? tr("Reported by another program")
    : Object.hasOwn(SAYS, kind)
      ? SAYS[kind]({ kind, role: "suspect", subject: "" }, {}, "")[0]
      : kind;

// Two signs at the same device are one thing to do. The surest first.
export const together = (list) => {
  const out = new Map();
  for (const f of [...list].sort((a, b) => RANK[a.severity] - RANK[b.severity] || b.last - a.last)) {
    const key = f.evidence.with ? f.whose : f.id;
    // Of two signs the clearer one gives it its name.
    out.set(key, f.kind === "malware" ? [f, ...(out.get(key) || [])] : [...(out.get(key) || []), f]);
  }
  return [...out.values()];
};

const until = (t) =>
  new Date(t * 1000).toLocaleString(loc, {
    ...(t * 1000 - Date.now() < 6 * 86400e3 ? { weekday: "long" } : { day: "numeric", month: "long" }),
    hour: "2-digit",
    minute: "2-digit",
  });

const Cut = ({ x }) => (
  html`<p class="warn">
    ${x.by_itself ? tr`Isolated by itself until ${until(x.until)}.` : tr`Isolated until ${until(x.until)}.`}${" "}
    ${x.cut === "yes"
      ? tr("It reaches nobody.")
      : x.cut === "partly"
        ? tr("It still reaches what is plugged in beside it.")
        : tr("The router does not cut it off yet.")}
  </p>`
);

function useDo() {
  const s = useSaver();
  return {
    ...s,
    act: (...calls) =>
      s.run(async () => {
        for (const [method, path, body] of calls) await api(method, `sites/${store.site}/${path}`, body);
        await again();
      }),
  };
}

const LetIn = ({ x, s }) => (
  html`<button type="button" class="btn" disabled=${s.busy} onClick=${() => s.act(["DELETE", `isolated/${x.mac}`])}>
    Let it back in
  </button>`
);

const Row = ({ who, what, tone, sure, when, open, onOpen, children }) => (
  html`
    <div class=${"svc pair" + (open ? " open on" : "")}>
      <button type="button" class="still" aria-expanded=${open} onClick=${onOpen}>
        <span>
          <b>${who}</b>
          <small>${what}</small>
        </span>
        <em>
          ${sure && html`<span class=${tone}>${sure}</span>`}
          <small>${when}</small>
        </em>
        <i class="chev"></i>
      </button>
    </div>
    ${open && html`<div class="behind">${children}</div>`}
  `
);

function Finding({ all, cut, open, onOpen }) {
  const s = useDo(),
    [f] = all,
    [what, how, alone] = says(f),
    but = f.evidence.with ? tr("One sign can be wrong. Two different ones at once rarely are.") : alone,
    [tone, sure] = SURE[f.severity],
    hours = get(store.doc, "detection.hours") ?? dflt("Detection", "hours") ?? 24,
    n = all.reduce((x, y) => x + y.n, 0);
  return (
    html`<${Row} who=${f.who} what=${what} tone=${tone} sure=${sure} when=${ago(f.last)} open=${open} onOpen=${onOpen}>
      ${f.evidence.with && html`<p>Two different signs at the same device.</p>`}
      <p>${how}</p>
      ${all.slice(1).map((o) => (
        html`<p key=${o.id}>${says(o)[1]}</p>`
      ))}
      <p class="hint">${but}</p>
      <p class="hint">
        ${n > 1
          ? tr`Seen ${n} times, first ${ago(Math.min(...all.map((x) => x.first)))}.`
          : tr`Seen once, ${ago(f.first)}.`}
      </p>
      ${cut && html`<${Cut} x=${cut} />`}
      <div class="row">
        ${cut ? (
          html`<${LetIn} x=${cut} s=${s} />`
        ) : f.role === "suspect" && isMac(f.whose) ? (
          html`<button
            type="button"
            class=${"btn" + (f.severity === "look" ? "" : " go")}
            disabled=${s.busy}
            onClick=${() => s.act(["POST", "isolated", { mac: f.whose, finding: f.id }])}
          >
            ${hours === 24 ? tr("Isolate for a day") : tr`Isolate for ${lasted(hours * 3600)}`}
          </button>`
        ) : null}
        ${may("everything") && (
          html`<button
            type="button"
            class="btn"
            disabled=${s.busy}
            onClick=${() => s.act(...all.map((x) => ["POST", `findings/${x.id}/fine`]))}
          >
            Fine here
          </button>`
        )}
        <button
          type="button"
          class="btn"
          disabled=${s.busy}
          onClick=${() => s.act(...all.map((x) => ["POST", `findings/${x.id}`, { done: true }]))}
        >
          Done
        </button>
      </div>
      <${Err} onReset=${s.error && s.clear}>${s.error}<//>
    <//>`
  );
}

// Isolated, and there is nothing open about it any more, or never was.
function Isolated({ x, open, onOpen }) {
  const s = useDo();
  return (
    html`<${Row} who=${x.name} what="" sure=${tr("Isolated^now")} when="" open=${open} onOpen=${onOpen}>
      <${Cut} x=${x} />
      <div class="row">
        <${LetIn} x=${x} s=${s} />
      </div>
      <${Err} onReset=${s.error && s.clear}>${s.error}<//>
    <//>`
  );
}

// --- does it look at all ----------------------------------------------------------------

// Each kind of looking: whether it is switched on, and what the controller says of it.
export function looks() {
  const d = store.doc,
    of = (path) => get(d, path),
    live = store.live || {},
    said = live.detectors || [],
    attacks = live.intrusion || {},
    lists = (of("threat_blocking.feeds") ?? dflt("ThreatBlocking", "feeds") ?? []).length,
    names = (of("detection.lists") ?? dflt("Detection", "lists") ?? []).length,
    decoys = (of("detection.decoys") || []).length,
    ports = (of("detection.ports") || []).length;
  const row = (label, on, mine, more = "") => {
      const about = said.filter((x) => mine(x.id)),
        bad = about.filter((x) => x.ok === false && x.tell);
      return {
        label,
        state: !on ? "off" : bad.length ? "bad" : mine === NONE ? "ok" : about.some((x) => x.ok) ? "ok" : "unknown",
        why: (!on ? [] : bad.length ? bad : about.filter((x) => x.ok === false)).map((x) => {
          const [, name] = x.id.split(":");
          return (name ? name + ": " : "") + fromServer(x.why);
        }),
        more: on ? more : "",
      };
    },
    is =
      (...ids) =>
      (id) =>
        ids.includes(id),
    of_them =
      (...kinds) =>
      (id) =>
        kinds.includes(id.split(":")[0]) && id.includes(":"),
    // Not a way to look, but whoever relies on it wants to know as well.
    more = (label, mine) => (said.some((x) => mine(x.id)) ? [row(label, true, mine)] : []);
  return [
    row(
      tr("Known attacks"),
      (of("intrusion.mode") || "off") !== "off",
      is("snort", "rules", "packets", "own rules", "all rules"),
      attacks.rules ? tr`${attacks.rules.toLocaleString(loc)} rules` : "",
    ),
    row(
      tr("Dangerous addresses"),
      !!of("threat_blocking.enabled"),
      (id) => of_them("list")(id) || id === "outward",
      many(lists, "list", "lists"),
    ),
    row(tr("Dangerous names"), !!of("detection.names"), is("names", "all names"), many(names, "list", "lists")),
    row(tr("Connections"), !!of("detection.connections"), is("connections")),
    row(tr("Refused connections"), of("firewall.log") !== false, NONE),
    row(tr("Decoys"), decoys > 0, NONE, many(decoys, "address^one", "addresses^some")),
    row(tr("Open ports"), ports > 0, NONE, many(ports, "network^one", "networks^some")),
    ...more(tr("Lists for rules and filters"), of_them("addresses", "apps")),
    ...more(tr("Devices kept apart"), of_them("apart")),
  ];
}
const NONE = () => false;

const STEP = {
  request: tr("The harmless request went out"),
  snort: tr("Snort found it"),
  controller: tr("The controller read that"),
  webhook: tr("A message went to the web address"),
  mail: tr("A mail went out"),
  message: tr("A message went out"),
  kinds: tr("Attacks are among the messages"),
};

function Test() {
  const s = useSaver(),
    [steps, setSteps] = useState(null);
  const run = () => {
    setSteps(null);
    return s.run(async () => {
      const { job } = await api("POST", `sites/${store.site}/detection/test`, {}),
        j = await waitJob({ id: job });
      if (j.state !== "ok") throw new Error(wrong(String(j.error || "").replace(/^\w+: /, "")));
      setSteps(j.result.steps);
    });
  };
  return (
    html`
      ${steps && (
        html`<dl class="kv">
          ${steps.map((x) => (
            html`
              <dt key=${x.id}>${STEP[x.id] || x.id}</dt>
              <dd class=${x.ok ? "" : "bad"}>${x.ok ? tr("yes") : fromServer(x.why) || tr("no")}</dd>
            `
          ))}
        </dl>`
      )}
      ${s.busy && html`<p class="hint">That takes up to two minutes.</p>`}
      <div class="row">
        <button type="button" class="btn" disabled=${s.busy} onClick=${run}>
          Test the detection
        </button>
        <a class="btn" href=${line("detection")}>
          Change
        </a>
      </div>
      <${Err}>${s.error}<//>
    `
  );
}

const SAID = { ok: tr("works"), bad: tr("does not work"), off: tr("off"), unknown: tr("not known yet") };

export function looksWords(l) {
  const n = (state) => l.filter((x) => x.state === state).length;
  return n("bad")
    ? tr`${n("bad")} not working`
    : n("ok") === l.length
      ? tr("all works")
      : n("off") === l.length
        ? tr("all off")
        : n("ok")
          ? tr`${n("ok")} of ${l.length} work`
          : tr("not known yet");
}

// It says that all is well only if somebody looked.
const nothing = (l) => {
  const all = (state) => l.every((x) => x.state === state);
  return all("ok")
    ? tr("Nothing. Every detector works.")
    : l.some((x) => x.state === "bad")
      ? tr("Nothing was found, but not every detector works.")
      : all("off")
        ? tr("Nothing is looked for yet.")
        : tr("Nothing was found.");
};

const monthName = (m) =>
  new Date(+m.slice(0, 4), +m.slice(5) - 1, 1).toLocaleString(loc, { month: "long", year: "numeric" });
const months = () => {
  const now = new Date();
  return [0, 1, 2].map((back) => {
    const d = new Date(now.getFullYear(), now.getMonth() - back, 1);
    return `${d.getFullYear()}-${String(d.getMonth() + 1).padStart(2, "0")}`;
  });
};

function Dealt({ list }) {
  const s = useSaver();
  const save = (month) =>
    s.run(async () => {
      const got = await api("GET", `sites/${store.site}/findings/report?month=${month}`),
        a = document.createElement("a");
      a.href = URL.createObjectURL(new Blob([got.html], { type: "text/html" }));
      a.download = got.name;
      a.click();
    });
  return (
    html`
      ${list.length > 0 && (
        html`<dl class="kv">
          ${list.slice(0, 50).map((f) => (
            html`
              <dt key=${f.id}>
                ${f.who}
                <br />
                ${says(f)[0]}
              </dt>
              <dd>
                ${f.state === "fine" ? tr("fine here") : tr("done^found")}
                <br />
                <span class="dim">${ago(f.last)}</span>
              </dd>
            `
          ))}
        </dl>`
      )}
      ${list.length > 50 && html`<p class="hint">${tr`And ${list.length - 50} more.`}</p>`}
      <p class="hint">All of a month as a file, to print or to keep:</p>
      <div class="row">
        ${months().map((m) => (
          html`<button type="button" class="btn small" key=${m} disabled=${s.busy} onClick=${() => save(m)}>
            ${monthName(m)}
          </button>`
        ))}
      </div>
      <${Err}>${s.error}<//>
    `
  );
}

export function Findings() {
  const mine = may("everyday"),
    [open, setOpen] = useState(""),
    live = store.live || {},
    [got, err] = useApi(mine ? "findings?limit=500" : null, [store.doc, live.open_findings]),
    list = got && got.list.filter((f) => !f.test),
    todo = together((list || []).filter((f) => f.state === "open")),
    dealt = (list || []).filter((f) => f.state !== "open"),
    isolated = live.isolated || [],
    cut = (f) => isolated.find((x) => x.macs.includes(f.whose)),
    alone = isolated.filter((x) => !todo.some(([f]) => x.macs.includes(f.whose))),
    l = looks(),
    on = (key) => ({ open: open === key, onOpen: () => setOpen(open === key ? "" : key) });
  if (!mine)
    return (
      html`<${Page} title="What needs doing">
        <p class="hint">Your account may not see what was found.</p>
      <//>`
    );
  return (
    html`<${Page} title="What needs doing">
      <${Err}>${err}<//>
      ${!got && !err && html`<p class="hint">Loading…</p>`}
      ${list && !todo.length && html`<p class="lead">${nothing(l)}</p>`}
      ${todo.map((all) => (
        html`<${Finding} all=${all} key=${all[0].id} cut=${cut(all[0])} ...${on("f" + all[0].id)} />`
      ))}
      ${list && alone.map((x) => html`<${Isolated} x=${x} key=${x.mac} ...${on(x.mac)} />`)}
      <div style="margin-top:34px">
        <${Row}
          who=${tr("What is looked for")}
          what=""
          when=""
          tone=${l.some((x) => x.state === "bad") ? "bad" : "dim"}
          sure=${looksWords(l)}
          ...${on("looks")}
        >
          <dl class="kv">
            ${l.map((x) => (
              html`
                <dt key=${x.label}>${x.label}</dt>
                <dd class=${x.state === "bad" ? "bad" : x.state === "ok" ? "" : "dim"}>
                  ${SAID[x.state]}
                  ${[x.more, ...x.why].filter(Boolean).map((t) => (
                    html`
                      <br />
                      <span class="dim">${t}</span>
                    `
                  ))}
                </dd>
              `
            ))}
          </dl>
          ${may("everything") && html`<${Test} />`}
        <//>
        ${list && (
          html`<${Row} who=${tr("Dealt with")} what="" when="" tone="dim" sure=${tr`${dealt.length} in 90 days`} ...${on("dealt")}>
            <${Dealt} list=${dealt} />
          <//>`
        )}
      </div>
    <//>`
  );
}
