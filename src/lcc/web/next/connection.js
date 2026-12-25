// One connection followed through the firewall.
import {
  Choice,
  Field,
  Pick,
  color,
  html,
  item,
  items,
  netName,
  nick,
  places,
  store,
  toInt,
  useState,
} from "./base.js";
import { RuleRow, spoken } from "./access.js";
import { decide, rulesOf, whereIs } from "./flow.js";
import { asIs, netOf } from "./map.js";
import { isBanned, macsOf, pausedTill } from "./people.js";
import { tr } from "./lang.js";

// --- one connection ---------------------------------------------------------------------------

const KINDS = [
  ["443", "HTTPS"],
  ["80", "HTTP"],
  ["dns", "DNS"],
  ["ping", "Ping"],
  ["22", "SSH"],
  ["own", tr("Other port")],
];

// An address somebody has right now comes before the one that is reserved.
/** @returns {{ net: any, ip: any, label?: string, name?: any, c?: string }} */
const whoHas = (doc, ip) => {
  const l = ((store.live || {}).clients || []).find((x) => x.ip === ip && x.network);
  return l ? { net: l.network, ip, ...(l.name ? { name: l.name } : {}) } : whereIs(doc, ip);
};

export function TestConnection() {
  const doc = asIs(),
    nets = places(),
    cl = [...items("clients")].sort((a, b) => nick(a.name).localeCompare(nick(b.name))),
    [v, setV] = useState({ from: "n:" + nets[0].name, to: "wan", kind: "443", port: 8080, proto: "tcp", ip: "" }),
    up = (p) => setV({ ...v, ...p });
  const some = nets.map((n) => ["n:" + n.name, tr`Anything in ${netName(n.name)}`]),
    who = cl.map((c) => ["c:" + c.name, nick(c.name)]);
  /** @returns {{ net: string | null, label: string, c?: string, name?: string, macs?: string[] }} */
  const side = (x) => {
    if (x === "wan") return { net: "wan", label: tr("the internet"), c: "var(--ink)" };
    if (x === "router") return { net: null, label: tr("the router"), c: "var(--ink)" };
    const k = x.slice(2);
    if (x[0] === "n") return { net: k, label: netName(k), c: color(k) };
    const c = item("clients", k);
    return c
      ? { net: netOf(c), name: c.name, macs: macsOf(c), label: nick(c.name), c: color(netOf(c)) }
      : { net: "wan", label: tr("the internet") };
  };
  const from = side(v.from),
    typed = v.to === "ip",
    to = typed ? (v.ip ? { ...whoHas(doc, v.ip), label: v.ip } : null) : side(v.to),
    what =
      v.kind === "ping"
        ? { proto: "icmp" }
        : v.kind === "dns"
          ? { proto: "udp", port: 53 }
          : v.kind === "own"
            ? { proto: v.proto, port: v.port }
            : { proto: "tcp", port: +v.kind };
  const d = to && decide(doc, from, to, what),
    label = v.kind === "own" ? `${v.proto.toUpperCase()} ${v.port}` : KINDS.find(([k]) => k === v.kind)?.[1],
    cut =
      from.macs && d && d.ok && to.net !== from.net
        ? isBanned(from.macs)
          ? tr("banned")
          : pausedTill(from.macs) && to.net === "wan"
            ? tr("paused")
            : ""
        : "",
    ok = d && d.ok && !cut;
  const why = !d
    ? ""
    : cut
      ? tr`${from.label} is ${cut} right now, which comes before every rule.`
      : d.why === "same"
        ? tr("Both are in the same network, so the firewall is not asked.")
        : d.why === "isolated"
          ? tr("Its Wi-Fi keeps clients from reaching each other.")
          : d.why === "apart"
            ? d.ok
              ? tr("They reach each other through the router.")
              : tr("The devices of this network are kept apart.")
            : d.why === "rule"
              ? ""
              : d.why === "forward"
                ? tr("A port forward leads there.")
                : d.why === "open"
                  ? tr`No rule matches, and ${spoken(from.net)} may reach ${spoken(to.net)}.`
                  : to.net === null
                    ? tr("No rule matches, and the router does not answer by default.")
                    : from.net === "wan"
                      ? tr("No rule lets it in from outside.")
                      : tr`No rule matches, and ${spoken(from.net)} may not reach ${spoken(to.net)}.`;
  const sent =
    d &&
    d.sent &&
    (d.sent.to.net === null
      ? tr("It is redirected: the router answers itself.")
      : tr`It is redirected to ${d.sent.to.name ? nick(d.sent.to.name) : d.sent.to.ip}.`);
  return (
    html`
      <div class="two">
        <${Pick} label="From" value=${v.from} options=${[...some, ...who]} onSave=${(x) => up({ from: x })} />
        <${Pick}
          label="To"
          value=${v.to}
          options=${[
            ["wan", tr("The internet")],
            ["router", tr("The router")],
            ["ip", tr("An address…")],
            ...some,
            ...who,
          ]}
          onSave=${(x) => up({ to: x })}
        />
      </div>
      ${typed && (
        html`<${Field}
          label="Address"
          value=${v.ip}
          mode="decimal"
          placeholder="10.0.0.20"
          onSave=${(x) => {
            if (x && toInt(x) === null) throw new Error(tr("An IPv4 address, like 10.0.0.20."));
            up({ ip: x });
          }}
        />`
      )}
      <${Choice} label="Service" value=${v.kind} options=${KINDS} onSave=${(kind) => up({ kind })} />
      ${v.kind === "own" && (
        html`<div class="two">
          <${Field}
            label="Port"
            value=${v.port}
            mode="numeric"
            onSave=${(x) => {
              if (!(+x > 0 && +x < 65536)) throw new Error(tr("1 to 65535."));
              up({ port: +x });
            }}
          />
          <${Choice}
            label="Protocol"
            value=${v.proto}
            options=${[
              ["tcp", "TCP"],
              ["udp", "UDP"],
            ]}
            onSave=${(proto) => up({ proto })}
          />
        </div>`
      )}
      ${d && (
        html`<div class=${"verdict" + (ok ? "" : " no")} role="status">
          <p>
            <b style=${`color:${from.c || "var(--ink)"}`}>${from.label}</b> ${ok ? tr("reaches") : tr("does not reach")}${" "}
            <b style=${`color:${to.c || "var(--ink)"}`}>${to.label}</b>${" "}
            ${label === "Ping" ? tr("with a ping") : tr`over ${label}`}.
          </p>
          ${sent && html`<p class="hint">${sent}</p>`}
          ${why && html`<p class="hint">${why}</p>`}
          ${d.why === "rule" && !cut && (
            html`<div>
              <h4>
                ${rulesOf(doc).indexOf(d.rule) >= 0 && !d.rule.auto
                  ? tr`Decided by rule ${items("rules").indexOf(d.rule) + 1}`
                  : tr("Decided by")}
              </h4>
              <${RuleRow} r=${d.rule} to />
            </div>`
          )}
        </div>`
      )}
      <p class="hint">
        Worked out from the settings on this page, with IPv4 and at this moment. Nothing is sent. Changes you have not applied count already.
      </p>
    `
  );
}
