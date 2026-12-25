// What the router itself offers a network: services in the order they are
// asked, and what holds for everything that is not in the list.
import {
  Choice,
  Err,
  Field,
  Icon,
  Items,
  color,
  edit,
  html,
  netName,
  over,
  store,
  toast,
  useSaver,
  useState,
} from "./base.js";
import {
  SERVICES,
  inputRules,
  list,
  makeServiceRule,
  narrow,
  newRuleId,
  off,
  pool,
  serviceOf,
  serviceOpen,
} from "./net.js";
import { Here, useSpot } from "./parts.js";
import { checkPort, saveFirewall, shownAs } from "./rulepart.js";
import { ruleSheet, whenWords } from "./rules.js";
import { tr } from "./lang.js";

export const POLICY = [
  ["ACCEPT", tr("Accept")],
  ["REJECT", tr("Reject")],
  ["DROP", tr("Drop")],
];
const DOES = { ACCEPT: tr("allowed"), REJECT: tr("rejected"), DROP: tr("dropped") };
const how = (r) => {
  const p = list(r.proto)
      .map((x) => x.toUpperCase())
      .join("/"),
    ports = list(r.dest_port).join(", ");
  return [[p || tr("any protocol"), ports].filter(Boolean).join(" "), { ipv4: "IPv4", ipv6: "IPv6" }[r.family]]
    .filter(Boolean)
    .join(", ");
};
const from = (r) =>
  [...[...list(r.src_mac), ...list(r.src_ip)].map(shownAs), ...list(r.src_user), ...list(r.src_list)].join(", ");

export const zoneWords = (n) => {
  const z = (n.zone || {}).input || "REJECT",
    l = inputRules(store.doc, n.name).filter((r) => !off(r)),
    some = l
      .filter((r) => (r.target === "ACCEPT") !== (z === "ACCEPT"))
      .map((r) => (serviceOf(r) || {}).label || r.name || r.id),
    names = [...new Set(some)];
  return z === "ACCEPT"
    ? `all${names.length ? tr` except ${names.join(", ")}` : ""}`
    : names.length > 5
      ? tr`${names.slice(0, 4).join(", ")} and ${names.length - 4} more`
      : names.join(", ") || tr("none");
};

function Row({ r }) {
  const { base, edit: at } = useSpot(),
    s = useSaver(),
    mine = at && at[0] === "rule" && at[2] === r.id,
    sv = serviceOf(r),
    on = !off(r);
  return (
    html`
      <div class=${"svc" + (on ? "" : " off") + (mine ? " on" : "")}>
        <a href=${mine ? over(...base) : over(...base, "rule", "rules", r.id)} aria-expanded=${!!mine}>
          <i class=${"jack" + (r.target === "ACCEPT" ? (on ? " full" : "") : " cut")}></i>
          <span>
            <b>${sv ? sv.label : r.name || r.id}</b>
            <small>
              ${[how(r), from(r) && tr`from ${from(r)}`, r.src === "*" && tr("every network"), whenWords(r)]
                .filter(Boolean)
                .join(", ")}
            </small>
          </span>
          <em>${on ? DOES[r.target] || r.target : tr("off")}</em>
        </a>
        <button
          type="button"
          class="flip"
          role="switch"
          aria-checked=${on}
          aria-label=${sv ? sv.label : r.name || r.id}
          disabled=${s.busy}
          onClick=${() =>
            s.run(() =>
              saveFirewall(
                (d) => {
                  const x = d.firewall.rules.find((q) => q.id === r.id);
                  if (on) x.enabled = 0;
                  else delete x.enabled;
                },
                `${on ? tr("Switch off") : tr("Switch on")} ${r.name || r.id}`,
              ),
            )
          }
        >
          <i class="knob"></i>
        </button>
      </div>
      <${Err} onReset=${s.clear}>${s.error}<//>
      ${mine && html`<${Here}>${ruleSheet(at)}<//>`}
    `
  );
}

function Add({ n, target, onDone }) {
  const [v, setV] = useState({ name: "", proto: ["tcp"], ports: [] }),
    [own, setOwn] = useState(false),
    s = useSaver(),
    have = inputRules(store.doc, n.name)
      .filter((r) => r.src === n.name && !narrow(r))
      .map((r) => (serviceOf(r) || {}).id),
    what = target === "ACCEPT" ? tr("allowed") : tr("blocked");
  const put = (make, label) =>
    s.run(async () => {
      await saveFirewall(
        (d) => {
          d.firewall.rules ||= [];
          d.firewall.rules.unshift(make(d));
        },
        `${target === "ACCEPT" ? "Allow" : "Block"} ${label} from ${n.name}`,
      );
      toast(tr`${label} is ${what}`);
      onDone();
    });
  const custom = () =>
    put(
      (d) => {
        if (!v.ports.length) throw new Error(tr("Which port?"));
        const name = v.name || `${target === "ACCEPT" ? tr("Allow") : tr("Block")}-${n.name}-${v.ports.join("-")}`;
        return {
          id: newRuleId(d, name),
          name,
          src: n.name,
          proto: v.proto.length > 1 ? v.proto : v.proto[0],
          dest_port: v.ports.length > 1 ? v.ports : v.ports[0],
          target,
        };
      },
      v.name || `Port ${v.ports.join(", ")}`,
    );
  return (
    html`<div class="edit-here">
      <div class="cat">
        ${SERVICES.filter((x) => !have.includes(x.id)).map((x) => (
          html`<button
            type="button"
            disabled=${s.busy}
            title=${x.sub}
            onClick=${() => put((d) => makeServiceRule(d, n.name, x.id, target), x.label)}
            key=${x.id}
          >
            <b>${x.label}</b>
            <small>${how(x.rule)}</small>
          </button>`
        ))}
        <button type="button" aria-pressed=${own} onClick=${() => setOwn(!own)}>
          <b>Custom</b>
          <small>any protocol and port</small>
        </button>
      </div>
      ${own && (
        html`<div class="in-sheet pad">
          <${Field} label="Name" value=${v.name} placeholder="Allow-backup" onSave=${(name) => setV({ ...v, name })} />
          <${Choice}
            label="Protocol"
            multi
            value=${v.proto}
            options=${[
              ["tcp", "TCP"],
              ["udp", "UDP"],
            ]}
            onSave=${(proto) => {
              if (!proto.length) throw new Error(tr("Keep at least one."));
              setV({ ...v, proto });
            }}
          />
          <${Items}
            label="Ports"
            value=${v.ports}
            check=${checkPort}
            mode="numeric"
            placeholder="8443, or 9000-9010"
            onSave=${async (ports) => setV({ ...v, ports })}
          />
          <button type="button" class="btn go wide" disabled=${s.busy || !v.ports.length} onClick=${custom}>
            Add
          </button>
        </div>`
      )}
      <${Err} onReset=${s.clear}>${s.error}<//>
    </div>`
  );
}

// One line of a zone's policy: what, and one of three answers.
export function Policy({ label, sub, value, onSave }) {
  const s = useSaver();
  return (
    html`
      <div class="pol">
        <span>
          <b>${label}</b>
          ${sub && html`<small>${sub}</small>`}
        </span>
        <div class="seg" role="group" aria-label=${label}>
          ${POLICY.map(([k, l]) => (
            html`<button
              type="button"
              aria-pressed=${value === k}
              class=${k === "ACCEPT" ? "" : "no"}
              disabled=${s.busy}
              onClick=${() => value !== k && s.run(() => onSave(k))}
            >
              ${l}
            </button>`
          ))}
        </div>
      </div>
      <${Err} onReset=${s.clear}>${s.error}<//>
    `
  );
}

// A DHCP server nobody can reach looks like broken Wi-Fi from outside.
export function DhcpShut({ n }) {
  const s = useSaver();
  return (
    pool(n) &&
    !serviceOpen(store.doc, n.name, "dhcp") && (
      html`<div class="alarm">
        <p>
          <b>Clients get no address.</b> The DHCP server is on, but the firewall does not let ${netName(n.name)} reach it.
        </p>
        <button
          type="button"
          class="btn small"
          disabled=${s.busy}
          onClick=${() =>
            s.run(() =>
              saveFirewall((d) => {
                (d.firewall.rules ||= []).unshift(makeServiceRule(d, n.name, "dhcp"));
              }, `Allow DHCP from ${n.name}`),
            )
          }
        >
          Allow DHCP
        </button>
        <${Err}>${s.error}<//>
      </div>`
    )
  );
}

export function RouterServices({ n }) {
  const [adding, setAdding] = useState(false),
    z = n.zone || {},
    input = z.input || "REJECT",
    rules = inputRules(store.doc, n.name),
    open = input === "ACCEPT",
    set = (k) => (v) => edit("networks", n.name, { ["zone." + k]: v });
  return (
    html`
      <${DhcpShut} n=${n} />
      <p class="hint">
        What clients in ${netName(n.name)} may use on the router itself. The first entry that matches decides.
      </p>
      <div style=${`--c:${color(n.name)}`}>
        ${rules.map((r) => (
          html`<${Row} r=${r} key=${r.id} />`
        ))}
        <${Policy}
          label=${rules.length ? tr("Everything else") : tr("Everything")}
          sub="Input"
          value=${input}
          onSave=${set("input")}
        />
        <div class="row">
          <button type="button" class="btn small" aria-expanded=${adding} onClick=${() => setAdding(!adding)}>
            <${Icon} name=${adding ? "x" : "plus"} size="18" />
            ${adding ? tr("Close") : open ? tr("Block a service") : tr("Allow a service")}
          </button>
        </div>
        ${adding && html`<${Add} n=${n} target=${open ? "REJECT" : "ACCEPT"} onDone=${() => setAdding(false)} />`}
      </div>
      <div>
        <h4>Zone defaults</h4>
        <${Policy} label="Router to clients" sub="Output" value=${z.output || "ACCEPT"} onSave=${set("output")} />
        <${Policy}
          label="Between interfaces of this zone"
          sub="Forward"
          value=${z.forward || "REJECT"}
          onSave=${set("forward")}
        />
      </div>
    `
  );
}
