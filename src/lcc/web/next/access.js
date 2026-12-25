// What the firewall lets through, said once for every pair of networks: the
// general answer with its switch, and what differs from it. Touch one and the
// rules behind it are there. Below that: one connection followed through, and
// all the rules in the order they are asked.
import {
  Err,
  Icon,
  color,
  html,
  item,
  items,
  netName,
  over,
  places,
  store,
  useEffect,
  useRef,
  useSaver,
  useState,
  line,
} from "./base.js";
import { flow, idleRules, whatOf } from "./flow.js";
import { asIs } from "./map.js";
import { list, off, setNetReach, zoneName } from "./net.js";
import { Here, useSpot } from "./parts.js";
import { AddRule, moreOf, ruleSheet, whenWords } from "./rules.js";
import { saveFirewall, shownAs } from "./rulepart.js";
import { RouterServices } from "./zone.js";
import { tr } from "./lang.js";

const and = (l, w = tr("and")) => (l.length < 2 ? l.join("") : `${l.slice(0, -1).join(", ")} ${w} ${l.at(-1)}`);

const short = (l, w) =>
  l.length > 7 ? tr`${l.slice(0, 6).join(", ")} ${w || tr("and")} ${l.length - 6} more` : and(l, w);

const zoneIs = (z) =>
  z === null || z === undefined
    ? tr("Router")
    : z === "wan"
      ? tr("Internet")
      : z === "*"
        ? tr("Any network")
        : netName(z);

export const spoken = (z) => (z === "wan" ? tr("the internet") : zoneIs(z));

const hue = (z) => (z && z !== "wan" && z !== "*" ? color(z) : "var(--ink)");

const DOES = { ACCEPT: tr("allowed"), REJECT: tr("rejected"), DROP: tr("dropped") };

// A group address (224.0.0.0/4) says nothing its service does not say better.
const group = (v) => /^(22[4-9]|23\d)\./.test(v);

const titled = (name) => (((store.doc.firewall || {}).lists || []).find((l) => l.name === name) || {}).title || name;

const sides = (r) => ({
  who: [...[...list(r.src_mac), ...list(r.src_ip)].map(shownAs), ...list(r.src_user), ...list(r.src_list).map(titled)],
  where: [
    ...list(r.dest_ip)
      .filter((v) => !(group(v) && whatOf(r)))
      .map(shownAs),
    ...list(r.dest_name),
    ...list(r.dest_list).map(titled),
  ],
  what: whatOf(r),
  when: whenWords(r),
});

const ends = () => [...places().map((p) => p.name), "wan"];

// Rules as the shortest thing that names them; those that differ only in who
// they are about are said together.
function told(rules) {
  const by = new Map();
  for (const r of rules) {
    const x = sides(r),
      k = JSON.stringify([x.where, x.what, x.when, !x.who.length]);
    if (by.has(k)) by.get(k).who.push(...x.who);
    else by.set(k, x);
  }
  return [...by.values()].flatMap(({ who, where, what, when }) => {
    const names = [...new Set(who)],
      tail = `${where.length ? `${who.length ? tr(" to ") : ""}${short(where)}` : ""}${what ? (who.length || where.length ? ` (${what})` : what) : ""}${when ? ` ${when}` : ""}`;
    return names.length ? (tail ? [short(names) + tail] : names) : [tail.trim() || tr("everything")];
  });
}

export function flowWords(f) {
  const never = f.never.length ? told(f.never) : [];
  if (!f.except.length) return f.ok ? tr("Allowed") : tr("Blocked");
  return f.ok
    ? tr`Allowed except ${short(told(f.except))}${never.length ? tr`, but always ${short(never)}` : ""}`
    : tr`Only ${short(told(f.except))}${never.length ? tr`, never ${short(never, tr("or"))}` : ""}`;
}

export const accessWords = () => {
  let open = 0,
    part = 0,
    all = 0;
  for (const a of places())
    for (const b of ends())
      if (a.name !== b) {
        const f = flow(asIs(), a.name, b);
        all++;
        if (f.ok) open++;
        else if (f.except.length) part++;
      }
  return tr`${open} of ${all} paths open${part ? tr`, ${part} for some only` : ""}`;
};

// --- one rule, short -----------------------------------------------------------------------

export function RuleRow({ r, n, idle, to }) {
  const { base, edit } = useSpot(),
    mine = edit && edit[0] === "rule" && edit[1] === "rules" && edit[2] === r.id,
    x = sides(r),
    on = !off(r),
    hits = ((store.live || {}).rules || {})[r.id];
  const title = x.who.length ? x.who.join(", ") : x.where.length ? x.where.join(", ") : x.what || tr("Everything else");
  const rest = [
    x.who.length && x.where.length && tr`to ${x.where.join(", ")}`,
    to && tr`to ${r.dest ? zoneIs(r.dest) : tr("the router")}`,
    (x.who.length || x.where.length) && (x.what || tr("everything")),
    x.when,
    { ipv4: "", ipv6: x.what === "ICMPv6" || x.what === "DHCPv6" ? "" : tr("IPv6 only") }[r.family],
    moreOf(r).length && tr("more conditions"),
    idle && tr("changes nothing"),
    r.auto && tr("set by the DNS server's settings"),
  ]
    .filter(Boolean)
    .join(", ");
  const inner = (
    html`
      ${n && html`<u>${n}</u>`}
      <i class=${"jack" + (r.target === "ACCEPT" ? (on ? " full" : "") : on ? " cut" : "")}></i>
      <span>
        <b>${title}</b>
        ${rest && html`<small>${rest}</small>`}
      </span>
      <em>
        ${on ? DOES[r.target] || r.target : tr("off")}
        ${hits > 0 && html`<small>${hits}×</small>`}
      </em>
    `
  );
  return (
    html`
      <div class=${"svc" + (on && !idle ? "" : " off") + (mine ? " on" : "")}>
        ${r.auto ? (
          html`<div class="still">${inner}</div>`
        ) : (
          html`<a href=${mine ? over(...base) : over(...base, "rule", "rules", r.id)} aria-expanded=${!!mine}>
            ${inner}
          </a>`
        )}
      </div>
      ${mine && html`<${Here}>${ruleSheet(edit)}<//>`}
    `
  );
}

// --- one pair --------------------------------------------------------------------------------

function Behind({ src, dest, f }) {
  const auto = src === "wan";
  if (dest === null && items("networks").some((n) => n.name === src))
    return html`<${RouterServices} n=${item("networks", src)} />`;
  const rest = f.base ? null : dest === null ? tr("what the router does by default") : tr("no rule");
  return (
    html`
      ${f.rules.length > 0 && (
        html`<div>
          ${f.rules.map((r) => (
            html`<${RuleRow} r=${r} key=${r.id} />`
          ))}
        </div>`
      )}
      <div>
        ${f.base ? (
          html`<${RuleRow} r=${f.base} key=${f.base.id} />`
        ) : (
          html`<div class="svc">
            <div class="still">
              <i class=${"jack" + (f.ok ? " full" : "")}></i>
              <span>
                <b>Everything else</b>
                <small>${rest}</small>
              </span>
              <em>${f.ok ? tr("allowed") : tr("blocked")}</em>
            </div>
          </div>`
        )}
      </div>
      ${f.idle.length > 0 && (
        html`<div>
          <h4>Changes nothing right now</h4>
          <p class="hint">An earlier rule decides already, or the answer would be the same without it.</p>
          ${f.idle.map((r) => (
            html`<${RuleRow} r=${r} idle key=${r.id} />`
          ))}
        </div>`
      )}
      ${dest !== null && (
        html`<${AddRule} open=${["new-rule", src, dest]} label=${f.ok && !auto ? tr("Block something") : tr("Allow something")} />`
      )}
    `
  );
}

function Pair({ src, dest, inward, root }) {
  const { base } = useSpot(),
    s = useSaver(),
    id = dest === null ? "router" : dest,
    f = flow(asIs(), src, dest),
    on = base[1] === src && base[2] === id,
    other = inward ? src : dest,
    label = zoneIs(other),
    plain = src !== "wan" && dest !== null;
  const says =
    dest === null && src === "wan"
      ? tr("Only what the line itself needs") + (f.except.length ? tr(", and ") + short(told(f.except)) : "")
      : flowWords(f);
  const name = tr`${src === "wan" ? tr("Internet") : src} to ${dest === null ? tr("Router") : zoneName(dest)}`;
  return (
    html`
      <div class=${"svc pair" + (on ? " open" : "")} style=${`--c:${hue(other)}`}>
        <a href=${on ? over(root) : over(root, src, id)} aria-expanded=${on} aria-label=${`${name}: ${says}`}>
          <i class=${"jack" + (f.ok ? " full" : f.except.length ? " some" : "")}></i>
          <span>
            <b>${label}</b>
            <small>${says}</small>
          </span>
          <i class="chev"></i>
        </a>
        ${plain && (
          html`<button
            type="button"
            class="flip"
            role="switch"
            aria-checked=${f.ok}
            aria-label=${name}
            disabled=${s.busy}
            onClick=${() =>
              s.run(() =>
                saveFirewall((d) => setNetReach(d, src, dest, !f.ok), `${f.ok ? "Block" : "Allow"} ${src} to ${dest}`),
              )
            }
          >
            <i class="knob"></i>
          </button>`
        )}
      </div>
      <${Err} onReset=${s.clear}>${s.error}<//>
      ${on && (
        html`<div class="behind">
          <${Behind} src=${src} dest=${dest} f=${f} />
        </div>`
      )}
    `
  );
}

// From one network to everywhere, or from everywhere into it. Many that are
// simply blocked take one line.
function Block({ net, inward, root, router = true }) {
  const { base } = useSpot(),
    [all, setAll] = useState(false),
    rest = ends().filter((z) => z !== net),
    nets = [...rest.filter((z) => z === "wan"), ...rest.filter((z) => z !== "wan")];
  const pairs = nets.map((z) => (inward ? [z, net] : [net, z])),
    shut = pairs.filter(([a, b]) => {
      const f = flow(asIs(), a, b);
      return !f.ok && !f.except.length && !(base[1] === a && base[2] === b);
    });
  const fold = shut.length > 3 && !all,
    show = fold ? pairs.filter((p) => !shut.includes(p)) : pairs;
  return (
    html`
      ${show.map(([a, b]) => (
        html`<${Pair} src=${a} dest=${b} inward=${inward} root=${root} key=${a + b} />`
      ))}
      ${fold && (
        html`<div class="svc">
          <button type="button" class="still" onClick=${() => setAll(true)}>
            <i class="jack"></i>
            <span>
              <b>${short(shut.map(([a, b]) => zoneIs(inward ? a : b)))}</b>
              <small>Blocked</small>
            </span>
            <i class="chev"></i>
          </button>
        </div>`
      )}
      ${router && !inward && html`<${Pair} src=${net} dest=${null} root=${root} />`}
    `
  );
}

// The internet inwards: what is let in, and that nothing else is.
function FromOutside({ root }) {
  const { base } = useSpot(),
    fwd = items("redirects").filter((r) => r.src === "wan" && !off(r)),
    pairs = places().filter((p) => {
      const f = flow(asIs(), "wan", p.name);
      return f.ok || f.except.length || (base[1] === "wan" && base[2] === p.name);
    });
  return (
    html`
      ${fwd.map((r) => (
        html`<div class="svc" key=${r.id}>
          <a href=${line("ports", "rule", "redirects", r.id)}>
            <i class="jack full"></i>
            <span>
              <b>${whatOf({ proto: r.proto, dest_port: r.src_dport }) || tr("Every port")}</b>
              <small>Port forwarding to ${r.dest_ip ? shownAs(list(r.dest_ip)[0]) : tr("the router")}</small>
            </span>
            <i class="chev"></i>
          </a>
        </div>`
      ))}
      ${store.doc.vpn && (
        html`<div class="svc">
          <a href=${line("vpn")}>
            <i class="jack full"></i>
            <span>
              <b>WireGuard</b>
              <small>To the router, for the peers of ${netName(store.doc.vpn.name)}</small>
            </span>
            <i class="chev"></i>
          </a>
        </div>`
      )}
      ${pairs.map((p) => (
        html`<${Pair} src="wan" dest=${p.name} root=${root} key=${p.name} />`
      ))}
      <${Pair} src="wan" dest=${null} root=${root} />
      ${pairs.length < places().length && (
        html`<div class="svc">
          <div class="still">
            <i class="jack"></i>
            <span>
              <b>${pairs.length ? tr("Every other network") : tr("Every network")}</b>
              <small>Blocked. Answers to what was asked from inside still come back.</small>
            </span>
          </div>
        </div>`
      )}
    `
  );
}

// Who may reach what, all at once: from the left to the top. A full square is
// open, a ring is open for some, an empty one is shut.
function Grid({ at, to }) {
  const doc = asIs(),
    from = [...places().map((p) => p.name), "wan"],
    dest = ["wan", ...places().map((p) => p.name), null],
    name = (z) => (z === "wan" ? tr("Internet") : z === null ? tr("Router") : netName(z));
  return (
    html`
      <div class="grid-of" role="table" aria-label="Who may reach what" style=${`--n:${dest.length}`}>
        <div role="row">
          <span role="columnheader">From</span>
          ${dest.map((z) => (
            html`<span role="columnheader">
              <b>${name(z)}</b>
            </span>`
          ))}
        </div>
        ${from.map((src) => (
          html`<div role="row" class=${src === at ? "on" : ""} style=${`--c:${hue(src)}`}>
            <span role="rowheader">
              <a href=${over("reach", src)}>${name(src)}</a>
            </span>
            ${dest.map((z) => {
              if (z === src) return html`<span role="cell"></span>`;
              const f = flow(doc, src, z),
                id = z === null ? "router" : z;
              return (
                html`<span role="cell">
                  <a
                    href=${over("reach", src, id)}
                    class=${
                      (f.ok ? "open" : f.except.length ? "some" : "shut") + (src === at && id === to ? " picked" : "")
                    }
                    aria-label=${tr`${name(src)} to ${name(z)}: ${flowWords(f)}`}
                  >
                    <i></i>
                  </a>
                </span>`
              );
            })}
          </div>`
        ))}
      </div>
      <p class="key">
        <span class="grid-key open">
          <i></i> Allowed
        </span>
        <span class="grid-key some">
          <i></i> Partly
        </span>
        <span class="grid-key">
          <i></i> Blocked
        </span>
      </p>
    `
  );
}

export function Access({ at }) {
  const ref = useRef(null),
    { base } = useSpot(),
    to = base[2],
    now = at === "wan" || item("networks", at) || places().some((p) => p.name === at) ? at : places()[0].name;
  // A link to one network or pair lands there, after the line itself has scrolled.
  useEffect(() => {
    const t =
      at &&
      setTimeout(() => {
        const el =
            ref.current &&
            (ref.current.querySelector(".pair.open") || ref.current.querySelector(`[data-from="${CSS.escape(at)}"]`)),
          y = el && el.getBoundingClientRect().top;
        if (el && (y < 60 || y > innerHeight * 0.6)) el.scrollIntoView({ block: "start" });
      }, 60);
    return () => clearTimeout(t);
  }, []);
  const part = (z, title, body) => (
    html`<section class="from" data-from=${z} style=${`--c:${hue(z)}`} key=${z}>
      <h4>
        From <b>${title}</b> to
      </h4>
      ${body}
    </section>`
  );
  return (
    html`<div class="access" ref=${ref}>
      <${Grid} at=${now} to=${to} />
      ${now === "wan"
        ? part("wan", tr("the internet"), html`<${FromOutside} root="reach" />`)
        : part(now, netName(now), html`<${Block} net=${now} root="reach" />`)}
    </div>`
  );
}

// On the page of one network.
export function NetAccess({ n, from }) {
  const [turned, setTurned] = useState(null),
    inward = turned ?? !!(from && from !== n.name);
  return (
    html`
      <div class="seg fit-in" role="group" aria-label="Direction">
        <button type="button" aria-pressed=${!inward} onClick=${() => setTurned(false)}>
          Outbound
        </button>
        <button type="button" aria-pressed=${inward} onClick=${() => setTurned(true)}>
          Inbound
        </button>
      </div>
      <div>
        <${Block} net=${n.name} inward=${inward} root="talks" router=${false} key=${inward} />
      </div>
    `
  );
}

// --- all rules -----------------------------------------------------------------------------

export function AllRules() {
  const l = items("rules"),
    [q, setQ] = useState(""),
    at = q.trim().toLowerCase(),
    { edit } = useSpot(),
    idle = idleRules(asIs());
  const says = (r) => {
    const x = sides(r);
    return [
      r.id,
      r.name,
      x.who,
      x.where,
      x.what,
      zoneIs(r.src),
      zoneIs(r.dest),
      list(r.dest_port),
      list(r.proto),
      DOES[r.target],
    ]
      .flat()
      .join(" ")
      .toLowerCase();
  };
  const show = l.map((r, i) => [r, i + 1]).filter(([r]) => !at || (edit && edit[2] === r.id) || says(r).includes(at)),
    from = [...new Set(show.map(([r]) => r.src ?? ""))],
    order = [...ends(), "*", ""];
  return (
    html`
      <p class="hint">The number is the order they are asked in. The first rule that matches decides.</p>
      <span class="box">
        <${Icon} name="search" size="20" />
        <input
          type="search"
          placeholder="A name, a port, a service"
          aria-label="Filter rules"
          value=${q}
          onInput=${(e) => setQ(e.target.value)}
        />
      </span>
      <div class="access">
        ${from
          .sort((a, b) => order.indexOf(a) - order.indexOf(b))
          .map((z) => (
            html`<section class="from" style=${`--c:${hue(z)}`} key=${z}>
              <h4>
                From${" "}
                <b>
                  ${z === ""
                    ? tr("the router")
                    : z === "wan"
                      ? tr("the internet")
                      : z === "*"
                        ? tr("any network")
                        : netName(z)}
                </b>
              </h4>
              ${show
                .filter(([r]) => (r.src ?? "") === z)
                .map(([r, i]) => (
                  html`<${RuleRow} r=${r} n=${i} to idle=${idle.has(r.id)} key=${r.id} />`
                ))}
            </section>`
          ))}
      </div>
      ${!show.length && html`<p class="hint">${l.length ? tr("No match.") : tr("No rules yet.")}</p>`}
      <${AddRule} open=${["new-rule", store.doc.networks[0].name, "wan"]} label="Rule" />
    `
  );
}
