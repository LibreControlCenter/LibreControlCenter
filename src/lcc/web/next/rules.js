// A firewall rule as a sentence: to read in a list, and to change part by part.
import {
  Err,
  Field,
  Icon,
  Remove,
  clone,
  closeSheet,
  color,
  html,
  item,
  items,
  nick,
  over,
  put,
  save,
  toast,
  useSaver,
  useState,
} from "./base.js";
import { asIs } from "./map.js";
import { list, narrow, newRuleId, off, reach, ruleParts } from "./net.js";
import { Here, Sheet, useSpot } from "./parts.js";
import { DAYS, RulePart, listWords, unlisted } from "./rulepart.js";
import { tr } from "./lang.js";

// What fw4 knows and nothing above shows. A rule never does more, or less, than
// its sentence says without the sentence saying so.
const SHOWN = new Set([
  "id",
  "name",
  "enabled",
  "src",
  "dest",
  "src_mac",
  "src_ip",
  "dest_ip",
  "proto",
  "dest_port",
  "src_dport",
  "icmp_type",
  "target",
  "start_time",
  "stop_time",
  "weekdays",
  "family",
  "log",
  "log_limit",
  "limit",
  "start_date",
  "stop_date",
  "dest_name",
  "src_list",
  "dest_list",
  "src_user",
]);

const KNOWN = ["src_port", "monthdays", "utc_time", "limit_burst", "ipset", "mark", "extra"],
  FORWARDS = ["reflection", "reflection_src"];

export const moreOf = (r) => Object.keys(r).filter((k) => !SHOWN.has(k) && list(r[k]).length);

const moreWords = (r) =>
  moreOf(r)
    .map((k) => `${k.replace(/_/g, " ")} ${list(r[k]).join(" ")}`)
    .join(", ");

export function More({ r, patch }) {
  const [v, setV] = useState({ k: "", v: "" });
  return (
    html`<div>
      ${moreOf(r).map((k) => (
        html`<div class="opt">
          <span>
            <b>${k}</b>
            <small>${list(r[k]).join(", ")}</small>
          </span>
          <button type="button" class="more" aria-label=${tr`Take out ${k}`} onClick=${() => patch({ [k]: undefined })}>
            <${Icon} name="x" size="20" />
          </button>
        </div>`
      ))}
      <div class="two">
        <${Field}
          label="Anything else fw4 knows"
          value=${v.k}
          placeholder="monthdays"
          options=${list(r.src_dport).length ? [...KNOWN, ...FORWARDS] : KNOWN}
          onSave=${(k) => setV({ ...v, k })}
        />
        <${Field}
          label="Set to"
          value=${v.v}
          onSave=${async (x) => {
            if (!v.k || !x) return setV({ ...v, v: x });
            await patch({ [v.k]: x });
            setV({ k: "", v: "" });
          }}
        />
      </div>
    </div>`
  );
}

const VERB = { ACCEPT: tr("may reach"), REJECT: tr("may not reach"), DROP: tr("gets no answer from") };

export const dayNames = (r) => {
  const d = list(r.weekdays)
    .flatMap((x) =>
      String(x)
        .toLowerCase()
        .split(/[\s,]+/),
    )
    .map((x) => x.slice(0, 3))
    .filter(Boolean);
  return d.length ? tr`on ${d.map((x) => (DAYS.find(([k]) => k === x) || [0, x])[1]).join(", ")}` : "";
};

export const whenWords = (r) =>
  [
    r.start_time || r.stop_time
      ? tr`from ${String(r.start_time || "00:00").slice(0, 5)} to ${String(r.stop_time || "24:00").slice(0, 5)}`
      : "",
    dayNames(r),
    r.start_date && tr`since ${r.start_date}`,
    r.stop_date && tr`until ${r.stop_date}`,
  ]
    .filter(Boolean)
    .join(" ");

// A rule said as a sentence. Tap a part of it and only that part opens.
export function Say({ r, patch, redirect, first }) {
  const [open, setOpen] = useState(first),
    p = ruleParts(r, nick, listWords);
  const T = (part, text, c) => (
    html`<button
      type="button"
      class=${"say-part" + (open === part ? " on" : "")}
      aria-expanded=${open === part}
      style=${`--c:${c || "var(--ink)"}`}
      onClick=${() => setOpen(open === part ? null : part)}
    >
      ${text}
    </button>`
  );
  const tint = (z) => (z && z !== "*" && z !== "wan" ? color(z) : "var(--ink)");
  return (
    html`
      <p class="say">
        ${redirect ? (
          html`
            ${T("from", p.from === tr("Internet") ? tr("Anyone outside") : p.from, tint(r.src))} asking for${" "}
            ${T("what", list(r.src_dport).length ? `port ${list(r.src_dport).join(", ")}` : tr("a port"))} lands on${" "}
            ${T(
              "to",
              (p.to === tr("anywhere") ? tr("this router") : p.to) +
                (list(r.dest_port).length ? ` port ${list(r.dest_port)[0]}` : ""),
              tint(r.dest),
            )}
          `
        ) : (
          html`
            ${T("from", p.from, tint(r.src))}${" "}
            ${T("do", VERB[r.target] || r.target, r.target === "ACCEPT" ? "var(--ink)" : "var(--no)")}${" "}
            ${T("to", p.to === tr("Internet") ? tr("the internet") : p.to, tint(r.dest))} for${" "}
            ${T("what", p.what || tr("everything"))}
          `
        )}${" "}
        ${T("when", whenWords(r) || tr("at any time"))}${" "}
        ${T("more", moreOf(r).length ? tr`and with ${moreWords(r)}` : tr("and more"))}
      </p>
      ${open && (
        html`<div class="say-edit" key=${open}>
          <${RulePart} part=${open} r=${r} patch=${patch} redirect=${redirect} />
        </div>`
      )}
    `
  );
}

export const patchRule =
  (collection, id) =>
  (p, first = []) =>
    save(
      (doc) => {
        const value = clone(item(collection, id, doc));
        for (const [k, v] of Object.entries(p)) put(value, k, v);
        return [...first, { op: "put", collection, key: id, value }, ...unlisted(doc, id, value)];
      },
      `Change ${collection === "rules" ? "rule" : "port forward"} ${id}`,
    );

export function Line({ r, collection = "rules", n, hits }) {
  const { base, edit } = useSpot(),
    mine = edit && edit[0] === "rule" && edit[1] === collection && edit[2] === r.id;
  const p = ruleParts(r, nick, listWords),
    no = r.target !== "ACCEPT" && r.target !== "DNAT",
    fwd = collection === "redirects";
  return (
    html`
      <a
        class=${"rule" + (off(r) ? " dim" : "") + (mine ? " on" : "")}
        aria-expanded=${!!mine}
        href=${mine ? over(...base) : over(...base, "rule", collection, r.id)}
        style=${`--c:${r.src && r.src !== "*" ? color(r.src) : "var(--ink)"}`}
      >
        ${n && html`<span class="n">${n}</span>`}
        <i class=${"jack" + (off(r) || no ? "" : " full") + (no ? " cut" : "")}></i>
        <span class="t">
          <b>${fwd && p.from === tr("Internet") ? tr("outside") : p.from}</b>${" "}
          ${fwd ? tr`asking for ${p.what || tr("a port")} lands on` : VERB[r.target] || r.target}${" "}
          <b>${p.to === tr("Internet") ? tr("the internet") : p.to}</b>
          ${!fwd && p.what ? tr` for ${p.what}` : ""} ${whenWords(r)}
          ${moreOf(r).length ? tr`, with ${moreWords(r)}` : ""}
        </span>
        ${off(r) ? html`<small>off</small>` : hits ? html`<small>${hits}×</small>` : ""}
      </a>
      ${mine && html`<${Here}>${ruleSheet(edit)}<//>`}
    `
  );
}

// A button that opens a new rule right below itself.
export function AddRule({ open, label }) {
  const { base, edit } = useSpot(),
    mine = edit && edit[0] === open[0];
  return (
    html`
      <div class="row">
        <a class="btn small" aria-expanded=${!!mine} href=${mine ? over(...base) : over(...base, ...open)}>
          <${Icon} name=${mine ? "x" : "plus"} size="18" />
          ${mine ? tr("Cancel") : label}
        </a>
      </div>
      ${mine && html`<${Here}>${ruleSheet(edit)}<//>`}
    `
  );
}

export function RuleSheet({ collection, id }) {
  const r = item(collection, id),
    s = useSaver(),
    redirect = collection === "redirects";
  if (!r)
    return (
      html`<${Sheet} title="Rule">
        <p class="hint">This rule is gone.</p>
      <//>`
    );
  const patch = patchRule(collection, id),
    l = items(collection),
    i = l.indexOf(r);
  const move = (d) =>
    s.run(() =>
      save(() => {
        const before = l[d < 0 ? i - 1 : i + 2];
        return [{ op: "move", collection, key: id, before: before ? before.id : null }];
      }, `Move rule ${id}`),
    );
  return (
    html`<${Sheet}
      title=${redirect ? tr("Port from outside") : tr("Rule")}
      sub=${redirect ? "" : tr`Asked as number ${i + 1} of ${l.length}. The first that fits decides.`}
    >
      <${Say} r=${r} patch=${patch} redirect=${redirect} />
      <${Err} onReset=${s.clear}>${s.error}<//>
      <div class="row foot">
        <button type="button" class="btn small" onClick=${() => s.run(() => patch({ enabled: off(r) ? undefined : 0 }))}>
          ${off(r) ? tr("Switch on") : tr("Switch off")}
        </button>
        ${!redirect && (
          html`
            <button type="button" class="btn small" disabled=${i === 0} onClick=${() => move(-1)}>
              Ask earlier
            </button>
            <button type="button" class="btn small" disabled=${i === l.length - 1} onClick=${() => move(1)}>
              Ask later
            </button>
          `
        )}
      </div>
      <${Remove}
        label="Delete"
        sure="The rule goes. Undo stays possible until you apply."
        onDo=${async () => {
          closeSheet();
          await save((doc) => [{ op: "remove", collection, key: id }, ...unlisted(doc, id)], `Remove rule ${id}`);
        }}
      />
    <//>`
  );
}

// A new rule is put together first and saved as a whole.
export function NewRuleSheet({ start, collection = "rules", first, title }) {
  const [r, setR] = useState(start),
    [made, setMade] = useState([]),
    s = useSaver(),
    redirect = collection === "redirects";
  const patch = (p, ops = []) => {
    if (ops.length) setMade(ops);
    const next = clone(r);
    for (const [k, v] of Object.entries(p)) put(next, k, v);
    setR(next);
  };
  const add = () =>
    s.run(async () => {
      if (redirect && !list(r.src_dport).length)
        throw new Error(tr("Which port outside? Tap “a port” in the sentence."));
      await save(
        (doc) => {
          const p = ruleParts(r),
            name =
              r.name ||
              `${redirect ? "Forward" : r.target === "ACCEPT" ? "Allow" : "Block"}-${p.from}-${p.to}`.replace(
                /[^A-Za-z0-9]+/g,
                "-",
              );
          const id = newRuleId(doc, name),
            at = redirect ? null : beforeGeneral(doc, r),
            { id: _, ...rest } = r;
          return [
            ...made.filter((o) => [r.src_list, r.dest_list].includes(o.key)),
            { op: "put", collection, key: id, value: { id, name, ...rest }, ...(at ? { before: at } : {}) },
          ];
        },
        redirect ? "Add a port forward" : "Add a rule",
      );
      toast(tr("Rule added"));
      closeSheet();
    });
  return (
    html`<${Sheet}
      title=${title || (redirect ? tr("New port from outside") : tr("New rule"))}
      sub="Tap a part of the sentence to change it."
    >
      <${Say} r=${r} patch=${patch} redirect=${redirect} first=${first} />
      <${Err} onReset=${s.clear}>${s.error}<//>
      <button type="button" class="btn go wide" disabled=${s.busy} onClick=${add}>
        Add rule
      </button>
    <//>`
  );
}

// The sheets every page with rules on it can open.
/** @param {any[]} spot */
export function ruleSheet([kind, a, b, c, proto, port, to]) {
  if (kind === "rule") return html`<${RuleSheet} collection=${a} id=${b} key=${b} />`;
  // What the firewall log shows as refused, to be let through from now on.
  if (kind === "new-rule" && proto)
    return (
      html`<${NewRuleSheet}
        key=${[a, b, c, proto, port, to].join()}
        first="what"
        start=${{
          src: a,
          ...(c ? { src_mac: ["@" + c] } : {}),
          ...(b === "router" ? {} : { dest: b }),
          ...(to ? { dest_ip: ["@" + to] } : {}),
          proto: [proto],
          ...(+port ? { dest_port: [port] } : {}),
          target: "ACCEPT",
        }}
      />`
    );
  if (kind === "new-rule") {
    const at = c ? ["@" + c] : undefined,
      ok = !!(c && item("groups", c)) || reach(asIs(), { net: a, name: c }, { net: b }).ok;
    return (
      html`<${NewRuleSheet}
        key=${a + b + c}
        first=${c ? "when" : "from"}
        start=${{
          src: a,
          ...(at ? { src_mac: at } : {}),
          dest: b,
          target: ok ? "REJECT" : "ACCEPT",
          ...(c && ok ? { start_time: "22:00", stop_time: "06:00" } : {}),
        }}
      />`
    );
  }
  if (kind === "new-forward")
    return (
      html`<${NewRuleSheet}
        key=${"f" + a}
        collection="redirects"
        first="what"
        start=${{
          src: "wan",
          proto: ["tcp"],
          target: "DNAT",
          ...(a ? { dest: (item("clients", a) || {}).network, dest_ip: "@" + a } : {}),
        }}
      />`
    );
  return null;
}

// Where an exception has to go: in front of the rule that decides for everybody.
export const beforeGeneral = (doc, r) => {
  const l = items("rules", doc);
  const hit = l.find(
    (q) =>
      (q.src === r.src || q.src === "*" || r.src === "*") &&
      q.dest === r.dest &&
      !off(q) &&
      !narrow(q) &&
      !list(q.src_mac).length &&
      !list(q.src_ip).length &&
      !list(q.dest_ip).length &&
      !list(q.dest_port).length,
  );
  return hit && hit.id;
};
