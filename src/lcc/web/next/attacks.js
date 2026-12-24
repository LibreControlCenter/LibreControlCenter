// Known attacks: whether the router looks for them, and what it found.
import { Choice, Err, Items, editSection, html, lasted, store, useApi, useSaver, useState } from "./base.js";
import { href } from "./route.js";
import { many, tr } from "./lang.js";

const ago = (t) => tr`${lasted(Math.max(60, Date.now() / 1000 - t))} ago`;
const mode = () => (store.doc.intrusion || {}).mode || "off";
const live = () => (store.live || {}).intrusion;

export const attackWords = () => {
  const l = live();
  return mode() === "off"
    ? tr("off")
    : l && !l.runs
      ? tr("does not run")
      : mode() === "watch"
        ? tr("only told")
        : tr("cut off");
};

// Why it finds nothing, if it cannot.
function State() {
  const l = live();
  if (mode() === "off") return null;
  if (!l) return html`<p class="hint">Runs once it is applied.</p>`;
  if (l.why === "memory") return html`<p class="err">Does not run: the router has less than 80 MB of memory left.</p>`;
  if (!l.since) return html`<p class="hint">The router still has to fetch the list of known attacks.</p>`;
  if (!l.runs) return html`<p class="err">Does not run. The router's log says why.</p>`;
  return (
    html`<p class="hint">
      Knows ${l.rules} attacks. List fetched ${ago(l.since)}.
    </p>`
  );
}

function Finding({ f, open, onOpen }) {
  const s = useSaver(),
    i = store.doc.intrusion || {};
  return (
    html`
      <div class=${"svc pair" + (open ? " open on" : "")}>
        <button type="button" class="still" aria-expanded=${open} onClick=${onOpen}>
          <span>
            <b>${f.what}</b>
            <small>
              ${f.who}
              ${f.cut ? tr(", cut off") : ""}
            </small>
          </span>
          <em>
            ${ago(f.last)}
            <small>${f.count > 1 && many(f.count, "time", "times")}</small>
          </em>
          <i class="chev"></i>
        </button>
      </div>
      ${open && (
        html`<div class="behind">
          <p class="hint">
            ${f.kind === "malware"
              ? tr("Looks like malware on this device, or like a program that behaves the same way.")
              : f.from_inside
                ? tr("Something this device sent looks like an attack.")
                : tr("Somebody outside tried it. It only works against a program with that fault.")}
          </p>
          <p class="hint">At the other end: ${f.others.join(", ")}</p>
          <div class="row">
            ${f.mac && (
              html`<a class="btn" href=${href("devices", f.who)}>
                To the client
              </a>`
            )}
            <a class="btn" href=${`https://www.snort.org/rule_docs/1-${f.sid}`} target="_blank" rel="noreferrer">
              About this attack
            </a>
            <button
              type="button"
              class="btn"
              disabled=${s.busy}
              onClick=${() => s.run(() => editSection("intrusion", { ...i, ignore: [...(i.ignore || []), f.sid] }))}
            >
              Do not look for it
            </button>
          </div>
          <${Err} onReset=${s.error && s.clear}>${s.error}<//>
        </div>`
      )}
    `
  );
}

export function Attacks() {
  const i = store.doc.intrusion || {},
    [open, setOpen] = useState(""),
    [got, err] = useApi("attacks", [store.site, mode()]),
    left = got && got.list.filter((f) => !(i.ignore || []).includes(f.sid));
  return (
    html`
      <${Choice}
        label="Known attacks"
        value=${mode()}
        options=${[
          ["off", tr("Off")],
          ["watch", tr("Only tell")],
          ["block", tr("Cut off")],
        ]}
        hint="The router compares the beginning of every connection with known attacks (Snort). It cannot see into encrypted ones."
        onSave=${(v) => editSection("intrusion", { ...i, mode: v })}
      />
      <${State} />
      ${mode() !== "off" || (left && left.length > 0) ? (
        html`
          <h4>Found in 30 days</h4>
          <${Err}>${err}<//>
          ${!got && !err && html`<p class="hint">Loading…</p>`}
          ${left && !left.length && html`<p class="hint">Nothing.</p>`}
          ${(left || []).map((f) => {
            const id = f.ip + f.sid;
            return html`<${Finding} f=${f} key=${id} open=${open === id} onOpen=${() => setOpen(open === id ? "" : id)} />`;
          })}
        `
      ) : null}
      ${(i.ignore || []).length > 0 && (
        html`<${Items}
          label="Not looked for"
          value=${i.ignore.map(String)}
          show=${(v) => {
            const f = got && got.list.find((x) => String(x.sid) === v);
            return f ? f.what : tr`Rule ${v}`;
          }}
          placeholder="Number of a rule"
          check=${(v) => {
            if (!/^\d{1,9}$/.test(v)) throw new Error(tr("A number, like 24017."));
            return v;
          }}
          onSave=${(v) => editSection("intrusion", { ...i, ignore: v.map(Number) })}
        />`
      )}
    `
  );
}
