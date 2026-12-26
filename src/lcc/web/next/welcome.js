// The page guests see before the internet: terms to accept, or a voucher.
import {
  Choice,
  Err,
  Field,
  Num,
  Pick,
  Remove,
  again,
  api,
  edit,
  html,
  may,
  store,
  toast,
  useApi,
  useSaver,
  useState,
} from "./base.js";
import { span, typedTime } from "./limits.js";
import { copy } from "./route.js";
import { endWords } from "./logins.js";
import { tr } from "./lang.js";

const DAY = 1440;
const lasts = (m) => (m % DAY ? span(m) : `${m / DAY} ${m === DAY ? "day" : tr("days")}`);
const RUNS = [60, 180, 360, DAY, 2 * DAY, 3 * DAY, 7 * DAY, 14 * DAY, 30 * DAY].map((m) => [m, lasts(m)]);
const typedHours = [typedTime(60, 43200)[0], (v) => Math.round(typedTime(60, 43200)[1](v) / 60)];
const HOURS = [1, 4, 12, 24, 72, 168, 720].map((h) => [h, lasts(h * 60)]);

const kind = (n) => (!n.welcome ? "off" : n.welcome.vouchers ? "vouchers" : "terms");
export const welcomeWords = (n) =>
  ({ off: tr("off"), terms: tr("terms to accept"), vouchers: tr("asks for a voucher") })[kind(n)];

function Text({ w, onSave }) {
  const [draft, setDraft] = useState(null),
    s = useSaver();
  const keep = async () => {
    if (draft !== null && (draft === (w.text || "") || (await s.run(() => onSave(draft.trim()))))) setDraft(null);
  };
  return (
    html`<div class=${"f" + (s.busy ? " busy" : "")}>
      <label>
        <span class="l">Text</span>
        <textarea
          rows="5"
          aria-label="Text"
          maxlength="4000"
          placeholder="What guests should know or accept"
          value=${draft ?? w.text ?? ""}
          onInput=${(e) => setDraft(e.target.value)}
          onBlur=${keep}
        ></textarea>
      </label>
      <${Err} onReset=${s.clear}>${s.error}<//>
    </div>`
  );
}

function Make({ n, onMade }) {
  const [v, setV] = useState({ count: 1, minutes: DAY, devices: 1, note: "" }),
    s = useSaver();
  return (
    html`
      <div class="two">
        <${Num} label="How many" min=${1} max=${100} value=${v.count} onSave=${(count) => setV({ ...v, count })} />
        <${Num} label="Devices each" min=${1} max=${20} value=${v.devices} onSave=${(devices) => setV({ ...v, devices })} />
      </div>
      <${Pick}
        label="Runs for"
        value=${v.minutes}
        options=${RUNS.some(([m]) => m === v.minutes) ? RUNS : [...RUNS, [v.minutes, lasts(v.minutes)]]}
        other=${typedTime(10, 525600)}
        onSave=${(minutes) => setV({ ...v, minutes })}
        hint="Counted from its first use."
      />
      <${Field} label="Note" value=${v.note} placeholder="Room 4" onSave=${(note) => setV({ ...v, note })} />
      <${Err} onReset=${s.clear}>${s.error}<//>
      <button
        type="button"
        class="btn go wide"
        disabled=${s.busy}
        onClick=${() =>
          s.run(async () => {
            const r = await api("POST", `sites/${store.site}/vouchers`, { network: n.name, ...v });
            onMade(r.made);
            if (r.failed) throw new Error(tr`Made, but the router does not have them yet: ${r.failed}`);
          })
        }
      >
        ${v.count === 1 ? tr("Make a voucher") : tr`Make ${v.count} vouchers`}
      </button>
    `
  );
}

const Code = ({ children }) => (
  html`<button type="button" class="pass sm" title="Copy" onClick=${() => copy(children).then(() => toast(tr("Copied")))}>
    ${children.slice(0, 4)}-${children.slice(4)}
  </button>`
);

const state = (v) =>
  v.over
    ? "over"
    : v.first
      ? tr`${endWords(v.until)}, on ${v.macs.map((m) => m.name || m.mac).join(", ")}`
      : tr`not used yet, ${lasts(v.minutes)}`;

function Vouchers({ n }) {
  const [turn, setTurn] = useState(0),
    [open, setOpen] = useState(null),
    [all, error] = useApi("vouchers", [turn, n.name]);
  const mine = (all || []).filter((v) => v.network === n.name);
  return (
    html`
      <${Make}
        n=${n}
        onMade=${(made) => {
          setTurn((x) => x + 1);
          toast(made.length === 1 ? tr("Voucher made") : tr`${made.length} vouchers made`);
        }}
      />
      <${Err}>${error}<//>
      ${mine.map((v) => (
        html`<div key=${v.id}>
          <div class="opt">
            <span>
              <${Code}>${v.code}<//>
              <small>${[v.note, state(v)].filter(Boolean).join(", ")}</small>
            </span>
            <button
              type="button"
              class="btn small"
              aria-expanded=${open === v.id}
              aria-label=${tr`Take back ${v.code}`}
              onClick=${() => setOpen(open === v.id ? null : v.id)}
            >
              Take back
            </button>
          </div>
          ${open === v.id && (
            html`<${Remove}
              label="Take it back"
              sure="Whoever is online with it is out at once."
              onDo=${async () => {
                const r = await api("DELETE", `sites/${store.site}/vouchers/${v.id}`);
                setTurn((x) => x + 1);
                await again();
                if (r.failed) throw new Error(tr`Taken back here, but the router does not know yet: ${r.failed}`);
              }}
            />`
          )}
        </div>`
      ))}
    `
  );
}

export function Welcome({ n }) {
  const w = n.welcome || {};
  const set = (patch) => {
    const next = Object.fromEntries(Object.entries({ ...w, ...patch }).filter(([, v]) => v || v === 0));
    return edit("networks", n.name, { welcome: next });
  };
  if (store.doc.management_network === n.name)
    return (
      html`<p class="hint">
        Your access points and switches are in this network, and they cannot pass such a page. Guests belong in another one.
      </p>`
    );
  return (
    html`
      <${Choice}
        label="Before the internet"
        value=${kind(n)}
        options=${[
          ["off", tr("Nothing")],
          ["terms", tr("Accept terms")],
          ["vouchers", tr("Type in a voucher")],
        ]}
        onSave=${(v) =>
          v === "off" ? edit("networks", n.name, { welcome: undefined }) : set({ vouchers: v === "vouchers" })
        }
        hint="Whoever joins sees a page first. Clients you have given a name do not. A television or a printer cannot show it: add it as a client."
      />
      ${n.welcome && (
        html`
          <${Field}
            label="Title"
            value=${w.title}
            placeholder=${store.doc.title || store.doc.name}
            onSave=${(title) => set({ title })}
          />
          <${Text} w=${w} onSave=${(text) => set({ text })} />
          ${!w.vouchers && (
            html`<${Pick}
              label="Accepted for"
              value=${w.hours || 24}
              options=${HOURS.some(([h]) => h === (w.hours || 24)) ? HOURS : [...HOURS, [w.hours, lasts(w.hours * 60)]]}
              other=${typedHours}
              onSave=${(hours) => set({ hours })}
            />`
          )}
        `
      )}
      ${n.welcome && w.vouchers && may("everyday") && (
        html`
          <h4>Vouchers</h4>
          <${Vouchers} n=${n} />
        `
      )}
    `
  );
}
