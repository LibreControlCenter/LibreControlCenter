// What is looked for besides known attacks, and what becomes of whom it is found at.
import {
  Choice,
  Field,
  Items,
  Num,
  Switch,
  dflt,
  editSection,
  html,
  items,
  netName,
  netOpts,
  nick,
  store,
  whoName,
  whos,
} from "./base.js";
import { kindTitle } from "./findings.js";
import { list } from "./net.js";
import { tr } from "./lang.js";

const now = () => store.doc.detection || {};
const set = (patch) => editSection("detection", { ...now(), ...patch });
const or = (key) => now()[key] ?? dflt("Detection", key);

export const detectionWords = () => {
  const d = now(),
    n = [d.names, d.connections, list(d.decoys).length, list(d.ports).length].filter(Boolean).length;
  return n ? tr`${n} of 4 on` : tr("off");
};

// Whom a "fine here" is about: a MAC or an address, or everybody.
const whom = (f) => {
  const c = f.who && items("clients").find((x) => [x.mac, ...list(x.macs)].includes(f.who));
  return c ? nick(c.name) : f.note || f.who || tr("everybody");
};

export function Detection() {
  const d = now(),
    fine = list(d.fine);
  return (
    html`
      <p class="hint">What is found stands under "What needs doing". Only that is kept, and nothing of the rest.</p>
      <${Switch}
        label="Dangerous names"
        sub="Compares the names that all networks look up with a list of dangerous ones"
        on=${!!d.names}
        onSave=${(v) => set({ names: v || undefined })}
      />
      ${d.names && (
        html`<${Items}
          label="Lists of dangerous names"
          value=${or("lists")}
          placeholder="https://example.org/names.txt"
          check=${(v) => {
            if (!/^https:\/\/\S{4,}$/.test(v)) throw new Error(tr("A web address that starts with https://."));
            return v;
          }}
          onSave=${(v) => set({ lists: v })}
        />`
      )}
      <${Switch}
        label="Connections"
        sub="Finds a device that calls an address like clockwork, tries many of them, or sends mail to many servers"
        on=${!!d.connections}
        hint=${d.connections && !d.names ? tr("Regular calls are only found together with dangerous names.") : ""}
        onSave=${(v) => set({ connections: v || undefined })}
      />
      <${Items}
        label="Decoys"
        value=${list(d.decoys)}
        placeholder="192.168.10.250"
        mode="decimal"
        check=${(v) => {
          if (!/^\d{1,3}(\.\d{1,3}){3}$/.test(v)) throw new Error(tr("An address, like 192.168.10.250."));
          return v;
        }}
        hint="Addresses that nobody has, best one in each network. Whoever knocks there is looking around."
        onSave=${(v) => set({ decoys: v.length ? v : undefined })}
      />
      <${Items}
        label="Look for open ports once a week"
        value=${list(d.ports)}
        options=${netOpts()}
        show=${netName}
        placeholder="Pick a network"
        hint="Asks every device there at some hundred ports. Leave out networks with machines that must not be disturbed."
        onSave=${(v) => set({ ports: v.length ? v : undefined })}
      />
      <h4>Isolate</h4>
      <${Items}
        label="Never isolate"
        value=${list(d.never)}
        options=${whos(false)}
        show=${whoName}
        placeholder="Pick a client or a group"
        hint="Best also the device you look at this with. The router, access points, Home Assistant and the controller never are."
        onSave=${(v) => set({ never: v.length ? v : undefined })}
      />
      <${Choice}
        label="Isolate by itself"
        value=${or("isolate")}
        options=${[
          ["off", tr("Never")],
          ["sure", tr("What is sure")],
        ]}
        hint="It may be the wrong one, so first say above who never is."
        onSave=${(v) => set({ isolate: v === "off" ? undefined : v })}
      />
      <${Num} label="For how many hours" min="1" max="720" value=${or("hours")} onSave=${(v) => set({ hours: v })} />
      ${fine.length > 0 && (
        html`<${Items}
          label="Fine here"
          value=${fine.map((_, i) => i)}
          options=${[]}
          show=${(i) => `${whom(fine[i])}: ${kindTitle(fine[i].kind)}${fine[i].what ? ` (${fine[i].what})` : ""}`}
          hint="Is still noted, but nobody is told."
          onSave=${(v) => set({ fine: v.length ? v.map((i) => fine[i]) : undefined })}
        />`
      )}
      <${Field}
        label="Server for the test"
        value=${or("test")}
        hint="The test of the detection asks it for a harmless page, without encryption."
        onSave=${(v) => set({ test: v || undefined })}
      />
    `
  );
}
