// The way out through a VPN provider, and who takes it.
import {
  Choice,
  Err,
  Field,
  Items,
  Num,
  Remove,
  Switch,
  api,
  bytes,
  editSection,
  html,
  item,
  items,
  loadSite,
  store,
  toast,
  useSaver,
  useState,
  whoName,
  whos,
} from "./base.js";
import { lasted } from "./wear.js";
import { tr } from "./lang.js";

const exits = () => store.doc.exits || [];
const now = (x) => ((store.live || {}).exits || {})[x.name];

const stateWords = (x) => {
  const l = now(x),
    n = (x.who || []).length;
  return x.enabled === false
    ? tr("switched off, everybody goes straight out")
    : !n
      ? tr("nobody uses it")
      : !l
        ? tr("not applied yet")
        : l.up
          ? tr`connected, for ${x.who.map(whoName).join(", ")}`
          : tr`down${l.ago === null || l.ago === undefined ? "" : tr`, last heard ${lasted(l.ago)} ago`}. No internet for ${x.who.map(whoName).join(", ")}`;
};

export const exitWords = () => {
  const l = exits(),
    down = l.filter((x) => now(x) && !now(x).up && (x.who || []).length);
  return !l.length
    ? tr("none")
    : down.length
      ? tr`${down.map((x) => x.name).join(", ")} down`
      : l.map((x) => x.name).join(", ");
};

const put = (name, patch) =>
  editSection(
    "exits",
    exits().map((x) => (x.name === name ? { ...x, ...patch } : x)),
  );

// --- from the page of a client, a group or a network ----------------------------------

const DIRECT = "-";
const own = (ref) => {
  const x = exits().find((e) => (e.who || []).includes(ref));
  return x ? x.name : exits().some((e) => (e.without || []).includes(ref)) ? DIRECT : "";
};
// What a client gets without a word of its own: its group's way, or its network's.
const given = (ref) => {
  const c = ref[0] === "@" && item("clients", ref.slice(1));
  if (!c) return "";
  const g = items("groups")
    .filter((x) => x.members.includes(c.name))
    .map((x) => own("@" + x.name))
    .find(Boolean);
  return g || own(c.network);
};
const say = (v) => (!v || v === DIRECT ? tr("straight out") : v);

export const wayWords = (ref) => {
  const mine = own(ref);
  return mine
    ? say(mine)
    : `${say(given(ref))}${ref[0] === "@" && given(ref) ? tr(", like its group or network") : ""}`;
};

export function WayOut({ who: ref }) {
  const net = ref[0] !== "@",
    on = exits().filter((x) => x.enabled !== false);
  const pick = (v) =>
    editSection(
      "exits",
      exits().map((x) => {
        const who = (x.who || []).filter((w) => w !== ref),
          without = (x.without || []).filter((w) => w !== ref);
        if (x.name === v) who.push(ref);
        // Straight out counts for every way out; it stands at the one it would take otherwise.
        if (v === DIRECT && x.name === (own(ref) === DIRECT ? null : given(ref) || on[0].name)) without.push(ref);
        return { ...x, who, without: without.length ? without : undefined };
      }),
    );
  return (
    html`<${Choice}
      label="Internet through"
      value=${own(ref)}
      options=${[
        ["", net ? tr("This line") : given(ref) ? tr`As its group or network: ${say(given(ref))}` : tr("This line")],
        !net && given(ref) && given(ref) !== DIRECT && [DIRECT, tr("Straight out")],
        !net && own(ref) === DIRECT && !given(ref) && [DIRECT, tr("Straight out")],
        ...exits().map((x) => [x.name, x.name]),
      ].filter(Boolean)}
      hint="Through a provider there is no other way out: while it is down, no internet."
      onSave=${pick}
    />`
  );
}

// --- the page ----------------------------------------------------------------------------

function File({ name, done, label }) {
  const [v, setV] = useState({ name: name || "", file: "" }),
    s = useSaver();
  const take = async (e) => {
    const f = e.target.files[0];
    if (!f) return;
    const file = await f.text();
    setV((x) => ({
      name:
        x.name ||
        f.name
          .replace(/\.conf$/i, "")
          .toLowerCase()
          .replace(/[^a-z0-9]/g, "")
          .replace(/^\d+/, "")
          .slice(0, 11),
      file,
    }));
  };
  const send = () =>
    s.run(async () => {
      if (!v.file) throw new Error(tr("The provider's WireGuard file is missing."));
      if (!v.name) throw new Error(tr("It needs a name."));
      await api("POST", `sites/${store.site}/exits`, v);
      await loadSite(store.site);
      toast(tr("Saved"));
      done(v.name.toLowerCase());
    });
  return (
    html`
      <label class="btn wide drop">
        Choose the provider's WireGuard file
        <input type="file" accept=".conf,text/plain" onChange=${take} />
      </label>
      <label>
        <span class="l">or paste it</span>
        <textarea
          rows="6"
          class="code"
          aria-label="The provider's file"
          spellcheck=${false}
          autocapitalize="off"
          placeholder="[Interface]"
          value=${v.file}
          onInput=${(e) => setV({ ...v, file: e.target.value })}
        ></textarea>
      </label>
      ${!name && html`<${Field} label="Name" value=${v.name} placeholder="sweden" onSave=${(n) => setV({ ...v, name: n })} />`}
      <${Err} onReset=${s.clear}>${s.error}<//>
      <button type="button" class="btn go wide" disabled=${s.busy} onClick=${send}>
        ${label}
      </button>
    `
  );
}

function One({ x, done }) {
  const l = now(x),
    [again, setAgain] = useState(false),
    taken = exits()
      .filter((y) => y !== x)
      .flatMap((y) => y.who || []),
    free = whos().filter(([v]) => !taken.includes(v));
  return (
    html`<div class="opt-in">
      <${Items}
        label="Who goes out through it"
        value=${x.who}
        show=${whoName}
        options=${free}
        placeholder="Pick a client, a group or a network"
        onSave=${(who) => put(x.name, { who })}
      />
      ${(x.who || []).some((w) => w[0] !== "@" || items("groups").some((g) => "@" + g.name === w)) && (
        html`<${Items}
          label="But straight out"
          value=${x.without}
          show=${whoName}
          options=${free.filter(([v]) => v[0] === "@" && !(x.who || []).includes(v))}
          placeholder="Pick a client or a group"
          onSave=${(without) => put(x.name, { without: without.length ? without : undefined })}
        />`
      )}
      <${Switch}
        label="In use"
        on=${x.enabled !== false}
        sub=${x.enabled === false ? tr("Everybody goes straight out") : ""}
        onSave=${(on) => put(x.name, { enabled: on ? undefined : false })}
      />
      <dl class="kv">
        <dt>Server</dt>
        <dd>${x.endpoint}</dd>
        ${l && (
          html`
            <dt>Received, sent</dt>
            <dd>
              ${bytes(l.rx)}, ${bytes(l.tx)}
            </dd>
          `
        )}
      </dl>
      ${again ? (
        html`<${File} name=${x.name} label="Take the new file" done=${() => setAgain(false)} />`
      ) : (
        html`<button type="button" class="btn small" onClick=${() => setAgain(true)}>
          Another server
        </button>`
      )}
      <details>
        <summary>Details</summary>
        <${Items} label="DNS servers of the provider" value=${x.dns} onSave=${(dns) => put(x.name, { dns })} />
        <${Items} label="Our addresses there" value=${x.addresses} onSave=${(addresses) => put(x.name, { addresses })} />
        <div class="two">
          <${Num} label="UDP port" min="1" max="65535" value=${x.port ?? 51820} onSave=${(port) => put(x.name, { port })} />
          <${Num} label="MTU" min="1280" max="1500" value=${x.mtu ?? 1420} onSave=${(mtu) => put(x.name, { mtu })} />
        </div>
      </details>
      <${Remove}
        label="Delete this way out"
        sure=${
          (x.who || []).length
            ? tr`${x.who.map(whoName).join(", ")} then: straight out, with your own address.`
            : tr("Its keys are not kept.")
        }
        onDo=${async () => {
          const left = exits().filter((y) => y.name !== x.name);
          await editSection("exits", left.length ? left : null);
          done();
        }}
      />
    </div>`
  );
}

export function Exits() {
  const l = exits(),
    [open, setOpen] = useState(l.length ? null : "");
  return (
    html`<div class="card">
      <p class="hint">
        Clients or whole networks reach the internet through a VPN provider. While it is down they have none, so nothing goes past it.
      </p>
      <div class="opts">
        ${l.map((x) => (
          html`
            <button
              type="button"
              class=${"opt-row" + (open === x.name ? " on" : "")}
              aria-expanded=${open === x.name}
              onClick=${() => setOpen(open === x.name ? null : x.name)}
            >
              <span>
                <b>${x.name}</b>
                <small>${stateWords(x)}</small>
              </span>
              <i class="chev"></i>
            </button>
            ${open === x.name && html`<${One} x=${x} done=${() => setOpen(null)} key=${x.name} />`}
          `
        ))}
      </div>
      ${open === "" ? (
        html`<div class="opt-in">
          <${File} label="Add" done=${setOpen} />
        </div>`
      ) : (
        html`<button type="button" class="btn" onClick=${() => setOpen("")}>
          Add a provider
        </button>`
      )}
    </div>`
  );
}
