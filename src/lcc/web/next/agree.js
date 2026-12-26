// A second person agrees before changes go onto the devices: who is asked, what
// they said, and the way past it with a reason. Nothing of it shows without the rule.
import {
  Choice,
  Err,
  Field,
  api,
  html,
  lasted,
  runJob,
  set,
  store,
  toast,
  useEffect,
  useSaver,
  useState,
} from "./base.js";
import { tr } from "./lang.js";

const ago = (t) => (Date.now() / 1000 - t < 60 ? tr("just now") : tr`${lasted(Date.now() / 1000 - t)} ago`);
const list = (l, word) => (l.length < 2 ? l.join("") : `${l.slice(0, -1).join(", ")} ${word} ${l.at(-1)}`);

/** What still keeps the changes from the devices, or null. */
export const held = () => {
  const a = store.pending && store.pending.agree;
  return a && !a.enough ? a : null;
};

// Somebody else answers on another phone: it is asked again while this one waits.
export function useAnswer() {
  const waits = !!held(),
    site = store.site;
  useEffect(() => {
    if (!waits) return;
    const t = setInterval(async () => {
      if (document.hidden) return;
      const pending = await api("GET", `sites/${site}/pending`).catch(() => null);
      if (pending && store.site === site && held()) set({ pending });
    }, 10_000);
    return () => clearInterval(t);
  }, [waits, site]);
}

/** For the bar at the bottom: [what it says, what the button says]. */
export function heldWords(a) {
  if (a.may && a.said.every((x) => x.user !== store.me.name))
    return [a.authors.length ? tr`${list(a.authors, tr("and"))} changed this` : tr("Changed elsewhere"), tr("Look")];
  if (a.said.some((x) => !x.yes))
    return [
      tr`${list(
        a.said.filter((x) => !x.yes).map((x) => x.user),
        tr("and"),
      )} did not agree`,
      tr("Look"),
    ];
  return a.asked ? [tr("Waits for a second person"), tr("Look")] : [tr("Needs a second person"), tr("Ask")];
}

export function Agree() {
  const a = held(),
    s = useSaver(),
    [note, setNote] = useState(""),
    [alone, setAlone] = useState(false),
    [why, setWhy] = useState("");
  const all = store.pending.agree;
  if (!all) return null;
  const said = all.said.map((x) => (
    html`<li key=${x.user}>
      <i class=${x.yes ? "ok" : "bad"}></i>
      <span>
        <b>
          ${x.user} ${x.yes ? tr("agrees") : tr("does not agree")}
        </b>
        <small>${[x.note, ago(x.at)].filter(Boolean).join(", ")}</small>
      </span>
    </li>`
  ));
  if (!a) return html`<ul class="said">${said}</ul>`;
  const send = (path, body, text) =>
    s.run(async () => {
      const agree = await api("POST", `sites/${store.site}/${path}`, body);
      set({ pending: { ...store.pending, agree } });
      setNote("");
      toast(text);
    });
  const mine = a.said.find((x) => x.user === store.me.name),
    own = !a.may || a.authors.includes(store.me.name); // somebody else is needed too
  return (
    html`<div class="card">
      <header>
        <h3>Second person</h3>
      </header>
      ${a.asked && (
        html`<p class="hint">
          ${a.asked.user === store.me.name ? tr("You") : a.asked.user} asked ${ago(a.asked.at)}
          ${a.asked.note ? `: ${a.asked.note}` : "."}
        </p>`
      )}
      ${a.foreign && html`<p class="hint">Some of it came over the git server, so two people have to agree.</p>`}
      ${said.length > 0 && html`<ul class="said">${said}</ul>`}
      ${a.may && (
        html`
          <${Field} label="A word about it" value=${note} placeholder="only needed for a no" onSave=${setNote} />
          <div class="row">
            ${!(mine && mine.yes) && (
              html`<button
                type="button"
                class="btn go"
                disabled=${s.busy}
                onClick=${() => send("agree", { seen: a.digest, yes: true, note }, tr("Agreed"))}
              >
                Agree
              </button>`
            )}
            ${!(mine && !mine.yes) && (
              html`<button
                type="button"
                class="btn"
                disabled=${s.busy}
                onClick=${() => send("agree", { seen: a.digest, yes: false, note }, tr("Said"))}
              >
                Do not agree
              </button>`
            )}
          </div>
        `
      )}
      ${own && (
        html`
          ${(a.people.length > 0 || !said.length) && (
            html`<p class="hint">
              ${a.people.length
                ? tr`${list(a.people, tr("or"))} can agree.`
                : tr("Nobody else has an account that could agree.")}
            </p>`
          )}
          ${!a.asked && a.people.length > 0 && (
            html`
              <${Field} label="What it is about" value=${note} onSave=${setNote} />
              <button
                type="button"
                class="btn go"
                disabled=${s.busy}
                onClick=${() => send("agree/ask", { note }, tr("Asked"))}
              >
                Ask
              </button>
            `
          )}
        `
      )}
      <${Err} onReset=${s.clear}>${s.error}<//>
      ${a.alone &&
        own &&
        (alone ? (
          html`<div class="opt-in">
            <${Field} label="Why nobody else can look" value=${why} hint="An alert says so." onSave=${setWhy} />
            <button type="button" class="btn" disabled=${!why.trim()} onClick=${() => runJob("apply", { alone: why })}>
              Apply alone
            </button>
          </div>`
        ) : (
          html`<button type="button" class="link" onClick=${() => setAlone(true)}>
            It cannot wait
          </button>`
        ))}
    </div>`
  );
}

const NEEDS = { none: tr("Nobody"), big: tr("For what goes beyond everyday changes"), all: tr("For every change") };

/** For whoever looks after the controller: where it is asked for. */
export function AgreeRule() {
  const [rules, setRules] = useState(null),
    s = useSaver();
  useEffect(() => {
    s.run(async () => setRules((await api("GET", "agree")).rules));
  }, []);
  if (!rules) return html`<${Err}>${s.error}<//>`;
  const save = (site) => async (needs) => setRules((await api("PUT", "agree", { site, needs: needs || null })).rules);
  const many = store.sites.length > 1;
  return (
    html`<div class="card">
      <p class="hint">
        Before changes go onto the devices, somebody else than whoever made them has to agree. In an emergency one person can go ahead with a reason, and an alert says so.
      </p>
      <${Choice}
        label=${many ? tr("On all sites") : tr("A second person")}
        value=${rules["*"] || "none"}
        options=${Object.entries(NEEDS)}
        onSave=${save("*")}
      />
      ${many &&
        store.sites.map((x) => (
          html`<${Choice}
            key=${x.id}
            label=${x.name}
            value=${rules[x.id] || ""}
            options=${[["", tr("As on all sites")], ...Object.entries(NEEDS)]}
            onSave=${save(x.id)}
          />`
        ))}
      <${Err} onReset=${s.clear}>${s.error}<//>
    </div>`
  );
}
