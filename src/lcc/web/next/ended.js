// How an apply ended, and how the copy of the site on the git server is doing.
import { Err, api, html, item, loadSite, netName, store, toast, useSaver } from "./base.js";
import { loc, record, tr } from "./lang.js";

const time = (t) => new Date(t).toLocaleString(loc, { weekday: "short", hour: "2-digit", minute: "2-digit" });

// "lan", or "wifi_main": what the router calls it, said the way the page does.
const place = (x) => {
  if (x === "router") return tr("The router itself");
  if (!x.startsWith("wifi_")) return item("networks", x) ? netName(x) : x;
  const w = ((store.doc.wifi || {}).wlans || []).find((o) => o.id === x.slice(5));
  return tr`Wi-Fi ${w ? w.ssid : x.slice(5)}`;
};
// What the router looked at afterwards, from a client's side. What is well takes
// one line, the rest a line each.
export function Looked({ result }) {
  const all = Object.values(result || {}).filter((r) => r.looked);
  if (!all.length) return null;
  const by = (how) => {
    const out = {};
    for (const r of all) for (const [of, what] of r.looked[how] || []) (out[place(of)] ||= []).push(what);
    return Object.entries(out);
  };
  const no = by("no"),
    open = by("?"),
    said = new Set([...no, ...open].map(([of]) => of)),
    well = by("ok")
      .map(([of]) => of)
      .filter((of) => !said.has(of));
  const row = (c, title, text) => (
    html`<li class=${c} key=${c + title}>
      <i></i>
      <span>
        <b>${title}</b>
        <small>${text}</small>
      </span>
    </li>`
  );
  return (
    html`<section class="looked">
      <h3>Looked at afterwards</h3>
      <ul>
        ${no.map(([of, what]) => row("no", of, tr`Does not work, and did not before: ${what.join(", ")}`))}
        ${open.map(([of, what]) => row("open", of, tr`Could not be looked at: ${what.join(", ")}`))}
        ${well.length > 0 &&
          row("ok", no.length + open.length ? tr("The rest works") : tr("Everything works"), well.join(", "))}
      </ul>
    </section>`
  );
}

export const copyState = () => (store.live || {}).copy || (store.status || {}).copy || {};

const Side = ({ title, list, onTake, busy, words }) => (
  html`<section class="side-of">
    <h3>${title}</h3>
    <ul>
      ${list.map((c) => (
        html`<li key=${c.commit}>
          <b>${record(c.subject)}</b>
          <small>
            ${c.author}, ${time(c.date)}
          </small>
        </li>`
      ))}
    </ul>
    <button type="button" class="btn go" disabled=${busy} onClick=${onTake}>
      ${words}
    </button>
  </section>`
);

export function Copy() {
  const c = copyState(),
    s = useSaver();
  const take = (side) =>
    s.run(async () => {
      await api("POST", `sites/${store.site}/copy`, { side, theirs: c.theirs });
      await loadSite(store.site);
      toast(tr("Settled"));
    });
  if (c.state === "waiting")
    return (
      html`<p class="hint gap">
        The git server does not have everything yet${c.why ? `: ${c.why}` : ""}. It gets it as soon as it answers. Nothing else has to wait for that.
      </p>`
    );
  if (c.state !== "both") return null;
  return (
    html`<div class="both">
      <h2>Changed in two places</h2>
      <p class="hint">
        The same thing was changed here and on the git server, and only one can count. The other one stays in the history.
      </p>
      <div class="sides">
        <${Side} title="Here" list=${c.here} words="Keep this" busy=${s.busy} onTake=${() => take("here")} />
        <${Side} title="On the git server" list=${c.there} words="Take that" busy=${s.busy} onTake=${() => take("there")} />
      </div>
      <${Err}>${s.error}<//>
    </div>`
  );
}
