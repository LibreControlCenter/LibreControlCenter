// Phones that make up a new MAC address: what they are recognised by, and under
// which addresses they were.
import { Err, Pick, again, api, html, items, store, toast, useSaver } from "./base.js";
import { loc, tr } from "./lang.js";
import { macsIn } from "./net.js";

export const movable = (c) => items("wlans").some((w) => w.ppsk && (w.network === c.network || w.assign_network));
export const ownPassword = (c) => ((store.live || {}).credentials || []).find((g) => g.client === c.name);
export const learnedOf = (c) => ((store.live || {}).learned || []).filter((x) => x.client === c.name);
// The client with this address, today's or one from before.
export const byMac = (mac) =>
  items("clients").find((c) => macsIn(c).includes(mac) || learnedOf(c).some((x) => x.mac === mac));
const day = (t) =>
  new Date(t * 1000).toLocaleString(loc, { day: "numeric", month: "short", hour: "2-digit", minute: "2-digit" });
const belongs = async (id, client) => {
  await api("PATCH", `sites/${store.site}/credentials/${id}`, { client });
  await again();
};

// It is here with a password nobody has claimed yet.
export function Ask({ c, l }) {
  const s = useSaver(),
    g = l && l.password_of && ((store.live || {}).credentials || []).find((x) => x.id === l.password_of);
  if (!g) return null;
  return (
    html`<div class="elsewhere">
      <p>
        <b>${tr`Is the password “${g.name}” only for this device?`}</b> Then the router recognises it by that when its MAC address changes, and it keeps its IP address, rules and limits.
      </p>
      <div class="row">
        <button type="button" class="btn go" disabled=${s.busy} onClick=${() => s.run(() => belongs(g.id, c.name))}>
          Yes, only this one
        </button>
        <button type="button" class="btn" disabled=${s.busy} onClick=${() => s.run(() => belongs(g.id, ""))}>
          No, others use it too
        </button>
      </div>
      <${Err}>${s.error}<//>
    </div>`
  );
}

export function NewAddresses({ c, l }) {
  const s = useSaver(),
    mine = ownPassword(c),
    free = ((store.live || {}).credentials || []).filter((g) => g.kind === "password" && (!g.client || g === mine));
  return (
    html`<div>
      <p class="hint">
        Phones make up a new MAC address, some every day. If this one has a Wi-Fi password of its own, the router recognises it by that as it joins, and everything stays as it is.
      </p>
      <${Pick}
        label="Its own password"
        value=${mine ? mine.id : ""}
        options=${[["", tr("None")], ...free.map((g) => [g.id, g.name])]}
        onSave=${async (id) => {
          if (mine && mine.id !== id) await belongs(mine.id, "");
          if (id) await belongs(id, c.name);
        }}
      />
      ${learnedOf(c).length > 0 && html`<span class="l">Recognised under</span>`}
      <div class="opts">
        ${learnedOf(c)
          .slice()
          .reverse()
          .map((x) => (
            html`<div class="opt-row" key=${x.mac}>
              <span>
                <b>${x.mac}</b>
                <small>
                  ${l && l.mac === x.mac ? tr("connected now") : day(x.last)},${" "}
                  ${x.how === "password"
                    ? tr("by its password")
                    : x.how === "name"
                      ? tr("by its name")
                      : tr("you said so")}
                </small>
              </span>
              <button
                type="button"
                class="btn small"
                disabled=${s.busy}
                onClick=${() =>
                  s.run(async () => {
                    await api("POST", `sites/${store.site}/moves`, { mac: x.mac, client: c.name, is_it: false });
                    await again();
                    toast(tr("From now on that address is a stranger"));
                  })
                }
              >
                That's not it
              </button>
            </div>`
          ))}
      </div>
      <${Err}>${s.error}<//>
    </div>`
  );
}
