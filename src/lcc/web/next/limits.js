// How fast and how long a client, or a group together, may use the internet.
import { Err, Field, Pick, again, api, html, items, save, store, toast, useSaver, whoName } from "./base.js";
import { Meter } from "./parts.js";
import { tr } from "./lang.js";

const all = () => store.doc.limits || [];
const own = (ref) => all().find((x) => x.who === ref) || {};
// Until the controller has looked again, one that was just set has used nothing.
export const usedOf = (ref) => store.live && ((store.live.allowance || {})[ref] || { used: 0, more: 0, out: false });

export const span = (m) => {
  const h = Math.floor(m / 60),
    r = m % 60;
  return [h && `${h} h`, (r || !h) && tr`${r} min`].filter(Boolean).join(" ");
};

// Its own time, or that of a group it is in.
export const outOfTime = (name) =>
  [`@${name}`, ...items("groups").flatMap((g) => (g.members.includes(name) ? [`@${g.name}`] : []))].some(
    (ref) => (usedOf(ref) || {}).out,
  );

const setLimit = (ref, patch) =>
  save(
    (doc) => {
      const had = (doc.limits || []).find((x) => x.who === ref) || { who: ref },
        next = Object.fromEntries(Object.entries({ ...had, ...patch }).filter(([, v]) => v)),
        rest = (doc.limits || []).filter((x) => x.who !== ref);
      doc.limits = Object.keys(next).length > 1 ? [...rest, next] : rest;
      return [{ op: "section", section: "limits", value: doc.limits.length ? doc.limits : null }];
    },
    `Limits for ${whoName(ref)}`,
  );

const mbit = (k) => `${k / 1000} Mbit/s`;

export const limitWords = (ref) => {
  const x = own(ref),
    u = usedOf(ref);
  return (
    [
      x.down_kbit && tr`${mbit(x.down_kbit)} down`,
      x.up_kbit && tr`${mbit(x.up_kbit)} up`,
      x.minutes &&
        (u && u.out
          ? tr("today's time is used up")
          : u
            ? tr`${span(u.used)} of ${span(x.minutes + u.more)} today`
            : tr`${span(x.minutes)} a day`),
    ]
      .filter(Boolean)
      .join(", ") || tr("none")
  );
};

const TIMES = [30, 60, 90, 120, 180, 240, 360].map((m) => [m, span(m)]);

export function Limits({ who: ref, together }) {
  const x = own(ref),
    u = usedOf(ref),
    s = useSaver();
  const speed = (k) => (v) => {
    const m = v ? Number(v.replace(",", ".")) : 0;
    if (v && !(m >= 0.5 && m <= 10000)) throw new Error(tr("Mbit/s, from 0.5. Empty: no limit."));
    return setLimit(ref, { [k]: Math.round(m * 1000) || null });
  };
  const more = (minutes) =>
    s.run(async () => {
      const r = await api("POST", `sites/${store.site}/more`, { who: ref, minutes });
      await again();
      toast(r.words);
    });
  return (
    html`
      <div class="two">
        <${Field}
          label="Download"
          suffix="Mbit/s"
          mode="decimal"
          placeholder="no limit"
          value=${x.down_kbit && x.down_kbit / 1000}
          onSave=${speed("down_kbit")}
        />
        <${Field}
          label="Upload"
          suffix="Mbit/s"
          mode="decimal"
          placeholder="no limit"
          value=${x.up_kbit && x.up_kbit / 1000}
          onSave=${speed("up_kbit")}
        />
      </div>
      ${(x.down_kbit || x.up_kbit) && (
        html`<p class="hint">
          ${together ? tr("All of them share it. ") : ""}While anyone has a speed limit, the router does more work per packet. A very fast line can get slower for everybody.
        </p>`
      )}
      <${Pick}
        label="Internet time a day"
        value=${x.minutes ?? null}
        options=${[
          [null, tr("No limit")],
          ...TIMES,
          ...(x.minutes && !TIMES.some(([m]) => m === x.minutes) ? [[x.minutes, span(x.minutes)]] : []),
        ]}
        onSave=${(v) => setLimit(ref, { minutes: v })}
        hint=${tr`${together ? tr("For all of them together. ") : ""}Counts while the internet is in use, starts again at midnight.`}
      />
      ${x.minutes && u && (
        html`
          <div class="meters">
            <${Meter}
              label="Today"
              part=${u.used / (x.minutes + u.more)}
              warn=${u.out}
              text=${tr`${span(u.used)} of ${span(x.minutes + u.more)}`}
            />
          </div>
          <div class="f">
            <span class="l">More for today</span>
            <div class="choice">
              ${[15, 30, 60].map((m) => (
                html`<button type="button" disabled=${s.busy} onClick=${() => more(m)}>
                  ${span(m)}
                </button>`
              ))}
            </div>
          </div>
        `
      )}
      <${Err} onReset=${s.clear}>${s.error}<//>
    `
  );
}
