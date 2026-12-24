// The words of a typed sentence: which were understood, and what says when.
export const DAYS = ["mon", "tue", "wed", "thu", "fri", "sat", "sun"],
  DAYRE =
    "mon(?:day)?s?|tue(?:sday)?s?|wed(?:nesday)?s?|thu(?:rsday)?s?|fri(?:day)?s?|sat(?:urday)?s?|sun(?:day)?s?|weekends?|weekdays?|school ?days?|workdays?";
export const FILL = new Set(
  "a an the to for on of in at from it its please can could you i we want my our me with and or is are be should shall now any do does will would so this that also just there them their out up put make set get have has when if".split(
    " ",
  ),
);
export const NO =
    / (?:block|blocks|blocked|off|no|not|without|stop|deny|cut|disable|close|forbid|unplug|don't|dont|never) /,
  YES = / (?:allow|allowed|on|let|lets|open|unblock|enable|permit|may|reach|start|plug) /;
export const VERB =
  /^(?:please )?(?:block|unblock|allow|move|kick|ban|unban|pause|unpause|resume|let|open|close|restart|reboot|hide|show|rename|call|wake|ping|turn|switch|limit|use|make|set|add|forward|no|cut|stop|disable|enable|throw|put|create|disconnect|only)\b/;
export const T = "(\\d{1,2})(?::(\\d{2}))? ?(am|pm|h|uhr)?",
  AD = "(?:ad[ -]?block(?:ing|er)?|ads?|adverts?|advertising|trackers?|tracking)";
export const tidy = (t) =>
  " " +
  String(t)
    .toLowerCase()
    .replace(/([a-z0-9])['’]s\b/g, "$1")
    .replace(/[^a-z0-9äöüß.:_@/-]+/g, " ")
    .replace(/[.:]+(?= |$)/g, "")
    .trim() +
  " ";
const clock = (h, m, half) => {
  h = +h;
  if (half && /p/.test(half) && h < 12) h += 12;
  if (half === "am" && h === 12) h = 0;
  return h > 24 || +(m || 0) > 59 ? null : `${String(h % 24).padStart(2, "0")}:${m || "00"}`;
};

// A text that remembers which of its words were understood.
export class Words {
  constructor(t) {
    this.t = tidy(t);
    this.used = [];
  }
  has(re) {
    return this.t.match(re);
  }
  take(re) {
    const m = this.t.match(re);
    if (m) this.used.push([Number(m.index), Number(m.index) + m[0].length]);
    return m;
  }
  all(re) {
    const out = [];
    for (const m of this.t.matchAll(new RegExp(re.source.replace(/ $/, "(?= )"), "g"))) {
      out.push(m);
      this.used.push([m.index, m.index + m[0].length + 1]);
    }
    return out;
  }
  mark(e) {
    this.used.push([e.i, e.end]);
    return e;
  }
  left() {
    return [...this.t.matchAll(/\S+/g)]
      .filter((m) => !FILL.has(m[0]) && !this.used.some(([a, b]) => m.index >= a && m.index + m[0].length <= b))
      .map((m) => m[0]);
  }
}

export const span = (w) => {
  const m = w.take(new RegExp(` (?:from |between |at )?${T} ?(?:-|to|until|till|and) ?${T} `));
  if (m) return [clock(m[1], m[2], m[3]), clock(m[4], m[5], m[6])];
  const late = w.take(new RegExp(` (?:after|past|from) ${T} `));
  if (late) return [clock(late[1], late[2], late[3]), "06:00"];
  return w.take(/ (?:at |over ?|every |during the )?(?:night|nights|bedtime) /) ? ["22:00", "06:00"] : null;
};
export const dayList = (w) => {
  const got = new Set();
  for (const [, d] of w.all(new RegExp(` (?:only )?(?:on |every )?(${DAYRE}) `))) {
    if (/^weekend/.test(d)) ["sat", "sun"].forEach((x) => got.add(x));
    else if (/^(weekday|school|work)/.test(d)) DAYS.slice(0, 5).forEach((x) => got.add(x));
    else got.add(d.slice(0, 3));
  }
  return DAYS.filter((d) => got.has(d));
};
// "for 2 hours", "until 8": minutes from now.
export function lasting(w, now) {
  const f = w.take(/ for (?:(\d+) ?(min|minutes?|m|h|hours?|days?|w|weeks?)|(half an|an|one) hour|a (?:while|bit)) /);
  if (f)
    return f[1]
      ? +f[1] * (/^h/.test(f[2]) ? 60 : /^d/.test(f[2]) ? 1440 : /^w/.test(f[2]) ? 10080 : 1)
      : f[3] === "half an"
        ? 30
        : 60;
  if (w.take(/ (?:until|till|for) (?:tomorrow|the morning|morning|today|tonight) /)) return until(now, "06:00");
  const u = w.take(new RegExp(` (?:until|till) ${T} `));
  if (!u) return null;
  let t = clock(u[1], u[2], u[3]);
  if (!t) return null;
  const pm = `${String(+t.slice(0, 2) + 12)}${t.slice(2)}`;
  if (!u[3] && +u[1] < 12 && until(now, pm) < until(now, t)) t = pm; // "until 8" in the afternoon is 20:00
  return until(now, t);
}
const until = (now, t) => {
  const at = new Date(now),
    [h, m] = t.split(":");
  at.setHours(+h, +m, 0, 0);
  if (at <= now) at.setDate(at.getDate() + 1);
  return Math.max(1, Math.round((+at - now) / 60000));
};
