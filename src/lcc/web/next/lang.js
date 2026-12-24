// The page in another language. English is what the code says; de.js has the
// same texts in German. A text it does not have stays English.
//
// Only what the page itself says is translated: the fixed parts of html`…`
// and what goes through tr. A client called "Office" stays that.

const LANGS = { en: "English", de: "Deutsch" };

const chosen = () => {
  try {
    return JSON.parse(localStorage.getItem("lcc.look") || "{}").lang;
  } catch {
    return "en";
  }
};

// "xx" puts brackets around everything that goes through here (tests/test_lang.py).
export const lang = chosen() === "xx" ? "xx" : Object.hasOwn(LANGS, chosen() || "") ? chosen() : "en";
export { LANGS };

/** @type {{ default?: Record<string, string> }} */
const { default: TEXT = {} } = lang === "de" ? await import("./de.js") : {};
// Its events and advice, which the controller itself needs too, for mails.
/** @type {string[][]} */
const SERVER = lang === "de" ? await (await fetch(new URL("./de-server.json", import.meta.url))).json() : [];
/** @type {{ WRONG?: string[][] }} */
const { WRONG = [] } = lang === "de" ? await import("./de-wrong.js") : {};

/** @type {{ SAID?: Record<string, string> }} */
const { SAID: SPOKEN = {} } = lang === "de" ? await import("./de-said.js") : {};

// How dates and numbers are written.
export const loc = lang === "de" ? "de-DE" : "en-GB";

/** @type {(key: string) => string} */
const say = (key) => {
  const text = Object.hasOwn(TEXT, key) ? TEXT[key] : key.replace(/\^\w+$/, "");
  return lang === "xx" ? `⟦${text}⟧` : text;
};

const fill = (text, values) => text.replace(/\{(\d+)\}/g, (_, i) => values[i] ?? "");

// Where English has one word for two things, a key says which: tr("Open^auth").
// tr("Saved") or tr`${name} takes over`. The key of the second one is
// "{0} takes over", and the order may be another one in the other language.
/** @type {(text: any, ...values: any[]) => any} */
export function tr(text, ...values) {
  if (text && text.raw) return fill(say(text.map((s, i) => (i ? `{${i - 1}}${s}` : s)).join("")), values);
  return typeof text === "string" && text ? say(text) : text;
}

// A name in the middle of a sentence. A German noun keeps its capital.
export const low = (s) => (lang === "de" ? s : s.toLowerCase());

// What the server says is English: its events and its advice, by their pattern.
/** @type {(list: string[][]) => [RegExp, string][]} */
const patterns = (list) =>
  list.map(([en, to]) => [
    new RegExp("^" + en.replace(/[.*+?^$()|[\]\\]/g, "\\$&").replace(/\{\d+\}/g, "(.+?)") + "$", "s"),
    to,
  ]);
const HEARD = patterns(SERVER);
/** @type {(text: string) => string} */
export function fromServer(text) {
  if (lang === "xx") return `⟦${text}⟧`;
  for (const [re, to] of HEARD) {
    const m = re.exec(text);
    if (m) return fill(to, m.slice(1).map(fromServer));
  }
  return text;
}

// A line of a device's log: the sentence and what goes into it come apart.
// Some of that are words of ours too, "Wi-Fi, encrypted DNS".
/** @type {(text: string, got?: Record<string, string>) => string} */
export const told = (text, got = {}) => {
  const to = (/** @type {string} */ s) => (Object.hasOwn(SPOKEN, s) ? SPOKEN[s] : s),
    out = to(text).replace(
      /\{(\w+)\}/g,
      (_, k) => (k === "what" ? got[k].split(", ").map(to).join(", ") : got[k]) ?? "",
    );
  return lang === "xx" && out ? `⟦${out}⟧` : out;
};

// And what it answers when something cannot be. The one with the most words of
// its own fits best: "{0}: {1}" would take nearly everything.
const own = (/** @type {string} */ en) => en.replace(/\{\d+\}/g, "").length;
const REFUSED = patterns(WRONG.toSorted((a, b) => own(b[0]) - own(a[0])));
/** @type {(text: string) => string} */
export function wrong(text) {
  if (lang === "xx") return `⟦${text}⟧`;
  for (const [re, to] of REFUSED) {
    const m = re.exec(text);
    if (m) return fill(to, m.slice(1).map(wrong));
  }
  return text;
}

// The record of changes: git keeps it in English, whoever made them.
/** @type {{ RECORD?: string[][], KIND?: Record<string, string> }} */
const { RECORD = [], KIND = {} } = lang === "de" ? await import("./de-record.js") : {};
const WRITTEN = patterns(RECORD);
/** @type {(text: string) => string} */
export function record(text) {
  if (lang === "xx") return `⟦${text}⟧`;
  const about = (/** @type {string} */ s) => {
    const kind = Object.keys(KIND).find((k) => s === k || s.startsWith(k + " "));
    return kind ? KIND[kind] + s.slice(kind.length) : s;
  };
  for (const [re, to] of WRITTEN) {
    const m = re.exec(text);
    if (m) return fill(to, m.slice(1).map(about));
  }
  return text;
}

// The English of something translated, for who searches with that word.
const BACK = new Map(Object.entries(TEXT).map(([en, to]) => [to, en]));
export const english = (text) => BACK.get(text) || "";

// A number with its decimals.
export const dec = (n, d = 1) => (lang === "de" ? n.toFixed(d).replace(".", ",") : n.toFixed(d));

// One of something, or several: many(3, "client", "clients").
export const many = (n, one, more) => `${n} ${tr(n === 1 ? one : more)}`;

// What is read in an element, besides its text.
const SAID = new Set([
  "label",
  "title",
  "hint",
  "placeholder",
  "aria-label",
  "alt",
  "sure",
  "sub",
  "says",
  "none",
  "empty",
  "add",
  "what",
  "yes",
  "no",
  "unit",
  "more",
  "suffix",
  "words",
  "free",
]);

const piece = (s) => {
  const [, before, core, after] = /^(\s*)([\s\S]*?)(\s*)$/.exec(s) || ["", "", s, ""];
  return /\p{L}{2}/u.test(core) ? before + say(core.replace(/\s+/g, " ")) + after : s;
};

// The fixed parts of one html`…`, translated once. htm knows them by the array
// they come in, so it has to be the same one every time.
/** @type {WeakMap<object, any>} */
const done = new WeakMap();

export function fixed(parts) {
  if (lang === "en") return parts;
  let out = done.get(parts);
  if (out) return out;
  let tag = false;
  out = parts.map((s) => {
    let got = "",
      rest = s;
    while (rest) {
      const at = rest.indexOf(tag ? ">" : "<"),
        now = at < 0 ? rest : rest.slice(0, at);
      got += tag
        ? now.replace(/([\w-]+)="([^"]*)"/g, (all, k, v) => (SAID.has(k) ? `${k}="${piece(v)}"` : all))
        : piece(now);
      if (at < 0) break;
      got += rest[at];
      rest = rest.slice(at + 1);
      tag = !tag;
    }
    return got;
  });
  done.set(parts, out);
  return out;
}
