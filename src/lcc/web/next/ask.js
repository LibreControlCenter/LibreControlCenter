// The line at the bottom: type a thing to go to it, or say what should change.
// Plain word matching, no model. A request is never carried out: it opens the
// setting it is about, set the way it was said, to change further or approve.
import {
  Icon,
  href,
  html,
  iconFor,
  items,
  netName,
  nick,
  store,
  toast,
  useEffect,
  useRef,
  useSaver,
  useState,
  line,
} from "./base.js";
import { at, index, norm } from "./find.js";
import { DO, KIND, Proposal } from "./propose.js";
import { understand } from "./say.js";
import { lang, tr } from "./lang.js";

// Whoever reads the page in German may still type it in English.
const german = lang === "de" ? (await import("./de-ask.js")).inEnglish : null;
const names = (doc, live) => [
  ...[...doc.clients, ...doc.networks].flatMap((x) => [x.name, x.title]),
  ...[...(doc.groups || []), ...doc.devices].map((x) => x.name),
  ...((doc.wifi || {}).wlans || []).map((x) => x.ssid),
  ...((live || {}).clients || []).map((x) => x.hostname),
];
export const read = (q) => {
  const ask = (t) => understand(t, store.doc, store.live, iconFor),
    got = ask(q);
  if (!german || (got.wishes.length && !got.left.length)) return got;
  const de = ask(german(q, names(store.doc, store.live)));
  return de.wishes.length || de.unsure.length ? de : got;
};

const HINTS = () => {
  const c = items("clients"),
    l = c.find((x) => iconFor(x.name) === "pad") || c[0],
    g = items("networks").at(-1);
  return l
    ? [
        `${l.name} off 22 to 6`,
        `move ${l.name} to ${g.name}`,
        `pause ${l.name} for 1 hour`,
        `block ads except for ${l.name}`,
        "new devices wait",
        "wifi password",
      ]
    : ["new network home", "wifi password"];
};

// A small button until it is needed. The field stays mounted, so a tap can
// focus it at once and a phone brings its keyboard up.
export function Ask() {
  const [open, setOpen] = useState(false),
    [q, setQ] = useState(""),
    [i, setI] = useState(0),
    ref = useRef(null),
    yes = useRef(null),
    drafts = useRef([]),
    s = useSaver();
  useEffect(() => {
    const key = (e) => {
      const typing = /INPUT|TEXTAREA|SELECT/.test(document.activeElement?.tagName || "");
      if ((e.key === "k" && (e.ctrlKey || e.metaKey)) || (e.key === "/" && !typing)) {
        e.preventDefault();
        ref.current.focus();
      }
    };
    addEventListener("keydown", key);
    return () => removeEventListener("keydown", key);
  }, []);
  const close = () => {
    setOpen(false);
    setQ("");
    setI(0);
    s.clear();
    ref.current && ref.current.blur();
  };
  const words = norm(q).split(" ").filter(Boolean),
    got = open && q.trim().length > 2 ? read(q) : { wishes: [], left: [], unsure: [], about: [] },
    wish = got.wishes,
    set = wish.filter((w) => KIND[w.kind]),
    does = wish.filter((w) => DO[w.kind]).map((w) => DO[w.kind](w));
  const linkOf = (e) =>
    e.kind === "client"
      ? href("devices", e.name)
      : e.kind === "group"
        ? href("devices", "@" + e.name)
        : e.kind === "net"
          ? href("networks", e.net)
          : e.kind === "wlan"
            ? line("wifi", e.id)
            : e.kind === "box"
              ? line("box", e.name)
              : at(href("devices"), "add-device:" + e.mac);
  drafts.current.length = set.length;
  const rank = (x) => {
    const l = norm(x.label);
    return l === norm(q) ? 0 : l.startsWith(words[0]) ? 1 : l.includes(words[0]) ? 2 : 3;
  };
  const hits =
    open && words.length && !wish.length
      ? index()
          .filter((x) => words.every((w) => x.find.includes(w)))
          .sort((a, b) => rank(a) - rank(b))
          .slice(0, 8)
      : [];
  const pick = (x) => {
    if (!x) return;
    location.hash = x.to.slice(1);
    close();
  };
  const approve = () =>
    s.run(async () => {
      for (const keep of [...drafts.current]) await keep();
      const go = KIND[set[0].kind].go(set[0]);
      toast(set.length > 1 ? tr`${set.length} changes noted` : tr("Noted, not applied yet"));
      location.hash = go.slice(1);
      close();
    });
  const key = (e) => {
    if (e.key === "Escape") close();
    if (e.key === "ArrowDown" || e.key === "ArrowUp") {
      e.preventDefault();
      setI((i + (e.key === "ArrowDown" ? 1 : -1) + hits.length) % Math.max(1, hits.length));
    }
    if (e.key === "Enter") {
      e.preventDefault();
      if (set.length) yes.current.focus();
      else if (does.length) ref.current.blur();
      else pick(hits[i]);
    }
  };
  return (
    html`
      ${open && html`<div class="scrim up" onClick=${close}></div>`}
      <button
        type="button"
        class="round seek"
        aria-label="Search"
        title="Find or change something ( / )"
        onClick=${() => ref.current.focus()}
      >
        <${Icon} name="search" />
        <i>Go to a client, address, rule or setting</i>
      </button>
      <div class=${"ask" + (open ? " open" : "")}>
        <div class="line">
          <${Icon} name="search" />
          <input
            ref=${ref}
            value=${q}
            placeholder="Find, or say what should change"
            aria-label="Find, or say what should change"
            enterkeyhint="go"
            autocapitalize="off"
            autocomplete="off"
            autocorrect="off"
            spellcheck=${false}
            onFocus=${() => setOpen(true)}
            onInput=${(e) => {
              setQ(e.target.value);
              setI(0);
              s.clear();
            }}
            onKeyDown=${key}
          />
          <button type="button" class="round" aria-label="Close" tabindex=${open ? 0 : -1} onClick=${close}>
            <${Icon} name="x" />
          </button>
        </div>
        ${open && (
          html`<div class="found">
            ${((got.left.length > 0 && !hits.length) || got.unsure.length > 0 || got.why) && (
              html`<div class="missed" role="status">
                ${got.unsure.map((u) => (
                  html`
                    <p>Which ${u.word}?</p>
                    <div class="tries">
                      ${u.names.map((n) => (
                        html`<button
                          type="button"
                          onClick=${() => {
                            setQ(q.replace(new RegExp(`\\b${u.word}\\b`, "i"), n));
                            ref.current.focus();
                          }}
                        >
                          ${nick(n)}
                        </button>`
                      ))}
                    </div>
                  `
                ))}
                ${got.why ? (
                  html`<p>${got.why}.</p>`
                ) : (
                  got.left.length > 0 &&
                  !hits.length && (
                    html`<p>
                      ${wish.length
                        ? tr("This part was not understood and is not in what you see below")
                        : tr("Not understood")}
                      : <b>${got.left.join(", ")}</b>
                    </p>`
                  )
                )}
              </div>`
            )}
            ${set.map((w, j) => (
              html`<${Proposal} w=${w} i=${j} drafts=${drafts} key=${JSON.stringify(w)} />`
            ))}
            ${does.map((w) => (
              html`<section class="prop">
                <h3>${w.say}</h3>
                ${w.sub && html`<p class="hint">${w.sub}</p>`}
                <button
                  type="button"
                  class=${"btn wide " + (w.bad ? "danger" : "go")}
                  disabled=${s.busy || w.off}
                  onClick=${() =>
                    w.to
                      ? pick(w)
                      : s.run(async () => {
                          await w.run();
                          close();
                        })
                  }
                >
                  ${w.go || tr("Do it now")}
                </button>
              </section>`
            ))}
            ${s.error && html`<p class="err">${s.error}</p>`}
            ${set.length > 0 && (
              html`<div class="yes">
                <button type="button" class="btn" onClick=${close}>
                  Cancel
                </button>
                <button type="button" class="btn go" ref=${yes} disabled=${s.busy} onClick=${approve}>
                  ${set.length > 1 ? tr`Approve all ${set.length}` : tr("Approve")}
                </button>
              </div>`
            )}
            ${hits.length > 0 && (
              html`<div role="listbox" aria-label="Results">
                ${hits.map((x, j) => (
                  html`<button
                    type="button"
                    class="hit"
                    role="option"
                    aria-selected=${i === j}
                    style=${`--c:${x.c || "var(--ink)"}`}
                    onClick=${() => pick(x)}
                    key=${x.to}
                  >
                    <span>
                      <b>${x.label}</b>
                      ${x.sub && html`<small>${x.sub}</small>`}
                    </span>
                  </button>`
                ))}
              </div>`
            )}
            ${!wish.length && !hits.length && (got.about || []).length > 0 && (
              html`<div class="tries">
                ${[...new Map(got.about.map((e) => /** @type {[any, any]} */ ([linkOf(e), e])))].map(([to, e]) => (
                  html`<button type="button" onClick=${() => pick({ to })}>
                    Open ${e.kind === "net" ? netName(e.net) : e.kind === "client" ? nick(e.name) : e.name || e.say}
                  </button>`
                ))}
              </div>`
            )}
            ${!wish.length && !hits.length && words.length > 0 && !(got.about || []).length && !got.unsure.length && (
              html`<p class="hint none">Nothing by that name. Try a client, a network or a setting.</p>`
            )}
            ${!words.length && (
              html`<div class="tries">
                ${HINTS().map((h) => (
                  html`<button
                    type="button"
                    onClick=${() => {
                      setQ(h);
                      ref.current.focus();
                    }}
                  >
                    ${h}
                  </button>`
                ))}
              </div>`
            )}
          </div>`
        )}
      </div>
    `
  );
}
