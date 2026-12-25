// Which page is open, and what is open on it. It all stands in the address.
import { useEffect, useState } from "preact/hooks";
import { tr } from "./lang.js";

// --- where a line lives ---------------------------------------------------------------

// Every settings line has one page. `line("sqm")` is the way to it from anywhere.
export const PAGE = {
  hardware: ["box", "firmware", "tools", "inside", "setup", "adopt"],
  wifi: ["wifi", "logins", "add-wifi", "radios", "mesh"],
  internet: ["internet", "second", "spare", "sqm", "ways", "ddns"],
  dns: ["ads", "names"],
  vpn: ["vpn", "links", "exits"],
  rules: ["reach", "test", "rules"],
  ports: ["ports"],
  blocked: ["door", "attackers", "guard", "attacks", "detection"],
  users: ["users", "radius"],
  settings: [
    "alerts",
    "tell",
    "ha",
    "wake",
    "memory",
    "history",
    "paper",
    "report",
    "backup",
    "partner",
    "safety",
    "accounts",
    "agree",
    "mine",
    "signout",
    "keys",
    "time",
    "software",
    "look",
    "follow",
    "another",
  ],
  sites: ["site", "take", "send", "update", "newsite"],
};
const HOME = Object.fromEntries(Object.entries(PAGE).flatMap(([page, ids]) => ids.map((id) => [id, page])));

export const pageOf = (id) => HOME[id];
// Of a device each line stands on the page of that device.
const OF = (id, name) => (HOME[id] === "hardware" && name ? "/" + name : "");
export const line = (id, ...more) =>
  "#/" +
  HOME[id] +
  OF(id, more[0] && encodeURIComponent(more[0])) +
  "?" +
  [id, ...more].map(encodeURIComponent).join(":");

// Addresses from before the pages were sorted this way still lead there: links
// in messages, bookmarks, a page left open over an update.
const settle = () => {
  const [path, open = ""] = location.hash.slice(2).split("?"),
    [page, name] = path.split("/"),
    id = decodeURIComponent(open.split(":")[0]);
  const of = OF(id, open.split(":")[1]);
  const now =
    page === "hardware" && !name && of
      ? `#/hardware${of}?${open}`
      : page === "security" || page === "router"
        ? HOME[id]
          ? `#/${HOME[id]}${of}?${open}`
          : page === "router"
            ? "#/settings"
            : "#/rules"
        : page === "networks" && HOME[id] === "wifi"
          ? `#/wifi?${id === "add-wifi" ? `add-wifi:${name}` : open}`
          : null;
  if (now) history.replaceState(history.state, "", now);
};
settle();
addEventListener("hashchange", settle);

const phone = matchMedia("(max-width:899.9px)");

// --- route --------------------------------------------------------------------------

// #/networks/iot?range opens the sheet "range" over the page of iot.
const read = () => (location.hash.slice(2).split("?")[0] || "map").split("/").map(decodeURIComponent);

// Where each page stood, for the way back to it. The browser's own memory looks
// too early: the page is not drawn yet.
history.scrollRestoration = "manual";
const stood = new Map();
let visits = Date.now();
const visit = () => {
  const s = history.state || {};
  if (!s.at) history.replaceState({ ...s, at: ++visits }, "");
  return history.state.at;
};
addEventListener("scroll", () => stood.set(visit(), scrollY), { passive: true });
function stand() {
  const y = stood.get(visit()) || 0;
  let tries = 0;
  const f = () => {
    scrollTo(0, y);
    if (scrollY < y - 2 && ++tries < 30) requestAnimationFrame(f);
  };
  scrollTo(0, 0);
  if (y) requestAnimationFrame(f);
}

export function useRoute() {
  const [route, setRoute] = useState(read);
  useEffect(() => {
    const f = () =>
      setRoute((old) => {
        const now = read();
        if (old[0] !== now[0] || (old[1] !== now[1] && phone.matches)) stand();
        return old.join("/") === now.join("/") ? old : now;
      });
    addEventListener("hashchange", f);
    return () => removeEventListener("hashchange", f);
  }, []);
  return route;
}

export const href = (...parts) => "#/" + parts.map(encodeURIComponent).join("/");

export const go = (...parts) => {
  location.hash = href(...parts).slice(1);
};

const readOpen = () => (location.hash.split("?")[1] || "").split(":").filter(Boolean).map(decodeURIComponent);

export function useOpen() {
  const [open, setOpen] = useState(readOpen);
  useEffect(() => {
    const f = () => setOpen(readOpen());
    addEventListener("hashchange", f);
    return () => removeEventListener("hashchange", f);
  }, []);
  return open;
}

// Over plain http a browser has no clipboard, but it still copies a selection.
export async function copy(text) {
  if (navigator.clipboard && window.isSecureContext) return navigator.clipboard.writeText(text);
  const t = document.createElement("textarea");
  t.value = text;
  t.readOnly = true;
  t.style.cssText = "position:fixed;top:0;opacity:0";
  document.body.append(t);
  t.select();
  t.setSelectionRange(0, text.length);
  const ok = document.execCommand("copy");
  t.remove();
  if (!ok) throw new Error(tr("This browser does not copy here. Save it as a file instead."));
}

export const here = () => location.hash.split("?")[0] || "#/map";

export const over = (...open) => here() + "?" + open.map(encodeURIComponent).join(":");

// "?addresses" opens a line of the page, "?rules:rule:rules:x" a rule inside it.
const EDITS = ["rule", "new-rule", "new-forward"];

export const split = (open) => {
  const i = open.findIndex((x) => EDITS.includes(x));
  return i < 0 ? [open, null] : [open.slice(0, i), open.slice(i)];
};

// On a phone what opens covers the page, so Back closes it again. Each step in
// knows how many there were; beside the list on a wide screen it is no step.
const steps = () => (history.state && history.state.steps) || 0;
const move = (h, on) => {
  const same = h.split("?")[0] === here();
  if (on) history.pushState({ steps: steps() + 1 }, "", h);
  else history.replaceState(same ? history.state : null, "", h);
  dispatchEvent(new HashChangeEvent("hashchange"));
};
const NEW = /\?add-(device|network|group)/;
const depth = (h) => {
  const [at, edit] = split((h.split("?")[1] || "").split(":").filter(Boolean).map(decodeURIComponent));
  return (at.length ? 1 : 0) + (edit ? 1 : 0);
};

// To another thing on this page, or to the page of what was just made.
export const turn = (h) =>
  move(h, h.split("?")[0] === here() && (NEW.test(h) || (phone.matches && depth(h) > depth(location.hash))));

addEventListener("click", (e) => {
  const a = e.target instanceof Element && e.target.closest('a[href*="?"]');
  if (!a || e.defaultPrevented || e.ctrlKey || e.metaKey || e.shiftKey) return;
  const h = a.getAttribute("href") || "";
  if (h.split("?")[0] !== here()) return;
  e.preventDefault();
  if (h !== location.hash) turn(h);
});

// One step out: from a rule to the line it stands in, from a line to its page.
export const closeSheet = () => {
  if (steps()) return history.back();
  const [at, edit] = split(readOpen());
  move(edit && at.length ? over(...at) : here(), false);
};
