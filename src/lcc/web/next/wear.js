// Colours, names, icons and how numbers are said.
import { html, item, items, set, store } from "./store.js";
import { dec, loc, tr } from "./lang.js";

// --- looks ----------------------------------------------------------------------------

// How this browser shows the page; the site knows nothing of it.
const LOOK = { theme: "auto", size: 1 };

export const look = () => {
  try {
    return { ...LOOK, ...JSON.parse(localStorage.getItem("lcc.look") || "{}") };
  } catch {
    return LOOK;
  }
};

const bright = matchMedia("(prefers-color-scheme: light)");

let light = false;

export function wear() {
  const l = look();
  light = l.theme === "light" || (l.theme === "auto" && bright.matches);
  document.documentElement.dataset.theme = light ? "light" : "dark";
  const bar = /** @type {HTMLMetaElement} */ (document.querySelector("meta[name=theme-color]"));
  if (bar) bar.content = light ? "#f2f4f3" : "#232829";
  document.documentElement.style.zoom = l.size === 1 ? "" : l.size;
}

export const setLook = (p) => {
  localStorage.setItem("lcc.look", JSON.stringify({ ...look(), ...p }));
  wear();
  set({});
};

wear();
document.documentElement.lang = loc.slice(0, 2);

bright.addEventListener("change", () => {
  wear();
  set({});
});

// Colour is kept for what is wrong, wants a look or is not applied yet. A network
// has none; what is drawn for one is drawn in ink.
/** @type {(net?: any) => string} */
// Of the first four networks, in the order they are in. More could not be told apart.
export const color = (name) => {
  const i = items("networks").findIndex((n) => n.name === name);
  return i >= 0 && i < 4 ? `var(--n${i + 1})` : "var(--ink)";
};
// For drawings that also show the internet and the router, which have none.
export const tint = (z) => (item("networks", z) ? color(z) : "");
// Its name, with its colour beside it.
export const Net = ({ name }) => (
  html`<span class="of-net" style=${`--c:${color(name)}`}>
    ${netName(name)}
  </span>`
);

// What people call things. The name itself stays what rules and DNS use.
export const nick = (name) => (item("clients", name) || {}).title || name;

export const netName = (name) =>
  (item("networks", name) || {}).title || (name === ((store.doc || {}).links || {}).name ? tr("Other sites") : name);

export const netOpts = () => items("networks").map((n) => [n.name, netName(n.name)]);

// Whom a setting can be about: a network, a group, one device.
export const whos = (withNets = true) => [
  ...(withNets ? items("networks").map((n) => [n.name, tr`Everyone in ${netName(n.name)}`]) : []),
  ...items("groups").map((g) => ["@" + g.name, g.name]),
  ...items("clients").map((c) => ["@" + c.name, nick(c.name)]),
];

export const whoName = (v) => (String(v).startsWith("@") ? nick(v.slice(1)) : tr`everyone in ${netName(v)}`);

export const ICON = {
  phone:
    "M8 3h8a1.5 1.5 0 0 1 1.5 1.5v15A1.5 1.5 0 0 1 16 21H8a1.5 1.5 0 0 1-1.500-1.500v-15A1.500 1.500 0 0 1 8 3zM11 18h2",
  pc: "M4 5h16v11H4zM9 20h6M12 16v4",
  tv: "M3 6h18v11H3zM8 20h8",
  pad: "M8 8h8a5 5 0 0 1 4.500 7.500c-1 2-3 1.500-4-.5h-9c-1 2-3 2.500-4 .5A5 5 0 0 1 8 8zM8 10.500v3M6.500 12h3M16 12h.01",
  book: "M6 3h12v18H6zM9 7h6M9 10.500h6M9 14h4",
  chip: "M7 7h10v10H7zM10 3v4M14 3v4M10 17v4M14 17v4M3 10h4M3 14h4M17 10h4M17 14h4",
  robot: "M12 4a8 8 0 1 0 0 16a8 8 0 0 0 0-16zM12 7.500a2.500 2.500 0 1 0 0 5a2.500 2.500 0 0 0 0-5zM7 16h10",
  washer: "M5 3h14v18H5zM5 7h14M12 10a4 4 0 1 0 0 8a4 4 0 0 0 0-8z",
  home: "M4 11l8-7 8 7M6 10v10h12V10M10 20v-5h4v5",
  printer: "M7 8V3h10v5M7 17H4V8h16v9h-3M7 14h10v7H7z",
  cam: "M3 7h12v10H3zM15 11l6-3v8l-6-3z",
  nas: "M5 4h14v7H5zM5 13h14v7H5zM8 7.500h.01M8 16.500h.01M12 7.500h4M12 16.500h4",
  heat: "M10 14V5a2 2 0 0 1 4 0v9a4 4 0 1 1-4 0zM12 9v8",
  router: "M3 13h18v6H3zM7 16h.01M11 16h.01M8 13L6 5M16 13l2-8",
  wifi: "M3 9.500a13 13 0 0 1 18 0M6 13a8.500 8.500 0 0 1 12 0M9 16.300a4.200 4.200 0 0 1 6 0M12 19.500h.01",
  globe:
    "M12 3a9 9 0 1 0 0 18a9 9 0 0 0 0-18zM3 12h18M12 3c3 2.500 4 5.500 4 9s-1 6.500-4 9c-3-2.500-4-5.500-4-9s1-6.500 4-9z",
  map: "M4 8l8-4 8 4-8 4zM4 12l8 4 8-4M4 16l8 4 8-4",
  net: "M9 3h6v5H9zM3 16h6v5H3zM15 16h6v5h-6zM12 8v4M6 16v-4h12v4",
  plug: "M9 3v6M15 3v6M6 9h12v3a6 6 0 0 1-12 0zM12 18v3",
  shield: "M12 3l8 3v6c0 5-3.500 8-8 9c-4.500-1-8-4-8-9V6z",
  plus: "M12 5v14M5 12h14",
  back: "M15 5l-7 7 7 7",
  next: "M9 5l7 7-7 7",
  check: "M5 12.500l4.500 4.500L19 7.500",
  x: "M6 6l12 12M18 6L6 18",
  up: "M12 19V5M6 11l6-6 6 6",
  down: "M12 5v14M6 13l6 6 6-6",
  help: "M9 9a3 3 0 1 1 4.500 2.600c-1 .6-1.500 1.200-1.500 2.400M12 17.500h.01",
  more: "M5 12h.01M12 12h.01M19 12h.01",
  gear: "M4 7h10M18 7h2M4 17h2M10 17h10M16 5v4M8 15v4",
  lock: "M6 11h12v9H6zM8.500 11V8a3.500 3.500 0 0 1 7 0v3",
  clock: "M12 4a8 8 0 1 0 0 16a8 8 0 0 0 0-16zM12 8v4l3 2",
  people:
    "M9 4a3.500 3.500 0 1 0 0 7a3.500 3.500 0 0 0 0-7zM3 20v-1a6 6 0 0 1 12 0v1M16 4.500a3.500 3.500 0 0 1 0 6M17.500 14a6 6 0 0 1 3.500 5v1",
  pause: "M8 5v14M16 5v14",
  speaker: "M6 3h12v18H6zM12 11a3.500 3.500 0 1 0 0 7a3.500 3.500 0 0 0 0-7zM12 7h.01",
  bulb: "M9 18h6M10 21h4M12 3a6 6 0 0 0-3.500 11v1h7v-1A6 6 0 0 0 12 3z",
  watch: "M8 7h8v10H8zM9 7l.500-4h5l.500 4M9 17l.500 4h5l.500-4",
  chart: "M4 20V11M9.500 20V5M15 20v-6M20.500 20V8",
  search: "M11 5a6 6 0 1 0 0 12a6 6 0 0 0 0-12zM15.500 15.500L20 20",
};

export const Icon = ({ name, size = 24 }) => (
  html`<svg class="ic" width=${size} height=${size} viewBox="0 0 24 24" aria-hidden="true">
    <path
      d=${ICON[name] || ICON.chip}
      fill="none"
      stroke="currentColor"
      stroke-width="1.7"
      stroke-linecap="round"
      stroke-linejoin="round"
    />
  </svg>`
);

// A picture from the name. A guess, and a plain chip when there is none.
/** @type {[RegExp, string][]} */
const GUESS = [
  [/home.?assistant|hass/i, "home"],
  [/nas|server|proxmox|storage/i, "nas"],
  [/\btv\b|tv-|fernseh|shield|chromecast/i, "tv"],
  [/ps\d|playstation|xbox|switch|steam/i, "pad"],
  [/phone|poco|galaxy|pixel|iphone|s2\d|handy/i, "phone"],
  [/reader|kindle|kobo|tolino|\btab/i, "book"],
  [/robo|vacuum|saug/i, "robot"],
  [/wasch|wash|dryer|trockner/i, "washer"],
  [/print|druck/i, tr("printer")],
  [/cam/i, "cam"],
  [/thermo|heiz|trv/i, "heat"],
  [/pc|laptop|book|desktop|tux|mac/i, "pc"],
];

export const iconFor = (name) =>
  (item("clients", name) || item("groups", name) || {}).icon ||
  (GUESS.find(([re]) => re.test(name || "")) || [0, "chip"])[1];

export const rate = (bps) =>
  bps === null || bps === undefined
    ? ""
    : bps >= 1e9
      ? `${dec(bps / 1e9)} Gbit/s`
      : bps >= 1e6
        ? `${dec(bps / 1e6, bps >= 1e7 ? 0 : 1)} Mbit/s`
        : `${Math.round(bps / 1e3)} kbit/s`;

export const lasted = (s) =>
  s === null || s === undefined
    ? ""
    : s < 5400
      ? tr`${Math.max(1, Math.round(s / 60))} min`
      : s < 172800
        ? `${Math.round(s / 3600)} h`
        : tr`${Math.round(s / 86400)} days`;
