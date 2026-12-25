// The whole way around, in groups: beside the page on a wide screen, one page
// of its own on a phone, where the four used most have a place in the bar below.
import { href, html, items, may, store, useOpen } from "./base.js";
import { pageOf } from "./route.js";
import { tr } from "./lang.js";

/** @type {[string, [string, string, (() => number)?][]][]} */
const MENU = [
  [
    "",
    [
      ["map", tr("Overview")],
      ["devices", tr("Clients"), () => ((store.live || {}).clients || []).length],
      ["hardware", tr("Devices"), () => store.doc.devices.length],
    ],
  ],
  [
    tr("Network"),
    [
      ["networks", tr("Networks"), () => items("networks").length],
      ["wifi", tr("Wi-Fi"), () => items("wlans").length],
      ["internet", tr("Internet")],
      ["dns", tr("DNS filter")],
      ["vpn", "VPN"],
    ],
  ],
  [
    tr("Security"),
    [
      ["findings", tr("What needs doing"), () => (store.live || {}).open_findings || 0],
      ["rules", tr("Rules")],
      ["ports", tr("Port forwards")],
      ["blocked", tr("Blocked")],
      ["users", tr("Wi-Fi users")],
    ],
  ],
  [
    tr("Logs"),
    [
      ["fwlog", tr("Firewall log")],
      ["devlog", tr("Device log")],
      ["log", tr("Events")],
    ],
  ],
  [
    "",
    [
      ["sites", tr("Sites"), () => store.sites.length],
      ["settings", tr("Settings")],
    ],
  ],
];
const TITLE = Object.fromEntries(MENU.flatMap(([, l]) => l.map(([k, t]) => [k, t])));

export const titleOf = (page) => TITLE[page] || "";
// The page a settings line stands on, as it is called in the menu.
export const whereIs = (id) => titleOf(pageOf(id));

// Pages that are reached from another one show that one as open.
const UNDER = { config: "hardware", stolen: "hardware" };

export function Menu({ at }) {
  const now = UNDER[at] || at;
  return (
    html`<nav class="menu" aria-label="Pages">
      ${MENU.map(([group, l]) => (
        html`<div>
          ${group && html`<h6>${group}</h6>`}
          ${l
            .filter(([k]) => (k !== "sites" || store.sites.length > 1) && (k !== "findings" || may("everyday")))
            .map(([k, t, count]) => (
              html`<a href=${href(k)} aria-current=${now === k ? "page" : undefined}>
                ${t} ${count && html`<span>${count()}</span>`}
              </a>`
            ))}
        </div>`
      ))}
    </nav>`
  );
}

const BAR = [
  ["map", tr("Overview")],
  ["devices", tr("Clients")],
  ["wifi", tr("Wi-Fi")],
  ["fwlog", tr("Log")],
  ["menu", tr("Menu")],
];

export function Tabs({ at }) {
  const open = useOpen(),
    now = at === "devlog" || at === "log" ? "fwlog" : UNDER[at] || at,
    here = BAR.some(([k]) => k === now) ? now : "menu";
  return (
    html`<nav class="tabs" aria-label="Most used">
      ${BAR.map(([k, t]) => (
        html`<a href=${href(k)} aria-current=${k === here ? (k === at && !open.length ? "page" : "true") : undefined}>
          ${t}
        </a>`
      ))}
    </nav>`
  );
}
