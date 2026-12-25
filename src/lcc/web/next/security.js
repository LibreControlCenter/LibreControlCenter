// What is let through and what is not: between the networks, from outside, and
// the names nobody should reach.
import { Card, Switch, editSection, get, html, items, store } from "./base.js";
import { off } from "./net.js";
import { Access, AllRules, accessWords } from "./access.js";
import { TestConnection } from "./connection.js";
import { Lines, Page } from "./parts.js";
import { AddRule, Line } from "./rules.js";
import { service } from "./services.js";
import { TopNames } from "./usage.js";
import { Door, doorWords } from "./people.js";
import { Logins, asksOwn, ownDoors } from "./logins.js";
import { Radius, radiusWords } from "./radius.js";
import { Links, linkWords } from "./links.js";
import { Exits, exitWords } from "./exits.js";
import { Attacks, attackWords } from "./attacks.js";
import { Detection, detectionWords } from "./detection.js";
import { tr } from "./lang.js";

function Ports() {
  const l = items("redirects"),
    fwd = l.filter((r) => r.src === "wan"),
    caught = l.filter((r) => r.src !== "wan"),
    list = (x) => (
      html`<div class="rules">
        ${x.map((r) => (
          html`<${Line} r=${r} collection="redirects" key=${r.id} />`
        ))}
      </div>`
    );
  return (
    html`
      ${fwd.length ? list(fwd) : html`<p class="hint">No port is forwarded.</p>`}
      <${AddRule} open=${["new-forward"]} label="Port forward" />
      ${caught.length > 0 && (
        html`
          <h4>Redirected inside</h4>
          <p class="hint">Sent to another server, answered here.</p>
          ${list(caught)}
        `
      )}
    `
  );
}

// A thing the router does for everybody, as a line of a page.
export const sv = (id) => {
  const x = service(id);
  return { ...x, label: x.title, body: () => html`<${x.body} />` };
};
const Of = ({ title, open, rows }) => (
  html`<${Page} title=${title}>
    <${Lines} tabs open=${open} groups=${[{ rows }]} />
  <//>`
);

export const Firewall = ({ open }) => (
  html`<${Of}
    title="Rules"
    open=${open}
    rows=${[
      { id: "reach", label: tr("Access"), says: accessWords(), body: (at) => html`<${Access} at=${at} />` },
      {
        id: "rules",
        label: tr`All rules, ${items("rules").filter((r) => !off(r)).length}`,
        body: () => html`<${AllRules} />`,
      },
      { id: "test", label: tr("Test"), body: () => html`<${TestConnection} />` },
    ]}
  />`
);

export const Forwards = ({ open }) => (
  html`<${Of} title="Port forwards" open=${open} rows=${[{ id: "ports", label: tr("Port forwards"), body: () => html`<${Ports} />` }]} />`
);

// A router plugged in the wrong way round, or a phone that shares its internet.
const Guard = () => (
  html`<${Card}>
    <${Switch}
      label="Stop foreign DHCP servers"
      sub="Nobody but this router hands out addresses or calls itself the way out"
      on=${!!get(store.doc, "firewall.only_our_dhcp")}
      onSave=${(v) => editSection("firewall.only_our_dhcp", v || undefined)}
    />
    <p class="hint">
      Always works for what comes over Wi-Fi, and from one device to another. Between two sockets of the same device the switch chip may pass it on by itself. That is found and told once an hour, as without this.
    </p>
  <//>`
);

export const Blocked = ({ open }) => (
  html`<${Of}
    title="Blocked"
    open=${open}
    rows=${[
      { id: "door", label: tr("Devices"), says: doorWords(), body: () => html`<${Door} />` },
      { ...sv("attackers"), label: tr("Addresses outside"), tab: tr("Addresses") },
      {
        id: "guard",
        label: tr("Foreign DHCP servers"),
        tab: "DHCP",
        says: get(store.doc, "firewall.only_our_dhcp") ? tr("stopped") : tr("only told"),
        body: () => html`<${Guard} />`,
      },
      { id: "attacks", label: tr("Known attacks"), tab: tr("Attacks"), says: attackWords(), body: () => html`<${Attacks} />` },
      { id: "detection", label: tr("Detection"), says: detectionWords(), body: () => html`<${Detection} />` },
    ]}
  />`
);

export const Users = ({ open }) => (
  html`<${Of}
    title="Wi-Fi users"
    open=${open}
    rows=${[
      {
        id: "users",
        label: tr("People and certificates"),
        body: (first, name, minutes) => (
          html`
            ${!items("wlans").some(asksOwn) && !ownDoors().length && (
              html`<p class="hint">For Wi-Fis and ports with 802.1X. None of yours uses it.</p>`
            )}
            <${Logins} first=${first} name=${name} minutes=${minutes} key=${(first || "") + (name || "")} />
          `
        ),
      },
      { id: "radius", label: tr("RADIUS server"), says: radiusWords(), body: () => html`<${Radius} />` },
    ]}
  />`
);

export const Vpn = ({ open }) => (
  html`<${Of}
    title="VPN"
    open=${open}
    rows=${[
      sv("vpn"),
      { id: "links", label: tr("Other sites"), says: linkWords(), body: () => html`<${Links} />` },
      { id: "exits", label: tr("Provider"), says: exitWords(), body: () => html`<${Exits} />` },
    ]}
  />`
);

export function Dns({ open }) {
  const ads = sv("ads");
  return (
    html`<${Of}
      title="DNS filter"
      open=${open}
      rows=${[
        {
          ...ads,
          body: () => (
            html`
              <${ads.body} />
              <${TopNames} />
            `
          ),
        },
        sv("names"),
      ]}
    />`
  );
}
