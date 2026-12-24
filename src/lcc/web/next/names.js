// Names: the router's own ones, and who is asked about all others.
import {
  Card,
  Err,
  Field,
  Icon,
  Items,
  Num,
  Pick,
  Switch,
  dflt,
  editSection,
  href,
  html,
  items,
  nick,
  store,
  useSaver,
  useState,
  whoName,
} from "./base.js";
import { list } from "./net.js";
import { domain, ip } from "./services.js";
import { tr } from "./lang.js";

const DOH = {
  "https://dns.quad9.net/dns-query": tr("Quad9, blocks malware"),
  "https://cloudflare-dns.com/dns-query": "Cloudflare",
  "https://dns.mullvad.net/dns-query": "Mullvad",
  "https://dns.google/dns-query": "Google",
};

export function Names() {
  const dns = store.doc.dns || {},
    def = (k) => dns[k] ?? dflt("Dns", k),
    l = dns.names || [],
    [v, setV] = useState({ name: "", to: "", ip: "" }),
    s = useSaver(),
    mine = (dns.special || []).filter((x) => list(x.servers).length);
  return (
    html`<${Card} id="dns" title="DNS server">
      <${Field}
        label="Local domain"
        value=${def("domain")}
        hint=${tr`A client called printer answers to printer and printer.${def("domain")}.`}
        onSave=${(x) => editSection("dns.domain", domain(x))}
      />
      <span class="l">DNS records</span>
      ${l.map((n) => (
        html`<div class="opt">
          <span>
            <b>${n.name}</b>
            <small>${n.client ? nick(n.client) : n.address}</small>
          </span>
          <button
            type="button"
            class="more"
            aria-label=${tr`Delete ${n.name}`}
            onClick=${() =>
              s.run(() =>
                editSection(
                  "dns.names",
                  l.filter((x) => x.name !== n.name),
                ),
              )
            }
          >
            <${Icon} name="x" size="20" />
          </button>
        </div>`
      ))}
      <div class="two">
        <${Field}
          label="Name"
          value=${v.name}
          placeholder="photos.example.org"
          onSave=${(x) => setV({ ...v, name: x && domain(x) })}
        />
        <${Pick}
          label="Points to"
          value=${v.to}
          options=${[
            ["", tr("Pick a client")],
            ["=", tr("An address")],
            ...items("clients").map((c) => [c.name, nick(c.name)]),
          ]}
          onSave=${(to) => setV({ ...v, to })}
        />
      </div>
      ${v.to === "=" && (
        html`<${Field} label="The address" value=${v.ip} placeholder="10.0.0.5" onSave=${(x) => setV({ ...v, ip: x && ip(x) })} />`
      )}
      <${Err}>${s.error}<//>
      <button
        type="button"
        class="btn"
        disabled=${s.busy || !v.name || !v.to || (v.to === "=" && !v.ip)}
        onClick=${() =>
          s.run(async () => {
            await editSection("dns.names", [
              ...l.filter((x) => x.name !== v.name),
              { name: v.name, ...(v.to === "=" ? { address: v.ip } : { client: v.to }) },
            ]);
            setV({ name: "", to: "", ip: "" });
          })
        }
      >
        Add record
      </button>
      <div class="also">
        <h4>Upstream, protection, cache</h4>
        <${Items}
          label="Upstream servers"
          value=${dns.servers}
          placeholder="9.9.9.9"
          check=${ip}
          hint="Empty uses the servers of the internet connection."
          onSave=${(x) => editSection("dns.servers", x.length ? x : undefined)}
        />
        <${Items}
          label="DNS over HTTPS"
          value=${dns.https}
          show=${(u) => DOH[u] || u}
          options=${Object.entries(DOH)}
          placeholder="Pick a server"
          free="Or its address, https://…"
          onSave=${(x) => editSection("dns.https", x.length ? x : undefined)}
        />
        <${Switch}
          label="Redirect all DNS to this server"
          sub="Also from clients with a hard-coded DNS server"
          on=${dns.force}
          onSave=${(x) => editSection("dns.force", x || undefined)}
        />
        ${mine.length > 0 && (
          html`<div>
            <h4>With their own upstream</h4>
            ${mine.map((x) => (
              html`<div class="opt">
                <span>
                  <b>${whoName(x.who)}</b>
                  <small>${x.servers.join(", ")}</small>
                </span>
                <a
                  class="btn small"
                  href=${
                    (x.who[0] === "@"
                      ? href("devices", items("groups").some((g) => "@" + g.name === x.who) ? x.who : x.who.slice(1))
                      : href("networks", x.who)) + "?answers"
                  }
                >
                  Change
                </a>
              </div>`
            ))}
          </div>`
        )}
        <${Items}
          label="Rebind protection, exceptions"
          value=${dns.rebind_allow}
          placeholder="home.example.org"
          hint="Public names that may resolve to a private address."
          onSave=${(x) => editSection("dns.rebind_allow", x)}
        />
        <${Num} label="Cache size" value=${def("cachesize")} max="100000" onSave=${(x) => editSection("dns.cachesize", x)} />
      </div>
    <//>`
  );
}
