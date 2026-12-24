// Other places connected with this one: sites of this controller, or somebody
// else's network. The phones that dial in are in services.js.
import {
  Choice,
  Err,
  Field,
  Items,
  Num,
  Remove,
  Secret,
  api,
  bytes,
  editSection,
  html,
  items,
  line,
  loadSite,
  netName,
  netOpts,
  store,
  toast,
  useEffect,
  useSaver,
  useState,
} from "./base.js";
import { lasted } from "./wear.js";
import { tr } from "./lang.js";

const links = () => store.doc.links;
const peers = () => (links() || {}).peers || [];
const now = (p) => (((store.live || {}).tunnels || {})[links().name] || {})[p.name];
const nameOf = (id) => (store.sites.find((s) => s.id === id) || { name: id }).name;

const stateWords = (p) => {
  const x = now(p);
  return p.enabled === false
    ? tr("switched off")
    : !x
      ? tr("not applied yet")
      : x.up
        ? tr("connected")
        : x.ago === null || x.ago === undefined
          ? tr("not connected")
          : tr`down, last heard ${lasted(x.ago)} ago`;
};

export const linkWords = () => {
  const l = peers(),
    down = l.filter((p) => p.enabled !== false && now(p) && !now(p).up);
  return !l.length
    ? tr("none")
    : down.length
      ? tr`${down.map((p) => p.name).join(", ")} down`
      : l.map((p) => p.name).join(", ");
};

const known = () =>
  (links() || {}).endpoint || ((store.doc.ddns || [])[0] || {}).name || (store.doc.vpn || {}).endpoint || "";

// What somebody has to enter at the other end.
const Ours = ({ ours }) => (
  html`<dl class="kv">
    <dt>Our public key</dt>
    <dd>
      <code>${ours.public_key}</code>
    </dd>
    <dt>Our address</dt>
    <dd>${ours.endpoint ? tr`${ours.endpoint}, UDP port ${ours.port}` : tr("none, we call them")}</dd>
    <dt>Our networks</dt>
    <dd>${ours.networks.join(", ")}</dd>
  </dl>`
);

function New({ done }) {
  const others = store.sites.filter((s) => s.id !== store.site && !peers().some((p) => p.site === s.id)),
    [to, setTo] = useState(others.length ? others[0].id : ""),
    [[there, error], setThere] = useState([null, null]),
    s = useSaver(),
    first = !links(),
    [v, setV] = useState({
      share: first ? [store.doc.management_network] : links().share,
      endpoint: known(),
      theirs: null,
      their_endpoint: null,
      name: "",
      public_key: "",
      far: "",
      port: 51820,
      networks: [],
    }),
    [ours, setOurs] = useState(null),
    up = (p) => setV({ ...v, ...p });
  useEffect(() => {
    let on = true;
    setV((x) => ({ ...x, theirs: null, their_endpoint: null }));
    setThere([null, null]);
    if (to)
      api("GET", `sites/${to}`).then(
        (x) => on && setThere([x, null]),
        (e) => on && setThere([null, e.message]),
      );
    return () => {
      on = false;
    };
  }, [to]);
  const had = there && there.links,
    theirs = v.theirs || (there ? (had ? had.share : [there.management_network]) : []),
    theirEnd =
      v.their_endpoint ??
      (there ? (had || {}).endpoint || ((there.ddns || [])[0] || {}).name || (there.vpn || {}).endpoint || "" : "");
  const go = () =>
    s.run(async () => {
      if (!v.share.length) throw new Error(tr("At least one network here has to take part."));
      const r = await api("POST", `sites/${store.site}/links`, {
        share: v.share,
        endpoint: v.endpoint || null,
        to: to
          ? { site: to, share: theirs, endpoint: theirEnd || null }
          : { name: v.name, public_key: v.public_key, endpoint: v.far, port: v.port, networks: v.networks },
      });
      await loadSite(store.site);
      if (to) {
        toast(tr`Saved here and at ${nameOf(to)}`);
        done();
      } else setOurs(r.ours);
    });
  if (ours)
    return (
      html`<div class="opt-in">
        <p class="strong">To enter at ${v.name}</p>
        <${Ours} ours=${ours} />
        <button type="button" class="btn go wide" onClick=${done}>
          Done
        </button>
      </div>`
    );
  return (
    html`<div class="opt-in">
      ${others.length > 0 && (
        html`<${Choice}
          label="Connect with"
          value=${to}
          options=${[...others.map((o) => [o.id, o.name]), ["", tr("Somebody else")]]}
          onSave=${setTo}
        />`
      )}
      ${first && (
        html`<${Choice}
          label="Networks here that take part"
          multi
          value=${v.share}
          options=${netOpts()}
          onSave=${(share) => up({ share })}
        />`
      )}
      <${Field}
        label="Public name or address here"
        value=${v.endpoint}
        placeholder="home.example.org"
        hint="One of the two ends is enough."
        onSave=${(endpoint) => up({ endpoint })}
      />
      ${to ? (
        html`
          <${Err}>${error}<//>
          ${there && (
            html`
              ${!had && (
                html`<${Choice}
                  label=${tr`Networks at ${nameOf(to)} that take part`}
                  multi
                  value=${theirs}
                  options=${items("networks", there).map((n) => [n.name, n.title || n.name])}
                  onSave=${(x) => up({ theirs: x })}
                />`
              )}
              <${Field}
                label="Public name or address there"
                value=${theirEnd}
                placeholder="berlin.example.org"
                onSave=${(x) => up({ their_endpoint: x })}
              />
            `
          )}
        `
      ) : (
        html`
          <${Field} label="Name" value=${v.name} placeholder="Tax office" onSave=${(name) => up({ name })} />
          <${Field} label="Their public key" value=${v.public_key} onSave=${(public_key) => up({ public_key })} />
          <div class="two">
            <${Field}
              label="Their public name or address"
              value=${v.far}
              placeholder="empty: they call us"
              onSave=${(far) => up({ far })}
            />
            <${Num} label="UDP port" min="1" max="65535" value=${v.port} onSave=${(port) => up({ port })} />
          </div>
          <${Items}
            label="Their networks"
            value=${v.networks}
            placeholder="10.20.0.0/24"
            onSave=${(networks) => up({ networks })}
          />
        `
      )}
      <${Err} onReset=${s.clear}>${s.error}<//>
      <button type="button" class="btn go wide" disabled=${s.busy || (to && !there)} onClick=${go}>
        Connect
      </button>
      ${to && html`<p class="hint">Works once both sites are applied.</p>`}
    </div>`
  );
}

function Peer({ p, done }) {
  const l = links(),
    s = useSaver(),
    x = now(p),
    put = (y) => editSection("links", { ...l, peers: l.peers.map((q) => (q.name === p.name ? { ...q, ...y } : q)) });
  return (
    html`<div class="opt-in">
      <dl class="kv">
        <dt>Networks there</dt>
        <dd>${p.networks.join(", ")}</dd>
        ${p.domain && (
          html`
            <dt>Names there</dt>
            <dd>end in .${p.domain}</dd>
          `
        )}
        ${x && (
          html`
            <dt>Received, sent</dt>
            <dd>
              ${bytes(x.rx)}, ${bytes(x.tx)}
            </dd>
          `
        )}
      </dl>
      <${Field} label="Name" value=${p.name} onSave=${(name) => put({ name }).then(done)} />
      ${!p.site && (
        html`
          <${Field}
            label="Their public name or address"
            value=${p.endpoint || ""}
            onSave=${(e) => put({ endpoint: e || undefined })}
          />
          <${Items} label="Their networks" value=${p.networks} onSave=${(networks) => put({ networks })} />
          <${Field}
            label="Their names end in"
            value=${p.domain || ""}
            placeholder="office.example.org"
            onSave=${(domain) =>
              put(
                domain
                  ? { domain, dns: p.dns || p.networks[0].replace(/\d+\/.*/, "1") }
                  : { domain: undefined, dns: undefined },
              )
            }
          />
          ${p.domain && html`<${Field} label="DNS server there" value=${p.dns} onSave=${(dns) => put({ dns })} />`}
          <${Secret}
            label="Preshared key"
            node=${p.preshared_key}
            name=${`link_${p.name.toLowerCase().replace(/[^a-z0-9]/g, "_")}`}
            onName=${(secret) => put({ preshared_key: secret })}
          />
        `
      )}
      <${Err}>${s.error}<//>
      <button
        type="button"
        class="btn small"
        disabled=${s.busy}
        onClick=${() => s.run(() => put({ enabled: p.enabled === false ? undefined : false }))}
      >
        ${p.enabled === false ? tr("Switch on") : tr("Switch off")}
      </button>
      <${Remove}
        label="End this connection"
        sure=${p.site ? tr`At ${nameOf(p.site)} too.` : tr("The key here stays valid for the others.")}
        onDo=${async () => {
          await api("POST", `sites/${store.site}/links/end`, { name: p.name });
          await loadSite(store.site);
          done();
        }}
      />
    </div>`
  );
}

function Own() {
  const l = links(),
    s = useSaver(),
    put = (x) =>
      s.run(async () => {
        await api("PUT", `sites/${store.site}/links/share`, { share: l.share, endpoint: l.endpoint || null, ...x });
        await loadSite(store.site);
        toast(tr("Saved"));
      });
  return (
    html`<div class="also">
      <h4>This site</h4>
      <${Choice}
        label="Networks that take part"
        multi
        value=${l.share}
        options=${netOpts()}
        onSave=${(share) => put({ share })}
      />
      <${Field} label="Public name or address" value=${l.endpoint || ""} onSave=${(e) => put({ endpoint: e || null })} />
      <${Num}
        label="UDP port"
        min="1"
        max="65535"
        value=${l.port ?? 51821}
        onSave=${(port) => editSection("links.port", port)}
      />
      <${Err} onReset=${s.clear}>${s.error}<//>
      <a class="btn" href=${line("reach", l.name)}>
        Firewall access
      </a>
    </div>`
  );
}

export function Links() {
  const l = peers(),
    [open, setOpen] = useState(l.length ? null : ""),
    done = () => setOpen(null);
  return (
    html`<div class="card">
      <p class="hint">
        ${l.length
          ? tr`${links().share.map(netName).join(", ")} and the networks there reach each other over WireGuard.`
          : tr("The networks of two places reach each other over the internet, encrypted with WireGuard.")}
      </p>
      <div class="opts">
        ${l.map((p) => (
          html`
            <button
              type="button"
              class=${"opt-row" + (open === p.name ? " on" : "")}
              aria-expanded=${open === p.name}
              onClick=${() => setOpen(open === p.name ? null : p.name)}
            >
              <span>
                <b>${p.name}</b>
                <small>${stateWords(p)}</small>
              </span>
              <i class="chev"></i>
            </button>
            ${open === p.name && html`<${Peer} p=${p} done=${done} key=${p.name} />`}
          `
        ))}
      </div>
      ${open === "" ? (
        html`<${New} done=${done} key="new" />`
      ) : (
        html`<button type="button" class="btn" onClick=${() => setOpen("")}>
          Connect another place
        </button>`
      )}
      ${l.length > 0 && html`<${Own} />`}
    </div>`
  );
}
