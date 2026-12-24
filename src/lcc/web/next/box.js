// One box: its ports, how it is doing, its tools and settings.
import {
  Card,
  Choice,
  Err,
  Field,
  Net,
  Num,
  Pick,
  Remove,
  Switch,
  act,
  api,
  bytes,
  clone,
  color,
  edit,
  gateway,
  get,
  href,
  html,
  item,
  items,
  kindOf,
  lasted,
  netName,
  netOpts,
  over,
  refreshLive,
  save,
  store,
  toast,
  useSaver,
  useState,
  waitJob,
  line,
  turn,
} from "./base.js";
import { ip, norm } from "./internet.js";
import { Graph } from "./map.js";
import { Meter, Sheet } from "./parts.js";
import { servers, withRadius } from "./radius.js";
import { FirstContact } from "./newsite.js";
import { tr } from "./lang.js";

// The front of a box: its sockets in the colour of the network they carry.
export function Face({ d, only, to, on }) {
  const live = ((store.live || {}).devices || {})[d.name],
    out = new Map([d.wan2 && [d.wan2.port, "second"], d.wan && [d.wan.port, "internet"]].filter(Boolean));
  const list = [...[...out.keys()].reverse().map((p) => [p, null]), ...Object.entries(d.ports)];
  // On a big switch a socket is only as wide as its number.
  const many = list.length > 12;
  return (
    html`<div class=${"face" + (many ? " many" : "")} aria-label=${tr`Ports of ${d.name}`}>
      ${list.map(([port, raw]) => {
        const p = norm(raw),
          l = live && live.ports && live.ports[port],
          net = p.untagged || p.tagged[0],
          mine = !only || p.untagged === only || p.tagged.includes(only);
        return (
          html`<a
            href=${out.has(port) ? line(out.get(port)) : to(port)}
            title=${p.label ? `${port}, ${p.label}` : port}
            aria-label=${[
              port,
              p.label,
              out.has(port) ? tr("Internet") : [p.untagged, ...p.tagged].filter(Boolean).map(netName).join(", "),
              l && l.up ? tr("in use") : tr("empty"),
            ]
              .filter(Boolean)
              .join(", ")}
            class=${"sock" + (on === port ? " on" : "") + (mine ? "" : " other") + (l && l.up ? " up" : "")}
            style=${`--c:${out.has(port) ? "var(--ink)" : net ? color(net) : "var(--line)"}`}
          >
            <i>
              ${p.tagged.map((t) => (
                html`<u style=${`--c:${color(t)}`}></u>`
              ))}
            </i>
            <b>
              ${out.has(port)
                ? out.get(port) === "second"
                  ? tr("Internet 2")
                  : tr("Internet")
                : many
                  ? [port, ...p.beside].map((x) => x.replace(/^lan/, "")).join("+")
                  : p.label || [port, ...p.beside].join("+")}
            </b>
            <small>
              ${l && l.up
                ? l.speed
                  ? l.speed >= 1000
                    ? `${l.speed / 1000} G`
                    : `${l.speed} M`
                  : tr("in use")
                : out.has(port) || many
                  ? ""
                  : tr("empty")}
            </small>
          </a>`
        );
      })}
    </div>`
  );
}

// What the colours of the sockets say: which network, and which ones besides.
export function FaceKey({ d }) {
  const own = Object.values(d.ports).map(norm),
    nets = items("networks").filter((n) =>
      own.some((p) => (p.untagged || p.tagged[0]) === n.name || p.tagged.includes(n.name)),
    );
  return (
    html`<p class="key">
      ${nets.map((n) => (
        html`<span key=${n.name}>
          <${Net} name=${n.name} />
        </span>`
      ))}
      ${own.some((p) => p.tagged.length) && html`<span>Dots: more networks on the same cable</span>`}
    </p>`
  );
}

const denorm = (n) =>
  !n.tagged.length && n.untagged && !n.label && !n.beside.length && !n.login
    ? n.untagged
    : {
        ...(n.label ? { label: n.label } : {}),
        ...(n.untagged ? { untagged: n.untagged } : {}),
        ...(n.tagged.length ? { tagged: n.tagged } : {}),
        ...(n.beside.length ? { beside: n.beside } : {}),
        ...(n.login ? { login: true } : {}),
        ...(n.login && n.radius ? { radius: n.radius } : {}),
        ...(n.login && n.others ? { others: n.others } : {}),
      };

// Whoever plugs in signs in first.
function Door({ p, write }) {
  const s = useSaver(),
    others = servers();
  return (
    html`
      <${Switch}
        label="Only after a login"
        sub="Whoever plugs in signs in with a user or a certificate (802.1X). One device a port."
        on=${p.login}
        onSave=${(v) => s.run(async () => write({ ...p, login: v || undefined }, v ? await withRadius() : undefined))}
      />
      ${p.login && (
        html`
          <${Pick}
            label="Without a login"
            value=${p.others || ""}
            options=${[["", tr("No network at all")], ...netOpts()]}
            onSave=${(v) => write({ ...p, others: v || undefined })}
            hint="For what cannot sign in, such as many printers. It gets there about 15 seconds after it is plugged in."
          />
          ${(others.length > 0 || p.radius) && (
            html`<${Pick}
              label="RADIUS server"
              value=${p.radius || ""}
              options=${[
                ["", tr`Built in, on ${gateway().name}`],
                ...others.map((r) => [r.name, `${r.name}, ${r.address}`]),
              ]}
              onSave=${async (v) => write({ ...p, radius: v || undefined }, v ? undefined : await withRadius())}
            />`
          )}
          ${!p.radius && (
            html`<a class="btn" href=${line("users")}>
              Users and certificates
            </a>`
          )}
        `
      )}
      <${Err} onReset=${s.clear}>${s.error}<//>
    `
  );
}

export function PortSheet({ device, port }) {
  const d = item("devices", device),
    p = norm(d.ports[port]),
    l = ((((store.live || {}).devices || {})[device] || {}).ports || {})[port],
    others = Object.keys(d.ports).filter((x) => x !== port),
    [too, setToo] = useState([]);
  // The networks also for the others that were picked; a description is for one.
  /** @param {any} n @param {(doc: any) => any[]} [first] */
  const write = (n, first = () => []) =>
    save(
      (doc) => {
        const ops = first(doc),
          dev = item("devices", device, doc);
        for (const x of [port, ...too])
          dev.ports[x] = denorm(
            x === port ? n : { ...n, label: norm(dev.ports[x]).label, beside: norm(dev.ports[x]).beside },
          );
        return [...ops, { op: "put", collection: "devices", key: device, value: dev }];
      },
      `Change ${device} port ${[port, ...too].join(", ")}`,
    );
  // Cables that run together have one set of networks, so the others are no ports of their own any more. Taken out again, they get the same.
  const bundle = (beside) =>
    save((doc) => {
      const dev = item("devices", device, doc),
        was = norm(dev.ports[port]);
      for (const x of beside) delete dev.ports[x];
      for (const x of was.beside)
        if (!beside.includes(x)) dev.ports[x] = denorm({ ...was, label: undefined, beside: [] });
      dev.ports[port] = denorm({ ...was, beside });
      return [{ op: "put", collection: "devices", key: device, value: dev }];
    }, `Change ${device} port ${port}`);
  const free = [
    ...new Set([
      ...p.beside,
      ...others.filter((x) => !norm(d.ports[x]).beside.length),
      ...((((store.live || {}).devices || {})[device] || {}).unused || []),
    ]),
  ].sort();
  const cables = Object.values((l && l.cables) || {});
  const nets = items("networks");
  return (
    html`<${Sheet}
      title=${tr`${device}, port ${[port, ...p.beside].join(" + ")}`}
      sub=${
        !l
          ? ""
          : cables.length && cables.includes(false)
            ? tr`${cables.filter(Boolean).length} of ${cables.length} cables are up`
            : l.up && l.login
              ? l.login.user
                ? tr`${l.login.user} is signed in`
                : tr("Nobody is signed in")
              : l.up
                ? tr`${l.to || tr("Something")} is connected`
                : tr("Link down")
      }
      c=${p.untagged && color(p.untagged)}
    >
      <${Choice}
        label="Untagged network"
        value=${p.untagged}
        options=${[...nets.map((n) => [n.name, netName(n.name)]), [undefined, tr("none")]]}
        onSave=${(v) => write({ ...p, untagged: v, tagged: p.tagged.filter((t) => t !== v) })}
      />
      ${!p.login && (
        html`<${Choice}
          label="Tagged networks"
          multi
          value=${p.tagged}
          options=${nets.filter((n) => n.name !== p.untagged).map((n) => [n.name, netName(n.name)])}
          onSave=${(v) => write({ ...p, tagged: v })}
          hint="For access points and managed switches (trunk)."
        />`
      )}
      <${Field}
        label="Description"
        value=${p.label}
        placeholder=${tr`${port}, or: desk, TV, attic`}
        onSave=${(v) => write({ ...p, label: v || undefined })}
      />
      ${p.untagged && !p.tagged.length && !p.beside.length && !(l && l.to) && html`<${Door} p=${p} write=${write} />`}
      ${free.length > 0 && !p.login && (
        html`<${Choice}
          label="Together with"
          multi
          value=${p.beside}
          options=${free.map((x) => [x, norm(d.ports[x]).label || x])}
          onSave=${bundle}
          hint="Several cables to the same device as one (LACP). The other end has to be set the same way, else nothing passes."
        />`
      )}
      ${others.length > 5 && (
        html`<${Choice}
          label="Change these ports too"
          multi
          value=${too}
          options=${others.map((x) => [x, norm(d.ports[x]).label || x])}
          onSave=${setToo}
          hint="They get the same networks as this one with the next change above."
        />`
      )}
    <//>`
  );
}

function Resources({ l }) {
  const r = l.resources;
  if (!r || !r.memory) return null;
  const left = (label, v, low, word) =>
    v && (
      html`<${Meter}
        label=${label}
        part=${1 - v.free / v.total}
        warn=${v.free / v.total < low}
        text=${word ? tr`${v.total - v.free} of ${v.total}` : tr`${bytes(v.free)} of ${bytes(v.total)} free`}
      />`
    );
  return (
    html`
      <div class="meters">
        ${r.cpu !== null && html`<${Meter} label="CPU" part=${r.cpu} warn=${r.cpu > 0.9} text=${`${Math.round(r.cpu * 100)} %`} />`}
        ${left(tr("Memory"), r.memory, 0.1)}
        ${left(tr("Storage"), r.storage, 0.05)}
        ${left(tr("Connections"), r.connections, 0.1, true)}
        ${r.temperature && (
          html`<${Meter}
            label="Temperature"
            part=${r.temperature / 105}
            warn=${r.temperature >= ((store.doc.alerts || {}).hot ?? 88)}
            text=${`${Math.round(r.temperature)} °C`}
          />`
        )}
      </div>
      ${(l.load_history || []).length > 2 && (
        html`<div class="hist">
          <p class="hint">CPU over the last ${lasted(l.load_history.at(-1)[0] - l.load_history[0][0])}</p>
          <${Graph} history=${l.load_history} max="1" />
        </div>`
      )}
      <h4>Processes by memory</h4>
      <div class="prog">
        ${r.programs.slice(0, 8).map((p) => (
          html`
            <span>${p.name}</span>
            <span>${p.cpu === null ? "" : `${(p.cpu * 100).toFixed(1)} %`}</span>
            <b>${bytes(p.memory)}</b>
          `
        ))}
      </div>
    `
  );
}

export function Tools({ d }) {
  const [out, setOut] = useState(null),
    [host, setHost] = useState(""),
    [sure, setSure] = useState(false),
    s = useSaver();
  const run = (a, args) =>
    s.run(async () => {
      setSure(false);
      setOut("…");
      try {
        setOut(await act(d.name, a, args));
      } catch (e) {
        setOut(null);
        throw e;
      }
    });
  return (
    html`
      <div class="row">
        <button type="button" class="btn small" disabled=${s.busy} onClick=${() => run("log")}>
          System log
        </button>
        ${d.role !== "switch" && (
          html`<button type="button" class="btn small" disabled=${s.busy} onClick=${() => run("wifi")}>
            Restart Wi-Fi
          </button>`
        )}
        ${sure ? (
          html`<button type="button" class="btn small danger" onClick=${() => run("reboot")}>
            Yes, restart ${d.name}
          </button>`
        ) : (
          html`<button type="button" class="btn small" onClick=${() => setSure(true)}>
            Restart
          </button>`
        )}
      </div>
      <div class="f">
        <span class="l">Test a connection</span>
        <span class="box">
          <input
            value=${host}
            placeholder="openwrt.org or an address"
            aria-label="Host"
            autocapitalize="off"
            autocomplete="off"
            spellcheck=${false}
            onInput=${(e) => setHost(e.target.value)}
            onKeyDown=${(e) => e.key === "Enter" && run("ping", { host })}
          />
        </span>
        <div class="row">
          ${[["ping", "Ping"], ["trace", tr("Trace")], ...(d.role === "gateway" ? [["lookup", tr("Look up")]] : [])].map(
            ([a, t]) => (
              html`<button type="button" class="btn small" disabled=${s.busy || !host} onClick=${() => run(a, { host })}>
                ${t}
              </button>`
            ),
          )}
        </div>
      </div>
      <${Err} onReset=${s.clear}>${s.error}<//>
      ${out !== null && html`<pre class="out">${out || tr("No output.")}</pre>`}
    `
  );
}

export function BoxSettings({ d }) {
  const s = useSaver(),
    st = ((store.status || {}).devices || []).find((x) => x.name === d.name) || {},
    set1 = (p, v) => edit("devices", d.name, { [p]: v }),
    gw = d.role === "gateway";
  return (
    html`<${Card}>
      ${"    "}
      <p class="hint">${[kindOf(d), st.model || d.hardware, st.firmware].filter(Boolean).join(", ")}</p>
      <${Field}
        label="Host name"
        value=${d.hostname}
        placeholder=${d.name}
        onSave=${(v) => set1("hostname", v || undefined)}
      />
      ${gw ? (
        html`<p class="hint">
          Its address is ${d.address}, the router address of${" "}
          <a href=${href("networks", store.doc.management_network)}>${store.doc.management_network}</a>.
        </p>`
      ) : (
        html`<${Field} label="IP address" value=${d.address} onSave=${(v) => set1("address", ip(v))} />`
      )}
      <${Switch}
        label="NTP server for the networks"
        on=${d.ntp_server ?? gw}
        onSave=${(v) => set1("ntp_server", v === gw ? undefined : v)}
      />
      <${Switch}
        label="Protection against loops (STP)"
        sub="A cable too many closes a port instead of stopping the network. Each port needs 8 s after it comes up"
        on=${d.loops}
        onSave=${(v) => set1("loops", v || undefined)}
      />
      ${get(store.doc, "integrations.homeassistant") && (
        html`<${Field}
          label="MQTT broker"
          value=${d.mqtt_broker}
          placeholder="the site's broker"
          onSave=${(v) => set1("mqtt_broker", v || undefined)}
        />`
      )}
      <div class="also">
        <h4>Management access and radios</h4>
        <${Num}
          label="SSH port"
          min="1"
          max="65535"
          value=${d.ssh_port ?? 22}
          onSave=${(v) => set1("ssh_port", v === 22 ? undefined : v)}
        />
        <${Field}
          label="Connect to another address"
          value=${get(d, "connect.host")}
          placeholder="its own"
          hint="If the controller cannot use the address above."
          onSave=${(v) => set1("connect", v ? { ...(d.connect || {}), host: v } : undefined)}
        />
        ${d.connect && (
          html`<div class="two">
            <${Num}
              label="Port"
              min="1"
              max="65535"
              value=${d.connect.port ?? 22}
              onSave=${(v) => set1("connect.port", v)}
            />
            <${Pick}
              label="Jump host"
              value=${d.connect.jump}
              options=${[
                [undefined, tr("None")],
                ...items("devices")
                  .filter((x) => x.name !== d.name)
                  .map((x) => [x.name, x.name]),
              ]}
              onSave=${(v) => set1("connect.jump", v || undefined)}
            />
          </div>`
        )}
        ${(d.role === "switch" ? [] : Object.keys((store.doc.wifi || {}).radios || {})).map((b) => (
          html`<${Field}
            label=${tr`Radio for ${{ "2g": "2.4", "5g": "5", "6g": "6", "60g": "60" }[b]} GHz`}
            value=${get(d, `radios.${b}.path`)}
            placeholder="detected"
            onSave=${(v) =>
              set1(
                "radios",
                (() => {
                  const r = clone(d.radios || {});
                  if (v) r[b] = { path: v };
                  else delete r[b];
                  return Object.keys(r).length ? r : undefined;
                })(),
              )
            }
          />`
        ))}
      </div>
      <div class="row">
        <button
          type="button"
          class="btn small"
          disabled=${s.busy}
          onClick=${() =>
            s.run(async () => {
              const j = await waitJob(await api("POST", `sites/${store.site}/facts`, { devices: [d.name] }));
              if (j.state !== "ok") throw new Error(j.error);
              toast(tr("Read"));
            })
          }
        >
          Detect hardware again
        </button>
      </div>
      ${!gw && (
        html`
          <${Remove}
            label=${tr`Remove ${d.name}`}
            sure="The controller forgets it. The device keeps running with its current configuration, so unplug or reset it."
            onDo=${async () => {
              await save([{ op: "remove", collection: "devices", key: d.name }], `Remove ${d.name}`);
              turn(href("hardware"));
            }}
          />
          <div class="row">
            <a class="btn danger" href=${href("stolen", d.name)}>
              It was stolen
            </a>
          </div>
        `
      )}
      <${Err} onReset=${s.clear}>${s.error}<//>
    <//>`
  );
}

// Somebody else answers at its address. Only who looks after it knows why.
function Replaced({ d }) {
  const s = useSaver(),
    [sure, setSure] = useState(false);
  const accept = () =>
    s.run(async () => {
      await api("POST", `sites/${store.site}/devices/${d.name}/trust`);
      await refreshLive();
      toast(tr("Accepted"));
    });
  return (
    html`<div class="replaced">
      <h4>Another device answers at ${d.address}</h4>
      <p>
        Its SSH key is not the one ${d.name} had. That is right if you replaced it or set it up anew. If you did not, somebody else may be answering, so find out first.
      </p>
      <button
        type="button"
        class=${"btn" + (sure ? " danger" : "")}
        disabled=${s.busy}
        onClick=${sure ? accept : () => setSure(true)}
      >
        ${sure ? tr("Yes, it is mine") : tr("I replaced it")}
      </button>
      <${Err}>${s.error}<//>
    </div>`
  );
}

export function Box({ d, port }) {
  const l = ((store.live || {}).devices || {})[d.name] || {};
  if (l.replaced) return html`<${Replaced} d=${d} />`;
  const ran = ((store.status || {}).devices || []).find((x) => x.name === d.name);
  if (l.polled && !l.reachable && ran && !ran.applied && d.role === "gateway") return html`<${FirstContact} d=${d} />`;
  return (
    html`
      <div>
        <${Face} d=${d} to=${(p) => over("box", d.name, p)} on=${port} />
      </div>
      ${port ? (
        html`<${PortSheet} device=${d.name} port=${port} key=${port} />`
      ) : (
        html`<p class="hint">Tap a port to change what is on it.</p>`
      )}
      <${Resources} l=${l} />
    `
  );
}

// Modules on one cable: plugged in, or passed by.
export function Rack({ rows, side }) {
  const s = useSaver();
  return (
    html`
      <div class=${"rack" + (side ? " side" : "")}>
        ${rows.map((r) => (
          html`<div class=${"mod" + (r.on ? " on" : "")} key=${r.key || r.id}>
            <i class="tap"></i>
            <a href=${r.to || line(r.id)}>
              <span>
                <b>${r.title}</b>
                <small>${r.says}</small>
              </span>
            </a>
            ${r.flip && (
              html`<button
                type="button"
                class="flip"
                role="switch"
                aria-checked=${r.on}
                aria-label=${r.title}
                disabled=${s.busy}
                onClick=${() => s.run(() => r.flip(!r.on))}
              >
                <i class="knob"></i>
              </button>`
            )}
          </div>`
        ))}
      </div>
      <${Err} onReset=${s.clear}>${s.error}<//>
    `
  );
}
