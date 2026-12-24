// An access point is in the wrong hands: what it knew, all of that new, and
// what is handed round afterwards. A page of its own, since the device is gone
// from the site by the time the new passwords are shown.
import {
  Err,
  api,
  color,
  copy,
  href,
  html,
  item,
  refreshLive,
  reload,
  store,
  toast,
  useApi,
  useSaver,
  useState,
} from "./base.js";
import { Page } from "./parts.js";
import { tr } from "./lang.js";

const BY_HAND = {
  port: () => [
    tr("Its cable"),
    tr("It ended in a socket. Switch that port off, or see that nobody can plug in there."),
  ],
  mqtt: (x) => [tr`MQTT login ${x.name}`, tr("New password at the broker, then under Home Assistant.")],
  homeassistant: (x) => [
    tr`Home Assistant login ${x.name}`,
    tr("New password in the settings, then in Home Assistant."),
  ],
  radius_server: (x) => [tr`RADIUS server ${x.name}`, tr("New shared secret there, then here.")],
  // It could take over for the router, so it had the router's keys too.
  router_internet: () => [tr("Login of the internet line"), tr("New password from the provider, then under Internet.")],
  router_vpn: () => [
    tr("Key of the VPN"),
    tr("Remove the VPN and set it up again. Everybody who dials in needs a new file."),
  ],
  router_links: () => [tr("Keys to other sites"), tr("Connect them again, so that both ends get new ones.")],
  router_provider: () => [tr("Key at the VPN provider"), tr("Get a new file there, and put it in under Provider.")],
  router_ddns: () => [tr("Login for dynamic DNS"), tr("New password there, then here.")],
  own: (x) => [tr("Your own files on it"), x.names.join(", ")],
};

const Wifi = ({ id, ssid, children }) => (
  html`<div class="gone-w" style=${`--c:${color((item("wlans", id) || {}).network)}`}>
    <b>${ssid}</b>
    ${children}
  </div>`
);

const ByHand = ({ list }) => (
  html`<section class="band">
    <h3>Left for you</h3>
    <div class="opts">
      ${list.map((x) => {
        const [what, how] = BY_HAND[x.what](x);
        return (
          html`<div class="opt-row" key=${what}>
            <span>
              <b>${what}</b>
              <small>${how}</small>
            </span>
          </div>`
        );
      })}
    </div>
  </section>`
);

const people = (l) =>
  l.length > 3 ? tr`Own passwords of ${l.length} people` : tr`Own passwords: ${l.map((p) => p.name).join(", ")}`;

function Before({ name, got, onDone }) {
  const s = useSaver(),
    n = got.new;
  const go = () =>
    s.run(async () => {
      onDone(await api("POST", `sites/${store.site}/devices/${name}/stolen`));
      await reload();
      refreshLive();
    });
  return (
    html`
      <section class="band">
        <h3>It knew</h3>
        <div class="gone">
          ${n.wlans.map((w) => (
            html`<${Wifi} key=${w.id} ...${w} />`
          ))}
          ${n.mesh && (
            html`<div class="gone-w plain">
              <b>The link between the access points</b>
            </div>`
          )}
          ${n.passwords.length > 0 && (
            html`<div class="gone-w plain">
              <b>${people(n.passwords)}</b>
            </div>`
          )}
          ${n.root && (
            html`<div class="gone-w plain">
              <b>Root password</b>
            </div>`
          )}
          ${n.radius && (
            html`<div class="gone-w plain">
              <b>RADIUS secret</b>
            </div>`
          )}
        </div>
        <p class="hint">
          All of it gets new passwords, and ${name} is taken out.
          ${n.wlans.length > 0 ? tr(" Everybody on these Wi-Fis has to join again after the next apply.") : ""}
        </p>
        <div class="row">
          <a class="btn" href=${href("hardware", name)}>
            Back
          </a>
          <button type="button" class="btn danger" disabled=${s.busy} onClick=${go}>
            ${s.busy ? tr("Making them") : tr("Make them new")}
          </button>
        </div>
        <${Err} onReset=${s.clear}>${s.error}<//>
      </section>
      <${ByHand} list=${got.by_hand} />
    `
  );
}

const Pass = ({ text }) => (
  html`<button type="button" class="pass" title="Copy" onClick=${() => copy(text).then(() => toast(tr("Copied")))}>
    ${text}
  </button>`
);

function After({ got }) {
  const [at, setAt] = useState(got.wlans[0] && got.wlans[0].id),
    w = got.wlans.find((x) => x.id === at),
    again = got.new.passwords;
  return (
    html`
      ${w && (
        html`<section class="band">
          <h3>Join again with this</h3>
          ${got.wlans.length > 1 && (
            html`<div class="seg" role="group" aria-label="Wi-Fi">
              ${got.wlans.map((x) => (
                html`<button type="button" key=${x.id} aria-pressed=${x.id === at} onClick=${() => setAt(x.id)}>
                  ${x.ssid}
                </button>`
              ))}
            </div>`
          )}
          <div class="qr gone-qr" style=${`--c:${color((item("wlans", w.id) || {}).network)}`}>
            <div dangerouslySetInnerHTML=${{ __html: w.qr }}></div>
            <${Pass} text=${w.password} />
          </div>
          <p class="hint">Counts from the next apply. Until then the old one still works.</p>
        </section>`
      )}
      ${again.length > 0 && (
        html`<a class="opt-row" href=${href("wifi")}>
          <span>
            <b>${people(again)}</b>
            <small>New already. Show each their own again under Wi-Fi.</small>
          </span>
          <i class="chev"></i>
        </a>`
      )}
      ${got.off.length > 0 && html`<p class="hint strong">${got.off.join(", ")} came only from there and is off now.</p>`}
      ${Object.keys(got.failed).length > 0 && (
        html`<p class="err">Not there yet: ${Object.keys(got.failed).join(", ")}. The next apply brings it.</p>`
      )}
      ${got.root && (
        html`<section class="band">
          <h3>Root password</h3>
          <p class="hint">Shown only this once. Write it down.</p>
          <${Pass} text=${got.root} />
        </section>`
      )}
      <${ByHand} list=${got.by_hand} />
    `
  );
}

export function Stolen({ route }) {
  const name = route[1],
    [done, setDone] = useState(null),
    [got, error] = useApi(done ? null : `devices/${name}/stolen`);
  return (
    html`<${Page}
      title=${done ? tr`${name} is out` : tr`${name} was stolen`}
      back=${done ? [href("hardware"), tr("All devices")] : [href("hardware", name), name]}
      sub=${done ? undefined : tr("Whoever has it can read the passwords on it.")}
    >
      ${done ? html`<${After} got=${done} />` : got ? html`<${Before} name=${name} got=${got} onDone=${setDone} />` : html`<${Err}>${error}<//>`}
    <//>`
  );
}
