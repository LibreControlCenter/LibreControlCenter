// MQTT and Home Assistant.
import {
  Card,
  Choice,
  Err,
  Field,
  Items,
  Num,
  Pick,
  Remove,
  Secret,
  Switch,
  editSection,
  get,
  html,
  items,
  netOpts,
  nick,
  saveSecret,
  store,
  toast,
  useSaver,
  useState,
} from "./base.js";
import { makeKey } from "./join.js";
import { tr } from "./lang.js";

// The connection itself: which device it runs on and its MQTT login.
function Connect() {
  const [v, setV] = useState({ client: "", user: "", password: "" }),
    s = useSaver();
  return (
    html`<${Card} id="ha" title="MQTT">
      <p class="hint">
        Reports presence and counters over MQTT and takes commands to block clients and switch Wi-Fis. With Home Assistant discovery.
      </p>
      <${Pick}
        label="Broker runs on"
        value=${v.client}
        options=${[["", tr("Pick a client")], ...items("clients").map((c) => [c.name, nick(c.name)])]}
        onSave=${(client) => setV({ ...v, client })}
      />
      <div class="two">
        <${Field} label="MQTT user" value=${v.user} onSave=${(user) => setV({ ...v, user })} />
        <${Field}
          label="MQTT password"
          type="password"
          value=${v.password}
          onSave=${(password) => setV({ ...v, password })}
        />
      </div>
      <${Err} onReset=${s.clear}>${s.error}<//>
      <button
        type="button"
        class="btn go wide"
        disabled=${s.busy}
        onClick=${() =>
          s.run(async () => {
            if (!v.client || !v.user || !v.password) throw new Error(tr("It needs all three."));
            await saveSecret("mqtt_password", v.password);
            // The login for ubus is there from the start, with a password nobody knows until somebody sets one.
            await saveSecret("rpcd_password_hash", makeKey(), true);
            await editSection("integrations.homeassistant", {
              client: v.client,
              mqtt_user: v.user,
              mqtt_password: { $secret: "mqtt_password" },
              rpcd_password_hash: { $secret: "rpcd_password_hash" },
              topic_prefix: store.site.replace(/[^a-z0-9_]/gi, "_"),
            });
            toast(tr("Connected once it is applied"));
          })
        }
      >
        Connect
      </button>
    <//>`
  );
}

export function HomeAssistant() {
  const ha = get(store.doc, "integrations.homeassistant"),
    put1 = (p, v) => editSection("integrations.homeassistant." + p, v),
    nets = netOpts();
  if (!ha) return html`<${Connect} />`;
  return (
    html`<${Card} id="ha" title="MQTT">
      <${Pick}
        label="Broker runs on"
        value=${ha.client}
        options=${items("clients").map((c) => [c.name, nick(c.name)])}
        onSave=${(v) => put1("client", v)}
      />
      <${Switch}
        label="Accept commands to block clients"
        on=${ha.blocking !== false}
        onSave=${(v) => put1("blocking", v ? undefined : false)}
      />
      <${Choice}
        label="Report unknown devices in"
        multi
        value=${ha.report_unknown}
        options=${nets}
        onSave=${(v) => put1("report_unknown", v)}
      />
      <div class="also">
        <h4>Broker and counters</h4>
        <div class="two">
          <${Field} label="MQTT user" value=${ha.mqtt_user} onSave=${(v) => put1("mqtt_user", v)} />
          <${Num}
            label="MQTT port"
            min="1"
            max="65535"
            value=${ha.mqtt_port ?? 1883}
            onSave=${(v) => put1("mqtt_port", v)}
          />
        </div>
        <${Secret}
          label="MQTT password"
          node=${ha.mqtt_password}
          name="mqtt_password"
          onName=${(v) => put1("mqtt_password", v)}
        />
        <${Field} label="Topic prefix" value=${ha.topic_prefix} onSave=${(v) => put1("topic_prefix", v)} />
        <${Num}
          label="Counter interval"
          suffix="seconds"
          min="10"
          max="86400"
          value=${ha.counter_interval ?? 60}
          onSave=${(v) => put1("counter_interval", v)}
        />
        <${Items}
          label="Firewall rules to count"
          value=${(ha.counters || []).map((c) => c.rule)}
          options=${items("rules").map((r) => [r.id, r.name || r.id])}
          onSave=${(l) =>
            put1(
              "counters",
              l.map((id) => (ha.counters || []).find((c) => c.rule === id) || { topic: id, rule: id }),
            )
          }
        />
        <${Field}
          label="ubus login for Home Assistant"
          value=${ha.rpcd_user || "homeassistant"}
          onSave=${(v) => put1("rpcd_user", v)}
        />
        <${Secret}
          label="Its password"
          hashed
          node=${ha.rpcd_password_hash}
          name="rpcd_password_hash"
          onName=${(v) => put1("rpcd_password_hash", v)}
          hint="Only its hash is kept. A hash starting with $ is taken as it is."
        />
        <${Remove}
          label="Remove MQTT"
          sure="Nothing is reported any more, and no commands are taken."
          onDo=${() => editSection("integrations", undefined)}
        />
      </div>
    <//>`
  );
}
