// Every place and setting, with the words people use for it.
import { color, href, iconFor, items, may, nick, store, line } from "./base.js";
import { attackWords } from "./attacks.js";
import { detectionWords } from "./detection.js";
import { hasLogins, loginLink, loginTitle, loginWords } from "./logins.js";
import { ipOf, liveOf, netOf, range } from "./map.js";
import { services } from "./services.js";
import { english, tr } from "./lang.js";

export const norm = (s) =>
  String(s)
    .toLowerCase()
    .replace(/ß/g, "ss")
    .normalize("NFD")
    .replace(/\p{M}/gu, "")
    .replace(/[^a-z0-9.:]+/g, " ")
    .trim();

export const at = (h, open) => h + (open ? "?" + open : "");

// Every place and setting, with the words people use for it.
export function index() {
  const d = store.doc,
    out = [],
    add = (label, sub, to, words = "", icon = "gear", c) =>
      out.push({ label, sub, to, icon, c, find: norm(`${label} ${sub} ${words} ${english(label)}`) });
  for (const c of items("clients"))
    add(
      nick(c.name),
      `${ipOf(c)}${store.live && !liveOf(c) ? tr(", away") : ""}`,
      href("devices", c.name),
      `${c.name} ${c.mac} ${c.network} ${netOf(c)} ${c.note || ""}`,
      iconFor(c.name),
      color(netOf(c)),
    );
  for (const n of items("networks")) {
    const c = color(n.name),
      N = (label, open, words) => add(label, n.name, at(href("networks", n.name), open), words, "gear", c);
    add(n.name, tr`network ${range(n)}`, href("networks", n.name), "subnet vlan", "net", c);
    N(
      tr("Addresses and DHCP"),
      "addresses",
      "dhcp pool range start limit lease options ntp router address ip subnet gateway reservation",
    );
    N(tr("Unknown devices"), "new", "ban wait approve approval strangers new");
    N(tr("Welcome page"), "welcome", "captive portal guest terms voucher hotspot login splash accept");
    N(tr("DNS filter"), "answers", "adblock ads names family upstream");
    N(
      tr("VLAN, IPv6, name"),
      "details",
      "colour title " + "rename tag id prefix airplay cast mdns bonjour chromecast multicast delete",
    );
    N(tr("Firewall access"), "talks", "reach zone forward inbound outbound");
    N(tr("Ports"), "sockets", "socket cable switch trunk");
    N(tr("Router services"), "router", "input dhcp dns ntp ping ssh mqtt zone policy allow");
    N(tr("Add a Wi-Fi"), "add-wifi", "wifi ssid wlan new");
  }
  for (const w of items("wlans"))
    add(
      w.ssid,
      tr("Wi-Fi"),
      line("wifi", w.id),
      "wifi ssid password qr code join schedule hours night timer key wpa psk security authentication enterprise 802.1x eap roaming hidden band wlan",
      "wifi",
      color(w.network),
    );
  for (const w of items("wlans").filter(hasLogins))
    add(
      `${loginTitle(w)}, ${w.ssid}`,
      loginWords(w),
      loginLink(w),
      "guest visitor user login password ppsk qr code certificate eap new give share wifi revoke",
      "people",
      color(w.network),
    );
  for (const s of services())
    add(
      s.title,
      s.says,
      line(s.id),
      {
        vpn: "wireguard remote phone",
        ads: "adblock dns blocklist",
        attackers: "banip threat country ips",
        names: "dns names domain server cache rebind",
        wake: "wol",
        ways: "ways",
        ha: "home assistant",
      }[s.id],
      s.icon,
    );
  add(
    tr("Radios and channels"),
    "scan, channel, width, country",
    line("radios"),
    "scan neighbours neighbors survey analyzer best free channel interference slow wifi radio channel width htmode ghz 2.4 5 6 country",
    "wifi",
  );
  if (store.doc.wifi)
    add(
      tr("Access points without a cable"),
      tr("linked by radio (mesh)"),
      line("mesh"),
      "mesh repeater wds 802.11s wireless uplink backhaul radio link access point cable",
      "wifi",
    );
  for (const [l, s, o, w, i] of [
    [
      tr("Internet connection (WAN)"),
      "address, DNS, NAT",
      "internet",
      "nat provider static dns mtu pppoe vlan dsl",
      "globe",
    ],
    [
      tr("If the router fails"),
      "",
      "spare",
      "spare router second gateway failover vrrp keepalived redundancy ha takes over broken",
      "globe",
    ],
    [
      tr("Second internet line"),
      "",
      "second",
      "wan2 backup failover lte dual wan spare both load balancing share",
      "globe",
    ],
    [
      tr("Dynamic DNS"),
      "a public name for this line",
      "ddns",
      "dyndns cloudflare duckdns no-ip hostname public address",
      "globe",
    ],
    [
      tr("Out through a VPN provider"),
      "another country, kill switch",
      "exits",
      "mullvad proton nordvpn surfshark exit vpn provider country wireguard tunnel kill switch",
      "globe",
    ],
    [
      tr("Other sites"),
      "two places connected",
      "links",
      "vpn site to site wireguard tunnel branch office connect",
      "globe",
    ],
    [
      tr("Traffic shaping (SQM)"),
      "line speed",
      "sqm",
      "qos cake speed bufferbloat shaping limit priority calls voip games gaming first",
      "clock",
    ],
    [tr("Time and log"), "", "time", "ntp timezone clock", "clock"],
    [tr("SSH keys and root password"), "", "keys", "login access who gets in", "lock"],
    ...(store.me && store.me.controller
      ? [
          [
            tr("New site"),
            "another place, with this controller",
            store.sites.length > 1 ? "newsite" : "another",
            "branch office location add create location router first",
            "plus",
            store.sites.length > 1 ? "sites" : "settings",
          ],
        ]
      : []),
    ...(store.me && store.me.controller && store.me.accounts
      ? [
          [
            tr("Second person"),
            "agrees to changes",
            "agree",
            "four eyes approval review approve two person rule",
            "people",
          ],
        ]
      : []),
    [tr("Rollback protection"), "after an apply", "safety", "rollback deadman confirm", "shield"],
    [tr("Packages"), "", "software", "software opkg apk install", "plug"],
    [tr("Alert rules"), "what is reported", "tell", "alerts quiet hours watch comes goes hot full limits", "watch"],
    [tr("Appearance"), "theme, size, site name", "look", "dark light title colours look", "tv"],
    [tr("Add a device"), "access point, switch", "adopt", "ap mesh adopt access point switch", "plus"],
  ])
    add(l, s, line(...o.split(":")), w, i);
  for (const x of d.devices) {
    add(
      tr("Configuration"),
      x.name,
      href("config", x.name),
      "running config file show uci diff compare export",
      "book",
    );
    add(
      tr("All options (UCI)"),
      x.name,
      line("inside", x.name),
      "uci config option service package file cron script init rc.local nftables custom",
      "chip",
    );
    add(tr("Diagnostics"), x.name, line("tools", x.name), "reboot restart log ping traceroute lookup trace", "router");
    for (const p of Object.keys(x.ports))
      add(`Port ${p}`, x.name, line("box", x.name, p), "socket vlan tagged switch", "plug");
  }
  for (const g of items("groups"))
    add(
      g.name,
      tr`group of ${g.members.length}`,
      href("devices", "@" + g.name),
      g.members.join(" "),
      iconFor(g.name) === "chip" ? "people" : iconFor(g.name),
    );
  add(
    tr("Speed and time limits"),
    tr("of a client or a group"),
    href("devices"),
    "limit bandwidth quota screen time minutes kids throttle slow parental",
    "watch",
  );
  add(tr("New group"), "", at(href("devices"), "add-group"), "people kids create add", "people");
  add(
    tr("Unknown and banned devices"),
    "admission",
    line("door"),
    "ban kick block mac approve wait strangers new",
    "lock",
  );
  add(
    tr("Wi-Fi users and certificates"),
    loginWords(null),
    line("users"),
    "802.1x eap tls peap wpa enterprise login certificate p12",
    "people",
  );
  add(
    tr("RADIUS server"),
    tr("802.1X, certificate authority"),
    line("radius"),
    "freeradius enterprise ca eap nas client",
    "nas",
  );
  add(tr("Site file"), "site.yml", href("config", d.devices[0].name) + "?source", "source yaml configuration", "book");
  add(tr("All clients"), tr`${items("clients").length} known`, href("devices"), tr("devices list"), "phone");
  add(
    tr("What is allowed"),
    "firewall",
    line("reach"),
    "access between networks who reaches matrix zones overview",
    "net",
  );
  add(
    tr("Known attacks"),
    attackWords(),
    line("attacks"),
    "intrusion detection prevention ids ips snort suricata malware virus hacker",
    "shield",
  );
  if (may("everyday"))
    add(
      tr("What needs doing"),
      tr("what was found"),
      href("findings"),
      "findings threats detection isolate quarantine infected alerts security incident report",
      "shield",
    );
  add(
    tr("Detection"),
    detectionWords(),
    line("detection"),
    "decoy honeypot threat names connections open ports scan isolate automatic never fine",
    "shield",
  );
  add(tr("Foreign DHCP servers"), "", line("guard"), "rogue dhcp guard snooping router advertisement stop", "shield");
  add(tr("Test a connection"), "firewall", line("test"), "check can reach blocked why simulate packet", "search");
  add(tr("All firewall rules"), `${items("rules").length}`, line("rules"), tr("every rule in order"), "book");
  add(tr("New port forward"), "", line("ports", "new-forward"), "redirect nat open outside", "globe");
  add(
    tr("Usage"),
    tr("traffic per client"),
    at(href("devices"), "week"),
    "data volume bandwidth statistics most",
    "chart",
  );
  add(tr("Data retention"), tr("usage, DNS queries"), line("memory"), "history dns log privacy keep", "chart");
  add(tr("Events"), "", href("log"), "log what happened alerts outage", "clock");
  add(tr("Alerts by mail"), "smtp", line("mail"), "notify alerts e-mail email smtp message", "phone");
  add(tr("Notifications"), "webhook", line("alerts"), "notify alerts phone push message home assistant", "phone");
  add(
    tr("Configuration history"),
    tr("restore an earlier state"),
    line("history"),
    "undo rollback go back changed",
    "back",
  );
  add(
    tr("Network on paper"),
    tr("to save or print"),
    line("paper"),
    "print document documentation pdf overview emergency down",
    "nas",
  );
  add(
    tr("Report for help"),
    tr("without names and passwords"),
    line("report"),
    "support help problem fault bug diagnostics debug file download",
    "nas",
  );
  add(tr("Backup"), tr("save or restore"), line("backup"), "restore export import file download", "nas");
  for (const x of d.devices)
    add(
      tr`Firmware of ${x.name}`,
      "check, install",
      line("firmware", x.name),
      "upgrade update sysupgrade owut openwrt version",
      "up",
    );
  for (const c of items("clients"))
    add(
      tr`DNS queries of ${c.name}`,
      "",
      at(href("devices", c.name), "usage"),
      "names sites visited looked up",
      "search",
      color(c.network),
    );
  add(tr("New network"), "", at(href("networks"), "add-network"), "vlan subnet add create", "plus");
  add(tr("Add a client"), "", at(href("devices"), "add-device"), "device reservation fixed new", "plus");
  add(tr("New rule"), "", line("rules", "new-rule", d.networks[0].name, "wan"), "firewall add", "plus");
  return out;
}
