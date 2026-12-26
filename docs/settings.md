# Every setting

What a `site.yml` can say. The page has all of it too, most of it in plain
words; this is for writing the file by hand and for programs that use the API.
`examples/demo/site.yml` shows how it looks together. Made from the model by
`tools/settings.py`.

"must" means there is no default. `!secret name` works wherever a secret is asked for.

## Site

| Setting | Takes | If not said | |
|---|---|---|---|
| `name` | text | must | short |
| `title` | text |  | as the page shows it |
| `follows` | [Follows](#follows) |  |  |
| `management_network` | text | must | the network the devices themselves are in |
| `system` | [SystemSettings](#systemsettings) |  |  |
| `dns` | [Dns](#dns) |  |  |
| `networks` | list of [Network](#network) | must | up to 100: the checks on the router are a client in each |
| `clients` | list of [Client](#client) |  |  |
| `groups` | list of [Group](#group) |  |  |
| `banned` | list of [Banned](#banned) |  |  |
| `priority` | [Priority](#priority) |  |  |
| `limits` | list of [Limit](#limit) |  |  |
| `wifi` | [Wifi](#wifi) |  |  |
| `radius` | [Radius](#radius) |  |  |
| `firewall` | [Firewall](#firewall) |  |  |
| `threat_blocking` | [ThreatBlocking](#threatblocking) |  |  |
| `intrusion` | [Intrusion](#intrusion) |  |  |
| `detection` | [Detection](#detection) |  |  |
| `ad_blocking` | [AdBlocking](#adblocking) |  |  |
| `routes` | list of [Route](#route) |  |  |
| `ddns` | list of [DynamicName](#dynamicname) |  |  |
| `vpn` | [Vpn](#vpn) |  |  |
| `links` | [Links](#links) |  |  |
| `exits` | list of [Exit](#exit) |  |  |
| `history` | [History](#history) |  |  |
| `alerts` | [Alerts](#alerts) |  |  |
| `wake_on_lan` | yes or no | no | the gateway can send wake packets |
| `mdns_reflector` | list of text |  | Networks between which mDNS is mirrored (avahi on the gateway). |
| `integrations` | [Integrations](#integrations) |  |  |
| `access` | [Access](#access) | must |  |
| `packages` | names, each with [Packages](#packages) |  |  |
| `apply` | [ApplySettings](#applysettings) |  |  |
| `devices` | list of [Device](#device) | must |  |

## Follows

| Setting | Takes | If not said | |
|---|---|---|---|
| `site` | text | must | the site it takes them from |
| `parts` | list of text | must | "dns", or one thing: "wlans:guest" |
| `own` | list of text |  | single settings of these parts that stay as they are here: "wlans:guest.ssid", "dns.servers" |

## SystemSettings

| Setting | Takes | If not said | |
|---|---|---|---|
| `timezone` | text | `UTC` | as OpenWrt writes it: "CET-1CEST,M3.5.0,M10.5.0/3" |
| `zonename` | text | `UTC` | "Europe/Berlin" |
| `ntp_servers` | list of text | `['0.openwrt.pool.ntp.org', '1.openwrt.pool.ntp.org', '2.openwrt.pool.ntp.org', '3.openwrt.pool.ntp.org']` |  |
| `log_size` | number | `128` | KiB, in the device's memory |
| `log_server` | [LogServer](#logserver) |  | gets every line of every device too, as syslog |

## Dns

| Setting | Takes | If not said | |
|---|---|---|---|
| `domain` | text | `lan` | what comes after a client's name |
| `names` | list of [DnsName](#dnsname) |  |  |
| `servers` | list of text |  | Where the router asks. Empty: whatever the uplink says. |
| `rebind_allow` | list of text |  | Names allowed to resolve to private addresses (dnsmasq rebind protection). |
| `cachesize` | number | `1000` | names |
| `special` | list of [DnsFor](#dnsfor) |  |  |
| `https` | list of text |  | Ask over HTTPS instead, so the provider cannot read along (web addresses). |
| `force` | yes or no | no | Whoever asks a DNS server of its own gets the router's answer anyway. |

## Network

| Setting | Takes | If not said | |
|---|---|---|---|
| `name` | text | must | letters and digits, in every configuration |
| `vlan` | 1 to 4094 | must |  |
| `address` | text | must | the gateway's address, with prefix |
| `ip6assign` | number | `0` | 0 = IPv4 only |
| `dhcp` | [Dhcp](#dhcp) |  |  |
| `zone` | [Zone](#zone) |  |  |
| `new_devices` | `in`, `wait` | `in` | Whom nobody here knows yet: gets in, or waits until somebody says yes. |
| `apart` | `off`, `on`, `rules` | `off` | Whether its devices reach each other: directly, not at all, or only through the router, where the zone's `forward` and the rules from the network to itself count. |
| `welcome` | [Welcome](#welcome) |  |  |
| `title` | text |  |  |
| `color` | text |  |  |

## Client

A known client: fixed address, DNS name, and not reported as a stranger.

| Setting | Takes | If not said | |
|---|---|---|---|
| `name` | text | must | It stands in the settings of the router's DNS as it is. |
| `mac` | text | must |  |
| `macs` | list of text |  | More MACs of the same device, e.g. a phone that changed its private MAC. They all get the one address; only one of them is on the network at a time. |
| `network` | text | must |  |
| `host` | number from 1 | must | counted from the start of its network |
| `title` | text |  |  |
| `icon` | text |  | one of the page's |
| `note` | text |  |  |
| `options` | list of text |  | Raw dnsmasq DHCP options only this one gets, e.g. "3,10.0.0.9" (router). |

## Group

Clients that belong together: a person's, the children's, the cameras.
A rule can name it like a client, `@kids`.

| Setting | Takes | If not said | |
|---|---|---|---|
| `name` | text | must |  |
| `icon` | text |  |  |
| `members` | list of text |  | names of clients, and `vpn:Phone` for a device of the VPN |

## Banned

Stays out of the Wi-Fi and gets nothing from the router.

| Setting | Takes | If not said | |
|---|---|---|---|
| `mac` | text | must |  |
| `name` | text |  |  |

## Priority

Who goes first when a line with traffic shaping is full, and who last:
clients and groups (`@name`), networks, and apps as in AdGuard's list
(`app:youtube`). An app is known by the addresses its names lead to; what
else is there goes along.

| Setting | Takes | If not said | |
|---|---|---|---|
| `calls` | yes or no | no | calls and meetings, known by their ports |
| `first` | list of text |  |  |
| `last` | list of text |  |  |

## Limit

How fast and how long a client, or a group together, may use the
internet. Networks of the house stay as they are.

| Setting | Takes | If not said | |
|---|---|---|---|
| `who` | text | must | "@client" or "@group" |
| `down_kbit` | 500 to 10000000 |  |  |
| `up_kbit` | 500 to 10000000 |  |  |
| `minutes` | 1 to 1439 |  | a day, by the site's own clock |

## Wifi

| Setting | Takes | If not said | |
|---|---|---|---|
| `country` | text | must | two letters; decides which channels are allowed |
| `mesh` | [Mesh](#mesh) |  |  |
| `radios` | names, each with [RadioSettings](#radiosettings) | must |  |
| `wlans` | list of [Wlan](#wlan) |  |  |
| `radius_servers` | list of [RadiusServer](#radiusserver) |  |  |
| `also_ours` | list of text |  | Access points this controller does not run and that may use our names, by the address they send with (BSSID). |

## Radius

The site's own RADIUS server, on the gateway. Users and certificates
are the controller's to know (credentials.py).

| Setting | Takes | If not said | |
|---|---|---|---|
| `secret` | text | must | between it and the access points |
| `hostname` | text | `radius.lan` | in its certificate; clients check it, nobody looks it up |
| `clients` | list of [RadiusClient](#radiusclient) |  |  |

## Firewall

| Setting | Takes | If not said | |
|---|---|---|---|
| `forwardings` | list of [Forwarding](#forwarding) |  |  |
| `rules` | list of [Rule](#rule) |  |  |
| `redirects` | list of [Redirect](#redirect) |  |  |
| `lists` | list of [AddressList](#addresslist) |  |  |
| `log` | yes or no | yes | every connection that is refused |
| `only_our_dhcp` | yes or no | no | somebody else's answers do not get from port to port |

## ThreatBlocking

banIP on the gateway's uplink.

| Setting | Takes | If not said | |
|---|---|---|---|
| `enabled` | yes or no | no |  |
| `feeds` | list of text |  | banIP's names of the lists |
| `countries` | list of text |  | two letters each |

## Intrusion

The beginning of every connection to or from the internet is compared
with known attacks (Snort on the gateway). `watch` says so, `block` also
cuts off what is sure enough.

| Setting | Takes | If not said | |
|---|---|---|---|
| `mode` | `off`, `watch`, `block` | `off` |  |
| `ignore` | list of number |  | numbers of rules that are wrong here |
| `key` | text |  | From snort.org, for its much longer list of rules. It stays with the controller. |
| `between` | yes or no | no | also looks at what goes from one of our networks to another |

## Detection

What is looked for besides, and what becomes of the findings (findings.py).

| Setting | Takes | If not said | |
|---|---|---|---|
| `decoys` | list of text |  | Addresses that nobody has, best one in each network, outside of what is given out. The router answers for them and refuses everything. Whoever knocks there is looking around. |
| `names` | yes or no | no | Look at the names that all networks look up: whether they stand on a list of dangerous ones, or look like malware that searches for its server or hides data in them. Nothing of that is kept but what was found; `history.names` is what keeps them. |
| `lists` | list of text | `['https://raw.githubusercontent.com/hagezi/dns-blocklists/main/wildcard/tif.mini-onlydomains.txt']` | Lists of dangerous names, one in each line. The controller fetches them once a day. |
| `connections` | yes or no | no | Look at who is connected with whom, in all networks: a device that calls an address like clockwork though no name led there (that needs `names` as well, for a day), one that tries the same port at many addresses, one that brings mail to many servers itself. Nothing of that is kept but what was found. |
| `ports` | list of text |  | Networks whose devices are asked once a week which ports they offer. A port that was not open the last time is told. The router only connects and hangs up again, at some hundred ports; still, leave out networks with machines that must not be disturbed. |
| `isolate` | `off`, `sure` | `off` | A device with a finding that is sure is isolated by itself, for so many hours. It may be the wrong one, so first say here who never is, best also the device you look at this with. |
| `hours` | 1 to 720 | `24` |  |
| `never` | list of text |  | "@client" or "@group" |
| `fine` | list of [Fine](#fine) |  |  |
| `test` | text | `http://example.com` | "Test the detection" asks this server for a harmless page. Any that answers without encryption will do, also one of your own on the internet. |

## AdBlocking

Names of ad and tracking servers do not resolve (adblock-fast on the
gateway, for every network that uses its DNS).

| Setting | Takes | If not said | |
|---|---|---|---|
| `enabled` | yes or no | no |  |
| `lists` | list of text |  | URLs of blocklists |
| `allowed` | list of text |  | names that resolve though a list has them |
| `blocked` | list of text |  | names that do not, though no list has them |

## Route

A way to somewhere else, through a gateway in one of the networks.

| Setting | Takes | If not said | |
|---|---|---|---|
| `target` | text | must | "10.9.0.0/16" |
| `gateway` | text | must |  |
| `network` | text | must | a network, or "wan" |

## DynamicName

A public name that follows the address of the internet line.

| Setting | Takes | If not said | |
|---|---|---|---|
| `name` | text | must |  |
| `service` | `aliyun.com`, `beget.com`, `bind-nsupdate`, `blazingfast.io`, `cloudflare.com-v4`, `dnsimple.com-v2`, `dnspod.cn`, `dnspod.cn-v3`, `freedns.42.pl`, `gandi.net`, `gandi.net-v2`, `godaddy.com-v1`, `hetzner.cloud`, `huaweicloud.com`, `luadns.com-v1`, `namesilo.com-v1`, `netcup.com`, `no-ip.com`, `ns1.com`, `one.com`, `porkbun.com-v3`, `PowerDNS`, `Scaleway DNS`, `servercow.de`, `3322.org`, `afraid.org-basicauth`, `afraid.org-keyauth`, `afraid.org-v2-basic`, `afraid.org-v2-token`, `all-inkl.com`, `alviy.com`, `apertodns.com`, `apertodns.com-token`, `changeip.com`, `core-networks.de`, `ddo.jp`, `desec.io`, `dhis.org`, `dnsever.com`, `dnsexit.com`, `dnshome.de`, `dnsmadeeasy.com`, `dnsomatic.com`, `do.de`, `dondominio.com`, `duckdns.org`, `duiadns.net`, `dy.fi`, `dyn.com`, `dyndns.it`, `dyndns.org`, `dynu.com`, `dynv6.com`, `easydns.com`, `eurodns.com`, `goip.de`, `he.net`, `hosting.de`, `infomaniak.com`, `inwx.de`, `ionos.com`, `ipnodns.ru`, `ipv64.net`, `joker.com`, `loopia.se`, `moniker.com`, `mydns.jp`, `myonlineportal.net`, `mythic-beasts.com`, `mythic-beasts.com (API v2)`, `namecheap.com`, `netcup.com-v2`, `njal.la`, `no-ip.pl`, `nomadns.net`, `now-dns.com`, `nsupdate.info`, `opendns.com`, `oray.com`, `ovh.com`, `regfish.de`, `schokokeks.org`, `selfhost.de`, `simply.com`, `sitelutions.com`, `spdyn.de`, `strato.com`, `udmedia.de`, `variomedia.de`, `ydns.io`, `zoneedit.com` |  | as in OpenWrt's list; none: `url` |
| `url` | text |  | Of a provider that is not in the list: [DOMAIN], [IP], [USERNAME] and [PASSWORD] are filled in. |
| `zone` | text |  | the domain it is in, for providers with an API |
| `username` | text |  |  |
| `password` | text |  | or the token |
| `line` | `wan`, `wan2` | `wan` |  |
| `outside` | yes or no | no | As the internet sees it: behind another router, or whichever line is used. |
| `ipv6` | yes or no | no | the router's own IPv6 address as well |

## Vpn

WireGuard on the gateway: a network of its own that rules can name.

| Setting | Takes | If not said | |
|---|---|---|---|
| `name` | text | `vpn` |  |
| `address` | text | must | the gateway's in the VPN, with prefix |
| `port` | 1 to 65535 | `51820` |  |
| `private_key` | text | must |  |
| `endpoint` | text | must | what the peers dial: a public name or address |
| `zone` | [Zone](#zone) |  |  |
| `peers` | list of [VpnPeer](#vpnpeer) |  |  |

## Links

Lines to other places over the internet (WireGuard), a zone of their
own that rules can name. The phones that dial in are in `vpn`.

| Setting | Takes | If not said | |
|---|---|---|---|
| `name` | text | `sites` |  |
| `port` | 1 to 65535 | `51821` |  |
| `private_key` | text | must |  |
| `endpoint` | text |  | where the others find us; none: we call them |
| `share` | list of text | must | our networks that take part |
| `zone` | [Zone](#zone) |  |  |
| `peers` | list of [Link](#link) |  |  |

## Exit

A way out through a VPN provider, for whoever is to seem to be there.
They have no other way out: while it is down they have no internet.

| Setting | Takes | If not said | |
|---|---|---|---|
| `name` | text | must | of the interface |
| `addresses` | list of text | must |  |
| `private_key` | text | must |  |
| `public_key` | text | must |  |
| `preshared_key` | text |  |  |
| `endpoint` | text | must | the provider's server |
| `port` | 1 to 65535 | `51820` |  |
| `dns` | list of text | must | asked through it, or the names would go past it |
| `mtu` | 1280 to 1500 |  |  |
| `who` | list of text |  | networks, "@client", "@group" |
| `without` | list of text |  | "@client", "@group": straight out, though their network is in `who` |
| `enabled` | yes or no | yes | off: everybody goes straight out |

## History

What the controller remembers. Who was there when is kept unless
`presence` is off; how much each device used needs nlbwmon on the gateway;
which names it looked up is private, so it is off until a network is listed here.

| Setting | Takes | If not said | |
|---|---|---|---|
| `presence` | yes or no | yes | who was there when |
| `usage` | yes or no | no | how much each used |
| `names` | list of text |  | networks whose looked up names are kept |
| `days` | 1 to 1100 | `90` |  |
| `log_days` | 1 to 1100 | `30` | the devices' own logs |

## Alerts

What is worth a message, and where it goes: a JSON POST to a web
address, e.g. a webhook of Home Assistant, by mail, or both.

| Setting | Takes | If not said | |
|---|---|---|---|
| `webhook` | text |  |  |
| `mail` | [Mail](#mail) |  |  |
| `kinds` | list of `new`, `away`, `line`, `box`, `load`, `attack`, `firmware`, `time`, `applied`, `login`, `air`, `outside`, `backup`, `dhcp`, `agree`, `blind` | `['new', 'away', 'line', 'box', 'load', 'attack', 'firmware', 'login', 'air', 'outside', 'backup', 'dhcp', 'agree', 'blind']` |  |
| `watch` | list of [Watched](#watched) |  |  |
| `quiet` | [Quiet](#quiet) |  |  |
| `language` | `en`, `de` | `en` |  |
| `hot` | 40 to 120 | `88` | degrees |
| `full` | 50 to 100 | `95` | percent of the storage |
| `probe` | list of text | `['9.9.9.9', '1.1.1.1']` | Asked once a poll whether the internet answers. Empty: only the link counts. |
| `listen` | yes or no | no | Every night each access point listens who else uses our names. Its radios leave their channel for some seconds for it. |

## Integrations

| Setting | Takes | If not said | |
|---|---|---|---|
| `homeassistant` | [HomeAssistant](#homeassistant) |  |  |

## Access

| Setting | Takes | If not said | |
|---|---|---|---|
| `ssh_keys` | list of text |  |  |
| `root_password_hash` | text | must | a crypt hash, for the console; over SSH only keys count |

## Packages

| Setting | Takes | If not said | |
|---|---|---|---|
| `install` | list of text |  |  |
| `remove` | list of text |  |  |

## ApplySettings

How a change is applied: a backup, a dead man's switch that restores it
unless the controller confirms in time, and a check that the internet
still works before confirming.

| Setting | Takes | If not said | |
|---|---|---|---|
| `deadman_seconds` | number | `300` | an apply that takes longer goes back by itself |
| `confirm_seconds` | number | `240` | the device waits this long for the controller to get through again, or goes back |
| `internet_check_url` | text | `https://downloads.openwrt.org/` |  |

## Device

| Setting | Takes | If not said | |
|---|---|---|---|
| `name` | text | must | short, also its name in the API and of its files |
| `role` | `gateway`, `ap`, `switch` | must |  |
| `hardware` | text |  | the model, only to be read |
| `hostname` | text |  |  |
| `address` | text | must | Where the controller reaches it: on an AP its fixed address in the management network, on the gateway that network's router address. |
| `ssh_port` | number | `22` | where dropbear listens |
| `connect` | [Connect](#connect) |  |  |
| `ports` | names, each with [Port](#port), or only the network of whatever is plugged in | must |  |
| `radios` | names, each with [Radio](#radio) |  | Empty: take the radios the device found itself (facts). |
| `radio_settings` | names, each with [OwnRadio](#ownradio) |  |  |
| `files` | list of [OwnFile](#ownfile) |  |  |
| `services` | names with values |  | started at boot, or not |
| `wan` | [Wan](#wan) |  |  |
| `wan2` | [SecondWan](#secondwan) |  | used while nobody answers through the first, or beside it |
| `stands_in` | [Wan](#wan) |  | An access point that takes over while the router does not answer, and the line it has to the internet then. |
| `ntp_server` | yes or no |  | default: the gateway serves time |
| `loops` | yes or no | no | A cable that leads back into the same device, or a second one between two: one of the ports is closed instead of the network going round and round. |
| `mqtt_broker` | text |  | default: the HA client's address |
| `extra` | names, each with list of [Section](#section) |  | config → sections laid over what the controller writes: an existing section gets the options (null takes one out), a new one is added. |

## LogServer

| Setting | Takes | If not said | |
|---|---|---|---|
| `host` | text | must |  |
| `port` | 1 to 65535 | `514` |  |
| `proto` | `udp`, `tcp` | `udp` |  |

## DnsName

A name of your own that answers with an address: a client's, or one
written out.

| Setting | Takes | If not said | |
|---|---|---|---|
| `name` | text | must |  |
| `client` | text |  | or `address` |
| `address` | text |  |  |

## DnsFor

Different answers for one client, group or network. The closest one counts:
a client's own, else its group's, else its network's. What is blocked comes
from the closest one that says something about it.

| Setting | Takes | If not said | |
|---|---|---|---|
| `who` | text | must | "@client", "@group" or a network |
| `ads` | yes or no | yes | block ads for it, when they are blocked |
| `servers` | list of text |  | asked for it instead of `Dns.servers` |
| `apps` | list of text |  | What it is not to reach, by the names of it: apps as in AdGuard's list (youtube, tiktok), kinds of websites, and names with everything below them. Known DNS servers and VPNs that lead around it are blocked as well. A VPN that nobody knows gets through, and what is open already stays open. |
| `categories` | list of `adult`, `ai`, `dating`, `gambling`, `gaming`, `messenger`, `piracy`, `shopping`, `social`, `streaming` |  |  |
| `blocked` | list of text |  |  |
| `allowed` | list of text |  | of those, these all the same |
| `open` | yes or no | no | nothing is blocked, though it is for the group or the network |

## Dhcp

| Setting | Takes | If not said | |
|---|---|---|---|
| `start` | number | `100` | the first address given out, counted from the start of the network |
| `limit` | number | `150` | how many |
| `leasetime` | text | `12h` |  |
| `options` | list of text |  | Raw dnsmasq DHCP options, e.g. "42,10.0.0.1" (NTP server). |

## Zone

Firewall zone of a network: what it may do to the gateway and beyond.

| Setting | Takes | If not said | |
|---|---|---|---|
| `input` | `ACCEPT`, `REJECT`, `DROP` | `REJECT` | to the gateway itself |
| `output` | `ACCEPT`, `REJECT`, `DROP` | `ACCEPT` | from the gateway |
| `forward` | `ACCEPT`, `REJECT`, `DROP` | `REJECT` | between networks of the zone |

## Welcome

A page that whoever is not known sees before the internet: terms to
accept, or a voucher to type in. For clients that show it: phones and
computers do, a television may not, and gets a name and an address here.

| Setting | Takes | If not said | |
|---|---|---|---|
| `title` | text |  |  |
| `text` | text |  |  |
| `vouchers` | yes or no | no |  |
| `hours` | 1 to 720 | `24` | accepted for so long; a voucher says it by itself |

## Mesh

Devices linked by radio (802.11s) instead of a cable, all networks over
the one link. Who has both uses the cable while it is there.

| Setting | Takes | If not said | |
|---|---|---|---|
| `band` | `2g`, `5g`, `6g`, `60g` | `5g` |  |
| `key` | text | must |  |
| `devices` | list of text |  | which are in it; empty: the gateway and every access point |

## RadioSettings

| Setting | Takes | If not said | |
|---|---|---|---|
| `channel` | number or `auto` | `auto` |  |
| `htmode` | text | must | "HE80", "EHT160" |
| `power` | 0 to 40 |  | dBm; none: as much as is allowed |

## Wlan

| Setting | Takes | If not said | |
|---|---|---|---|
| `id` | text | must | short, in every configuration |
| `ssid` | text | must |  |
| `network` | text | must |  |
| `bands` | list of `2g`, `5g`, `6g`, `60g` | must |  |
| `encryption` | `sae`, `sae-mixed`, `psk2+ccmp`, `psk2`, `psk-mixed`, `owe`, `none`, `wpa3`, `wpa3-mixed`, `wpa2+ccmp` | `sae-mixed` |  |
| `key` | text |  | of the password ones |
| `hidden` | yes or no | no |  |
| `isolate` | yes or no | no | clients do not reach each other, except from one access point to another |
| `ieee80211w` | number |  | protected management frames: 0 off, 1 can, 2 must |
| `fast_roaming` | yes or no | no | 802.11r/k/v. With 802.1X only k and v: r would let somebody whose login was revoked walk on to the next access point. |
| `enabled` | yes or no | yes |  |
| `devices` | list of text |  | which send it; empty: all of them |
| `max_clients` | 1 to 512 |  | per radio |
| `ppsk` | yes or no | no | Passwords for one person or device each, beside `key`. Which there are is the controller's to know (credentials.py), not part of the site: going back to an earlier state must not bring back a revoked one. |
| `radius` | text |  | 802.1X: which of `wifi.radius_servers` decides. none: the site's own. |
| `assign_network` | yes or no | no | The login or password may name another network than this one (a VLAN per user), e.g. staff and contractors on one SSID. |
| `only` | list of text |  | Who may join besides knowing the password: "@client" or "@group". |
| `never` | list of text |  | "@client" or "@group" |
| `toggle` | text |  | Switched on and off at run time over MQTT (`<prefix>/all/set/<toggle>`, e.g. by Home Assistant). The controller keeps whatever the device has; `initially_disabled` applies once. |
| `initially_disabled` | yes or no | no | with `toggle`: how a new device starts |
| `hours` | list of [Window](#window) |  | On only at these hours. The device keeps to them by its own clock. |

## RadiusServer

Somebody else's RADIUS: a domain controller, a cloud login.

| Setting | Takes | If not said | |
|---|---|---|---|
| `name` | text | must |  |
| `address` | text | must |  |
| `port` | 1 to 65535 | `1812` |  |
| `secret` | text | must |  |
| `accounting_port` | 1 to 65535 |  | none: no accounting |

## RadiusClient

A switch, an access point of another make, ... that may ask ours.

| Setting | Takes | If not said | |
|---|---|---|---|
| `name` | text | must |  |
| `address` | text | must |  |
| `secret` | text | must |  |

## Forwarding

| Setting | Takes | If not said | |
|---|---|---|---|
| `src` | text | must | a network, or the name of a VPN |
| `dest` | text | must | a network, a VPN, or "wan" |

## Rule

Beside fw4's options `dest_name`: websites and everything below them,
`example.org`. The router notes the addresses it answers with. `src_list` or
`dest_list`: one of the `lists`. `src_user`: who is signed in with one of these
users of the site's own RADIUS server, at the Wi-Fi or at a port. Only to allow:
it counts up to half a minute later, and as long as the controller is there.

`id` is a short name of its own. Beside it stand the options of OpenWrt's firewall, with the same meaning as there: `dest`, `dest_list`, `enabled`, `extra`, `family`, `ipset`, `limit`, `limit_burst`, `log`, `log_limit`, `mark`, `name`, `src`, `src_list`, `start_date`, `start_time`, `stop_date`, `stop_time`, `target`, `utc_time`, and as a list or a single one `dest_ip`, `dest_name`, `dest_port`, `icmp_type`, `monthdays`, `proto`, `src_ip`, `src_mac`, `src_port`, `src_user`, `weekdays`.

## Redirect

Beside fw4's options `src_list`: one of the `lists`, for who may come in.

`id` is a short name of its own. Beside it stand the options of OpenWrt's firewall, with the same meaning as there: `dest`, `dest_ip`, `dest_port`, `enabled`, `extra`, `family`, `icmp_type`, `ipset`, `limit`, `limit_burst`, `log`, `log_limit`, `mark`, `name`, `reflection`, `reflection_src`, `src`, `src_dport`, `src_ip`, `src_list`, `src_port`, `start_date`, `start_time`, `stop_date`, `stop_time`, `target`, `utc_time`, and as a list or a single one `monthdays`, `proto`, `reflection_zone`, `src_mac`, `weekdays`.

## AddressList

Addresses that rules can name: countries, or a list that somebody publishes.
Fetched every day. Private ones and those of the site's own networks are left out.

| Setting | Takes | If not said | |
|---|---|---|---|
| `name` | text | must |  |
| `title` | text |  |  |
| `url` | text |  | one network or address in each line |
| `countries` | list of text |  | two letters each |

## Fine

Something that was found and is meant to be like that here: it is still
noted, but nobody is told and nothing is done about it.

| Setting | Takes | If not said | |
|---|---|---|---|
| `kind` | `malware`, `attack`, `address`, `login`, `dhcp`, `air`, `scan`, `access`, `upload`, `router`, `decoy`, `name`, `made-up`, `hidden`, `own-dns`, `calls`, `many`, `mail`, `opened`, `report` | must |  |
| `who` | text |  | the MAC or the address of a device; without it, everybody |
| `what` | text |  | the number of a rule, the name of a list, a device: what the finding is about |
| `note` | text |  |  |

## VpnPeer

A phone or laptop that dials in. Its private key is made for it once
and never kept here.

| Setting | Takes | If not said | |
|---|---|---|---|
| `name` | text | must |  |
| `host` | number from 1 | must | its address in the VPN |
| `public_key` | text | must |  |
| `preshared_key` | text |  |  |
| `enabled` | yes or no | yes |  |

## Link

Another place at the other end: another site of ours, or anybody's
network. Its networks are reached through it, and nothing else comes in.

| Setting | Takes | If not said | |
|---|---|---|---|
| `name` | text | must |  |
| `site` | text |  | if this controller looks after it |
| `public_key` | text | must |  |
| `preshared_key` | text |  |  |
| `endpoint` | text |  | none: it calls us |
| `port` | 1 to 65535 | `51821` |  |
| `networks` | list of text | must | what is at the other end |
| `domain` | text |  | its names, asked of `dns` |
| `dns` | text |  | a server there |
| `enabled` | yes or no | yes |  |

## Mail

A mail server that takes our messages, and who gets them.

| Setting | Takes | If not said | |
|---|---|---|---|
| `server` | text | must |  |
| `port` | 1 to 65535 | `587` |  |
| `security` | `starttls`, `tls`, `none` | `starttls` |  |
| `user` | text |  |  |
| `password` | text |  |  |
| `sender` | text | must |  |
| `to` | list of text | must |  |

## Watched

A client (or group) whose coming and going is worth a message.

| Setting | Takes | If not said | |
|---|---|---|---|
| `who` | text | must | "@client" or "@group" |
| `gone` | yes or no | yes |  |
| `back` | yes or no | yes |  |
| `minutes` | 1 to 10080 | `10` | away this long before it counts |

## Quiet

Hours in which messages wait, unless something is broken.

| Setting | Takes | If not said | |
|---|---|---|---|
| `start` | text | must | "22:00" |
| `stop` | text | must |  |
| `urgent` | yes or no | yes | what is broken comes through anyway |

## HomeAssistant

Reports clients and counters over MQTT, takes commands back, gives
ha-openwrt a read-only rpcd login, and lets HA block clients.

| Setting | Takes | If not said | |
|---|---|---|---|
| `client` | text | must | the HA host, a client name |
| `mqtt_port` | number | `1883` |  |
| `mqtt_tls` | text |  | Encrypted, and only to the broker whose certificate has this name. The port is usually 8883 then. The certificate has to come from an authority that browsers know. |
| `mqtt_user` | text | must |  |
| `mqtt_password` | text | must |  |
| `topic_prefix` | text | must | of everything it says over MQTT |
| `counter_interval` | number | `60` | seconds |
| `counters` | list of [Counter](#counter) |  |  |
| `rpcd_user` | text | `homeassistant` |  |
| `rpcd_password_hash` | text | must | a crypt hash |
| `blocking` | yes or no | yes | it may cut off a client |
| `report_unknown` | list of text |  | A client not in the list that joins one of these networks is reported (event/unknown). |

## Connect

How the controller reaches a device, when not at its address on port 22
(a port forward, or through another device as an SSH jump host).

| Setting | Takes | If not said | |
|---|---|---|---|
| `host` | text | must |  |
| `port` | 1 to 65535 | `22` |  |
| `jump` | text |  | name of a device in this site |

## Port

| Setting | Takes | If not said | |
|---|---|---|---|
| `untagged` | text |  | the network of whatever is plugged in |
| `tagged` | list of text |  | networks with their VLAN tag |
| `label` | text |  |  |
| `beside` | list of text |  | more ports of the device: several cables to the same other end (LACP) |
| `login` | yes or no | no | Whoever plugs in signs in first (802.1X), with a user or a certificate. A login may lead to a network of its own. One port, one device. |
| `radius` | text |  | with `login`: which of `wifi.radius_servers` decides; none: the site's own |
| `others` | text |  | with `login`: the network of whoever does not sign in; none: nothing |

## Radio

| Setting | Takes | If not said | |
|---|---|---|---|
| `path` | text | must | as `wifi status` on the device says it |

## OwnRadio

What one device does differently from the others on a band.

| Setting | Takes | If not said | |
|---|---|---|---|
| `channel` | number or `auto` |  |  |
| `htmode` | text |  |  |
| `power` | 0 to 40 |  | dBm |
| `off` | yes or no | no |  |

## OwnFile

A file of the site's own on a device: a script, a schedule, more
firewall rules in nftables' words.

| Setting | Takes | If not said | |
|---|---|---|---|
| `path` | text | must |  |
| `content` | text | must |  |
| `executable` | yes or no | no |  |

## Wan

| Setting | Takes | If not said | |
|---|---|---|---|
| `port` | text | must |  |
| `vlan` | 1 to 4094 |  | the tag the provider wants |
| `proto` | `dhcp`, `static`, `pppoe` | `dhcp` |  |
| `username` | text |  | PPPoE |
| `password` | text |  |  |
| `address` | text |  | with `static`, with prefix |
| `gateway` | text |  |  |
| `dns` | list of text |  |  |
| `mac` | text |  | shown to the provider instead of its own |
| `mtu` | 576 to 9200 |  |  |
| `ipv6` | yes or no | yes | DHCPv6 with prefix delegation |
| `nat` | yes or no | yes | off: the router in front knows the way to our networks |
| `sqm` | [Sqm](#sqm) |  |  |

## SecondWan

A line for the time the first one does not work, or for a share of what
is asked for. IPv6 is only up on the line in use: addresses of the other
one would lead nowhere.

| Setting | Takes | If not said | |
|---|---|---|---|
| `port` | text | must |  |
| `vlan` | 1 to 4094 |  | the tag the provider wants |
| `proto` | `dhcp`, `static`, `pppoe` | `dhcp` |  |
| `username` | text |  | PPPoE |
| `password` | text |  |  |
| `address` | text |  | with `static`, with prefix |
| `gateway` | text |  |  |
| `dns` | list of text |  |  |
| `mac` | text |  | shown to the provider instead of its own |
| `mtu` | 576 to 9200 |  |  |
| `ipv6` | yes or no | yes | DHCPv6 with prefix delegation |
| `nat` | `True` | yes | off: the router in front knows the way to our networks |
| `sqm` | [Sqm](#sqm) |  |  |
| `share` | 1 to 99 |  | percent of the new connections; none: only a spare |

## Section

OpenWrt's own configuration, for whatever has no setting here.

| Setting | Takes | If not said | |
|---|---|---|---|
| `type` | text | must |  |
| `name` | text |  |  |
| `index` | 0 to 999 | `0` | without a name: which of its type |
| `options` | names, each with text or number or list of text or number |  |  |

## Window

From `start` to `stop`, on the days it begins on. One that stops before
it starts runs into the next day; both the same: around the clock.

| Setting | Takes | If not said | |
|---|---|---|---|
| `start` | text | must |  |
| `stop` | text | must |  |
| `days` | list of `mon`, `tue`, `wed`, `thu`, `fri`, `sat`, `sun` |  | empty: every day |

## Counter

A firewall rule whose drops are counted and published.

| Setting | Takes | If not said | |
|---|---|---|---|
| `topic` | text | must | after `topic_prefix` |
| `rule` | text | must | the rule's id |

## Sqm

| Setting | Takes | If not said | |
|---|---|---|---|
| `enabled` | yes or no | no |  |
| `download_kbit` | number | must |  |
| `upload_kbit` | number | must |  |
| `qdisc` | text | `cake` | the kernel's |
| `script` | text | `piece_of_cake.qos` |  |
| `linklayer` | text | `ethernet` | "ethernet", "atm" |
| `overhead` | number | `0` | bytes a packet |
