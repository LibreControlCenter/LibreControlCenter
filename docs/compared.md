# Compared with others

What firewalls for companies do, what LibreControlCenter does today, and what could be done on
a router with OpenWrt. As of December 2026.

What others offer comes from their own pages and from search results, and was not tried. "Possible"
comes from reading the programs' source and OpenWrt's package list, and was not tried either,
unless LibreControlCenter does it already. If something here is wrong, please open an issue.

## Threats

| What | Others | Today | Planned |
|---|---|---|---|
| Known attacks | all of them; Omada names over 4,000 rules, UniFi sells 30 to 50 new ones a week | Snort with the free rules that fit, some 700, or some 20,000 with a key of one's own (free at snort.org) | |
| Attacks between one's own networks | Meraki yes, inside one network no | yes, it tells | |
| Bad addresses | all of them | yes, and it tells when a list is empty | |
| Bad names, made-up names, data hidden in names | Palo Alto, Sophos, Fortinet, for a fee | yes, by lists and simple rules | |
| Decoy | UniFi | yes | |
| Isolate a device | Fortinet at the switch and the access point, Sophos through its program on the PC | yes, for a time, also inside its network. Behind a switch of somebody else it still reaches its neighbours there | a button for it on the page |
| Learn how a device behaves | Palo Alto for things, Firewalla from 30 or 180 days | only uploads and regular calls to an address without a name | |
| Foreign access points | Meraki, Aruba, Mist | yes | |
| Say when the detection itself does not work | not found, not looked for specially | yes | |

## The firewall

| What | Today | Possible on OpenWrt, and the limit | Planned |
|---|---|---|---|
| Block apps | no | by name, with lists that others keep up to date. Snort's own detectors are packaged, but from 2023, and names in QUIC are not read | by name |
| Block kinds of websites | ads | by name. Large lists need memory for every group that has other rules | yes |
| Rules by name of a website | no | dnsmasq can fill a set of the firewall. Websites that share an address get mixed up | for what is allowed |
| Rules by user | a network per user | the user of each Wi-Fi client is known | for what is allowed |
| Rules by VPN device | the VPN as a whole | each has an address of its own | yes |
| Countries and lists from outside | for the whole line | the firewall can load them | per rule |
| Rules nobody needs | hits are counted | | said on the page |
| Clients of one network kept apart | in Wi-Fi | also at the sockets, where the switch chip's driver can do it | a setting |
| Priority | by client, network, and for calls | by name as well | yes |
| Several internet lines, a second router | yes | | |
| Apps by the shape of their traffic | no | the library nDPI is packaged, a program that uses the current one is not | no |
| Files, viruses, data that leaves | no | only what is not encrypted, and only the beginning of a connection | no |
| Open encrypted traffic | no | squid can. It needs a certificate on every device, and many apps refuse | no |
| Protect one's own web servers | no | the usual filter for it is not packaged | no |
| VPN with a second factor | no | WireGuard has none. NetBird and Tailscale are packaged | no |

## What follows from it

LibreControlCenter will not have a sandbox, learned models, or what a maker sees at millions of customers.
Blocking by name is coarser than what they do: it knows an app, but not what somebody does in it, and
a VPN it does not know gets around it.

It needs no cloud, no subscription and no program on the devices. Who looked up what is only recorded where
that is switched on.
