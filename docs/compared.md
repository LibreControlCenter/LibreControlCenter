# Compared with others

What firewalls for companies do, what LibreControlCenter does today, and what could be done on
a router with OpenWrt. As of December 2026.

What others offer comes from their own pages and from search results, and was not tried. "Possible"
comes from reading the programs' source and OpenWrt's package list, and was not tried either,
unless LibreControlCenter does it already. "Today" is 0.7.0, tried on virtual routers and mostly not
yet on a real one. If something here is wrong, please open an issue.

## Threats

| What | Others | Today | Planned |
|---|---|---|---|
| Known attacks | all of them; Omada names over 4,000 rules, UniFi sells 30 to 50 new ones a week | Snort with the free rules that fit, some 700, or some 20,000 with a key of one's own (free at snort.org) | |
| Attacks between one's own networks | Meraki yes, inside one network no | yes, it tells | |
| Bad addresses | all of them | yes, and it tells when a list is empty | |
| Bad names, made-up names, data hidden in names | Palo Alto, Sophos, Fortinet, for a fee | yes, by lists and simple rules | |
| Decoy | UniFi | yes | |
| Isolate a device | Fortinet at the switch and the access point, Sophos through its program on the PC | yes, for a time, also inside its network. On a cable beside others it still reaches those | a button for it on the page |
| Learn how a device behaves | Palo Alto for things, Firewalla from 30 or 180 days | one device at a time, for 14 days, and then rules to look at. Of all others only uploads and regular calls to an address without a name | a page for it |
| Foreign access points | Meraki, Aruba, Mist | yes | |
| Say when the detection itself does not work | not found, not looked for specially | yes | |

## The firewall

| What | Today | Possible on OpenWrt, and the limit | Planned |
|---|---|---|---|
| Block apps | by name: 148 apps, for a client, a group or a network | Snort's own detectors are packaged, but from 2023, and names in QUIC are not read | a page for it |
| Block kinds of websites | ads, social networks, gambling and more, by name | large lists need memory for every group that has other rules | a page for it |
| Rules by name of a website | for what is allowed | websites that share an address get mixed up | a page for it |
| Rules by user | a network per user, and rules for what is allowed | up to half a minute after the login | a page for it |
| Rules by VPN device | yes | | a page for it |
| Countries and lists from outside | for the whole line and per rule | 20 MB of memory for a list of 100,000 networks | a page for it |
| Rules nobody needs | said after 90 days | | |
| Clients of one network kept apart | in Wi-Fi and at the sockets, or only through the router and its rules | where the switch chip's driver can do it. Not behind a switch of somebody else | a page for it |
| Priority | by client, network, app, and for calls | apps that share an address get mixed up | |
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
