# What it knows about people

For whoever has to answer for the network: what the controller keeps about the
people in it, for how long, who sees it, and how to hand it out or delete it.
This is not legal advice. In a company the data belongs to a purpose, and where
there is a works council it has a say in this (in Germany § 87 BetrVG).

## What is kept

All of it is in the controller's own data folder, never on the devices, never with
the maker. What it sends anywhere is only what was set up: alerts, a log server,
Home Assistant, a backup, a second controller. "Report for help" sends nothing: it is a
file that somebody saves and passes on, and names, addresses and passwords in it are
replaced.

| What | On by itself | How long | Where to change it |
|---|---|---|---|
| Names, addresses and notes of the clients, logins for the Wi-Fi | yes | as long as they are there; earlier states of the site stay in its history | the client, "Logins" |
| When a client was there, by the hour, with its signal | yes | 90 days | "Data retention" |
| First and last time an address was seen | yes | 90 days after the last time | "Data retention" |
| How much a client used, by the hour | no | 90 days | "Data retention" |
| Dangerous names a device looked up, and nothing else of what it looked up | no | 90 days | `detection.names` |
| Addresses a device called like clockwork, tried in numbers or brought mail to, and nothing else of its connections | no | 90 days | `detection.connections` |
| Which apps and websites somebody is not to reach | when somebody sets it | as long as it is set; earlier states of the site stay in its history | `dns.special` |
| Which ports a device offers | no, per network | 90 days after the last look; until it is switched off | `detection.ports` |
| Which names one device looks up and which addresses it reaches, to propose rules for it | no, for each device by itself, 14 days | until its rules are applied, a month after the 14 days at the latest, or until somebody deletes it | the client, "Only what it needs" |
| That a device was isolated, and by whom | when it happens | 90 days | "Data retention" |
| Which names it looked up | no, per network | 90 days | "Data retention" |
| What happened: new, came, went, blocked | yes | 90 days | "Data retention", "What to report" |
| Connections the firewall refused, with source and destination | yes | 30 days | "Time and log" |
| Known attacks: which device, which address at the other end, which attack | no | 30 days | "Blocked", "Known attacks" |
| Findings: which device, what was found, the last addresses at the other end, how often | yes | 90 days after the last time | "Data retention" |
| The devices' own logs, with addresses of clients | yes | 30 days | "Time and log" |
| From which device somebody logged in to the router or an access point, and with which key | yes | 90 days after the last time | "Data retention" |
| Which device used a voucher of the welcome page | with vouchers | a week after the voucher is over | the network, "Welcome page" |
| Who changed what in the controller, from which address | with accounts | 2 years | "Data retention" |

Not kept at all: what somebody reads or writes, which pages of a website, and
connections that were let through. The one exception is a device that is being learned,
as in the table: tell whoever it belongs to. It is meant for things, and not for people's phones.

With `detection.names` the controller looks at the names that devices in all networks look
up. The router notes them in its memory for half a minute, the controller compares them with
its lists in its own memory, and then both forget them. Only what was found is kept. The lists
come from GitHub once a day, or from where `detection.lists` says; nobody there learns which
names are looked up here.

Who is kept away from an app or a kind of website gets no answer for its names. Trying is not
noted, unless one of the lines above notes the names. The lists come from AdGuard and from
GitHub once a day; nobody there learns who is kept away from what.

With `detection.connections` the controller reads every half minute which devices are
connected with which addresses. It remembers in its memory only which addresses belong to
names (two days), when a device called an address without a name (a day), and at which
addresses it tried the ports that malware tries, or that of mail (an hour). A restart of the
controller forgets all of it.

## Who sees it

- Look: who is there now, when a client was there, how much it used.
- Everyday: also which names it looked up, what the firewall refused, and the devices' logs.
- Everything: also all that is known about one client, to save or delete.
- Everything on all sites: also who changed what.

Without accounts everybody who opens the page sees all of it.

## To keep as little as possible

Under "Data retention" switch off "When a client was there", leave the traffic
and the DNS queries off, and take a month. Under "Time and log" switch off "Log
refused connections" or keep the logs for a few days. Alerts about coming and going
are only sent for whom somebody chose. What was kept before is deleted with the
next round, within a day.

## When somebody asks

On the page of a client, under its usage:

- "Save all that is known" makes a file with everything from the table that
  belongs to it, with all its addresses.
- "Delete all that is known" deletes the same. The client keeps its name and its
  settings. "Forget" takes those away too.

Both stand in the record of who did what. What they do not reach:

- lines of a log that only name an IP address;
- earlier states of the site, with the name and the address: they are what makes
  going back possible;
- backups, until the last one from that time is gone;
- what was sent on: alerts, a log server, Home Assistant.

A phone that changes its Wi-Fi address is several addresses to the controller. The
file holds those that stand with the client.
