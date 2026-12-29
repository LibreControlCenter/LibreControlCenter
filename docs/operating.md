# Running LibreControlCenter

For whoever keeps a controller running: how to set it up outside Home Assistant,
what to back up, how to bring it back, and what to do when a device or the
controller is in trouble. What it is and how it works is in the [README](../README.md).

## What is where

| What | Where | Lost, it means |
|---|---|---|
| The sites (`site.yml`, `secrets.yml`, `facts/`) | the sites folder, a git repository | the description of the network. With `--git-push` the git server has a copy |
| Accounts, record, logins for people, usage, events, the CA of the logins | the data folder (`--data`), one `.db` per site and `accounts.db` | everybody has to be let in anew, and certificates have to be handed out again |
| The SSH key for the devices | `--ssh-key` | the controller gets into no device any more |
| The vault password | the file given with `--vault-password-file` | `secrets.yml` cannot be read any more |

The networks do not need the controller. While it is off, everything goes on as
it was last applied; only changes, the history and new logins wait for it.

## Setting it up

### In a container

`deploy/compose.yaml` builds and starts it with an empty volume. Put your name for
it and a place for the backups there first, then:

```
docker compose -f deploy/compose.yaml up -d
docker compose -f deploy/compose.yaml logs          # the first account and its password
```

A release also has it built, for x86-64 and arm64: put the line with
`librecontrolcenter@sha256:…` from its `images.txt` as `image:` in place of
`build:`. An update is the line of the next one; the volume stays.

It runs without root and without any rights of its own, and writes to its volume
(`/data`) and the backups only. A folder of this computer instead of a volume has
to belong to user 8740. Every command below goes through it, as
`docker compose exec lcc lcc user list /data/sites --data /data/data`.

### On a Linux machine

Python 3.12 or newer, git and OpenSSH, and a user of its own:

```
useradd --system --create-home --home-dir /var/lib/lcc lcc
python3 -m venv /opt/lcc && /opt/lcc/bin/pip install '/path/to/LibreControlCenter[server]'
/opt/lcc/bin/ansible-galaxy collection install -p /usr/share/ansible/collections -r requirements.yml
```

`/etc/systemd/system/lcc.service`:

```
[Unit]
Description=LibreControlCenter
Wants=network-online.target
After=network-online.target

[Service]
User=lcc
Environment=PATH=/opt/lcc/bin:/usr/bin:/bin
ExecStart=/opt/lcc/bin/lcc start /var/lib/lcc/controller --name lcc.example.com \
  --backup-to /mnt/backup/lcc
Restart=always
RestartSec=5
UMask=0077
NoNewPrivileges=yes
CapabilityBoundingSet=
ProtectSystem=strict
ReadWritePaths=/var/lib/lcc /mnt/backup/lcc
ProtectHome=yes
PrivateTmp=yes
PrivateDevices=yes
ProtectKernelTunables=yes
ProtectKernelModules=yes
ProtectControlGroups=yes
RestrictSUIDSGID=yes
RestrictAddressFamilies=AF_INET AF_INET6 AF_UNIX AF_NETLINK
LockPersonality=yes

[Install]
WantedBy=multi-user.target
```

`systemctl enable --now lcc`, then `journalctl -u lcc` for the first account.

### What `lcc start` does

It makes what is missing in its folder and starts the controller, the first time
and every other time:

- `keys/devices`, its SSH key for the devices, and `keys/vault`, the password that
  `secrets.yml` and the backups are encrypted with. **Keep a copy of `keys/vault`
  somewhere else.**
- `keys/cert.pem` and `keys/key.pem`. Its own certificate is one that nobody
  vouches for: the browser asks once, and passkeys do not work with it. Put a
  real one there at any time. A renewed one is used within a minute, without a restart.
- the account `admin`, with a password that is printed once.
- `sites/`, an empty git repository. With `--repo ssh://git@git.example.com/network/sites.git`
  it is a copy of that one instead, and every change is pushed there. The first
  start then prints the key (`keys/git.pub`) that the git server has to let in.
- with `--backup-to`, a backup every day; the last 14 stay.

Everything `lcc serve` takes can follow after `--`, as in
`lcc start … -- --second-factor --oidc /var/lib/lcc/oidc.yml`. Whoever wants the
folders elsewhere starts `lcc serve` with them (`lcc serve --help`).

It takes passwords over HTTPS only, or on loopback. A proxy in front of it
connects to it with HTTPS too.

Run one controller for a sites folder; a second one that
can take over has a folder of its own, see "A second controller".

A device that this controller sets up is known by its SSH key from its setup over
the cable on, and nobody else is believed at its address. `accept-new` is only
for devices that were set up by another controller; without it their keys have to
be in `keys/known_hosts` before.
With `lcc start` that is `-- --ssh-arg=-oStrictHostKeyChecking=accept-new`.

### The first site

While there is no site, the page asks for the first one. More are made there
under "Sites" (or "Settings", "New site", while there is one). Flash the router with OpenWrt,
connect one of its LAN ports to where the controller runs, and give the site a
name. The controller reads the router's ports and radios, puts its key and the
password on it, and lets it restart at its new address. From then on it is a
site like any other: look the changes over and apply them.

- The controller has to reach the router twice: at the address it has fresh from
  the box (192.168.1.1), and at the one it gets. Afterwards it needs a way to it
  for good. A router somewhere else is set up here on the table and sent there,
  and reached through a VPN ("Two places connected").
- A router that is not there yet: choose "Not here yet". The site gets the ports
  lan1 to lan4 and wan, and can be prepared. Once the router is on the cable,
  its page has "Set it up", which also takes over the ports it really has.
- Without the page: `lcc new sites office --ssh-key keys/devices --host 192.168.1.1 --wifi Office --country GB`.

## Monitoring

`GET /api/health` needs no login. It answers 200 while the controller works, and
503 with what is wrong when it does not. The devices are not part of it.

`GET /api/metrics` has the figures of the last round for Prometheus: per device
whether it answers, uptime, load, memory, storage and temperature, per port state,
speed and bytes, the internet line, and clients by network and Wi-Fi. It shows
the sites the account may look at, so give it a token of one that may only look
(`docs/api.md`):

```yaml
scrape_configs:
  - job_name: lcc
    metrics_path: /api/metrics
    scheme: https
    authorization: {credentials_file: /etc/prometheus/lcc-token}
    static_configs: [{targets: ["lcc.example.com"]}]
```

Rules worth having: `lcc_device_up == 0` for some minutes,
`lcc_site_seen_seconds > 300`, `lcc_backup_late == 1`, and Prometheus' own
`up == 0` for the controller. The controller does not speak SNMP. A device can, with
the package `snmpd` and its settings under "All options (UCI)" of the device.

Alerts go to a web address, by mail, or both (Settings, Notifications). What
arrives at once is one mail. A password goes to the mail server only over a
connection whose certificate is good.

## How big

Measured on a desktop computer (AMD Ryzen 7 3700X), every device asked twice a
minute, with what a busy one answers. The controller itself is from
`tools/load.py`, where no device is there; one SSH connection was measured with
60 to a virtual router (12 ms of a core each time, 2 MB while it stays open) and
is added up here:

| | controller | with SSH | the live view |
|---|---|---|---|
| 10 sites, 100 devices, 3,000 clients | 4 % of one core, 100 MB | 8 %, 300 MB | 5 ms |
| 40 sites, 400 devices, 12,000 clients | 11 % of one core, 160 MB | 27 %, 1 GB | 5 ms |

A change to a site of that size is written in a third of a second. On a smaller
computer run the tool before you rely on it. Nobody has measured yet how the history grows on the disk over
months: look at the size of the data folder after the first weeks.

## Limits

A client, or a group together, can have a speed and an amount of time per day.
Both are about the internet; other networks in the house stay as fast as they are.

- **Speed.** What is above it is dropped, over IPv4 and IPv6 alike. The first
  second of a download can be faster. While anyone has such a limit, the router
  handles every packet itself (no flow offloading), as with traffic shaping: on a
  very fast line that can cost speed for everybody.
- **Time.** A minute counts when more than about 40 kbit/s went through, so a
  phone in a pocket uses up nothing, and neither does a chat. Two of a group at the
  same time are one minute. The gateway's counter (nlbwmon) looks every 30 seconds,
  so it is right to about a minute. Whoever has used it up is off the internet until
  midnight, by the clock of the site.
- The controller does the counting. While it is off nothing is counted; who is
  out already stays out until midnight.
- A phone that makes up a new MAC address is somebody new and has no limit, unless
  it joins with a password of its own (next section). Where that matters, let new
  devices wait for a yes.
- Setting a limit needs the right "everything"; giving more time for today is
  "everyday". Whoever has that can also take a client out of a group, and so out of
  the group's limit.

## Phones with a new MAC address

Many phones make up their MAC address, some a new one every day. How LCC still
knows them depends on the Wi-Fi:

- **With a password of its own** (`ppsk`). The router recognises the client by the
  password as it joins, also while the controller is off. Address, pauses, bans,
  limits and rules go with it. A client no rule, limit or role depends on gets its
  password by itself the first time it joins with it. For any other its page asks,
  or pick it under "Belongs to" at the password.
- **With one password for all.** There is only the name the device gives itself, and
  anybody can take a name. So this is done by itself only for a client that nothing
  depends on, that is not there under its own address, and only for its name,
  history and pauses. Its fixed address and its rules go by the MAC address. For a
  client with rights the new device's page offers "It is ...": that writes the
  address into the settings and takes an apply.

Only addresses that were made up are recognised this way, never the one a device was
built with. If two devices are there at once with one password, or one comes with
another name, the password stops counting and that is told. Under "Changing MAC
address" on the client's page is what it was recognised under, with "That's not it"
for each. The newest eight count.

Two things stay with the MAC address in the settings: a firewall rule that names
both this client and a website, list or country, and a Wi-Fi that is only for some
or not for some.

A gateway with Wi-Fi of its own does it as the phone joins. On an access point
elsewhere the controller finds out at its next look. Until then the phone is a
stranger there, and it has another address until it asks for one again.

## A public name

Under "Internet", "Dynamic DNS": a name at a provider is told the address of the
line whenever it changes. The name has to exist there first. Behind another router
the line has no public address; then choose "As the internet sees it", which asks
checkip.dyndns.com. OpenWrt's `ddns-scripts` do the work. Its providers that want
more than a name, a domain and a token (Amazon Route 53, Google Cloud,
DigitalOcean, TransIP) are not on the page.

## Two places connected

Under "VPN", "Other sites". Between two sites of this controller everything is
entered once and written at both ends: a key pair for each, one more key they
share, the networks that take part, and the way through both firewalls. It works
once both are applied. One of the two needs a public name or address, and a router
in front of it has to forward the UDP port (51821). A name that changes its
address is fine: whoever is not heard for a while is looked up again.

- The two may not use the same addresses. If both are 192.168.1.0/24, one has to
  change its network first.
- The networks that were chosen reach each other in full. Less than that is a rule
  like any other: "Other sites" is a side there. The router itself answers the
  other end's questions for names and its ping, and nothing else.
- If the sites' names end differently (`berlin.example`, `home.example`), each finds
  the other's by name. With the same ending they do not.
- With somebody else's router ("Somebody else") their public key, address and
  networks are typed in, and the page shows what has to be entered there.
- To make or end a connection one needs the right "everything" on both sites.

## Out through a VPN provider

Under "VPN", "Provider". The provider's website makes a file for WireGuard; paste
it, and say who goes out through it: a client, a group or a network. The nearest
word counts: "But straight out" lets a television in such a network keep the line.

- Whoever goes out through it has no other way. While the provider is down they
  have no internet, and that is told as an alert.
- Their names are asked at the provider's DNS server, through the tunnel, also if a
  device has another one set. The house's own names and its other networks work
  as before.
- If the file has no IPv6 address, they have no IPv6 to the internet. It is not
  sent past the tunnel.
- What was open while the way changes is cut off and starts again. That goes for
  everybody, once.
- A phone that changes its Wi-Fi address is not the client it was. Choose its
  network, or switch the changing address off for this Wi-Fi.
- Some streaming services and banks refuse addresses of VPN providers. "But
  straight out" is for those devices.
- Everything of a gateway goes through its processor there: a small one is
  slower than the line.
- A file with several servers, or one that is not for the whole internet, is
  refused.

## A log server

With `system.log_server` (Settings, Time and log) every device sends its log to
a syslog server. The controller sends its own part there itself: the events, and
who changed what, with refused sign-ins, as RFC 5424 with the site as the host
and `lcc` as the program. Over TCP what did not arrive is sent again. It starts
with what happens after the server was named; what was before stays here.

The controller keeps the devices' logs too, for `history.log_days` (30).

Findings go there as well: one line when something is found, one when it gets worse, and
one when somebody has dealt with it. Their fields keep these names, so rules can be built on
them:

| Field | What it says |
|---|---|
| `finding` | its number at this site |
| `state` | `open`, `done`, or `fine` for what is meant to be so |
| `severity` | `sure`, `likely` or `look` |
| `kind`, `detector` | what was found and by whom, as `calls` by `connections` |
| `technique` | the number at MITRE ATT&CK |
| `role` | `suspect`, `target` or `stranger`: whether the device does it, or somebody does it to the device |
| `device`, `ip`, `name` | which one: its MAC, or its address if the MAC is not known |
| `subject`, `other` | the rule, name, address or list it is about, and one address or name at the other end |
| `count`, `first`, `last` | how often, and when, in seconds since 1970 |

## Backup

`lcc start` with `--backup-to FOLDER` puts all four things from the table into one
file there every day, while the controller runs. The folder should be on another
machine; the last 14 stay. By hand, or from a timer of your own beside `lcc serve`:

```
lcc --vault-password-file /var/lib/lcc/controller/keys/vault \
  backup /var/lib/lcc/controller/sites --data /var/lib/lcc/controller/data \
  --also /var/lib/lcc/controller/keys --to /mnt/backup/lcc
```

The file holds every password there is, so it is encrypted with the vault
password; keep that one in a second place as well, for without it the file does
not open.

The controller knows when the last one went through. When the next is late by
half a day it says so on the overview and to the webhook ("Backup of the
controller" under Notifications). With another rhythm, say which: `--every 168`.

To bring it back on a new machine, install it as above, and before the first start:

```
lcc --vault-password-file FILE restore /mnt/backup/lcc/lcc-….tar.gz.vault --to /var/lib/lcc/controller
mv /var/lib/lcc/controller/also/keys /var/lib/lcc/controller/keys
```

`lcc plan` on a site then says whether the devices are as described; it changes
nothing.

The backup on the System page is something else: one site with its passwords and
logins in one encrypted file, for taking a site back to an earlier state. It has
neither the accounts nor the record.

## Several sites

One site can be the example for others. In a site that should follow it:

```
follows:
  site: main
  parts: ["wlans:guest", "rules:no_smtp", dns, ad_blocking]
```

A part is a section (`dns`, `ad_blocking`, `threat_blocking`, `intrusion`, `wifi`, `alerts`,
`history`, `system`, `packages`, `apply`), all Wi-Fis or rules (`wlans`,
`rules`), or one of them. The values are copied, passwords included, when
somebody takes them over; the example is not asked during an apply, and each
site can be restored alone.

- What a site follows belongs to the example. A change made to it here is
  written over the next time. To keep a single setting, "Keep ours" beside it on the
  page "Sites", or `own: ["wlans:guest.ssid", "dns.servers"]` under `follows`. To keep
  more than that, take the part out of `parts`.
- These stay each site's own: a Wi-Fi's access points; the DNS domain, names and
  special cases; the radio channels; which clients are watched; which networks
  have their names remembered.
- A network has to have the same name in both, or the site says what is missing
  and nothing is written there. The other sites get it all the same.
- What was deleted in the example is not deleted here, it is only said.
- It takes the right to do everything on both sites, as whoever takes over a
  Wi-Fi also gets its password.

Applying and new firmware can go over many sites in waves: one first, then five,
then 25 at a time (at most eight at the same moment). After each wave the
controller waits, ten minutes unless told otherwise, and only goes on when every
device that answered before still does. The first site that fails stops the rest;
the webhook of that site is told. Then:

- a site that somebody changed since the rollout began is left alone and marked;
- a device that was off before is left out, a site whose router is off as well;
- if the controller was restarted, it goes on where it was. A firmware update
  that was under way then is marked as not known: have a look, then go on;
- whoever began it has to have their account and their rights still, for every
  site when its turn comes;
- a set time that passed while the controller was off is not made up for.

## Signing in

Accounts have a password here, or come from the company's own login, or both
kinds side by side. Keep one account with a password and a second factor for
the day the company's login does not answer.

**The company's login** is anything that speaks OpenID Connect and says
which groups somebody is in (Entra ID, Keycloak, Authentik, Okta; Google does
not name groups). Make an application there of the
kind "web", with the address `https://<this page>/api/oidc/back` to come back
to, and write a file that only the service can read:

```yaml
issuer: https://login.example.com/realms/office
client_id: librecontrolcenter
client_secret: ...
url: https://network.example.com        # where people open this page
rights:                                 # group there: what it may do here
  network-admins: {"*": everything}
  berlin-it: {berlin: everyday, hamburg: look}
```

and start with `--oidc /var/lib/lcc/controller/keys/oidc.yml`. Further keys: `groups_claim`
(`groups`), `name_claim` (`preferred_username`), `scopes`, `acr` (what the
company calls a login with a second factor, if it does not say so in `amr`),
`second_factor` (`true`: only who signed in with more than a password),
`hours` until one has to sign in again (12), `ca` (a file, for a login with a
certificate of the company's own), `label` (what the button says).

- Rights follow the groups with every sign-in, and nobody can change them on
  the page. Who is in no group named here does not come in.
- Entra ID sends the ids of groups, not their names, and only once "groups" is
  added to the ID token there. Keycloak needs a mapper "Group membership"
  called `groups`, without the full path.
- Before `second_factor: true`, make sure that the login says how somebody
  signed in, or nobody gets in. Entra ID says `amr` once it is added under
  "Token configuration" as an optional claim of the ID token; Keycloak needs the
  mapper "Authentication Method Reference (AMR)" and a reference such as `otp` on
  that step of the sign-in flow.
- Somebody who leaves the company can do nothing more here once their session
  ends (`hours`), and their tokens for programs stop 30 days after their last
  sign-in. To shut them out at once, delete the account on the page.
- Why somebody did not come in is in the record, and on their screen.

**A second factor** for accounts with a password is under Settings, Your
sign-in: any authenticator app, and ten spare codes. `--second-factor` asks it
of everybody: until it is set up, nothing else opens. Phone and paper gone:
somebody who may do everything takes it off under Accounts, or on the
controller itself `lcc user factor-off <folder> NAME`. A token for a program
is not asked for one. Under Home Assistant its login counts, with its own
second factor.

**A passkey** signs in with a finger, a face or the PIN of the device, and counts
as both factors. Add it under "Your sign-in", one per device. It needs the page
on HTTPS under a name, with a certificate the browser trusts, and works for that
name only: a second controller under another name needs its own. The password stays
beside it. With `--second-factor`, somebody who has a passkey and no authenticator
app gets no further with the password alone. What helps for a lost phone (above)
deletes the passkeys as well.

### A second person who agrees

With "Second person" under "Access" nothing goes onto the devices before somebody
else than whoever changed it has looked at it: for every change, or only for what
an everyday account may not do. For all sites, or for one. It takes two accounts
that may do everything there.

- Whoever changed something asks on the page of the changes. The others get an
  alert, see what is different, and agree or say why not.
- They agree to the site as it was at that moment. One more change, and it is
  asked again. If two people changed something, each has to agree to the other's part.
- In an emergency somebody who may do everything can go ahead alone, with a
  reason. That is an alert, and it stands in the log and in the record.
- An apply at a set time needs the yes when it is set, and still when its time comes.
- What acts at once does not wait: a pause, a ban, a login, a restart, new firmware.
- Anybody can write any name onto a commit. So of what somebody pushed to the git
  server nobody knows whose it is, and two people have to agree to it. The same
  goes for what another controller put onto the devices.
- Whoever runs the computer of the controller, or makes its accounts, can get
  around this. The rule can only be lifted by them, and that is told as well.

## A second controller

The networks need no controller to go on. A second one is for the days when
something has to be changed and the machine of the first is broken. It runs on
another machine, fetches everything the first has, and does nothing else until
somebody takes over.

Set it up like the first ("Setting it up"), with an empty sites folder, its own
data folder and certificate, and the same vault password. Its SSH key has to be
in `access.ssh_keys` of every site and applied; best a key of its own. Then start
each of the two with the address of the other:

```
lcc … serve … --partner https://second.example.com:8740     # on the first
lcc … serve … --partner https://first.example.com:8740      # on the second
```

`--partner-ca FILE` names who signed the other's certificate, if that is your own
authority. With `lcc start` the vault password is `keys/vault`: copy it from the
first into the `keys` folder of the second before that one starts for the first
time. What has to be the same on both, besides the vault password: `--oidc`
(with its own `url`), `--second-factor`, `--git-push`. The clocks may differ by
two minutes. It does not go together with the Home Assistant add-on.

- Passwords, logins, accounts and changes to a site are over there within some
  ten seconds, counts of traffic and the log within five minutes.
- The first says under Settings, "Second controller", when it last heard of the
  other, and what would be in the way: a site that does not open there, a device
  that does not let it in. It tells the webhook when the other is silent for an
  hour; the second tells it when the first is silent for five minutes.
- **To take over**, open the page of the second and sign in as somebody who may
  do everything on all sites. If the first is there, it finishes what it is
  doing, hands over, and becomes the second: nothing is lost. If it does not
  answer, the page says how old the copy is and asks once more. People who only
  have the company's login cannot do it there; keep one account with a password.
- It does not happen by itself. The second cannot know whether the first is gone
  or only the line between them, and two that both change things are worse than
  none for an hour.
- After taking over from one that was silent, it reads the Wi-Fi logins back from
  the devices, so that what was handed out, paused or revoked in the last moments
  stays so (somebody new is called "Unknown" until you give them a name again). Changes
  on several sites that were under way stay stopped until somebody goes on with
  them. What else was applied after the last copy shows as "Changed past the
  controller".
- When the old first one comes back, it becomes the second by itself, even when it
  cannot reach the other: every device knows whose turn it is and refuses the
  one from before.
- What was in the sites and data folder before stays in `before-…` in the data
  folder, the last three times.
- Where the page cannot be used: `lcc take-over <sites> --data <data>` on the
  second, then restart it.
- Update the second first: it can read what an older first sends, and not the
  other way round.

## When something is wrong

**An apply went back.** The device took back all of it, files and packages, and
restarted. The page says which check failed: internet, names, addresses or
getting into the Wi-Fi. Nothing has to be repaired; the change still waits, to
be corrected or discarded.

**The controller was off, or cut off, during an apply.** The device waits for its
confirmation for a limited time (`apply.confirm_seconds`) and then goes back by
itself. If the controller is back in time, it confirms.

**A device lost its power during an apply.** It finishes going back before
anything else starts. That can take one more restart.

**The first internet line is dead.** With a second one (Internet, Second line)
the router changes over by itself within half a minute and back again once the
first one has worked for about as long. Connections that were open have to be
made again, and IPv6 goes along if the second line has it. The page and the
alerts say which line is used. On the device, `cat /var/run/lcc-lines` tells the
same.

With "Use both" the second line has a share of the new connections all the time.
When one of them dies, all goes over the other, and only what ran over the dead
one has to start anew; when it comes back, nothing that is open is touched. IPv6
and what the router asks for itself stay on the first line while that works.

**A device cannot be reached.** The page says so. On the device, from its
own console or over SSH:

```
/usr/sbin/lcc-apply status       # where an apply is, or how the last one ended
logread -e lcc-apply             # what it did since the last start
```

If the device itself is broken: put OpenWrt on the new one, give it the old
one's place in the site and run `lcc bootstrap <site> --device NAME --host 192.168.1.1`,
then an apply. The page then says that another device answers at that address;
until there is a button for it, remove the old key from the controller's
`known_hosts` (`ssh-keygen -R ADDRESS`).

**The controller itself is gone.** Settings, Network on paper is one file for that
day: what to do, addresses, ports, Wi-Fis and rules, without a password. Save it
or print it now and then, and fill in by hand where the backup and its password
are.

**An access point was stolen, or left the house in any other way.** Whoever has
it can read what is on it: the passwords of the Wi-Fis it sent, every individual
password of those Wi-Fis, the password between the access points and the RADIUS
server, the one for MQTT, and the hash of the root password. It has neither the
key the controller gets in with nor the certificates' CA. In this order:

1. Take its port off the networks (Devices, the router, the port) and apply.
   Whatever is plugged in there now reaches nothing.
2. Devices, the access point, Host name and SSH, **It was stolen**. It lists what
   it knew, and one button makes new passwords for those Wi-Fis and for any other
   with the same password, new individual passwords, a new secret between the
   access points and the RADIUS server and a new root password, and takes the
   access point off the site. The new root password is shown there and nowhere
   else. The individual passwords change at once, the rest with the next apply, so
   apply right after. Over the API it is `GET` (only tells) and `POST` (does it)
   on `/api/sites/SITE/devices/NAME/stolen`.
3. Change by hand what is listed under "Left for you": the MQTT password at
   the broker and here, Home Assistant's login on the devices, a RADIUS server
   elsewhere, and what is in files of your own.
   One that could take over for the router ("If the router fails") also had the
   router's keys: the VPN, other sites, the login of the internet line. They are
   on that list too.
4. Hand out the new Wi-Fi passwords. Users with a certificate or a user name of
   their own keep them.
5. Look into the firewall log and the events for the time since it was gone.

A Wi-Fi that is only sent by some access points (`wlans[].devices`) keeps its
password out of the others, so there is less to change afterwards.

**A switch was stolen.** The same way, and there is less to do: it knows the hash
of the root password and no Wi-Fi.

**The git server is away.** Saving and applying go on. The copy follows by itself
when it answers again.

**The same thing was changed here and on the git server.** Both are kept, and
nothing is overwritten, until one of them is chosen.

**The history on the git server was written anew** (a name or a password taken
out of it). The controller follows by itself, if what it has is in the new
history. If not, it asks as above. Choosing brings the old history back.

**Nobody can sign in.** On the controller's machine, as its user:
`lcc user password <sites> NAME --data <data>`. It works at once and ends all
sign-ins of that account.

## When something was found

It is under "What needs doing" in the menu. For programs the calls stand in
`/api/openapi.json` (`docs/api.md`).

1. **See how sure it is.** "Sure" is malware traffic that Snort's makers would cut off anywhere,
   or two detectors that look at different things and mean the same device within an hour.
   "Likely" is one sign. "Look" is odd and mostly harmless.
2. **Isolate the device if it is sure, and look afterwards.** For a day it reaches nobody.
   Leave it switched on if somebody is going to examine it: what runs in its memory is gone
   once it is off. If a doctor's practice or a machine depends on it, ask there first.
3. **Look what else it did.** The firewall log and the names it looked up, if they are kept,
   say when it began. The same thing at another device or site is a finding there as well
   (`/api/findings` shows what several sites have in common).
4. **Clean it.** For a computer or a phone that means setting it up anew and changing the
   passwords that were used on it, from another device. A camera or a plug gets its newest
   firmware and a reset to how it came; if there is no new firmware, put it into a network
   that reaches only what it needs, or do without it.
5. **Let it back in, and set the finding to done.** If the same is found again, it opens again.

If it was meant to be so (a network scanner of your own, a backup that sends a lot), say
"fine here". It is counted from then on and nobody gets a message.

If data of people may have got out, the time to report that runs from the moment somebody
knows of it: 72 hours under article 33 of the GDPR. Save the findings of the month
(`/findings/report`) and the logs before they are deleted.

### What of the BSI's list it covers

The German BSI describes what detecting attacks takes in DER.1 of its IT-Grundschutz
(edition 2023). This is how we read it. It is no audit and no certificate, and most of what
it asks for is for people to do.

| Requirement | Here | Still yours |
|---|---|---|
| A1 a policy for detection | no | to write it |
| A2 the law on data and works councils | names and connections are compared in memory and forgotten, only findings are kept (`privacy.md`) | to ask the works council and whoever looks after data protection, before it is switched on |
| A3 who is told, and how | messages by mail, to a web address and to Home Assistant, with a test | who is called when, and a second way for what is urgent |
| A4, A7 people know what to do | the steps above | training |
| A5 use what the systems can do | the detectors, each a setting | switching them on, and virus scanners on the computers |
| A6 look at the logs all the time | every half minute, by itself | somebody whose job it is |
| A9 detection between networks and at the way out | Snort at the internet line and, with `intrusion.between`, between the networks | what happens inside one network. Programs on the computers see that |
| A10 open encrypted connections | no | a proxy, if you want one |
| A11 one place for all logs | everything can go to a log server | the server and its rules |
| A12 knowledge from outside | lists of addresses and names and Snort's rules, fetched daily | reading the BSI's warnings |
| A13 audits | a detector that sees nothing is told, a test sets off a harmless finding, a report for each month | going through it regularly |
| A15 one place that puts things together | findings of different detectors about one device | the same for servers and computers: that is what a SIEM is for |
| A17 react by itself | with `detection.isolate` and `intrusion.mode: block` | to decide whether that is wanted |
| A18 whether the detectors are still as they were | a device whose settings were changed past the controller is told | the controller's own computer |
| A14, A16 staff and extra protection for what matters most | no | all of it |

## A new version

`CHANGELOG.md` says what is new and what to know before. How to check that a
release is the real one is in `SECURITY.md`; which one runs, in Settings under
"About" and with `lcc --version`.

Take a backup, install it, restart the service (in a container:
`docker compose up -d --build`). The devices notice nothing.

To go back, before you install the older version:

```
lcc older 0.4.3 /srv/lcc/sites --data /srv/lcc/data         # says what it means
lcc older 0.4.3 /srv/lcc/sites --data /srv/lcc/data --do    # with the controller stopped
```

The first one names every setting the older version does not know. Take those out
on the page and apply that, while the newer version still runs: only it can clean up on
the devices what it put there. The second one takes the databases back; what was
counted and recorded since the update stays, and how each file was before is
beside it. Second factors, passkeys and company logins are lost on the way to 0.4.3, which
has none of them: whoever had one gets in with the password alone, or not at all. A version
that cannot pause a login would let everybody paused in again, so those are revoked on the way. The way back leads
to 0.4.0 at most; for anything older, use the backup.

Try a new version on one site before the others: `lcc plan` with the new version
shows what it would change on the devices, before it does.
