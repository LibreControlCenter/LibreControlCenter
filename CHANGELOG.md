# What is new

Every release, the newest first. "Before you update" names what somebody has to
know or do. Coming from any release since 0.3.0 is tried with its databases and
sites; the way back is in `docs/operating.md`, "A new version".

## 0.9.1 (2026-12-31)

There is nothing to apply after the update.

- With a key from snort.org you were told "Nobody looks for new attacks: its rules are 3 days
  old" when snort.org had simply published nothing new for three days, as over Christmas.
  Now it goes by when the rules were last fetched. If that fails for three days, you are still told.

## 0.9.0 (2026-12-30)

Before you update: a login for the Wi-Fi whose time is over is paused from now on.
Before it was deleted. Going back to an older version revokes the paused ones, because
it would let them in again.

- Every login for the Wi-Fi can be paused: individual passwords, users and certificates.
  Whoever has it is disconnected at once and cannot join. Resumed, it is the same one
  as before, and devices that know it are back by themselves. Pause is where Revoke is, and in
  the API it is `PATCH /api/sites/{site}/credentials/{id}` with `{"paused": true}`.
- A login that ran out can be resumed for as long as you say.
- Paused logins do not count towards the most a Wi-Fi can have.

## 0.8.3 (2026-12-28)

After the update there are changes to apply to the router. No Wi-Fi restarts for them.

- After the internet was gone for some minutes, names could stay unfound on a router with
  encrypted DNS until somebody restarted it: hardly anything worked, while LibreControlCenter
  said that the internet was there. Now the router looks every 20 seconds whether names are
  found. If they are not although the line answers, it writes down how its helpers for encrypted
  DNS are, starts them again after a minute, and you are told.
- Blocklists and ad lists that are not there at all, as after a power cut when the router is up
  before the line, are fetched a minute after the internet is there, and then every five
  minutes at the latest until they are here. Before it took an hour.
- Several blocklists that do not work for the same reason are one message.

## 0.8.2 (2026-12-26)

After the update there are changes to apply to the router: the lines its firewall writes, and
how it listens to Home Assistant. No Wi-Fi restarts for them.

- The firewall log said that something was refused although it had gone through. A rule that
  keeps one network out of another and writes that down wrote a line for everything that
  passed it on its way to somewhere else. Now it only writes what it refuses, and until
  the changes are applied the wrong lines are left out. Those already in the log stay until
  they are too old.
- A switch in Home Assistant for the guest Wi-Fi or for blocking somebody was carried out
  several times at once on the router, once more with every restart of the service that listens
  for it. Now there is one that listens, and the first start ends those left over.
- The picture on the overview shows the networks with how many are in them, and every access
  point. Before it showed the Wi-Fi names and "Cable".
- The pictures of what goes where fit any number of networks with names of any length. With
  many networks parts were drawn on top of each other or cut off. Beyond eight, the small ones
  are put together as "N more".
- Every time zone there is can be chosen, not only 13 of them.
- A new site no longer takes Germany for granted. The country of the Wi-Fi is asked for:
  `lcc new --wifi` and `POST /api/sites` need it now.
- Time limits, lease times, sending power, and how long vouchers and the page for guests count
  take any value. "Another…" is at the end of what is offered.
- All channels and widths there are can be picked, also in the 6 GHz band above channel 93.
- After a network got another address, everybody on its Wi-Fi is made to join again, so they have
  an address that works at once. Before they were without internet until their lease ran out.
  Devices on a cable are named in the log, they have to be unplugged for a moment.
- Lists on the overview and of packages say when there is more than they show.

## 0.8.1 (2026-12-26)

Closes several ways in. Update soon if you have access points, if you use the add-on without
accounts, if you start `lcc serve` on your own computer without accounts, or if several
people can push to your git server.

After the update there are changes to apply to every device, and two of the ways in are only
closed then: what a name with line breaks in it could do on the device itself, and that Home
Assistant's login could read passwords. No Wi-Fi restarts for them.

Before you update: the add-on's `api_token` is for everyday things from now on, and for saying
that a finding is fine; a program that does more with it needs `api_token_role: everything`.
Without accounts the add-on needs Home Assistant's Supervisor from 2026.10.4
on. An account whose password an administrator sets anew has to make its tokens and passkeys
again. And if you run `lcc serve` without accounts behind a proxy, make an account or use
`--token-file` first: under any name but `localhost` it is closed otherwise.

- An access point in other hands could run commands as root on the router. The controller took
  the hardware address of a device as the access point reported it, and put it into a command
  for the router. That needed individual Wi-Fi passwords or the site's own RADIUS server, and a
  network where new devices wait for a yes. A rule of the firewall for a user had the same
  fault. Now everything a device reports is checked first, and the commands check again.
- Nonsense from one device no longer keeps the controller from looking at the others.
- `lcc serve` without accounts took orders from any web page that was open on the same
  computer, and such a page could also read and change the settings. It answers only at
  `localhost` now, and refuses what comes from another page. `lcc start` was not affected.
- In the add-on without accounts, everybody with a login at Home Assistant could do everything
  if its Supervisor was older than 2026.10.2. Now only its administrators get in.
- With `--git-push`, whoever may push to the git server could write another name onto a commit
  and so be their own second person. They could also say that the devices have a commit
  already, and then it went onto them with the next apply, whoever made that, without a second
  person and beyond the rights of an everyday account. Now the controller keeps its own book of who changed what
  and what it put onto which device. What came from elsewhere needs two people who agree.
  Changes that wait from before the update count as from elsewhere, once.
- A link in the repository of the sites is not followed any more.
- Home Assistant's read-only login on the router (`rpcd_user`) could read the passwords of the
  Wi-Fis and the keys of the VPN. It cannot any more. An integration that shows the Wi-Fi
  settings with it shows less now.
- `--token-role` says what the token of `--token-file` may do.
- What is wrong in a site file is said without the value, which may be a password: it could
  stand in the log. And a new `secrets.yml` is closed to others from its first moment.
- In a Wi-Fi with user names, a device that only claimed a name at the login, without the
  password, counted as signed in until it was turned away, and a firewall rule for that user
  let it through. A name with line breaks in it could also pass as another device, or give a
  device the address and the rules of another client. Only who was let in counts now.
- An access point says only what an access point can know. It could speak for the router
  before, about attacks, lists and names, and stop the controller from looking at the site.
- When the controller cannot look at the devices of a site three times in a row, that is told.
- Many attacks from outside in an hour no longer use up the alerts about your own devices.
- No setting takes line breaks or control characters any more, and what becomes part of a
  command or of a line on the device is checked for its form. A site with such a value is
  refused, with the name of the setting.
- A list or a package that is fetched over https is refused if the server leads on to an
  address without encryption.
- `mqtt_tls` in `integrations.homeassistant`: the router talks to the broker over TLS and
  checks its certificate. It needs `mosquitto-client-ssl`, which is put in place of the other.
- A password that somebody else sets for an account also ends its tokens and passkeys.
- The logins in a backup are checked before they are restored, and a repository in a backup
  brings no settings of git along.
- The monthly report runs no scripts, whatever stands in it. Accounts that may only look no
  longer get the findings by way of the API.
- A link with a token in it no longer replaces the login of whoever opens it.
- Connections that say nothing can no longer use up what the controller has open at a time.
  Until now one device in the network could keep everybody out that way, and the controller
  from its devices.
- What the images are built from is fixed by its checksums.

## 0.8.0 (2026-12-26)

Before you update: after the update there are changes to apply. No Wi-Fi restarts for them.

- "Only what it needs" on the page of a client: it is watched for 14 days, then the page lists
  which websites and addresses it needed, and "Take these rules" allows those and refuses
  everything else. It needs "Dangerous names" and "Connections" under "Blocked", "Detection",
  and is there for who may do everything.
- What was noted for that is deleted once its rules are applied to the router. Until now it
  stayed for a month, or until somebody deleted it.
- Proposed anew, the rules for a client called `cam` no longer remove those for `cam-2`, and
  they are no longer refused when the first rule of the site is one that goes.
- A device that has only just come and at once looks up a dangerous name is named in the
  finding. If the router was slow, the finding was about a bare address, and then the same
  thing was found once more at the device.
- A phone that takes a new MAC address every day stays the same client if it joins with a
  password of its own: name and history, its address, pauses, limits and rules. The router
  does that as it joins, without the controller and without an apply. Which client a password
  belongs to is found out if no setting depends on that client; otherwise its page asks.
  There is also what it was recognised under, and each can be taken back. If two devices
  turn up with one password, it stops counting, and that is told.
- In a Wi-Fi with one password for all, a known client is recognised by the name it gives
  itself, but only if no setting depends on it: anybody can take a name. That is for the page
  and the history. Its fixed address and its rules still go by the MAC address.
- Clients in networks with individual passwords get their address from another file on the
  router than before, so the first plan shows them. The addresses stay the same.

## 0.7.0 (2026-12-25)

Before you update: this looks for a good deal more, and nearly all of it is off until you switch
it on. After the update there are changes to apply. With them every Wi-Fi that has fast
roaming and WPA3 restarts once. If you chose which kinds of messages you get, add "Detection
does not work" to them.

- A new page, "What needs doing": what was found, the surest first. Each says what it is, how
  that is known and what else it can be. "Isolate" cuts the device off for a time, "Fine here"
  means it is meant to be like that, "Done" puts it away. Below that it says which detectors work.
- "Blocked" has a tab "Detection" with the settings for it, and "Known attacks" takes the key
  from snort.org.
- A rule can be about websites, countries, a list, a device of the VPN or who is signed in, all
  in the sentence of the rule. "DNS filter" of a client, a group or a network blocks apps, kinds
  of websites and names. "Between its devices" at a network keeps those apart.
- With a key from snort.org (`intrusion.key`) Snort looks for about 20,000 known attacks
  instead of 700. An account there is free, and the rules then come 30 days after those that
  people pay for. The controller fetches them once a day and picks; the router gets only the
  rules, and never the key. It takes as many as it has memory for: all of them need about
  250 MB, half of them 150 MB, and 200 MB stay free beside that. Otherwise, or while
  they cannot be fetched, it goes on with the free ones, and that is told. Cisco's terms:
  the rules are for your own routers and not to be passed on, and whoever sells a service
  with them needs a contract.
- `intrusion.between` looks at what goes from one of your networks to another as well. It
  only tells, so it goes with `watch` and not with `block`. Nothing that it finds there
  counts as sure.
- Malware that comes as the answer of a server is a finding about the device that asked for
  it. If the server was one of yours, it was blamed on the server until now.
- `detection.decoys` are addresses that nobody has. The router answers for them and refuses
  everything. Whoever knocks at three doors of one, or at two of them within ten minutes, is
  told; once is only noted, because a program that shows what is in the network does that.
- `detection.names` looks at the names that devices look up, in all networks. It finds names on
  a list of dangerous ones (HaGeZi's Threat Intelligence Feeds, about 125,000 names, fetched
  every day; `detection.lists` takes others), a device that asks for many made-up names that do
  not exist, and data hidden in long names. A device that asks a DNS server of its own,
  encrypted, is noted: what else it looks up cannot be seen. Compared in memory and forgotten,
  only what was found is kept. To block the names of the list as well, add it to the lists of
  the ad blocking.
- `detection.connections` looks at who is connected with whom, in all networks. It finds a
  device that calls an address every few minutes or hours, like clockwork, though no name led
  there (that needs `detection.names` as well, and a day to learn which addresses belong to
  names); one that tries the same port at 20 addresses within an hour, on the internet or in
  the other networks; and one that brings mail to five servers itself. The gateway's list of
  connections is read every half minute, looked at in memory and forgotten. It has not been
  tried on a busy network yet, so it is off by itself.
- `detection.ports` names networks whose devices are asked once a week which of some hundred
  ports they offer. One that was closed the last time is told. Telnet, Android debugging and a
  few more that malware uses are noted the first time already. `/ports` shows what is open.
- A device can be isolated, with a tap or by a program (`/isolated`): for a day, or as long as somebody says,
  it reaches neither the internet nor another network nor whoever is beside it. Open
  connections end, and it does not get into the Wi-Fi again. It ends by itself or by a tap, and
  a router that was restarted is told again. A device on a cable is cut off from its own network
  only if it is alone at a port of one of your devices: that port is switched off for the time.
  Otherwise the answer says that it still reaches what is plugged in beside it.
- `detection.isolate: sure` does that by itself for what is sure. It is off, and needs
  `detection.never` first: devices that are never isolated, by nobody. Home Assistant, your
  routers and access points and the computer that LibreControlCenter runs on never are.
- A message about a finding has its number with it (`finding`), so that whoever gets it can
  answer: isolate, or fine here (`/findings/<number>/fine`).
- A rule of the firewall can name a device of the VPN, `@vpn:Phone`, and a group can have one as
  a member, `vpn:Phone`. Until now a rule was about the whole VPN. If the device is removed, the
  rules about it go too, so whoever gets its address next has none of its rights.
- A rule can allow websites by their names: `dest_name: [example.org]` is that name and
  everything below it. The router notes which addresses it answers with, so whoever asks another
  DNS server does not get there. Sites that share an address are allowed together, and an
  address that is not used stays for a day. Blocking goes through the names, not through such a rule.
- A rule can go by countries or by a list that somebody publishes: `firewall.lists` has them, and
  `src_list` or `dest_list` in a rule names one, `src_list` in a port forward as well. So a port can
  be open for one country only. Lists are fetched once a day, private addresses and your own
  networks are left out, and the router keeps them over a restart. One may have 100,000 networks,
  which takes 20 MB of the router's memory. If a list is missing or old, that is told: a rule
  that refuses by it refuses nobody until it is there. Countries come from ipdeny.com.
- A rule can allow something to a user, `src_user: [anna]`: whatever device somebody is signed in
  with as `anna`, at a Wi-Fi or a port with 802.1X. The controller tells the router who that is, up
  to half a minute after the login. If the controller is away, the rule is closed after ten
  minutes, so only rules that allow can have it. What was opened before stays open. Users of
  somebody else's RADIUS server do not count, because nobody here has checked their names.
- Under `dns.special` a client, a group or a network can be kept away from apps (`apps: [tiktok]`),
  from kinds of websites (`categories: [adult, gambling]`) and from names (`blocked`), each with
  exceptions (`allowed`). It goes by names: AdGuard's list of 148 apps and HaGeZi's lists, which
  the controller fetches once a day. Known DNS servers and VPNs that lead around it are blocked
  as well, and so is encrypted DNS on port 853. A VPN that nobody knows gets through, an app that
  is open goes on for a while, and some names in the lists have gaps the router does not know.
  All lists together need about 50 MB of its memory; a big one is only taken if 200 MB stay free.
- `priority` knows apps, `app:youtube`, as first or last when the line is full. An app is known by
  the addresses its names lead to, so another service at the same address goes along. This needs
  `dnsmasq-full`, which is installed with it.
- The devices of a network can be kept apart (`apart` at the network). `on`: nobody reaches
  anybody in it, only the internet and what else the network may. `rules`: they reach each other
  through the router, so the zone's `forward`, the rules from the network to itself and the search
  for attacks count, and it is as fast as the router's processor. Cables and Wi-Fi both count, at
  the router and at every access point and switch. What stays open: another switch behind one
  port, and two cables at two different devices of yours, which the switches pass on by
  themselves; that is said on the overview. A switch chip that cannot do it is told. Finding
  printers and televisions no longer works inside such a network. The one your routers and
  access points are in cannot have it. Not yet tried on a real switch chip.
- A rule or a port forward that nobody has used on 90 days is said, on the overview. Only what lets
  somebody through counts, and only days on which the router was asked.
- One device can be learned, so far only by programs, at `/learn`: for 14 days it is noted which names it
  looks up and whom it reaches, and then there are rules to look at that let it do exactly
  that and nothing else. Nothing is changed by itself: `/learn/<MAC>` gives the changes, and
  they are saved and applied like any other. The notes are gone a month later, or at once when
  somebody says so. It needs `detection.names` and `detection.connections`, and is meant for
  things such as a camera or a plug. What a device only does once a year is not in it.
- Other programs can report a device, a virus scanner for example (`POST /findings`). Such a
  report alone is never sure.
- The list of names that were looked up cannot fill the router's memory any more while the
  controller is away. That concerned "DNS queries" under "Data retention".
- `/findings/report` is the report of a month, to print and to file: what was found, what
  became of it, when a detector did not work, and who was isolated. `/api/findings` shows what
  was found at more than one of your sites.
- With a log server, findings go there as well: when something is found, when it gets worse
  and when somebody has dealt with it. The names of their fields stay as they are.
- `docs/operating.md` says what to do with a finding, and what of the BSI's list for detecting
  attacks (DER.1) this covers and what it does not.
- Known attacks, wishes for addresses on a blocklist, failed logins, foreign DHCP servers
  and foreign access points come together as findings: one for each device and thing, with
  how often it was seen, since when, and how sure it is. For programs at `/findings`.
- Two detectors that say the same about a device within an hour are told as "Two different
  signs of malware".
- `detection.fine` in the site says what is meant to be like that. It is still counted, and
  nobody gets a message.
- A detector that sees nothing is told, as "Detection does not work", and again when it is
  over: Snort does not run or misses packets, its rules or a blocklist are older than three
  days, a blocklist is missing, or messages do not get through to the web address or by
  mail.
- More that is found, by what the log and the counters say already:
  - a device that is refused at eight addresses in the other networks, or at twelve ports of
    one, within ten minutes;
  - wrong passwords that somebody tries slowly: twelve within a day, besides five within ten
    minutes;
  - the first login at the router or an access point from somewhere new, and any with a key
    that the site does not know. It learns for a day first. At this page as well, for whoever
    signs in with an account;
  - an hour in which a device sends three times as much to the internet as ever before, and
    at least 500 MB. That is only noted, and needs "Traffic per client";
  - somebody who says that the router's address is their own. "Stop foreign DHCP servers"
    stops them, and the router's address stays the router's.
- The kind of message "Failed logins" is called "Logins".
- `tools/replay.py` runs a log from the past through all of it.
- "Test the detection", for programs at `/detection/test`: a made-up client on the router asks
  a server on the internet for a harmless page that one of Snort's rules looks for. It says at
  which step it ends: the request, Snort, the controller, the message. Which server is asked is
  `detection.test`, example.com unless somebody changes it.
- The blocklists of the threat blocking and of the ad blocking are fetched again every day.
  Until now that only happened when something was applied or the router started.
- Known attacks that the rule itself is sure of are marked on the router in "Only tell" as
  well. For that the changes have to be applied once.
- Threat blocking tells when a device of yours wanted to reach an address on one of its
  lists: a message of the kind "Known attacks". That is how a device with malware on it
  gives itself away. Not every list works in that direction.
- It blocks whoever fails to log in to the router three times, for 24 hours. Until now one
  opened connection was enough, without any attempt to log in, and it was for good. Whom it
  has on its list for good from before stays there until you take them off.
- Fast roaming works with WPA3. The access points could not ask each other for the key, so
  whoever changed over was turned away and had to come in again with the password. Every
  Wi-Fi with fast roaming and WPA3 restarts once when this is applied.
- The device log does not warn of a key that the radio did not take if the client came in
  all the same: with fast roaming it is there a moment before the client is.
- "Clients do not reach each other" holds between 2.4 and 5 GHz too. Until now it held only
  among those on the same band. Two access points that are linked by cable still let guests
  of the one reach guests of the other.
- "Look at the air" knows how strong a channel may send in your country. From channel 149 on
  that is a tenth of the rest in much of Europe, and such a channel was recommended because
  it was empty. "Automatic" does not go there any more in those countries.
- A change is not taken back any more because a radio is still looking for a channel or
  waiting for weather radar. That hit Wi-Fis which are only on that radio.
- The usage counter gets the buffer it asks for, and misses no connections on a busy line.
- A redirect without an address behind it, as for making everybody ask the router for names,
  counts for IPv6 as well if it is for one of your own networks.

## 0.5.6 (2026-12-24)

- "Device log" speaks in sentences: who joined or left which Wi-Fi, who logged in over SSH
  and with which key, what was restarted, each with the names of today. The same within an
  hour is one line with a count. A tap shows what the device wrote, word for word.
- What is routine is left out and counted; "Routine lines" shows it. "Needs a look" shows
  only what went wrong. A line that the controller does not know is always shown, as it is.
- For programs, `/log/devices` still gives every line; the sentences are at `/log/told`.

## 0.5.5 (2026-12-24)

Before you update: the project and its images are at `LibreControlCenter` on GitHub now.
Whoever wrote the old image name into a file has to change it there.

- The first page of 0.1 is gone. The address of the controller leads to the page as before.
- When the history on the git server was written anew, the controller follows by itself,
  as long as what it has is in there. It asked for a choice until now, and that would
  have brought the old history back.
- A description that cannot be read is refused in English or German, whichever the page speaks.

## 0.5.4 (2026-12-24)

- New under "Settings", "Report for help": a file for whoever helps with a fault. It has the
  settings, the last applies and events, and in place of every name, address and
  password a word like `text-3`. Only what is known to be harmless is shown as it is.
- A device that somebody has taken over could fill the controller's memory by answering
  without end. What a device says has a limit now, 32 MB.
- A firewall rule with the name of something the controller writes itself (`lan_iot`) made
  the router unable to read its firewall, and the apply went back without saying why. It is
  refused before now, with the name.

## 0.5.2 (2026-12-24)

What a stranger without an account or a password could do, found by reading that code again:

- A device was told to Home Assistant as home when it asked to join the Wi-Fi, before
  its password was looked at. Now only who is let in counts. An apply brings this
  to the devices.
- The second controller did not count wrong passwords, so somebody could try as many as
  they liked there.
- After five wrong codes of the second factor there was a minute of rest, always the same.
  Each pause is twice as long as the one before now, up to an hour.
- With IPv6 all addresses of one connection count as one when wrong passwords are counted.
- What is sent has a limit in size, crowds at the login no longer hold up everybody
  else, failed logins fill the record with 500 lines an hour at most, and a company login that
  does not answer is asked once in ten seconds.
- A token cannot make other tokens any more: one that was stolen could live on in them
  after it was ended.

## 0.5.1 (2026-12-24)

- The page is there sooner on a small computer: what is read from a site's files is
  kept until they change. Before, one page read them eight times.
- A page opened at the moment a device was asked about itself could fail, and a power
  cut then could leave half a file. It is written in one go now.
- With a short time for an apply (`deadman_seconds`) the check after it could take changes
  back for one answer that got lost. A network has to look broken twice now.

## 0.5.0 (2026-12-24)

New:

- A site from nothing: name it, put the new router on the cable, and the page
  (or `lcc new`) sets it up. An empty controller asks for its first one.
- `lcc start FOLDER`: one command makes the keys, a certificate, the first account and
  daily backups, and starts the controller; and a container for it (`deploy/`).
- A renewed certificate is used without a restart.
- Switches as devices of their own, beside the gateway and access points.
- Networks of any size, from a /30 to a /8.
- The internet line can be dialled (PPPoE) and carry a VLAN tag, and a second
  line takes over when the first is down, with its own IPv6 and speed limits,
  or is used beside it for a share of the new connections. What comes in over a
  line is answered over it.
- Passwords for the logins on the devices are typed as they are, instead of as a hash.
- The record of changes is in German too on a page in German; what is stored stays English.
- A new router is set up without internet, and brings up the line it is to have
  when it needs packages before the first apply.
- Several sites: one can follow another in some of its parts, but for single
  settings that stay its own, and changes or firmware go out in waves, or at a set time.
- Signing in with the company's own login (OpenID Connect), with rights that
  follow the groups there, tried with Keycloak. A second factor for accounts with a password, or a passkey:
  the phone or computer signs in with a finger, a face or its PIN.
- A second controller that keeps a copy of everything and can take over.
- A page for a stolen access point: everything it knew becomes new in one go.
- The network on paper, to save or print.
- Alerts by mail, figures for Prometheus, a health check, and the API described
  (`docs/api.md`), and every setting of a site (`docs/settings.md`).
- A DHCP server that is not ours is found and told, and so is a Wi-Fi whose
  network the port in front of the access point does not carry. A foreign DHCP
  server can also be stopped, not only told.
- Protection against loops (STP), per device.
- A login at a port (802.1X): whoever plugs in a cable signs in like in the Wi-Fi, and
  lands in the network that belongs to them. What cannot sign in gets a network of
  its own, or none.
- Several cables between two devices as one (LACP), at a port under "Together with".
- Dynamic DNS: public names that follow the address of the line, at 90 providers or
  one of your own.
- Two sites connected over the internet (WireGuard), written at both ends in one
  go, or one site with a router somebody else looks after.
- Out through a VPN provider: a client, a group or a whole network, with the file
  the provider gives you. While it is down they have no internet.
- Peers of the VPN can be renamed, and show when they were last there.
- Limits for a client or for a group together: how fast, and how many minutes a
  day. More time for today is one tap.
- A second person who has to agree before changes go onto the devices, for every
  change or for what goes beyond everyday ones, per site.
- All that is known about a client can be saved as a file or deleted, when somebody
  was there need not be kept, and `docs/privacy.md` says what is kept and for how long.
- Access points without a cable, linked by radio (802.11s) with all networks over
  the one link. A new key or channel goes to all of them in the same moment, or to none.
- An access point with a cable of its own to the modem can take over while the router
  does not answer, and gives back when it is there again.
- Priority while the line is full: calls and meetings first, and clients, groups or
  networks that go first or last. Needs traffic shaping with the queue cake.
- A page before the internet, per network: terms to accept or a voucher to type in,
  in English or German. Vouchers are made and taken back on the page.
- Known attacks: the router compares the beginning of every connection to and from the
  internet with a free list (Snort), and tells or cuts off. Needs about 25 MB of storage
  and 80 MB of free memory on the router. Encrypted traffic stays closed to it.
- The page in German, chosen per browser under "Appearance", with what the server answers
  when something cannot be. Mails and
  messages are in the language chosen under "What is told". The search takes sentences in both.
- The page says what its squares, colours and dots mean, puts the rows of a network and
  a client in groups, and shows a new firmware as something that can wait.
- With a keyboard or a screen reader: every control has a name, the focus goes into what
  opened and back to where it was, and what happened is said.
- A firewall rule that lets somebody in to SSH from another network is enough: the
  device then listens there too.
- `docs/using.md`: how to look after a network with the page.
- `tools/load.py` measures how much one controller carries; 40 sites with 400 devices
  and 12,000 clients need about a quarter of one processor core and 1 GB, the SSH
  connections included.
- `lcc older` prepares the way back to an earlier version.

- A new device's SSH key is remembered while it is set up over the cable, and not
  taken from whoever answers first at its address.

Security, all found by us and in every version before this one:

- Somebody who may do everything on one site could run a program on the controller:
  Ansible, which sets up a new device, took what stands in the site for its own
  templates. Text is text now.
- They could also call a device `../../other/…` and reach the files of another site.
  Names of devices and sites, and the hosts of devices, are limited to what they can be.
- With everyday rights, a line break in the name of a client became a line of its own
  in the settings of the router's DNS server.
- A login called `DEFAULT` stood for everybody at the RADIUS server.
- Checks of names and addresses let a line break at the end pass.
- A port could be called anything, also what breaks the script it stands in on the
  device. Now it is a name the kernel allows, and a site has up to 100 networks.

Fixed:

- Two sites with the same name inside mixed up their alerts and logs.
- The image came with system packages that were weeks old, 39 known faults in them.
  It brings the newest ones now, and no release goes out with a fault that is known
  (`tools/watch.py`).
- The check after an apply took an address from somebody else's DHCP server for
  one of the router's own.
- On a poor connection the check after an apply could take one try to join a Wi-Fi for
  several that were refused, and took back changes that were fine.
- The check after an apply gave up on an address after three seconds when the router was
  busy with somebody else's just then. That made applies slower, and could take back
  changes that were fine. It asks for the whole 15 seconds now.
- Failed logins, attacks and foreign DHCP servers at a device whose clock is wrong
  were not told. Now they are, and the overview says that the clock is wrong.
- With several sites the lists showed a site's short name instead of the one it
  was given on the page.
- MQTT and the RADIUS server could not be removed on the page, and a site's title
  not be emptied. Connecting MQTT on the page was refused.
- A page that was loaded while git wrote a site's file got a server error.
- A new VPN peer whose name looked like another one's (`Anna-phone`, `Anna phone`)
  took its password away.
- A wrong password somewhere on the page closed the whole page.
- On the overview a serious notice could be hidden behind harmless ones.

Before you update:

- The name of a client is letters, digits, `-`, `_` and `.` now, as in the DNS. A site
  with another one does not open until it has a new name; what it is to be called on
  the page is its title.
- Otherwise nothing has to be changed. The first apply afterwards writes a few of the
  controller's own files on each device anew.
- The record of who did what is kept for two years, before it was for ever. Another
  time is set under "Data retention".
- `accounts.db` gets new columns, and an older version does not open it any more.
  `lcc older 0.4.3` takes it back; the copy from before is beside it too
  (`accounts.db.v1`).

## 0.4.3 (2026-12-23)

- Under Home Assistant, a session that ended says so instead of asking for a
  token.

## 0.4.2 (2026-12-23)

- Each network has the colour of its cable, wherever it is shown.

## 0.4.1 (2026-12-23)

- An update of the page also reaches a browser that keeps files without asking.

## 0.4.0 (2026-12-23)

- The page in a new look: a menu, lists instead of cards, made for a phone.
- What the firewall refused and the devices' own logs, kept and searchable, and
  sent on to a log server if there is one.
- Failed logins, access points that use the name of one's own Wi-Fi, and changes
  past the controller are noticed.
- `lcc backup` puts everything into one encrypted file, and the controller says
  when that stops.
- An apply on the first try of a day no longer waits, and names are away for a
  second at most.
