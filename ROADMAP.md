# Roadmap

No new features until the hardening below is through. The planned ones are
written down here so that none gets lost, and so are the ones that exist: each
of those has to work the same afterwards.

## Hardening

A step is done when its checks run by themselves and pass.

1. **Break it on purpose.** A virtual OpenWrt router with Wi-Fi clients goes
   through every failure in the table below. The result is the list of faults.
2. **Safe applies.** The device compares internet, DNS, addresses and Wi-Fi
   joins before and after an apply. What worked before and does not any more
   brings the old state back. What was already broken does not.
3. **Offline.** Saving and applying need no internet and no git server. The
   copy follows when the server is back. Changes on both sides are shown, not
   thrown away. Everything that waits has a time limit.
4. **One truth.** Where a client is, what is applied and what a device can do
   is worked out in one place on the server; the pages only show it.
5. **Readable page code.** One statement per line, small files, names checked
   by a linter and types by `tsc`. The look and the build-free setup stay.
6. **A gate before every release.** Tests, crawl and failure lab run by
   themselves. A version that fails is not pushed to the registry.
7. **A week of real use** without a new fault, on a real router.

Steps 1 to 6 are done on the virtual router. For step 4 that means: tests compare
what every page and the server say about each client, and about what is applied. The
page still works out for itself where a client belongs that it shows, from the
server's data, in one function (`placeOf` in `net.js`). What is still missing on the page,
because its look is not decided: how far an apply is and what could not be looked
at, how an interrupted one ended, the copy that waits, choosing between two
changes that contradict, and accepting the key of a replaced device.

| Failure | What has to happen | 0.2.3 | Now |
|---|---|---|---|
| No internet | saving, applying and undoing work | **fault:** every apply is taken back and the router restarts | works |
| Git server refuses, or never answers | the same, and the page says that the copy is waiting | **fault:** nothing can be saved or applied; a silent server holds every save for ever | works: everything goes on, the copy follows by itself within a minute. The state is there for the page; showing it waits for a look at the design |
| Site changed on the git server and here | both are shown, one is chosen, nothing is lost | **fault:** what was not pushed yet is thrown away | joined object by object and field by field. What contradicts is kept on both sides until somebody chooses; showing it waits for the same |
| Power cut in the middle of an apply | the device comes up with the old or the new state, never half of each | **fault:** half of the new settings stay and nobody repairs it; right after an apply that said ok, files are lost as well | works: at every single step of an apply, of going back and of starting again |
| Controller stops in the middle of an apply | the device decides by itself; the page tells how it ended | goes back by itself; **fault:** files it created stay, and the page knows nothing of it | works; the next start asks the device, confirms if it is still waiting, and says how it ended |
| A change cuts off the controller | the old state comes back in the time that was said | goes back in time; **fault:** new files and packages stay | works, files and packages |
| A change breaks Wi-Fi joins, DNS, DHCP or internet, but not SSH | the same | **fault:** counts as a success | goes back, and says what is gone. Wi-Fi joins are looked at if somebody was in; otherwise it says that it could not look |
| Internet was down before the apply already | no rollback because of it | **fault:** see the first row | works |
| Two applies in a row, and each service restarted by itself | clients can still join, get an address and reach what they may | works | works |
| Two people edit at the same time | no change of the other one is overwritten silently | saves at the same moment work; **fault:** an old page overwrites what somebody changed since | works: changes are joined, and the same field changed twice is refused and said |
| Two controllers for one device | the second one knows what the first one applied | works; **fault:** an applied state that could not be pushed is forgotten | works |
| Device off, slow, or replaced | the page says so within seconds and stays usable | works, slow ones too; **fault:** for a replaced one there are only SSH's own words | works; for a replaced one the page says what happened, and the new key can be accepted (the button waits for a look at the design) |
| Storage full on the device or the controller | refused before anything is written | controller works; **fault:** the router notices while writing, stays half changed and has no room to go back | refused before anything is written, on both |
| New controller version with old page files in the browser | the new page comes up | works for a page that is opened; one that stays open was not tried | works; a page that stays open loads itself anew when somebody goes to the next page |
| Clock wrong after a power cut | hours, leases and certificates still work | joins and addresses work; **fault:** Wi-Fi hours follow the wrong clock; leases and certificates were not tried | works: Wi-Fis with hours stay on until the clock is set, by a time server or by the controller; leases and logins with an end or a certificate go on |

Every row is a test: `tests/test_failures.py`, `tests/box` with the router's own
system in a folder, where the power is cut at every step (`python -m tests.box.box`
prepares it, once), and `tests/lab` with a virtual router (`LCC_LAB=1 pytest tests/lab -n 6 --dist loadgroup`, about 25 minutes with three at a time,
needs QEMU, pytest-xdist and, the first time, the internet). One marked `fault` fails today; the
mark is strict, so whoever repairs it has to take it away.

`tools/gate.sh` runs all of it on the last commit, together with the crawl, the
page's linter and types and a start of the add-on's image. `addon/build.sh push`
refuses a version that has not passed. In the gate a skipped test counts as failed.
Each part remembers what passed for exactly the files it goes by. So after a fix
the failed test is repeated a few times by itself, and then only the parts run
that the fix can have changed: a changed page does not start the routers again.
Every test on the virtual router is remembered by itself for the code it was
about, so mending one of them, or a helper, repeats only what has not passed.

Found on the way:

- (gone) The first apply after half a day waited three seconds more for each
  network: dnsmasq asks whether an address is taken before it gives it to
  somebody new, one network after the other, and the check's own leases had run
  out. They have no end now. After a restart of the router it still waits once.
- (gone) The check wanted `ip-full`, which does not fit beside the `ip-tiny` that
  many routers have. Then the apply went on without `kmod-veth` as well, and the
  networks were not looked at from inside. The lab's router had both from the
  start, so no test saw it; now an apply has to bring them there too.
- Before 0.2.2 nobody could join the Wi-Fi after 9 of 14 restarts of the
  router; since then after 0 of 28.
- (gone with step 2) Calling a rollback off while it is running answers "done"
  and leaves the old settings on the disk and the new ones at work.
- (gone with step 3) `bridge.uc` stood still for seconds for each message while
  the MQTT broker was away, and hostapd waits for it (100 ms) whenever somebody
  joins. That can break a handshake. Seen once in 47 restarts; the cause is
  likely, not proven. Tried again afterwards with 20 Wi-Fi restarts for each of
  the old and the new listener: nobody failed to join with either, so this
  neither proves nor excludes it.
- (gone) The RADIUS server crashed over and over at boot until the controller had
  delivered its files.
- (gone) An access point that was off stopped the apply for all others. A login
  that was taken away from the VPN kept working until the next restart. Switching
  ad blocking, threat lists or traffic shaping on did not bring their programs.
- (gone) A silent git server held up saving for 8 s, for all sites at once, and
  a hundred sites took 10 s to be listed.
- (gone) Sites in a folder of a larger repository were not checked
  before changes from the git server were taken.

The lab has no real radios, no switch chip and no flash memory: a week of real
use (step 7) is what covers those.

### Kinds of faults

Repairing them one by one is not the goal. Each kind has a rule for the whole
code and a check that finds the next one of it. A kind is closed when its known
faults are gone and its check runs in the gate of step 6.

| Kind | Known faults | Rule | Check | Step |
|---|---|---|---|---|
| Success without proof | a broken network counts as applied; "ok" before it is on the disk; a rollback called off too late says "done"; nobody could join the Wi-Fi | nothing says "ok" that was not looked at from the client's side | lab: break each service, expect "failed" | 2 |
| Half done | power cut, full storage, files and packages left after going back | all or nothing, and going back never needs what may be missing | lab: stop at every stage of an apply, compare every file and package | 2 |
| Needs something outside | no apply without internet, no save without the git server, RADIUS crashes without its files | the network at home needs only itself | lab and tests with everything outside switched off | 2, 3 |
| Waits for ever | silent git server; the listener stands still while MQTT is away | everything that waits has a limit | a test that finds calls without one; silent servers | 3 |
| Loses changes | an old page overwrites, unpushed commits dropped, applied state forgotten | a change is kept or refused, never dropped | two people, two controllers, both sides changed | 3 |
| Two answers to one question | a TV shown in its old network, settings page without facts | one function on the server per question, pages only show | test: every page and answer agree about every client | 4 |
| Trouble that is not told | a replaced router, an interrupted apply, Wi-Fi hours with a wrong clock | whatever fails is said in plain words, with what to do | every failure in the lab has to show up on the page | 3, 4 |
| Page crashes | the rule editor, an empty page | names and types are checked, one broken part does not take the page along | linter, `tsc`, crawl over every control | 5 |

## Exists and has to stay

- **Overview:** the networks as one live picture, who is in which, what each may
  reach, one search line that also takes a sentence and only proposes changes.
- **Clients:** name, icon, note, fixed address, several MACs, groups, pause,
  kick, ban, wake, hours, looks kept per browser, moving to another network,
  usage and history, DNS queries, signal over time.
- **Networks:** VLANs, addresses, DHCP range and options, IPv6, colours, what
  happens with unknown devices.
- **Wi-Fi:** several per network, WPA2 and WPA3, hidden, isolation, fast
  roaming, access points linked by radio (tried in the lab with half of a link on
  a real system, not yet between two real devices), own password per guest (PPSK) with a QR code, users, certificates
  (802.1X), own or outside RADIUS, on and off as the default with hours as an
  option, only for or never for some clients, neighbours and a better channel.
- **Clients:** groups, pause, ban, waiting to be let in, how fast and how long a
  day one or a group together may use the internet.
- **Security:** what is allowed, by network and as sentences, own rules with
  every option of fw4, connection test, port forwards, WireGuard for phones,
  ad blocking and threat lists with exceptions.
- **Router:** ports and VLANs, WAN, traffic shaping, who goes first, radios, own DNS names,
  forced and encrypted DNS, static routes, mDNS between networks, MQTT and
  Home Assistant, SSH keys, own files, packages, any UCI option.
- **Operation:** preview before an apply, dead man's switch, history of every
  change, restoring an earlier state, backup, firmware, notifications, log,
  load and storage, room check before packages are installed, diagnostics,
  configuration as text (running, after apply, changes, site file).
- **Around it:** several sites, adopting an OpenWrt device, access points,
  simulated demo, command line, Home Assistant add-on, no build step.

## Planned

### Large

- **More about the internet line.** A modem for LTE in the router itself (one
  that hands out addresses at a port works as the second line).

### Threat detection, and what a next generation firewall does

After the week of real use. What others offer and what is possible on a router is in
`docs/compared.md`. In this order:

1. One list of findings per device, with evidence and how sure it is, instead of a message
   here and there. A message when a detector is blind: stopped, out of date, a list empty.
   A button that tests whether an attack would be found at all.
2. More detectors on what is there already: somebody who tries many doors, a device on its
   way to a bad address, slow guessing of passwords, a login from somewhere new, an unusual
   upload, somebody who pretends to be the router.
3. Snort with the registered rules, with a key of one's own, and between the site's networks.
4. An unused address per network as a decoy.
5. Names looked up, compared with a list of malware, and thrown away at once.
6. Isolating a device by a tap, for a time. By itself only if that is switched on, and only
   if it is sure. Other tools can report a device.
7. A page for it.
8. Connections: calls home at regular intervals, one device that reaches for many.
9. A monthly report, and what of the BSI's list it covers.
10. Firewall rules that name a VPN device, a user, a country, a list from outside or a
    website, and which rules nobody needs.
11. Apps and kinds of websites blocked per client, group or network, by their names.
12. Clients of one network kept apart, as a setting per network.

### Before a company could run it

The aim is a company of middle size that runs its own controller for its own
sites: some ten sites, some hundred devices, a few thousand clients, one to
three people who look after it, mostly from a phone. Not somebody who runs one
controller for many customers. In this order:

1. what a break-in or an inspection asks for: logs, failed logins, backups, a
   stolen access point, the network as a document;
2. networks of any size, PPPoE, a second line, switches: there, tried in the lab;
3. many sites at once: templates, and changes and firmware in waves: there;
4. the company's own login (OIDC) with a second factor: there, tried with a
   real Keycloak; a second controller: there, tried in the lab;
5. somebody to turn to: signed releases, support, an outside review.

Still to do for that:

- somebody to turn to: `tools/release.sh` puts a release together, with notes, a
  list of everything in it and a signature, and `SECURITY.md` says how to report
  a fault. Releases are public since 0.5.5, but nobody has promised support for a time;
- the company's login tried with Entra ID. With Keycloak it is (`tools/company.py`);
- more hardware: tried on one router model and a virtual one so far;
- a review of the security by somebody from outside;
- months of use on real networks. There has been no week yet.

There since 2026-12-24: a site from nothing on the page (tried from an empty
controller and a blank OpenWrt to a finished apply), `lcc start` and a container that
run it without Home Assistant (the same, from inside the container), certificates that
are renewed without a restart.

Found by going through the code for it on 2026-12-23:

- the second internet line and PPPoE are tried in the lab, not yet on a provider's
  line;
- an access point takes over for a router that is gone, tried in the lab by
  switching the virtual one off, not yet with real ones;
  connections that were open break once;
- a switch is a role of its own, but was never tried on a real one: the lab has
  no switch chip. Several cables as one (LACP) work there between virtual cables,
  and so do logins at a port (802.1X). With somebody else's RADIUS server such a
  login cannot lead to a network of its own: hostapd does not say which.
  Missing: power over the cable per port (netifd has `pse`). Somebody else's DHCP
  server is stopped at Wi-Fi and between devices; between two sockets of one
  switch chip only told;
- the page speaks English and German (`src/lcc/web/next/de.js`; another language is
  another such file). The record of changes is kept in English and shown in either;
- the page is made for a screen reader (`tests/test_reader.py`; axe only minds labels that say more than
  is seen), but nobody has used it with one yet;
- `test_a_controller_that_never_met_the_device` failed once on 2026-12-23 beside
  other tests; what it said then was not kept. Two mistakes were found while looking
  for the cause and are fixed: two pages at once asked the device twice, and what a
  device said could be read half written. 120 runs, 20 at a time, passed since;
- `test_an_access_point_takes_over_for_the_router` failed twice in eleven runs on
  2026-12-24: right after taking over, a client did not get into the Wi-Fi, and its
  own log was empty. Six runs that recorded more all passed, so the cause is open.

Found by reading lists that others wrote from start to end and holding each
point against the code, on 2026-12-23. The lists: the requirements of the German
BSI for network management, Wi-Fi, routers and firewalls (IT-Grundschutz 2023,
NET.1.2, NET.2.1, NET.3.1, NET.3.2), what OpenWISP offers, and what people write
who left UniFi or run OpenWrt in numbers. "Must" is the BSI's word.
Done since: a foreign access point with our name is told apart by its address and
told; the devices' logs and what the firewall refused are kept by the controller,
can be searched, and go to a log server if there is one, together with the
controller's events and its record of who did what; failed logins and
restarts nobody asked for are told; what somebody changed past the controller is
looked for once a day; weak encryption and passwords that are soon guessed are
said on the overview; `lcc backup` puts everything in one encrypted file, and
the controller tells when that stops. Still missing:

- a way to handle reports that keeps to the EU's Cyber Resilience Act, which asks for
  it from December 2027, of whoever sells it. The parts of a release are watched
  every morning (`tools/watch.py`).

Not planned from those lists: SAML (whoever offers it offers OpenID Connect too,
and signed XML is easy to get wrong), opening encrypted traffic, proxies per protocol,
certified hardware, firewalls of two makes in a row, SNMP in the controller (the
devices can have it as a package).

For somebody who runs one controller for many customers, also: customers kept
apart. Today one repository, one vault password and one process hold all sites,
and the roles are the only wall between them.

### Small

- Applies on real hardware timed again with the next release (98 s was the version before the router's own script; on the virtual router a client change went from 38 to 14 s, `tests/lab/times.py`).
- 802.1X clients stay connected over a Wi-Fi reload (hostapd in OpenWrt
  25.12.7 drops them).
