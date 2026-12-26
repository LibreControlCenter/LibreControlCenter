# LibreControlCenter

One place to run a network of OpenWrt devices: a router and any number of access points and switches, for one site or many. Set it up in the browser or on the phone, see what would change, and apply it. If the network does not work afterwards, the devices go back by themselves.

<p>
<img src="docs/pictures/overview.png" width="260" alt="The overview on a phone: the internet line, devices and clients">
<img src="docs/pictures/clients.png" width="260" alt="The clients, with network and traffic">
<img src="docs/pictures/networks.png" width="260" alt="A network with its settings">
</p>

It has an HTTP API and a command line as well, speaks English and German, and runs by itself or as a Home Assistant add-on. Nothing is sent to anybody, and there is no account with a maker.

## How far it is

Young. It runs one real network, on one router model (GL.iNet Flint 2), since December 2026. Everything else, so access points, switches, a second internet line, PPPoE and a second controller, is tested against a real OpenWrt 25.12 in QEMU with simulated radios, before every release. Nobody from outside has reviewed its security yet, and nobody promises support. `ROADMAP.md` says what is missing.

So try it on a network that may be down for an hour. If it runs on your device, or does not, [say so](CONTRIBUTING.md): that is what helps most.

## What it does

- Networks of any size with their own VLAN, addresses, DHCP, IPv6 and DNS, and rules for who may reach whom, down to one client and one port.
- Wi-Fi with one password, a password per person, or users and certificates (802.1X), at set hours, with a welcome page or vouchers for visitors. Access points can be linked by radio.
- The internet by DHCP, a fixed address or PPPoE, with a second line as a spare or beside the first, traffic shaping, limits per client, and dynamic DNS.
- WireGuard for phones, between sites, and out through a provider.
- Ad blocking, lists of known bad addresses, detection of known attacks, and a stop for DHCP servers that are not yours.
- Switches and access points as devices of their own, with several cables as one and protection against loops, firmware updates, and another device that takes over when the router fails.
- What goes on: who is there and how much they use, the firewall's log, events, alerts by mail or webhook, figures for Prometheus.
- For several people and sites: accounts with roles, second factor, passkeys, the company's own login, a second person who agrees, settings shared between sites, changes in waves, and a second controller.

It is not for one provider with many customers: the roles separate people, and all sites share one repository and one vault password.

## How it works

You describe a site once (networks and VLANs, known clients, WLANs, an ordered firewall, the devices and their ports), and `lcc` renders every configuration file each device should have.

`site.yml` is validated by a pydantic model (`src/lcc/model.py`). Nothing in the code knows a network or zone by name, and firewall rules are data, in the order fw4 evaluates them. Secrets are written as `!secret name` and live in `secrets.yml`, plain or encrypted with `ansible-vault`.

Some values belong to the device: its radios as OpenWrt detected them, its DUID and ULA prefix, LEDs and buttons, and switches flipped at run time (a guest WLAN turned on from Home Assistant). `lcc facts` reads them over SSH into `<site>/facts/<device>.json`, and rendering keeps them.

`render(site, device, facts)` is pure, so the same input gives the same bytes. uci files come out exactly as `uci commit` writes them, which means a file nobody changed never shows up as a difference.

An apply is one package over plain SSH, and a script on the device (`src/lcc/files/lcc-apply`) does the rest: all of it or nothing. It works out what differs, fetches packages, checks that there is room, and keeps a copy of what is there. Then it installs, writes, reloads the affected services in a fixed order, and looks whether the network still works for somebody who comes in (`lcc-check`): an address, names and the internet in every network, and whether those who were in the Wi-Fi get in again. What worked before, is meant to work and does not any more brings the old state back, files and packages both. So does a controller that does not get through to confirm, and a power cut in the middle: then the device finishes going back before anything else starts. Nothing of that needs the internet, except for fetching packages. The check needs `ip-tiny` (or `ip-full`) and `kmod-veth`; an apply takes them along if it can, and without them says what it could not look at.

Ansible sets up a device that is fresh from the box (`lcc bootstrap`), and `secrets.yml` can be encrypted with its vault.

## Start

```
docker compose -f deploy/compose.yaml up -d
docker compose -f deploy/compose.yaml logs          # the first account and its password
```

Then open https://localhost:8740 and connect a router that is fresh from the box with OpenWrt; the page asks for the first site. Without a container, `lcc start FOLDER` does the same. [docs/operating.md](docs/operating.md) goes on from there.

In Home Assistant, press this button, or add `https://github.com/LibreControlCenter/LibreControlCenter` as a repository in the add-on store by hand. Then install LibreControlCenter from there.

[![Add this repository to my Home Assistant](https://my.home-assistant.io/badges/supervisor_add_addon_repository.svg)](https://my.home-assistant.io/redirect/supervisor_add_addon_repository/?repository_url=https%3A%2F%2Fgithub.com%2FLibreControlCenter%2FLibreControlCenter)

It starts with a made-up site, so you can look around before it touches a router. Whoever is an administrator in Home Assistant can then do everything on the network; for a company, run it on a machine of its own ([SECURITY.md](SECURITY.md)).

## On the command line

```
uv venv && uv pip install -e .
ansible-galaxy collection install -r requirements.yml

lcc render examples/demo --out /tmp/demo             # no device needed
lcc new sites office --ssh-key ~/.ssh/id_ed25519 --host 192.168.1.1  # a site from a router fresh from the box
lcc adopt <site> --device ap1 --role ap --address 10.0.0.3  # freshly flashed, at 192.168.1.1
lcc plan  <site> --ssh-key ~/.ssh/id_ed25519          # what would change, writes nothing
lcc apply <site> --ssh-key ~/.ssh/id_ed25519
```

`adopt` reads what a freshly flashed device says about itself (its ports from `/etc/board.json`, which network interfaces exist, the board model), adds it to `site.yml` with default ports, and bootstraps it: SSH keys, root password, key-only login, its address in the management network. A gateway gets every LAN port in the management network and its WAN port from `board.json`. An access point gets every port as a trunk, the management network untagged and all others tagged. Radios stay with the device: each band takes the radio that reports it. The entry is ordinary YAML after that, to change like anything else. `--dry-run` only prints it. None of that needs internet; what is missing comes with the first apply, over the line as the site has it, also if it has to be dialled. `lcc bootstrap` does the second half alone for a device that is already in the site.

`plan` and `apply` print one JSON line per device: the files that change and the services that reload. With an encrypted `secrets.yml`, set `LCC_VAULT_PASSWORD_FILE`.

`examples/demo/` is a made-up site showing the format, and [docs/settings.md](docs/settings.md) lists every setting there is. `lcc serve <folder> --demo` serves it with simulated devices: edits are real commits in that folder, plan and apply compare against what the simulated devices last got, the live pages show made-up clients and traffic, and nothing is dialled.

How to look after a network with the page is in [docs/using.md](docs/using.md). Running a controller outside Home Assistant (setting up, backup, bringing it back, trouble) is in [docs/operating.md](docs/operating.md).

## API

`lcc serve <folder>` serves every site in the folder (one directory each) over HTTP; `pip install '.[server]'` brings FastAPI and uvicorn. Sites, collections (networks, clients, WLANs, firewall rules in order, port forwards, devices) and sections are read and changed as JSON. A change is checked against the whole site before anything is written, and when the folder is in a git repository it becomes a commit with the user as author, pushed with `--git-push`. Secrets only go in: where `site.yml` says `!secret name` the API shows `{"$secret": "name"}`, and secret values are set but never returned. Talking to devices (facts, plan, apply, adopt, bootstrap) runs as a job, one per site at a time.

A site can follow another one in some of its parts (`follows: {site: main, parts: ["wlans:guest", dns]}`). `GET /api/across` says for every site what is new there, `POST /api/across/bring` copies it over, passwords included, one commit per site. `POST /api/rollouts` applies changes or updates firmware on many sites in waves, or on one at a set time, and stops when something goes wrong.

Without `--token-file`, `--ingress` or accounts it listens on loopback only, and answers only at `localhost`, `127.0.0.1` and `[::1]`, not to a web page from elsewhere. Behind a proxy it needs accounts or a token. `--token-role home` limits the token to everyday things and to saying that a finding is fine.

Accounts are optional: `lcc user add <folder> NAME --role look|everyday|everything [--site NAME]`. With the first one everybody needs one, on loopback too. `look` changes nothing. `everyday` keeps devices (also which network one belongs to), groups (also those that rules name), bans, logins for people and the hours of a Wi-Fi, and applies exactly such changes. It is for somebody who is trusted to let devices in; if a firewall rule of somebody else waits as well, it is refused. `everything` on all sites also covers the accounts and the copy on the git server. `POST /api/login` answers with a token that ends after a week without use; `POST /api/tokens` makes one for a program. A password is only taken over HTTPS (`--cert`, `--key`, or a proxy in front) or on loopback. The first account made through Home Assistant has to be one's own there. An account made with `--homeassistant` has no password and belongs to the Home Assistant login of the same name. Every change, and everything that was refused, is written down with who, when, from where and how it ended (`GET /api/sites/<site>/record`), never with what was sent. An account can have a second factor (`--second-factor` asks it of everybody), and with `--oidc FILE` people sign in with the company's own login, with rights that follow their groups there (`docs/operating.md`). With `--partner` a second controller keeps a copy of everything and can take over.

The same server hosts the page, at `/next/`. It has no build step (Preact and htm are vendored), and every URL is relative, so it works under Home Assistant's ingress prefix.

While it runs, the server asks every device every 30 seconds (`--monitor-interval`, 0 turns it off) what it is doing: one small ucode script over SSH, nothing installed on the device. From the answers come internet and network traffic, which device hangs off which port (from the bridge tables), the clients with where they are connected, and how often each firewall rule matched.

How much each client used and what happened is kept in the data folder (`--data`, default under `~/.local/state/lcc/`), which also holds the accounts, the record, and the passwords and the CA key LCC made itself. Back it up and keep it private. None of it goes into the site's repository.

`addon/` packages it as a Home Assistant add-on with ingress. Until there are accounts, Home Assistant's administrators may do everything in it and nobody else gets in; that needs its Supervisor from 2026.10.4 on. `addon/build.sh push` builds the image for both arches with podman and pushes it to ghcr.io; the host only pulls. With an `api_token` in its options other programs on that host may call the API at port 8740 with it, and do everything. It starts in demo mode; with `demo` off it clones the sites repository, makes its own two SSH keys on first start (one for the devices, one as a deploy key) and prints their public halves in its log.

## Tests

`pytest` runs the tests, and drives the page in Chromium when Playwright is installed. `tests/lab` applies to a real OpenWrt in QEMU. `tools/gate.sh` runs everything a release has to pass. `npm ci` in `tools/page` brings the page's linter, type check and formatter, which nobody needs to run it.

## Home Assistant

Optional, per site (`integrations.homeassistant`). Each device runs a small bridge (`lcc-bridge`, ucode) that reports over MQTT: WLAN clients, new DHCP leases, strangers in the networks you choose, and counted firewall drops. It takes two commands back: switch a WLAN marked with `toggle`, and block a client's internet on the gateway. ha-openwrt gets a read-only rpcd login.

## License

AGPL-3.0-or-later.
