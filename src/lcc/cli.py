"""lcc: command line.

    lcc render <site> [--device NAME] --out DIR
        Every managed file of each device to DIR/<device>/<path>, plus
        DIR/<device>/index.json (dest, mode, reload). No device needed.
    lcc start FOLDER [--name lcc.example.com] [--backup-to DIR]
        A controller with everything it needs in one folder; what is missing
        (keys, certificate, first account) is made.
    lcc new <sites-folder> NAME --ssh-key KEY [--host 192.168.1.1] [--wifi SSID]
        A site from nothing: a router, a network and a Wi-Fi. With --host the
        router there, fresh from the box, is read and set up.
    lcc bootstrap <site> --device NAME --host 192.168.1.1 [--port N]
        First contact with a freshly flashed device (no password yet): keys,
        root password, key-only SSH, its final address. It then reboots.
    lcc adopt <site> --device NAME --role ap|switch|gateway [--address IP] --host 192.168.1.1
        Reads a freshly flashed device's ports and model, adds it to site.yml
        with the default port assignment (lcc.adopt), then bootstraps it.
        --dry-run prints the entry and writes nothing.
    lcc facts <site> [--device NAME]
        Reads the devices' own values into <site>/facts/<device>.json.
    lcc plan <site> [--device NAME]
        Facts, render, and what would change on each device. Writes nothing.
    lcc apply <site> [--device NAME]
        Facts, render, then writes and reloads under the dead man's switch.

    lcc serve <sites-folder> [--listen 127.0.0.1:8740] [--token-file F | --ingress] [--demo]
        The HTTP API (lcc.server) over every site in the folder. --demo puts
        the made-up demo site there and simulates its devices. --cert and
        --key (PEM) make it HTTPS.
    lcc user add|password|drop <sites-folder> NAME, lcc user list <sites-folder>
        Who may come in (lcc.access). --role look|everyday|everything, with
        --site NAME (repeatable) only there; --homeassistant: comes in through
        Home Assistant under that name and has no password. With the first
        account everybody needs one. --data as for serve.
    lcc backup <sites-folder> --to FOLDER [--also PATH] [--keep 14] [--every HOURS]
        Sites, databases and what else is asked for (the keys) in one file, while
        the controller runs. Encrypted with the vault password if there is one.
        The controller tells when the next one is late. --data as for serve.
    lcc restore FILE --to EMPTY-FOLDER
        Puts `sites`, `data` and `also` from such a file into it.
    lcc older VERSION <sites-folder> [--do]
        What an older version would not understand, and with --do the databases as
        it knows them. For the way back, before that version is installed.

plan and apply print one JSON line per device: {"device", "write",
"reload", "changed"}. SSH: --ssh-key FILE, --ssh-arg ARG (repeatable).
"""

from __future__ import annotations

import argparse
import json
import os
import sqlite3
import subprocess
import sys
import time
from pathlib import Path

from . import __version__, adopt, backup, mesh, state
from .load import dump_site, edit_site, load_facts, load_site
from .render import render
from .transport import Ssh, asking, bootstrap, gather_facts, push, read_fresh


def cmd_render(args) -> int:
    os.umask(0o077)                        # every password is in it
    site = load_site(args.site, args.vault_password_file)
    facts = load_facts(args.facts or args.site)
    names = args.device or [d.name for d in site.devices]
    for name in names:
        files = render(site, name, facts.get(name))
        root = Path(args.out) / name
        for f in files:
            path = root / f.dest.lstrip("/")
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_text(f.content)
            path.chmod(0o600)
        index = [{"dest": f.dest, "mode": f.mode, "reload": f.reload} for f in files]
        (root / "index.json").write_text(json.dumps(index, indent=4, sort_keys=True) + "\n")
    return 0


def _remote(args):
    site = load_site(args.site, args.vault_password_file)
    names = args.device or [d.name for d in site.devices]
    ssh = Ssh(args.ssh_key, args.ssh_arg or [])
    return site, names, ssh


def _log(args, text: str) -> None:
    if args.log:
        with open(args.log, "a") as f:
            f.write(text)


def _fail(what: str, log: str) -> int:
    tail = [ln for ln in log.splitlines() if ln.strip()][-25:]
    print(f"lcc: {what} failed", *tail, sep="\n", file=sys.stderr)
    return 1


def cmd_bootstrap(args) -> int:
    site = load_site(args.site, args.vault_password_file)
    r = bootstrap(site, args.device, args.host, args.port, Ssh(getattr(args, "ssh_key", None), getattr(args, "ssh_arg", None) or []))
    _log(args, r.log)
    if not r.ok:
        return _fail("bootstrap", r.log)
    d = site.device(args.device)
    addr = d.address
    print(f"{d.name} reboots and comes back at {addr}. Next: lcc apply {args.site} --device {d.name}")
    return 0


def cmd_adopt(args) -> int:
    site = load_site(args.site, args.vault_password_file)
    if args.facts:
        facts = json.loads(Path(args.facts).read_text())
    else:
        facts, log = read_fresh(args.device, args.host, args.port)
        _log(args, log)
        if facts is None:
            return _fail("reading the device", log)
    connect = None
    if args.connect or args.jump:
        host, _, port = (args.connect or args.address or "").partition(":")
        connect = {"host": host} | ({"port": int(port)} if port else {}) \
            | ({"jump": args.jump} if args.jump else {})
    entry = adopt.propose(site, facts, args.device, args.role, args.address,
                          args.hostname, connect)
    if args.dry_run:
        print(dump_site({"devices": [entry]}), end="")
        return 0
    site = edit_site(args.site, lambda doc: adopt.add(doc, entry), args.vault_password_file)
    if args.role == "gateway" and (who := adopt.dials(facts)) is not None:
        print(f"It dials in with PPPoE{' as ' + who if who else ''}. Put the name and password into the page (Internet connection) before the first apply, "
              "or it has no internet afterwards and goes back.")
    print(f"{args.device} added to {Path(args.site) / 'site.yml'}")
    if args.no_bootstrap:
        return 0
    r = bootstrap(site, args.device, args.host, args.port, Ssh(getattr(args, "ssh_key", None), getattr(args, "ssh_arg", None) or []))
    _log(args, r.log)
    if not r.ok:
        return _fail("bootstrap", r.log)
    print(f"{args.device} reboots and comes back at {site.device(args.device).address}. "
          f"Next: lcc apply {args.site} --device {args.device}")
    return 0


def cmd_facts(args) -> int:
    site, names, ssh = _remote(args)
    r = gather_facts(site, names, Path(args.site) / "facts", ssh)
    _log(args, r.log)
    return 0 if r.ok else _fail("facts", r.log)


def cmd_push(args, check: bool) -> int:
    site, names, ssh = _remote(args)
    commit = state.head(Path(args.site)) if state.in_repo(Path(args.site)) else None
    together = [] if check else mesh.together(site, Path(args.site), names, args.vault_password_file)
    r = push(site, names, asking(site, Path(args.site) / "facts", ssh, lambda t: _log(args, t)), ssh, check=check, together=together)
    _log(args, r.log)
    if not check and commit and (done := [n for n in names if n not in r.errors]):
        state.record(Path(args.site), done, commit)     # local ref; lcc serve pushes its own
    for name in names:
        plan = r.plans.get(name, {"write": None, "reload": None})
        print(json.dumps({"device": name, "write": plan["write"], "reload": plan["reload"],
                          "changed": r.changed.get(name)}))
    return 0 if r.ok else _fail("apply" if not check else "plan", r.log)


LOOPBACK = ("127.0.0.1", "::1", "localhost")


def cmd_new(args) -> int:
    from getpass import getpass

    from pydantic import ValidationError

    try:
        from . import start
        from .across import plain
    except ImportError:
        return _fail("new", "needs the server extra: pip install 'librecontrolcenter[server]'")
    sites, ssh = Path(args.sites), Ssh(args.ssh_key, args.ssh_arg or [])
    try:
        password = sys.stdin.readline().rstrip("\n") if args.password_stdin else getpass("Password for root on the devices' console: ")
        new = start.NewSite(id=args.name, title=args.title, router=args.router, password=password, address=args.address, country=args.country.upper(),
                            zonename=args.zone, timezone=start.posix(args.zone), ssid=args.wifi, host=args.host, port=args.port)
        facts = None
        if new.host:
            facts, said = read_fresh(new.router, new.host, new.port)
            if facts is None:
                return _fail("new", f"no router fresh from the box answers there: {said.strip()}")
        doc, secrets = start.document(new, start.key_of(ssh), facts)
        folder = start.write(sites, new, doc, secrets, args.vault_password_file)
    except ValidationError as e:
        return _fail("new", plain(e))
    except (ValueError, RuntimeError, OSError) as e:
        return _fail("new", str(e))
    state.git(folder, "add", "--", "site.yml", "secrets.yml")
    state.git(folder, "-c", "user.name=LibreControlCenter", "-c", "user.email=lcc@localhost", "commit", "-qm", f"New site {new.title or new.id}", "--", "site.yml", "secrets.yml")
    print(f"{folder} is there" + (f". Wi-Fi {new.ssid}: {secrets['wifi_main']}" if "wifi_main" in secrets else ""))
    if not new.host:
        print(f"Its ports are {', '.join(start.PORTS)} and wan until you say otherwise. When the router is on the cable:\n"
              f"  lcc bootstrap {folder} --device {new.router} --host 192.168.1.1")
        return 0
    r = bootstrap(load_site(folder, args.vault_password_file), new.router, new.host, new.port, ssh)
    print(r.log)
    return 0 if r.ok else _fail("new", f"the site is there, but setting the router up failed. Again: lcc bootstrap {folder} --device {new.router} --host {new.host}")


def cmd_user(args) -> int:
    from getpass import getpass
    from .access import Accounts, folder
    acc = Accounts((Path(args.data) if args.data else folder(Path(args.sites))) / "accounts.db")
    if args.do == "list":
        for u in acc.users():
            where = ", ".join(f"{r} on {'all sites' if s == '*' else s}" for s, r in u["rights"].items())
            print(f"{u['name']}: {where}"
                  f"{' (company login)' if u['company'] else ' (through Home Assistant)' if not u['password'] else ', second factor' if u['factor'] else ''}")
        return 0
    if not args.name:
        return _fail("user", "needs a name")
    try:
        if args.do == "drop":
            acc.drop(args.name)
            return 0
        if args.do == "factor-off":
            if not acc.factor_lost(args.name):
                return _fail("user", f"{args.name!r} has no second factor")
            acc.end_all(args.name)
            return 0
        password = None
        if args.do == "password" or not args.homeassistant:
            password = sys.stdin.readline().rstrip("\n") if args.password_stdin else getpass("Password: ")
            if not args.password_stdin and getpass("Again: ") != password:
                return _fail("user", "these were two different ones")
        if args.do == "password" and not any(u["name"] == args.name for u in acc.users()):
            return _fail("user", f"no account {args.name!r}")
        if args.do == "add" and not args.role:
            return _fail("user", "needs --role")
        acc.put(args.name, {s: args.role for s in args.site or ["*"]} if args.do == "add" else None, password)
    except (ValueError, KeyError) as e:
        return _fail("user", str(e.args[0]))
    return 0


def cmd_backup(args) -> int:
    from .access import folder
    data = Path(args.data) if args.data else folder(Path(args.sites))
    try:
        out = backup.make(Path(args.sites), data, Path(args.to), [Path(p) for p in args.also or []],
                          args.vault_password_file, args.keep, args.every)
    except (OSError, RuntimeError, sqlite3.Error) as e:
        return _fail("backup", str(e))
    print(f"{out} ({out.stat().st_size / 1e6:.1f} MB)")
    if not args.vault_password_file:
        print("It is not encrypted and holds every password: --vault-password-file FILE goes before `backup`.", file=sys.stderr)
    return 0


def cmd_restore(args) -> int:
    try:
        about = backup.restore(Path(args.file), Path(args.to), args.vault_password_file)
    except (OSError, RuntimeError) as e:
        return _fail("restore", str(e))
    print(f"The state of {time.strftime('%Y-%m-%d %H:%M', time.localtime(about['at']))} is in {args.to}")
    return 0


def cmd_serve(args) -> int:
    try:
        import uvicorn  # noqa: F401
        from . import tls
        from .access import Accounts, folder
        from .second import choose
        from .server import Config
    except ImportError:
        print("lcc serve needs the server extra: pip install 'librecontrolcenter[server]'",
              file=sys.stderr)
        return 1
    if args.demo and args.git_push:
        print("lcc serve: --demo does not push", file=sys.stderr)
        return 1
    host, _, port = args.listen.rpartition(":")
    host = host.strip("[]") or "127.0.0.1"
    token = Path(args.token_file).read_text().strip() if args.token_file else None
    if bool(args.cert) != bool(args.key):
        return _fail("serve", "--cert and --key go together")
    accounts = Accounts((Path(args.data) if args.data else folder(Path(args.sites))) / "accounts.db").used()
    if not (token or args.ingress or ((accounts or args.oidc or args.partner) and args.cert)) and host not in LOOPBACK:
        print("lcc serve: without --token-file, --ingress, or accounts together with --cert it only listens on loopback",
              file=sys.stderr)
        return 1
    if host not in LOOPBACK and not args.ingress and not args.cert:
        print("lcc serve: without --cert everything goes over the network unencrypted, the token as well. Only behind a proxy that encrypts, or for a try", file=sys.stderr)
    cfg = Config(Path(args.sites), Ssh(args.ssh_key, args.ssh_arg or []),
                 args.vault_password_file, token, args.ingress, args.git_push, args.monitor_interval,
                 args.data and Path(args.data), host in LOOPBACK, args.demo, args.oidc and Path(args.oidc), args.second_factor, args.partner, args.partner_ca,
                 token_role=args.token_role)
    if args.oidc:
        from pydantic import ValidationError
        from .across import plain
        from .oidc import read
        try:
            read(args.oidc)
        except (OSError, ValidationError) as e:
            return _fail("serve", f"{args.oidc}: {plain(e)}")
    try:
        app = choose(cfg)
    except RuntimeError as e:
        return _fail("serve", str(e))
    return tls.run(app, host, int(port), args.cert, args.key, getattr(args, "renew", None))


def cmd_start(args) -> int:
    try:
        from . import first, tls
    except ImportError:
        return _fail("start", "needs the server extra: pip install 'librecontrolcenter[server]'")
    os.umask(0o077)
    home, name = Path(args.folder).expanduser().resolve(), args.name or first.here()
    try:
        line, said = first.prepare(home, name, args.repo, args.branch)
    except (OSError, RuntimeError, ValueError, subprocess.SubprocessError) as e:
        return _fail("start", str(e))
    print("\n".join([*said, f"Open https://{name}:{args.listen.rpartition(':')[2]}/next/"]), flush=True)
    serve = _parser().parse_args([*line, "--listen", args.listen, *args.more])
    keys = home / "keys"
    serve.renew = lambda: tls.own(keys / "cert.pem", keys / "key.pem", name)
    if args.backup_to:
        first.back_up(home, Path(args.backup_to))
    return serve.func(serve)


def cmd_take_over(args) -> int:
    """For when the page of the second cannot be used."""
    import time
    from dataclasses import replace
    from .access import folder
    from .second import Standing
    data = Path(args.data) if args.data else folder(Path(args.sites))
    me = Standing.load(data)
    if not me or me.role != "second":
        return _fail("take-over", "this one is not the second of two controllers")
    replace(me, role="taking", turn=me.turn + 1, forced=True, at=time.time()).save(data)
    print("It is the first from its next start on. Restart it now.")
    return 0


def cmd_older(args) -> int:
    from . import older
    from .access import folder
    from .load import _yaml
    sites = Path(args.sites)
    data = Path(args.data) if args.data else folder(sites)
    try:
        first, lost, todo = older.look(sites, data, args.version, lambda d: _yaml().load((d / "site.yml").read_text()) or {})
        for title, what in ((f"{args.version} does not understand this. Change it with this version, and apply:", first),
                            ("What changes with it:", lost), ("Databases that are taken back:", [p.name for p, *_ in todo])):
            if what:
                print(title, *(f"  {w}" for w in what), sep="\n")
        if first:
            return 1
        if todo and not args.do:
            print("Nothing is changed yet. Stop the controller, then the same with --do.")
            return 0
        for kept in older.go(todo):
            print(f"{kept.name} is how it was before")
    except (OSError, ValueError, RuntimeError, sqlite3.Error) as e:
        return _fail("older", str(e))
    print(f"Ready for {args.version}: install it now, and look at its plan before you apply.")
    return 0


def _some(text: str) -> int:
    if (n := int(text)) < 1:
        raise ValueError
    return n


def _parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(prog="lcc")
    p.add_argument("--vault-password-file")
    p.add_argument("--version", action="version", version=f"LibreControlCenter {__version__}")
    sub = p.add_subparsers(dest="cmd", required=True)
    r = sub.add_parser("render", help="render a site's files without touching a device")
    r.add_argument("site")
    r.add_argument("--device", action="append")
    r.add_argument("--facts", help="directory with facts/<device>.json (default: the site)")
    r.add_argument("--out", required=True)
    r.set_defaults(func=cmd_render)
    n = sub.add_parser("new", help="a site from nothing: a router, a network and a Wi-Fi")
    n.add_argument("sites", help="folder with one directory per site")
    n.add_argument("name", help="short: small letters, digits and -")
    n.add_argument("--title", help="as the page shows it")
    n.add_argument("--ssh-key", required=True, help="the controller's key for the devices")
    n.add_argument("--ssh-arg", action="append")
    n.add_argument("--host", help="where the router is now, fresh from the box, usually 192.168.1.1; without it is set up later")
    n.add_argument("--port", type=int, default=22)
    n.add_argument("--router", default="router", help="its name")
    n.add_argument("--address", default="192.168.1.1/24", help="its address from then on, with the size of the network")
    n.add_argument("--wifi", metavar="SSID", help="a first Wi-Fi; its password is made up and printed")
    n.add_argument("--country", help="two letters; decides which channels are allowed, so a Wi-Fi needs it")
    n.add_argument("--zone", default="UTC", help="like Europe/Berlin")
    n.add_argument("--password-stdin", action="store_true")
    n.set_defaults(func=cmd_new)
    b = sub.add_parser("bootstrap", help="first contact with a freshly flashed device")
    b.add_argument("site")
    b.add_argument("--device", required=True)
    b.add_argument("--host", default="192.168.1.1")
    b.add_argument("--port", type=int, default=22)
    b.add_argument("--log")
    b.set_defaults(func=cmd_bootstrap)
    a = sub.add_parser("adopt", help="add a freshly flashed device and bootstrap it")
    a.add_argument("site")
    a.add_argument("--device", required=True, help="its name in the site")
    a.add_argument("--role", required=True, choices=["gateway", "ap", "switch"])
    a.add_argument("--address", help="its address in the management network (not of a gateway)")
    a.add_argument("--hostname")
    a.add_argument("--host", default="192.168.1.1", help="where the fresh device is now")
    a.add_argument("--port", type=int, default=22)
    a.add_argument("--connect", help="HOST[:PORT] the controller uses later, if not its address")
    a.add_argument("--jump", help="reach it through this device")
    a.add_argument("--facts", help="propose from this facts file instead of reading the device")
    a.add_argument("--dry-run", action="store_true")
    a.add_argument("--no-bootstrap", action="store_true")
    a.add_argument("--log")
    a.set_defaults(func=cmd_adopt)
    for name, func, text in [
        ("facts", cmd_facts, "read the devices' own values"),
        ("plan", lambda a: cmd_push(a, True), "show what would change"),
        ("apply", lambda a: cmd_push(a, False), "write and reload"),
    ]:
        c = sub.add_parser(name, help=text)
        c.add_argument("site")
        c.add_argument("--device", action="append")
        c.add_argument("--ssh-key")
        c.add_argument("--ssh-arg", action="append")
        c.add_argument("--log", help="append Ansible's output to this file")
        c.set_defaults(func=func)
    s = sub.add_parser("serve", help="the HTTP API")
    s.add_argument("sites", help="folder with one directory per site")
    s.add_argument("--listen", default="127.0.0.1:8740")
    s.add_argument("--token-file")
    s.add_argument("--token-role", choices=("everything", "home", "everyday", "look"), default="everything",
                   help="what may be done with it; home: everyday things, and saying that a finding is fine")
    s.add_argument("--ingress", action="store_true", help="trust Home Assistant's ingress proxy")
    s.add_argument("--cert", metavar="FILE", help="its certificate, PEM: HTTPS")
    s.add_argument("--key", metavar="FILE", help="the certificate's key")
    s.add_argument("--git-push", action="store_true", help="push after every commit")
    s.add_argument("--monitor-interval", type=int, default=30, metavar="SECONDS",
                   help="ask every device what it is doing this often (0: never)")
    s.add_argument("--data", metavar="FOLDER", help="where it keeps its history: who used how much, what happened "
                   "(default: ~/.local/state/lcc/…)")
    s.add_argument("--oidc", metavar="FILE", help="the company's own login (OpenID Connect), see docs/operating.md")
    s.add_argument("--second-factor", action="store_true", help="everybody who signs in with a password needs a second factor")
    s.add_argument("--partner", metavar="URL", help="the address of a second controller that is started the same way, see docs/operating.md")
    s.add_argument("--partner-ca", metavar="FILE", help="who signed the partner's certificate, if that is your own authority")
    s.add_argument("--ssh-key")
    s.add_argument("--ssh-arg", action="append")
    s.add_argument("--demo", action="store_true",
                   help="put the demo site into the folder and simulate its devices; nothing is dialled")
    s.set_defaults(func=cmd_serve)

    t = sub.add_parser("take-over", help="make the second controller the first, where its page cannot be used")
    t.add_argument("sites", help="folder with one directory per site")
    t.add_argument("--data", metavar="FOLDER", help="as for serve")
    t.set_defaults(func=cmd_take_over)

    o = sub.add_parser("older", help="get ready for an older version of this program")
    o.add_argument("version", help="which one, as 0.4.3")
    o.add_argument("sites", help="folder with one directory per site")
    o.add_argument("--data", metavar="FOLDER", help="as for serve")
    o.add_argument("--do", action="store_true", help="do it; the controller has to be stopped")
    o.set_defaults(func=cmd_older)

    u = sub.add_parser("user", help="who may come in")
    u.add_argument("do", choices=["add", "password", "drop", "list", "factor-off"])
    u.add_argument("sites", help="folder with one directory per site")
    u.add_argument("name", nargs="?")
    u.add_argument("--role", choices=["look", "everyday", "everything"])
    u.add_argument("--site", action="append", help="only on this site (repeatable); default: all")
    u.add_argument("--homeassistant", action="store_true", help="no password, comes in through Home Assistant")
    u.add_argument("--password-stdin", action="store_true")
    u.add_argument("--data", metavar="FOLDER", help="as for serve")
    u.set_defaults(func=cmd_user)

    k = sub.add_parser("backup", help="everything in one file, while the controller runs")
    k.add_argument("sites", help="folder with one directory per site")
    k.add_argument("--to", required=True, metavar="FOLDER", help="best one that is on another machine")
    k.add_argument("--data", metavar="FOLDER", help="as for serve")
    k.add_argument("--also", action="append", metavar="PATH", help="this file or folder too, as the keys (repeatable)")
    k.add_argument("--keep", type=_some, default=14, metavar="N", help="so many stay in the folder (14)")
    k.add_argument("--every", type=float, default=24, metavar="HOURS", help="when the next one is due (24)")
    k.set_defaults(func=cmd_backup)
    z = sub.add_parser("restore", help="bring a backup back into an empty folder")
    z.add_argument("file")
    z.add_argument("--to", required=True, metavar="FOLDER")
    z.set_defaults(func=cmd_restore)
    g = sub.add_parser("start", help="a controller with everything it needs in one folder; makes what is missing")
    g.add_argument("folder", help="gets sites/, data/ and keys/")
    g.add_argument("--name", help="what people type to get here, for the certificate (default: this computer's name)")
    g.add_argument("--listen", default="0.0.0.0:8740", metavar="HOST:PORT")
    g.add_argument("--repo", metavar="URL", help="the sites are in this git repository, and every change is pushed there")
    g.add_argument("--branch", help="of that repository")
    g.add_argument("--backup-to", metavar="FOLDER", help="a backup there every day; best on another machine")
    g.add_argument("more", nargs="*", metavar="-- OPTION", help="after --: more options, as for serve")
    g.set_defaults(func=cmd_start)
    return p


def main(argv=None) -> int:
    args = _parser().parse_args(argv)
    return args.func(args)


if __name__ == "__main__":
    sys.exit(main())
