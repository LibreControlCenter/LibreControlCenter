"""`lcc start FOLDER`: a controller with everything it needs in one folder.

    sites/  the sites, a git repository       data/  accounts, history, databases
    keys/   devices, git (SSH), vault, cert.pem, key.pem, known_hosts

What is not there is made, what is there stays. So the same line starts it the
first time and every other time.
"""

from __future__ import annotations

import atexit
import logging
import os
import secrets
import shutil
import socket
import sqlite3
import subprocess
import tempfile
import threading
import time
from collections.abc import Callable
from pathlib import Path

from . import backup, state, tls
from .access import Accounts

log = logging.getLogger("lcc")
ADMIN = "admin"


def ssh_key(file: Path, name: str) -> str:
    """The public half."""
    if not file.exists():
        r = subprocess.run(["ssh-keygen", "-q", "-t", "ed25519", "-N", "", "-C", name, "-f", str(file)], capture_output=True, text=True, timeout=60)
        if r.returncode:
            raise RuntimeError(f"no key could be made: {r.stderr.strip() or r.stdout.strip()}")
    return file.with_name(file.name + ".pub").read_text().strip()


def ansible_home(home: Path) -> None:
    """Otherwise it writes into the home folder of whoever runs this, which may
    be read-only. Its sockets need a short name."""
    if "ANSIBLE_HOME" not in os.environ:
        os.environ["ANSIBLE_HOME"] = str(home / ".ansible")
        os.environ.setdefault("ANSIBLE_COLLECTIONS_PATH", f"{home / '.ansible/collections'}:{Path('~/.ansible/collections').expanduser()}:/usr/share/ansible/collections")
    if "ANSIBLE_SSH_CONTROL_PATH_DIR" not in os.environ:
        short = os.environ["ANSIBLE_SSH_CONTROL_PATH_DIR"] = tempfile.mkdtemp(prefix="lcc-")
        atexit.register(shutil.rmtree, short, True)


def fetch(sites: Path, repo: str, branch: str | None, keys: Path) -> None:
    """The sites from a git server. Once they are here, the controller itself
    fetches what others push."""
    if (sites / ".git").exists():
        return
    if sites.exists() and any(sites.iterdir()):
        raise RuntimeError(f"{sites} is no copy of {repo}, and it is not empty")
    r = subprocess.run(["git", "clone", "-q", "-c", "core.symlinks=false", *(["--branch", branch] if branch else []), "--", repo, str(sites)], capture_output=True, text=True,
                       timeout=300, stdin=subprocess.DEVNULL)
    if r.returncode:
        raise RuntimeError(f"{repo} cannot be fetched: {r.stderr.strip()}\nLet this key read and write there: {(keys / 'git.pub').read_text().strip()}")


def prepare(home: Path, name: str, repo: str | None = None, branch: str | None = None) -> tuple[list[str], list[str]]:
    """Makes what is missing. Returns what `lcc` is to be called with, and what
    whoever started it should read."""
    said = []
    keys, sites, data = home / "keys", home / "sites", home / "data"
    for d in (home, keys, data):
        d.mkdir(parents=True, exist_ok=True, mode=0o700)
    ansible_home(home)
    ssh_key(keys / "devices", "lcc-devices")
    if repo:
        ssh_key(keys / "git", "lcc-git")
        os.environ["GIT_SSH_COMMAND"] = f"ssh -i '{keys / 'git'}' -o IdentitiesOnly=yes -o UserKnownHostsFile='{keys / 'known_hosts'}' -o StrictHostKeyChecking=accept-new"
        fetch(sites, repo, branch, keys)
    sites.mkdir(exist_ok=True, mode=0o700)
    if not state.in_repo(sites):
        r = state.git(sites, "init", "-q", "-b", "main")
        if r.returncode:
            raise RuntimeError(f"git does not work in {sites}: {r.stderr.strip()}")
    vault = keys / "vault"
    if not vault.exists():
        locked = [p for p in sites.glob("*/secrets.yml") if p.read_bytes().startswith(b"$ANSIBLE_VAULT")]
        if locked:
            raise RuntimeError(f"{locked[0]} is encrypted: put its password into {vault}")
        tls.write(vault, (secrets.token_urlsafe(32) + "\n").encode())
        said.append(f"New vault password in {vault}. Keep a copy somewhere else: without it nobody reads the sites' passwords or a backup.")
    cert, key = keys / "cert.pem", keys / "key.pem"
    if cert.exists() != key.exists():
        raise RuntimeError(f"{cert} and {key} go together, and one is missing")
    if tls.own(cert, key, name):
        said.append(f"New certificate for {name}. The browser asks about it once; its SHA-256 is\n  {tls.fingerprint(cert)}\n"
                    f"Put your own into {cert} and {key} at any time.")
    acc = Accounts(data / "accounts.db")
    if not acc.used():
        password = "-".join(secrets.token_hex(2) for _ in range(5))
        acc.put(ADMIN, {"*": "everything"}, password)
        said.append(f"First account: {ADMIN}, password {password}\nChange it on the page, under your name.")
    return ["--vault-password-file", str(vault), "serve", str(sites), "--data", str(data), "--ssh-key", str(keys / "devices"),
            f"--ssh-arg=-oUserKnownHostsFile={keys / 'known_hosts'}", "--cert", str(cert), "--key", str(key), *(["--git-push"] if repo else [])], said


def back_up(home: Path, to: Path, hours: float = 24) -> Callable[[], float]:
    """Once a day while it runs, and soon after the start if the last one is older."""
    def once() -> float:
        at = [p.stat().st_mtime for p in to.glob("lcc-*.tar.gz.vault")] if to.is_dir() else []
        left = max(at, default=0) + hours * 3600 - time.time()
        if left > 0:
            return left
        try:
            backup.make(home / "sites", home / "data", to, [home / "keys"], str(home / "keys/vault"), hours=hours)
        except (OSError, RuntimeError, sqlite3.Error) as e:
            if any((home / "sites").glob("*/site.yml")):        # before the first site there is nothing to keep
                log.warning("backup: %s", e)
            return 600
        return hours * 3600

    def go() -> None:
        wait = threading.Event()
        left = 60.0
        while not wait.wait(min(left, 3600)):
            left = once()
    t = threading.Thread(target=go, name="backup", daemon=True)
    t.start()
    return once


def here() -> str:
    return socket.getfqdn() or "localhost"
