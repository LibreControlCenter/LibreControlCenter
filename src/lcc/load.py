"""Reading a site directory.

    <site>/site.yml      the model (lcc.model.Site); secrets as `!secret <name>`
    <site>/secrets.yml   name: value, plain or Ansible-vault encrypted
    <site>/facts/<device>.json   what the device last reported (lcc.facts)

Secrets are decrypted in memory only.
"""

from __future__ import annotations

import json
import os
import tempfile
import threading
import time
from functools import lru_cache
from pathlib import Path
from typing import Any

from ruamel.yaml import YAML

from .model import Site


class SecretRef(str):
    """Placeholder for `!secret name` until the secrets are resolved."""


def _yaml() -> YAML:
    yaml = YAML(typ="safe", pure=True)
    yaml.constructor.add_constructor(
        "!secret", lambda loader, node: SecretRef(loader.construct_scalar(node)))
    return yaml


def _vault_password(path: str | None) -> bytes:
    path = path or os.environ.get("LCC_VAULT_PASSWORD_FILE")
    if not path:
        raise RuntimeError("secrets.yml is encrypted: set LCC_VAULT_PASSWORD_FILE")
    return Path(path).expanduser().read_bytes().strip()


_one = threading.Lock()                   # several requests come at once, and one of them does the work


@lru_cache(maxsize=16)
def _opened(raw: bytes, password: bytes) -> bytes:
    from ansible.parsing.vault import VaultLib, VaultSecret
    return VaultLib([("default", VaultSecret(password))]).decrypt(raw)


def opened(raw: bytes, vault_password_file: str | None) -> bytes:
    """What is in an encrypted file. Made slow on purpose, against whoever
    tries passwords, so what was opened once is kept."""
    password = _vault_password(vault_password_file)
    with _one:
        return _opened(raw, password)


def load_secrets(path: Path, vault_password_file: str | None = None) -> dict[str, Any]:
    if not path.exists():
        return {}
    raw = path.read_bytes()
    if raw.startswith(b"$ANSIBLE_VAULT"):
        raw = opened(raw, vault_password_file)
    return YAML(typ="safe", pure=True).load(raw) or {}


def _resolve(node: Any, secrets: dict[str, Any], where: str = "") -> Any:
    if isinstance(node, SecretRef):
        if str(node) not in secrets:
            raise KeyError(f"{where}: secret {str(node)!r} is not in secrets.yml")
        return secrets[str(node)]
    if isinstance(node, dict):
        return {k: _resolve(v, secrets, f"{where}.{k}") for k, v in node.items()}
    if isinstance(node, list):
        return [_resolve(v, secrets, f"{where}[{i}]") for i, v in enumerate(node)]
    return node


# Reading a site takes a tenth of a second, and every request and every poll
# wants it: with many sites that was all the controller did. A site cannot be
# changed once it is read, so everybody gets the same one until a file changes.
_read: dict[tuple[str, str], tuple[tuple, Site]] = {}
YOUNG = 0.1                               # seconds in which a second change could look like the first


def _signs(directory: Path) -> tuple:
    out = []
    for name in ("site.yml", "secrets.yml"):
        try:
            s = (directory / name).stat()
            out.append((s.st_ino, s.st_mtime_ns, s.st_size))
        except FileNotFoundError:
            out.append(None)
    return tuple(out)


def whole(path: Path) -> str:
    """The text of a site's file. Git takes a file away before it writes the
    new one, so for a moment it is not there, or not all of it."""
    for _ in range(20):
        try:
            if text := path.read_text():
                return text
        except FileNotFoundError:
            if not path.parent.is_dir():
                raise
        time.sleep(0.02)
    return path.read_text()


def put_whole(path: Path, raw: bytes, private: bool = False) -> None:
    """Writes it in one go: whoever reads meanwhile gets the old one."""
    # A name of its own: two can write the same file at once. Closed to others from the start.
    fd, name = tempfile.mkstemp(prefix=path.name + ".", suffix=".tmp", dir=path.parent)
    tmp = Path(name)
    try:
        with os.fdopen(fd, "wb") as f:
            f.write(raw)
        try:
            tmp.chmod(path.stat().st_mode & 0o777)
        except FileNotFoundError:
            tmp.chmod(0o600 if private or path.name == "secrets.yml" else 0o644)
        tmp.replace(path)
    except BaseException:
        tmp.unlink(missing_ok=True)
        raise


def load_site(directory: str | Path, vault_password_file: str | None = None) -> Site:
    directory = Path(directory)
    key, signs = (str(directory.absolute()), str(vault_password_file)), _signs(directory)
    had = _read.get(key)
    if had and had[0] == signs:
        return had[1]
    try:
        doc = _yaml().load(whole(directory / "site.yml"))
        secrets = load_secrets(directory / "secrets.yml", vault_password_file)
        site = Site.model_validate(_resolve(doc, secrets))
        site._id = directory.absolute().name
    except Exception:
        time.sleep(0.05)
        if _signs(directory) == signs:
            raise
        return load_site(directory, vault_password_file)     # read in the middle of a change
    if signs == _signs(directory) and all(s is None or time.time() - s[1] / 1e9 > YOUNG for s in signs):
        _read[key] = (signs, site)
    return site


def load_facts(directory: str | Path) -> dict[str, dict]:
    facts_dir = Path(directory) / "facts"
    if not facts_dir.is_dir():
        return {}
    return {p.stem: json.loads(p.read_text()) for p in sorted(facts_dir.glob("*.json"))}


# --- writing -------------------------------------------------------------------
# site.yml is edited by round trip: comments, `!secret` tags and the layout of
# everything untouched stay as they are. These settings are the file format:
# a file written with them reads back and writes out byte for byte.

def _rt() -> YAML:
    yaml = YAML()
    yaml.preserve_quotes = True
    yaml.width = 120
    yaml.indent(mapping=2, sequence=4, offset=2)
    return yaml


def dump_site(doc: Any) -> str:
    import io
    out = io.StringIO()
    _rt().dump(doc, out)
    return out.getvalue()


def edit_site(directory: str | Path, change, vault_password_file: str | None = None) -> Site:
    """Apply `change(doc)` to site.yml's round-trip document, check that the
    result is a valid site, and only then write it. Returns the new site."""
    path = Path(directory) / "site.yml"
    doc = _rt().load(whole(path))
    change(doc)
    text = dump_site(doc)
    secrets = load_secrets(Path(directory) / "secrets.yml", vault_password_file)
    site = Site.model_validate(_resolve(_yaml().load(text), secrets))
    tmp = path.with_suffix(".yml.tmp")
    tmp.write_text(text)
    tmp.replace(path)
    return site


def pack_secrets(secrets: dict, encrypted: bool, vault_password_file: str | None = None) -> bytes:
    import io
    out = io.StringIO()
    y = YAML(typ="safe", pure=True)
    y.default_flow_style = False
    y.dump(dict(sorted(secrets.items())), out)
    raw = out.getvalue().encode()
    if encrypted:
        from ansible.parsing.vault import VaultLib, VaultSecret
        raw = VaultLib([("default", VaultSecret(_vault_password(vault_password_file)))]).encrypt(raw)
    return raw


def write_secrets(directory: str | Path, change, vault_password_file: str | None = None) -> None:
    """Apply `change(secrets)` to secrets.yml. An encrypted file stays
    encrypted; a new file is encrypted whenever a vault password is set."""
    path = Path(directory) / "secrets.yml"
    encrypted = path.exists() and path.read_bytes().startswith(b"$ANSIBLE_VAULT")
    secrets = load_secrets(path, vault_password_file)
    change(secrets)
    raw = pack_secrets(secrets, encrypted or (not path.exists() and bool(vault_password_file or os.environ.get("LCC_VAULT_PASSWORD_FILE"))), vault_password_file)
    tmp = path.with_suffix(".yml.tmp")
    tmp.write_bytes(raw)
    tmp.chmod(0o600)
    tmp.replace(path)
