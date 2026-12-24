"""HTTPS of the controller itself: a certificate of its own for the start, and a
renewed one is taken without a restart."""

from __future__ import annotations

import datetime
import ipaddress
import logging
import ssl
import threading
from collections.abc import Callable
from pathlib import Path
from typing import Any

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.x509.oid import ExtendedKeyUsageOID, NameOID

log = logging.getLogger("lcc")
OURS = "made by this LibreControlCenter"
DAYS, EARLY = 800, 60            # browsers refuse one that is good for longer


def write(file: Path, text: bytes, mode: int = 0o600) -> None:
    new = file.with_name(file.name + ".new")
    new.unlink(missing_ok=True)
    new.touch(mode)
    new.write_bytes(text)
    new.replace(file)


def own(cert: Path, key: Path, name: str) -> bool:
    """A certificate nobody else vouches for, where there is none, or ours runs
    out or is for another name. One that somebody put there stays."""
    now = datetime.datetime.now(datetime.UTC)
    if cert.exists() or key.exists():
        old = x509.load_pem_x509_certificate(cert.read_bytes())
        if not any(a.value == OURS for a in old.subject.get_attributes_for_oid(NameOID.ORGANIZATION_NAME)):
            return False
        names = old.extensions.get_extension_for_class(x509.SubjectAlternativeName).value
        if old.not_valid_after_utc - now > datetime.timedelta(days=EARLY) and name in [str(n.value) for n in names]:
            return False
    k = ec.generate_private_key(ec.SECP256R1())
    who = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, name[:64]), x509.NameAttribute(NameOID.ORGANIZATION_NAME, OURS)])
    names = [_name(n) for n in dict.fromkeys((name, "localhost", "127.0.0.1"))]
    c = (x509.CertificateBuilder().subject_name(who).issuer_name(who).public_key(k.public_key()).serial_number(x509.random_serial_number())
         .not_valid_before(now - datetime.timedelta(days=1)).not_valid_after(now + datetime.timedelta(days=DAYS))
         .add_extension(x509.SubjectAlternativeName(names), False)
         .add_extension(x509.BasicConstraints(False, None), True)
         .add_extension(x509.ExtendedKeyUsage([ExtendedKeyUsageOID.SERVER_AUTH]), False)
         .sign(k, hashes.SHA256()))
    write(key, k.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8, serialization.NoEncryption()))
    write(cert, c.public_bytes(serialization.Encoding.PEM), 0o644)
    return True


def _name(n: str) -> x509.GeneralName:
    try:
        return x509.IPAddress(ipaddress.ip_address(n))
    except ValueError:
        return x509.DNSName(n)


def fingerprint(cert: Path) -> str:
    return x509.load_pem_x509_certificate(cert.read_bytes()).fingerprint(hashes.SHA256()).hex(":").upper()


class Fresh:
    """Looks at the two files now and then. New ones count for everybody who
    connects from then on; a pair that does not fit is left alone, and told."""

    def __init__(self, context: ssl.SSLContext, cert: str, key: str, renew: Callable[[], Any] | None = None) -> None:
        self.context, self.files, self.renew = context, (cert, key), renew
        self.seen = self._now()

    def _now(self) -> list[tuple[int, int]] | None:
        try:
            return [((s := Path(f).stat()).st_mtime_ns, s.st_size) for f in self.files]
        except OSError:
            return None

    def look(self) -> bool:
        if self.renew:
            try:
                self.renew()
            except (OSError, ValueError) as e:
                log.warning("certificate: %s", e)
        now = self._now()
        if now is None or now == self.seen:
            return False
        self.seen = now
        try:
            ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER).load_cert_chain(*self.files)       # first where it can do no harm
            self.context.load_cert_chain(*self.files)
        except (OSError, ssl.SSLError) as e:
            log.warning("the new certificate cannot be used, the old one stays: %s", e)
            return False
        log.info("the new certificate is in use")
        return True

    def watch(self, seconds: float = 60) -> None:
        def go() -> None:
            wait = threading.Event()
            while not wait.wait(seconds):
                self.look()
        threading.Thread(target=go, name="certificate", daemon=True).start()


def run(app: Any, host: str, port: int, cert: str | None, key: str | None, renew: Callable[[], Any] | None = None) -> int:
    import uvicorn
    config = uvicorn.Config(app, host=host, port=port, log_level="info", ssl_certfile=cert, ssl_keyfile=key)
    server = uvicorn.Server(config)
    config.load()
    if config.ssl and cert and key:
        config.ssl.minimum_version = ssl.TLSVersion.TLSv1_2
        Fresh(config.ssl, cert, key, renew).watch()
    try:
        server.run()
    except KeyboardInterrupt:
        pass
    return 0 if server.started else 3
