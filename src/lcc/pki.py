"""A small certificate authority: one per site, for logins by certificate.

Its key, and every certificate it has signed, are the controller's to know
(store.py), never part of the site: going back to an earlier state must not
bring back a certificate that was revoked.
"""

from __future__ import annotations

import datetime as dt
import plistlib
import re
import uuid

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import rsa
from cryptography.hazmat.primitives.serialization import pkcs12
from cryptography.x509.oid import ExtendedKeyUsageOID, NameOID

PEM = serialization.Encoding.PEM
DAY = dt.timedelta(days=1)
CA_DAYS, SERVER_DAYS = 7300, 820       # Apple refuses a server's of more than 825


def _now() -> dt.datetime:
    return dt.datetime.now(dt.timezone.utc).replace(microsecond=0)


def _key() -> rsa.RSAPrivateKey:
    return rsa.generate_private_key(public_exponent=65537, key_size=3072)


def _pem(key: rsa.RSAPrivateKey) -> str:
    return key.private_bytes(PEM, serialization.PrivateFormat.PKCS8, serialization.NoEncryption()).decode()


def load(cert: str, key: str) -> tuple[x509.Certificate, rsa.RSAPrivateKey]:
    return x509.load_pem_x509_certificate(cert.encode()), serialization.load_pem_private_key(key.encode(), None)


def _subject(cn: str) -> x509.Name:
    return x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, cn)])


def make_ca(name: str) -> dict[str, str]:
    key, now = _key(), _now()
    who = _subject(name[:64])
    cert = (x509.CertificateBuilder().subject_name(who).issuer_name(who).public_key(key.public_key())
            .serial_number(x509.random_serial_number()).not_valid_before(now - DAY).not_valid_after(now + CA_DAYS * DAY)
            .add_extension(x509.BasicConstraints(ca=True, path_length=0), critical=True)
            .add_extension(x509.KeyUsage(False, False, False, False, False, True, True, False, False), critical=True)
            .add_extension(x509.SubjectKeyIdentifier.from_public_key(key.public_key()), critical=False)
            .sign(key, hashes.SHA256()))
    return {"cert": cert.public_bytes(PEM).decode(), "key": _pem(key)}


def issue(ca: dict[str, str], cn: str, until: dt.datetime, server: bool = False) -> dict[str, str | int]:
    """A certificate for a person or device, or for the RADIUS server itself.
    Phones check a server by its DNS name, so there it is one."""
    ca_cert, ca_key = load(ca["cert"], ca["key"])
    key = _key()
    alt = x509.DNSName(cn) if server else x509.RFC822Name(cn) if re.match(r"^[\x21-\x7e]+@[\x21-\x7e]+\Z", cn) else None
    b = (x509.CertificateBuilder().subject_name(_subject(cn)).issuer_name(ca_cert.subject).public_key(key.public_key())
         .serial_number(x509.random_serial_number()).not_valid_before(_now() - DAY).not_valid_after(min(until, ca_cert.not_valid_after_utc))
         .add_extension(x509.BasicConstraints(ca=False, path_length=None), critical=True)
         .add_extension(x509.KeyUsage(True, False, True, False, False, False, False, False, False), critical=True)
         .add_extension(x509.ExtendedKeyUsage([ExtendedKeyUsageOID.SERVER_AUTH if server else ExtendedKeyUsageOID.CLIENT_AUTH]), critical=False)
         .add_extension(x509.SubjectKeyIdentifier.from_public_key(key.public_key()), critical=False)
         .add_extension(x509.AuthorityKeyIdentifier.from_issuer_public_key(ca_key.public_key()), critical=False))
    if alt:
        b = b.add_extension(x509.SubjectAlternativeName([alt]), critical=False)
    cert = b.sign(ca_key, hashes.SHA256())
    return {"cert": cert.public_bytes(PEM).decode(), "key": _pem(key), "serial": format(cert.serial_number, "x"),
            "until": int(cert.not_valid_after_utc.timestamp())}


def server(ca: dict[str, str], name: str) -> dict[str, str | int]:
    return issue(ca, name, _now() + SERVER_DAYS * DAY, server=True)


def due(cert: str, name: str, days: int = 60) -> bool:
    """Whether the server's needs making again: another name, or nearly over."""
    c = x509.load_pem_x509_certificate(cert.encode())
    cn = c.subject.get_attributes_for_oid(NameOID.COMMON_NAME)[0].value
    return cn != name or c.not_valid_after_utc - _now() < days * DAY


def crl(ca: dict[str, str], revoked: list[tuple[str, int]]) -> str:
    """Which ones count no longer: (serial, when). Valid as long as the CA,
    since a list that has run out would keep everybody out."""
    cert, key = load(ca["cert"], ca["key"])
    b = (x509.CertificateRevocationListBuilder().issuer_name(cert.subject)
         .last_update(_now() - DAY).next_update(cert.not_valid_after_utc))
    for serial, when in revoked:
        b = b.add_revoked_certificate(x509.RevokedCertificateBuilder().serial_number(int(serial, 16))
                                      .revocation_date(dt.datetime.fromtimestamp(when, dt.timezone.utc)).build())
    return b.sign(key, hashes.SHA256()).public_bytes(PEM).decode()


def fingerprint(cert: str) -> str:
    raw = x509.load_pem_x509_certificate(cert.encode()).fingerprint(hashes.SHA256()).hex().upper()
    return ":".join(raw[i:i + 2] for i in range(0, len(raw), 2))


def p12(ca: dict[str, str], one: dict, name: str, password: str) -> bytes:
    """What phones and computers import. The old cipher is on purpose: Android
    before 14, Windows Server 2016 and macOS before 15 cannot open the new one,
    and the file is made for one trip."""
    cert, key = load(one["cert"], one["key"])
    how = (serialization.PrivateFormat.PKCS12.encryption_builder().kdf_rounds(50000)
           .key_cert_algorithm(pkcs12.PBES.PBESv1SHA1And3KeyTripleDESCBC).hmac_hash(hashes.SHA1())
           .build(password.encode()))
    return pkcs12.serialize_key_and_certificates(name.encode(), key, cert, [x509.load_pem_x509_certificate(ca["cert"].encode())], how)


def _payload(kind: str, name: str, **more) -> dict:
    u = str(uuid.uuid4()).upper()
    return {"PayloadType": kind, "PayloadVersion": 1, "PayloadIdentifier": f"lcc.{u}", "PayloadUUID": u, "PayloadDisplayName": name, **more}


def mobileconfig(ca: dict[str, str], server_name: str, ssids: list[dict], user: str, one: dict | None = None,
                 password: str | None = None) -> bytes:
    """A profile for iPhone, iPad and Mac: the CA, the certificate and the
    Wi-Fi in one. `ssids`: {"ssid", "hidden", "wpa3"}. `password` opens the
    certificate in it, or is the user's own when there is none."""
    der = x509.load_pem_x509_certificate(ca["cert"].encode()).public_bytes(serialization.Encoding.DER)
    root = _payload("com.apple.security.root", "Certificate authority", PayloadContent=der)
    content = [root]
    eap = {"UserName": user, "TLSTrustedServerNames": [server_name], "PayloadCertificateAnchorUUID": [root["PayloadUUID"]]}
    mine: dict = {}
    if one:
        ident = _payload("com.apple.security.pkcs12", user, PayloadContent=p12(ca, one, user, password), Password=password)
        content.append(ident)
        eap["AcceptEAPTypes"] = [13]
        mine = {"PayloadCertificateUUID": ident["PayloadUUID"]}
    else:
        eap |= {"AcceptEAPTypes": [25], **({"UserPassword": password} if password else {})}
    for w in ssids:
        content.append(_payload("com.apple.wifi.managed", w["ssid"], SSID_STR=w["ssid"], HIDDEN_NETWORK=bool(w.get("hidden")), AutoJoin=True,
                                EncryptionType="WPA3" if w.get("wpa3") else "WPA2", EAPClientConfiguration=eap, **mine))
    return plistlib.dumps(_payload("Configuration", f"Wi-Fi for {user}", PayloadContent=content))

