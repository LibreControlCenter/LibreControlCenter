"""WireGuard keys and the file a peer needs."""

from __future__ import annotations

import base64
import os

from .model import Site, VpnPeer


def keypair() -> tuple[str, str]:
    """(private, public), base64 the way `wg` writes them."""
    from cryptography.hazmat.primitives.asymmetric.x25519 import X25519PrivateKey
    raw = bytearray(os.urandom(32))
    raw[0] &= 248                          # clamped, as `wg genkey` does it
    raw[31] = (raw[31] & 127) | 64
    key = X25519PrivateKey.from_private_bytes(bytes(raw))
    return base64.b64encode(raw).decode(), base64.b64encode(key.public_key().public_bytes_raw()).decode()


def public(private: str) -> str:
    from cryptography.hazmat.primitives.asymmetric.x25519 import X25519PrivateKey
    key = X25519PrivateKey.from_private_bytes(base64.b64decode(private))
    return base64.b64encode(key.public_key().public_bytes_raw()).decode()


def preshared() -> str:
    return base64.b64encode(os.urandom(32)).decode()


def peer_config(site: Site, peer: VpnPeer, private: str, everything: bool) -> str:
    """`everything`: all of the peer's traffic goes through the VPN, not only
    what is for the site's networks."""
    v = site.vpn
    nets = [str(v.address.network), *(str(n.address.network) for n in site.networks)]
    end = f"[{v.endpoint}]" if ":" in v.endpoint else v.endpoint
    lines = ["[Interface]", f"PrivateKey = {private}",
             f"Address = {v.address.network.network_address + peer.host}/32",
             f"DNS = {v.address.ip}, {site.dns.domain}", "", "[Peer]", f"PublicKey = {public(v.private_key)}"]
    if peer.preshared_key:
        lines.append(f"PresharedKey = {peer.preshared_key}")
    lines += [f"AllowedIPs = {'0.0.0.0/0, ::/0' if everything else ', '.join(nets)}",
              f"Endpoint = {end}:{v.port}", "PersistentKeepalive = 25"]
    return "\n".join(lines) + "\n"
