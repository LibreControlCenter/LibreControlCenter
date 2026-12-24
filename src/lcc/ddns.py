"""The providers OpenWrt's ddns-scripts know (2.8.7), and how each wants to be
told a name. One that is missing here can be used with its own web address."""

# With a package of its own (ddns-scripts-<that>) and a script for the provider's
# API. How `home` in `example.com` is said there:
#   name    domain home.example.com
#   at      domain home@example.com
#   host    domain example.com, user home
#   zone    domain example.com
#   in      domain home.example.com, user example.com
# Left out: those that want the number of a record or a key file as well.
OWN = {
    "aliyun.com": ("aliyun", "at"),
    "beget.com": ("beget", "name"),
    "bind-nsupdate": ("nsupdate", "name"),
    "blazingfast.io": ("blazingfast", "name"),
    "cloudflare.com-v4": ("cloudflare", "at"),
    "dnsimple.com-v2": ("dnsimple", "zone"),
    "dnspod.cn": ("dnspod", "at"),
    "dnspod.cn-v3": ("dnspod-v3", "at"),
    "freedns.42.pl": ("freedns", "name"),
    "gandi.net": ("gandi", "host"),
    "gandi.net-v2": ("gandi-v2", "host"),
    "godaddy.com-v1": ("godaddy", "at"),
    "hetzner.cloud": ("hetzner-cloud", "host"),
    "huaweicloud.com": ("huaweicloud", "at"),
    "luadns.com-v1": ("luadns", "name"),
    "namesilo.com-v1": ("namesilo", "host"),
    "netcup.com": ("netcup-com", "name"),
    "no-ip.com": ("noip", "name"),
    "ns1.com": ("ns1", "in"),
    "one.com": ("one", "name"),
    "porkbun.com-v3": ("porkbun", "name"),
    "PowerDNS": ("pdns", "host"),
    "Scaleway DNS": ("scaleway", "in"),
    "servercow.de": ("servercow", "name"),
}
OTHERS = [
    "3322.org", "afraid.org-basicauth", "afraid.org-keyauth", "afraid.org-v2-basic", "afraid.org-v2-token",
    "all-inkl.com", "alviy.com", "apertodns.com", "apertodns.com-token", "changeip.com", "core-networks.de",
    "ddo.jp", "desec.io", "dhis.org", "dnsever.com", "dnsexit.com", "dnshome.de", "dnsmadeeasy.com",
    "dnsomatic.com", "do.de", "dondominio.com", "duckdns.org", "duiadns.net", "dy.fi", "dyn.com", "dyndns.it",
    "dyndns.org", "dynu.com", "dynv6.com", "easydns.com", "eurodns.com", "goip.de", "he.net", "hosting.de",
    "infomaniak.com", "inwx.de", "ionos.com", "ipnodns.ru", "ipv64.net", "joker.com", "loopia.se",
    "moniker.com", "mydns.jp", "myonlineportal.net", "mythic-beasts.com", "mythic-beasts.com (API v2)",
    "namecheap.com", "netcup.com-v2", "njal.la", "no-ip.pl", "nomadns.net", "now-dns.com", "nsupdate.info",
    "opendns.com", "oray.com", "ovh.com", "regfish.de", "schokokeks.org", "selfhost.de", "simply.com",
    "sitelutions.com", "spdyn.de", "strato.com", "udmedia.de", "variomedia.de", "ydns.io", "zoneedit.com",
]
SERVICES = (*OWN, *OTHERS)


def needs_zone(service: str | None) -> bool:
    return service in OWN and OWN[service][1] != "name"


def takes_user(service: str | None) -> bool:
    """Not where the place of the user is taken by something else."""
    return service not in OWN or OWN[service][1] not in ("host", "in")


def said(service: str | None, name: str, zone: str | None) -> dict[str, str]:
    """The options a name makes, as the provider's script wants them."""
    host, form = name.removesuffix(zone or "").rstrip("."), OWN[service][1] if service in OWN else "name"
    match form if zone else "name":
        case "at":
            return {"domain": f"{host}@{zone}"}
        case "host":
            return {"domain": zone, "username": host or "@"}
        case "zone":
            return {"domain": zone}
        case "in":
            return {"domain": name, "username": zone}
    return {"domain": name}
