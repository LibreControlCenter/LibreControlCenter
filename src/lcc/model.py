"""The site model: everything LibreControlCenter knows about one site.

A site is a set of OpenWrt devices (one gateway, any number of access points
and switches) sharing networks, WLANs and a firewall. The model holds intent only; what a
device reports about itself (radios, DUID, LEDs) arrives separately as facts
(`lcc.facts`), and the renderer combines the two into files.

Nothing here knows about a particular house: no network, zone or client name
has a meaning of its own. Firewall rules and redirects are ordered data,
because fw4 takes the first rule that matches.
"""

from __future__ import annotations

import ipaddress
import re
from typing import Annotated, Any, ClassVar, Literal

from pydantic import AfterValidator, BaseModel, ConfigDict, Field, PrivateAttr, field_validator, model_validator

from .ddns import SERVICES, needs_zone

NAME = re.compile(r"^[a-z][a-z0-9_]*\Z")
MAC = re.compile(r"^([0-9A-Fa-f]{2}:){5}[0-9A-Fa-f]{2}\Z")
Policy = Literal["ACCEPT", "REJECT", "DROP"]
Band = Literal["2g", "5g", "6g", "60g"]
# OpenWrt's names. With one password: WPA3, WPA3/WPA2, WPA2 (AES),
# WPA2 (TKIP/AES), WPA/WPA2. Without: Enhanced Open, open. With 802.1X: WPA3,
# WPA3/WPA2, WPA2.
Encryption = Literal["sae", "sae-mixed", "psk2+ccmp", "psk2", "psk-mixed", "owe", "none", "wpa3", "wpa3-mixed", "wpa2+ccmp"]
OPEN = {"owe", "none"}
ENTERPRISE = {"wpa3", "wpa3-mixed", "wpa2+ccmp"}
WPA2_PERSONAL = {"psk2+ccmp", "psk2", "psk-mixed"}

KEY = re.compile(rb"[^\x00-\x1f]{8,63}|[0-9a-fA-F]{64}")


CONTROL, NOT_IN_A_LINE = re.compile(r"[\x00-\x1f\x7f]"), re.compile(r"[\x00-\x08\x0b-\x1f\x7f]")
LINES = {"text", "note", "content"}        # may be longer than one line


def _strings(value: Any):
    if isinstance(value, str):
        yield value
    elif isinstance(value, (list, tuple)):
        for v in value:
            yield from _strings(v)
    elif isinstance(value, dict):
        for k, v in value.items():
            yield from _strings(k)
            yield from _strings(v)


class Strict(BaseModel):
    model_config = ConfigDict(extra="forbid", frozen=True, hide_input_in_errors=True)      # it may be a password, and errors end up in logs
    _several_lines: ClassVar = False       # so may all of its values

    @model_validator(mode="after")
    def _one_line(self):
        """Most of it ends up in files where a new line is a new setting: in those of
        OpenWrt, and in what its services make of them."""
        for name, value in self.__dict__.items():
            bad = NOT_IN_A_LINE if name in LINES or type(self)._several_lines else CONTROL
            if any(bad.search(x) for x in _strings(value)):
                raise ValueError(f"{name}: no line breaks or control characters in it")
        return self


# What a person calls a thing; never used on a device.
# As the kernel allows them. They stand in scripts and rules on the device.
PORT = re.compile(r"^[A-Za-z0-9][A-Za-z0-9_.@-]{0,14}\Z")
# Parts of a command or of a line with several words in it.
HOST = r"^[A-Za-z0-9:][A-Za-z0-9.:_-]{0,252}(%[A-Za-z0-9._-]{1,15})?$"
Host = Annotated[str, Field(pattern=HOST)]
Topic = Annotated[str, Field(pattern=r"^[^\s+#$\"'`\\\x00-\x1f\x7f]+$")]       # of MQTT, without the signs that stand for several
Package = Annotated[str, Field(pattern=r"^[A-Za-z0-9][A-Za-z0-9+._-]*$")]
Hash = Annotated[str, Field(pattern=r"^[^:\s]+$")]                              # of a password, as in /etc/shadow
Title = Annotated[str, Field(min_length=1, max_length=60, pattern=r"^[^\x00-\x1f\x7f]+$")]


def _name(value: str) -> str:
    if not NAME.match(value):
        raise ValueError(f"{value!r}: lower case letters, digits and _ only, starting with a letter")
    return value


# --- Networks ----------------------------------------------------------------

class Zone(Strict):
    """Firewall zone of a network: what it may do to the gateway and beyond."""
    input: Policy = "REJECT"               # to the gateway itself
    output: Policy = "ACCEPT"              # from the gateway
    forward: Policy = "REJECT"             # between networks of the zone


class Dhcp(Strict):
    start: int = 100                       # the first address given out, counted from the start of the network
    limit: int = 150                       # how many
    leasetime: str = Field("12h", pattern=r"^([0-9]+[smhdw]?|infinite)$")
    # Raw dnsmasq DHCP options, e.g. "42,10.0.0.1" (NTP server).
    options: list[str] = []


class Welcome(Strict):
    """A page that whoever is not known sees before the internet: terms to
    accept, or a voucher to type in. For clients that show it: phones and
    computers do, a television may not, and gets a name and an address here."""
    title: Title | None = None
    text: str | None = Field(None, max_length=4000)
    vouchers: bool = False
    hours: int = Field(24, ge=1, le=720)   # accepted for so long; a voucher says it by itself


class Network(Strict):
    name: str                              # letters and digits, in every configuration
    vlan: int = Field(ge=1, le=4094)
    address: ipaddress.IPv4Interface       # the gateway's address, with prefix
    ip6assign: int = 0                     # 0 = IPv4 only
    dhcp: Dhcp | None = Dhcp()
    zone: Zone = Zone()
    # Whom nobody here knows yet: gets in, or waits until somebody says yes.
    new_devices: Literal["in", "wait"] = "in"
    # Whether its devices reach each other: directly, not at all, or only through the
    # router, where the zone's `forward` and the rules from the network to itself count.
    apart: Literal["off", "on", "rules"] = "off"
    welcome: Welcome | None = None
    title: Title | None = None
    color: str | None = Field(None, pattern=r"^#[0-9a-f]{6}$")

    _check_name = field_validator("name")(_name)

    @model_validator(mode="after")
    def _one_door(self) -> Network:
        if self.welcome and self.new_devices == "wait":
            raise ValueError(f"network {self.name}: strangers either wait for a yes or see the welcome page")
        return self

    @property
    def router_ip(self) -> str:
        return str(self.address.ip)

    @property
    def split(self) -> bool:
        return self.apart != "off"

    @property
    def pool(self) -> tuple[ipaddress.IPv4Address, ipaddress.IPv4Address] | None:
        """The first and last address DHCP gives out. One that is longer than
        the network ends with it, as on the router."""
        if self.dhcp is None:
            return None
        net = self.address.network
        first = net.network_address + self.dhcp.start
        return first, min(first + self.dhcp.limit - 1, net.broadcast_address - 1)


# --- Clients -----------------------------------------------------------------

class Client(Strict):
    """A known client: fixed address, DNS name, and not reported as a stranger."""
    # It stands in the settings of the router's DNS as it is.
    name: str = Field(pattern=r"^[A-Za-z0-9]([A-Za-z0-9_.-]{0,61}[A-Za-z0-9])?$")
    mac: str
    # More MACs of the same device, e.g. a phone that changed its private MAC.
    # They all get the one address; only one of them is on the network at a time.
    macs: list[str] = []
    network: str
    host: int = Field(ge=1)                # counted from the start of its network
    title: Title | None = None
    icon: str | None = Field(None, pattern=r"^[a-z]+$")   # one of the page's
    note: str | None = Field(None, max_length=500)
    # Raw dnsmasq DHCP options only this one gets, e.g. "3,10.0.0.9" (router).
    options: list[str] = []

    @field_validator("mac")
    @classmethod
    def _mac(cls, value: str) -> str:
        if not MAC.match(value):
            raise ValueError(f"{value!r} is not a MAC address")
        return value.lower()

    @field_validator("macs")
    @classmethod
    def _macs(cls, values: list[str]) -> list[str]:
        for v in values:
            if not MAC.match(v):
                raise ValueError(f"{v!r} is not a MAC address")
        return [v.lower() for v in values]

    @property
    def all_macs(self) -> list[str]:
        return [self.mac, *self.macs]

    @property
    def section(self) -> str:
        return re.sub(r"[^A-Za-z0-9]", "_", self.name)


class Banned(Strict):
    """Stays out of the Wi-Fi and gets nothing from the router."""
    mac: str
    name: Title | None = None

    @field_validator("mac")
    @classmethod
    def _mac(cls, value: str) -> str:
        if not MAC.match(value):
            raise ValueError(f"{value!r} is not a MAC address")
        return value.lower()


# How a device of the VPN is named where clients and groups are, `@vpn:Phone`. It
# is often the same phone as a client, under the same name, with other rights.
DIALS = "vpn:"


class Group(Strict):
    """Clients that belong together: a person's, the children's, the cameras.
    A rule can name it like a client, `@kids`."""
    name: str = Field(pattern=r"^[^@\s]([^@\x00-\x1f\x7f]{0,38}[^@\s])?$")
    icon: str | None = Field(None, pattern=r"^[a-z]+$")
    members: list[str] = []                # names of clients, and `vpn:Phone` for a device of the VPN


class Limit(Strict):
    """How fast and how long a client, or a group together, may use the
    internet. Networks of the house stay as they are."""
    who: str                               # "@client" or "@group"
    down_kbit: int | None = Field(None, ge=500, le=10_000_000)
    up_kbit: int | None = Field(None, ge=500, le=10_000_000)
    minutes: int | None = Field(None, ge=1, le=1439)     # a day, by the site's own clock

    @property
    def speed(self) -> bool:
        return bool(self.down_kbit or self.up_kbit)

    @model_validator(mode="after")
    def _something(self):
        if not self.speed and not self.minutes:
            raise ValueError(f"limit for {self.who.lstrip('@')}: says neither how fast nor how long")
        return self


# --- WLAN ----------------------------------------------------------------------

class RadioSettings(Strict):
    channel: int | Literal["auto"] = "auto"
    htmode: str                            # "HE80", "EHT160"
    power: int | None = Field(None, ge=0, le=40)      # dBm; None: as much as is allowed


class OwnRadio(Strict):
    """What one device does differently from the others on a band."""
    channel: int | Literal["auto"] | None = None
    htmode: str | None = None
    power: int | None = Field(None, ge=0, le=40)   # dBm
    off: bool = False


class Radio(Strict):
    path: str                              # as `wifi status` on the device says it


Clock = Annotated[str, Field(pattern=r"^([01]\d|2[0-3]):[0-5]\d$")]


class Window(Strict):
    """From `start` to `stop`, on the days it begins on. One that stops before
    it starts runs into the next day; both the same: around the clock."""
    start: Clock
    stop: Clock
    days: list[Literal["mon", "tue", "wed", "thu", "fri", "sat", "sun"]] = []      # empty: every day


class Wlan(Strict):
    id: str                                # short, in every configuration
    ssid: str
    network: str
    bands: list[Band]
    encryption: Encryption = "sae-mixed"
    key: str = ""                          # of the password ones
    hidden: bool = False
    isolate: bool = False                  # clients do not reach each other, except from one access point to another
    ieee80211w: int | None = None          # protected management frames: 0 off, 1 can, 2 must
    # 802.11r/k/v. With 802.1X only k and v: r would let somebody whose login
    # was revoked walk on to the next access point.
    fast_roaming: bool = False
    enabled: bool = True
    devices: list[str] = []                # which send it; empty: all of them
    max_clients: int | None = Field(None, ge=1, le=512)      # per radio
    # Passwords for one person or device each, beside `key`. Which there are is
    # the controller's to know (credentials.py), not part of the site: going
    # back to an earlier state must not bring back a revoked one.
    ppsk: bool = False
    # 802.1X: which of `wifi.radius_servers` decides. None: the site's own.
    radius: str | None = None
    # The login or password may name another network than this one (a VLAN per
    # user), e.g. staff and contractors on one SSID.
    assign_network: bool = False
    # Who may join besides knowing the password: "@client" or "@group".
    only: list[str] = []
    never: list[str] = []                  # "@client" or "@group"
    # Switched on and off at run time over MQTT (`<prefix>/all/set/<toggle>`,
    # e.g. by Home Assistant). The controller keeps whatever the device has;
    # `initially_disabled` applies once.
    toggle: str | None = None
    initially_disabled: bool = False       # with `toggle`: how a new device starts
    # On only at these hours. The device keeps to them by its own clock.
    hours: list[Window] = []

    _check_id = field_validator("id")(_name)

    @field_validator("toggle")
    @classmethod
    def _toggle(cls, value):
        return None if value is None else _name(value)


    @property
    def enterprise(self) -> bool:
        return self.encryption in ENTERPRISE

    @model_validator(mode="after")
    def _login(self):
        if not self.key and not self.enterprise and self.encryption not in OPEN:
            raise ValueError(f"{self.ssid}: needs a password")
        if self.key and not self.enterprise and self.encryption not in OPEN and not KEY.fullmatch(self.key.encode()):
            raise ValueError(f"{self.ssid}: a password has 8 to 63 characters, or is a key of 64 hexadecimal digits")
        if self.ppsk:
            if self.encryption not in WPA2_PERSONAL:
                raise ValueError(f"{self.ssid}: individual passwords need WPA2-Personal; with WPA3 a client only gets in with the first one")
            if "6g" in self.bands:
                raise ValueError(f"{self.ssid}: individual passwords do not work on 6 GHz, which has WPA3 only")
            if self.only:
                raise ValueError(f"{self.ssid}: either an allow list or individual passwords")
        if self.radius and not self.enterprise:
            raise ValueError(f"{self.ssid}: a RADIUS server only decides with 802.1X")
        if self.hours and self.toggle:
            raise ValueError(f"{self.ssid}: either a schedule or an MQTT switch, or the two would work against each other")
        if self.assign_network and not (self.ppsk or self.enterprise):
            raise ValueError(f"{self.ssid}: a network per user needs individual passwords or 802.1X")
        return self


RadiusSecret = Annotated[str, Field(min_length=1, max_length=128, pattern=r"^[\x21-\x7e]+$")]


class RadiusServer(Strict):
    """Somebody else's RADIUS: a domain controller, a cloud login."""
    name: Title
    address: ipaddress.IPv4Address | ipaddress.IPv6Address
    port: int = Field(1812, ge=1, le=65535)
    secret: RadiusSecret
    accounting_port: int | None = Field(None, ge=1, le=65535)      # None: no accounting


class RadiusClient(Strict):
    """A switch, an access point of another make, ... that may ask ours."""
    name: str = Field(pattern=r"^[A-Za-z0-9][A-Za-z0-9_.-]{0,40}$")
    address: ipaddress.IPv4Address
    secret: RadiusSecret


class Radius(Strict):
    """The site's own RADIUS server, on the gateway. Users and certificates
    are the controller's to know (credentials.py)."""
    secret: RadiusSecret                   # between it and the access points
    hostname: str = "radius.lan"           # in its certificate; clients check it, nobody looks it up
    clients: list[RadiusClient] = []

    @field_validator("hostname")
    @classmethod
    def _hostname(cls, value):
        if not re.match(r"^([a-z0-9]([a-z0-9-]{0,40}[a-z0-9])?\.)+[a-z0-9-]{2,30}\Z", value):
            raise ValueError(f"{value!r}: needs a name like radius.example.org")
        return value


# Channels on which a radar goes first. Hearing one, an access point has to
# leave at once, alone, and the others lose it.
RADAR = range(52, 145)


class Mesh(Strict):
    """Devices linked by radio (802.11s) instead of a cable, all networks over
    the one link. Who has both uses the cable while it is there."""
    band: Band = "5g"
    key: str = Field(min_length=16, max_length=63, pattern=r"^[ -~]+$")
    devices: list[str] = []                # which are in it; empty: the gateway and every access point


class Wifi(Strict):
    country: str                           # two letters; decides which channels are allowed
    mesh: Mesh | None = None
    radios: dict[Band, RadioSettings]
    wlans: list[Wlan] = []
    radius_servers: list[RadiusServer] = []
    # Access points this controller does not run and that may use our names, by
    # the address they send with (BSSID).
    also_ours: list[str] = []

    @field_validator("also_ours")
    @classmethod
    def _bssids(cls, values):
        if bad := [v for v in values if not MAC.match(v)]:
            raise ValueError(f"not a MAC address: {bad[0]}")
        return [v.lower() for v in values]

    @model_validator(mode="after")
    def _servers(self):
        names = [r.name for r in self.radius_servers]
        if len(set(names)) != len(names):
            raise ValueError("two RADIUS servers have the same name")
        for w in self.wlans:
            if w.radius and w.radius not in names:
                raise ValueError(f"{w.ssid}: there is no RADIUS server {w.radius!r}")
        return self


# --- Firewall ------------------------------------------------------------------

Scalar = str | int
Value = Scalar | list[Scalar]

RULE_KEYS = {
    "name", "src", "dest", "proto", "family", "target",
    "src_ip", "dest_ip", "src_mac", "src_port", "dest_port", "icmp_type",
    "limit", "limit_burst", "log", "log_limit", "start_time", "stop_time",
    "weekdays", "monthdays", "start_date", "stop_date", "utc_time",
    "ipset", "mark", "enabled", "extra",
}
REDIRECT_KEYS = RULE_KEYS | {"src_dport", "dest_ip", "dest_port", "reflection", "reflection_src"}


# fw4 takes a list only for these and drops the whole rule over any other
# (fw4.uc, parse_rule and parse_redirect). weekdays and monthdays are lists
# here and written as fw4 wants them, in one string.
JOINED = {"weekdays", "monthdays"}
RULE_LISTS = {"proto", "src_ip", "src_mac", "src_port", "dest_ip", "dest_port", "icmp_type"} | JOINED
REDIRECT_LISTS = {"proto", "src_mac", "reflection_zone"} | JOINED


class _Ordered(Strict):
    """A fw4 section written as a flat mapping: `id` names the section, every
    other key is a fw4 option, kept in the order it was written."""
    id: str
    options: dict[str, Value]

    @model_validator(mode="before")
    @classmethod
    def _flat(cls, data: Any) -> Any:
        if isinstance(data, dict) and "options" not in data:
            data = dict(data)
            ident = data.pop("id", None)
            return {"id": ident, "options": data}
        return data

    @model_validator(mode="after")
    def _keys(self):
        _name(self.id)
        unknown = set(self.options) - self.allowed()
        if unknown:
            raise ValueError(f"{self.id}: unknown option(s) {sorted(unknown)}")
        for k, v in self.options.items():
            if isinstance(v, list) and len(v) != 1 and k not in self.lists():
                raise ValueError(f"{self.id}: {k} takes one value, not {len(v)}")
        return self

    @model_validator(mode="after")
    def _one_set(self):
        # fw4 looks into one set for each rule.
        if self.lists_of and ("ipset" in self.options or len(self.lists_of) > 1):
            raise ValueError(f"{self.id}: a rule can have one list")
        return self

    @property
    def lists_of(self) -> dict[str, str]:
        """Which list it has for which end."""
        return {k.removesuffix("_list"): str(v[0] if isinstance(v, list) else v) for k in ("src_list", "dest_list") if (v := self.options.get(k))}

    @classmethod
    def allowed(cls) -> set[str]:
        return RULE_KEYS

    @classmethod
    def lists(cls) -> set[str]:
        return RULE_LISTS


USER = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._@-]{0,63}\Z")        # who signs in with 802.1X


class Rule(_Ordered):
    """Beside fw4's options `dest_name`: websites and everything below them,
    `example.org`. The router notes the addresses it answers with. `src_list` or
    `dest_list`: one of the `lists`. `src_user`: who is signed in with one of these
    users of the site's own RADIUS server, at the Wi-Fi or at a port. Only to allow:
    it counts up to half a minute later, and as long as the controller is there."""

    @classmethod
    def allowed(cls) -> set[str]:
        return RULE_KEYS | {"dest_name", "src_list", "dest_list", "src_user"}

    @classmethod
    def lists(cls) -> set[str]:
        return RULE_LISTS | {"dest_name", "src_user"}

    @property
    def names(self) -> list[str]:
        v = self.options.get("dest_name") or []
        return [_host(str(x)) for x in (v if isinstance(v, list) else [v])]

    @property
    def users(self) -> list[str]:
        v = self.options.get("src_user") or []
        return [str(x) for x in (v if isinstance(v, list) else [v])]

    @model_validator(mode="after")
    def _by_user(self):
        if not self.users:
            return self
        for x in self.users:
            if not USER.match(x):
                raise ValueError(f"{self.id}: {x!r} is not the name of a user")
        if self.options.get("target") != "ACCEPT":
            raise ValueError(f"{self.id}: users are only for what is allowed. Whoever should reach less gets a network of their own with the login")
        if not self.options.get("src"):
            raise ValueError(f"{self.id}: with users it needs src, the network they are in")
        if other := {"src_mac", "ipset", "dest_name", "src_list", "dest_list"} & set(self.options):
            raise ValueError(f"{self.id}: either users or {sorted(other)[0]}")
        return self

    @model_validator(mode="after")
    def _by_name(self):
        if not self.names:
            return self
        if self.options.get("target") != "ACCEPT":
            # Many sites share an address, and one that nobody asked us for is in no list.
            raise ValueError(f"{self.id}: names are only for what is allowed. What nobody should reach is blocked by its name in the DNS")
        if not self.options.get("dest"):
            raise ValueError(f"{self.id}: with names it needs dest, where the websites are")
        if other := {"dest_ip", "ipset", "src_list", "dest_list"} & set(self.options):
            raise ValueError(f"{self.id}: either names or {sorted(other)[0]}")
        return self


class Redirect(_Ordered):
    """Beside fw4's options `src_list`: one of the `lists`, for who may come in."""

    @classmethod
    def allowed(cls) -> set[str]:
        return REDIRECT_KEYS | {"src_list"}

    @classmethod
    def lists(cls) -> set[str]:
        return REDIRECT_LISTS


class AddressList(Strict):
    """Addresses that rules can name: countries, or a list that somebody publishes.
    Fetched every day. Private ones and those of the site's own networks are left out."""
    name: str = Field(max_length=40)
    title: Title | None = None
    url: str | None = Field(None, pattern=r"^https://[^\s\x00-\x1f]{4,500}$")        # one network or address in each line
    countries: list[Annotated[str, Field(pattern=r"^[A-Z]{2}$")]] = Field([], max_length=60)    # two letters each

    _check_name = field_validator("name")(_name)

    @model_validator(mode="after")
    def _one(self):
        if bool(self.url) == bool(self.countries):
            raise ValueError(f"list {self.name}: give it an address or countries")
        return self

    @property
    def sources(self) -> list[str]:
        return [self.url] if self.url else sorted(set(self.countries))


class Forwarding(Strict):
    src: str                               # a network, or the name of a VPN
    dest: str                              # a network, a VPN, or "wan"


class Firewall(Strict):
    forwardings: list[Forwarding] = []
    rules: list[Rule] = []
    redirects: list[Redirect] = []
    lists: list[AddressList] = Field([], max_length=20)
    log: bool = True                       # every connection that is refused
    only_our_dhcp: bool = False            # somebody else's answers do not get from port to port

    @property
    def used(self) -> list[AddressList]:
        """The lists that a rule names."""
        names = {n for r in [*self.rules, *self.redirects] for n in r.lists_of.values()}
        return [x for x in self.lists if x.name in names]


# --- Services ------------------------------------------------------------------

HOSTNAME = re.compile(r"^(?=.{1,253}$)([A-Za-z0-9_]([A-Za-z0-9_-]{0,61}[A-Za-z0-9_])?\.?)+\Z")


def _host(value: str) -> str:
    if not HOSTNAME.match(value):
        raise ValueError(f"{value!r} is not a host or domain name")
    return value.lower().rstrip(".")


class DnsName(Strict):
    """A name of your own that answers with an address: a client's, or one
    written out."""
    name: str
    client: str | None = None              # or `address`
    address: ipaddress.IPv4Address | None = None

    _check_name = field_validator("name")(_host)

    @model_validator(mode="after")
    def _one(self):
        if (self.client is None) == (self.address is None):
            raise ValueError(f"{self.name}: give it a client or an address")
        return self


Category = Literal["adult", "ai", "dating", "gambling", "gaming", "messenger", "piracy", "shopping", "social", "streaming"]
APP = "app:"                               # in `priority`: an app, not a client or a network


class DnsFor(Strict):
    """Different answers for one client, group or network. The closest one counts:
    a client's own, else its group's, else its network's. What is blocked comes
    from the closest one that says something about it."""
    who: str                               # "@client", "@group" or a network
    ads: bool = True                       # block ads for it, when they are blocked
    servers: list[ipaddress.IPv4Address | ipaddress.IPv6Address] = []   # asked for it instead of `Dns.servers`
    # What it is not to reach, by the names of it: apps as in AdGuard's list
    # (youtube, tiktok), kinds of websites, and names with everything below them.
    # Known DNS servers and VPNs that lead around it are blocked as well. A VPN
    # that nobody knows gets through, and what is open already stays open.
    apps: list[Annotated[str, Field(pattern=r"^[a-z0-9_]{1,40}$")]] = Field([], max_length=200)
    categories: list[Category] = []
    blocked: list[Annotated[str, AfterValidator(_host)]] = Field([], max_length=500)
    allowed: list[Annotated[str, AfterValidator(_host)]] = Field([], max_length=500)    # of those, these all the same
    open: bool = False                     # nothing is blocked, though it is for the group or the network

    @property
    def filters(self) -> bool:
        return bool(self.apps or self.categories or self.blocked)

    @model_validator(mode="after")
    def _but(self):
        if self.allowed and not self.filters:
            raise ValueError(f"dns: {self.who.lstrip('@')} has names that are allowed, and nothing is blocked")
        if self.open and self.filters:
            raise ValueError(f"dns: {self.who.lstrip('@')} is either open or has something blocked")
        return self


class Dns(Strict):
    domain: Annotated[str, AfterValidator(_host)] = "lan"    # what comes after a client's name
    names: list[DnsName] = []
    # Where the router asks. Empty: whatever the uplink says.
    servers: list[Annotated[str, Field(pattern=r"^[A-Za-z0-9./#:@%_-]+$")]] = []
    # Names allowed to resolve to private addresses (dnsmasq rebind protection).
    rebind_allow: list[Annotated[str, AfterValidator(_host)]] = []
    cachesize: int = 1000                  # names
    special: list[DnsFor] = []
    # Ask over HTTPS instead, so the provider cannot read along (web addresses).
    https: list[str] = []
    # Whoever asks a DNS server of its own gets the router's answer anyway.
    force: bool = False

    @field_validator("https")
    @classmethod
    def _https(cls, value):
        for v in value:
            if not re.match(r"^https://[^\s/]+/\S*\Z", v):
                raise ValueError(f"{v!r} is not a DNS address like https://dns.quad9.net/dns-query")
        return value


class DynamicName(Strict):
    """A public name that follows the address of the internet line."""
    name: str = Field(max_length=253, pattern=r"^([a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z0-9][a-z0-9-]*[a-z0-9]$")
    service: Literal[SERVICES] | None = None   # as in OpenWrt's list; none: `url`
    # Of a provider that is not in the list: [DOMAIN], [IP], [USERNAME] and [PASSWORD] are filled in.
    url: str | None = Field(None, pattern=r"^https?://[^\s'\"]+$")
    zone: str | None = None                # the domain it is in, for providers with an API
    username: str | None = None
    password: str | None = None            # or the token
    line: Literal["wan", "wan2"] = "wan"
    # As the internet sees it: behind another router, or whichever line is used.
    outside: bool = False
    ipv6: bool = False                     # the router's own IPv6 address as well

    @model_validator(mode="after")
    def _whole(self):
        if bool(self.service) == bool(self.url):
            raise ValueError(f"dynamic DNS {self.name}: needs a provider or a web address of its own")
        if needs_zone(self.service) and not self.zone:
            raise ValueError(f"dynamic DNS {self.name}: {self.service} has to know the domain it is in")
        if self.zone and self.name != self.zone and not self.name.endswith("." + self.zone):
            raise ValueError(f"dynamic DNS {self.name}: is not in {self.zone}")
        if self.url and "[IP]" not in self.url:
            raise ValueError(f"dynamic DNS {self.name}: the web address needs [IP] in it")
        return self

    @property
    def id(self) -> str:
        return self.name.replace("-", "__").replace(".", "_")


class ThreatBlocking(Strict):
    """banIP on the gateway's uplink."""
    enabled: bool = False
    feeds: list[str] = []                  # banIP's names of the lists
    countries: list[str] = []              # two letters each


class Intrusion(Strict):
    """The beginning of every connection to or from the internet is compared
    with known attacks (Snort on the gateway). `watch` says so, `block` also
    cuts off what is sure enough."""
    mode: Literal["off", "watch", "block"] = "off"
    ignore: list[int] = Field([], max_length=500)          # numbers of rules that are wrong here
    # From snort.org, for its much longer list of rules. It stays with the controller.
    key: str | None = Field(None, pattern=r"^[0-9A-Za-z]{20,80}$")
    between: bool = False                  # also looks at what goes from one of our networks to another

    @model_validator(mode="after")
    def _between(self):
        # A rule cuts off wherever it finds something, and nobody knows yet how often it is wrong in here.
        if self.between and self.mode == "block":
            raise ValueError("intrusion: between the own networks there is only `watch`, not `block`")
        return self


class Fine(Strict):
    """Something that was found and is meant to be like that here: it is still
    noted, but nobody is told and nothing is done about it."""
    kind: Literal["malware", "attack", "address", "login", "dhcp", "air", "scan", "access", "upload", "router", "decoy", "name", "made-up", "hidden", "own-dns", "calls", "many", "mail", "opened", "report"]
    who: str | None = None                 # the MAC or the address of a device; without it, everybody
    what: str | None = Field(None, max_length=200)         # the number of a rule, the name of a list, a device: what the finding is about
    note: str | None = Field(None, max_length=200)

    @field_validator("who")
    @classmethod
    def _who(cls, value):
        if value is None or MAC.match(value):
            return value and value.lower()
        try:
            return str(ipaddress.ip_address(value))
        except ValueError:
            raise ValueError(f"{value!r} is neither a MAC nor an address") from None


def _web_address(value: str) -> str:
    if not re.match(r"^https?://\S+\Z", value):
        raise ValueError(f"{value!r} is not a web address")
    return value


class Detection(Strict):
    """What is looked for besides, and what becomes of the findings (findings.py)."""
    # Addresses that nobody has, best one in each network, outside of what is given out. The
    # router answers for them and refuses everything. Whoever knocks there is looking around.
    decoys: list[ipaddress.IPv4Address] = Field([], max_length=50)
    # Look at the names that all networks look up: whether they stand on a list of dangerous
    # ones, or look like malware that searches for its server or hides data in them. Nothing
    # of that is kept but what was found; `history.names` is what keeps them.
    names: bool = False
    # Lists of dangerous names, one in each line. The controller fetches them once a day.
    lists: list[str] = Field(["https://raw.githubusercontent.com/hagezi/dns-blocklists/main/wildcard/tif.mini-onlydomains.txt"], max_length=10)
    # Look at who is connected with whom, in all networks: a device that calls an address like
    # clockwork though no name led there (that needs `names` as well, for a day), one that tries
    # the same port at many addresses, one that brings mail to many servers itself. Nothing of
    # that is kept but what was found.
    connections: bool = False
    # Networks whose devices are asked once a week which ports they offer. A port that was not
    # open the last time is told. The router only connects and hangs up again, at some hundred
    # ports; still, leave out networks with machines that must not be disturbed.
    ports: list[str] = Field([], max_length=200)
    # A device with a finding that is sure is isolated by itself, for so many hours. It may be
    # the wrong one, so first say here who never is, best also the device you look at this with.
    isolate: Literal["off", "sure"] = "off"
    hours: int = Field(24, ge=1, le=720)
    never: list[str] = Field([], max_length=200)           # "@client" or "@group"
    fine: list[Fine] = Field([], max_length=500)
    # "Test the detection" asks this server for a harmless page. Any that answers without
    # encryption will do, also one of your own on the internet.
    test: str = Field("http://example.com", pattern=r"^http://[A-Za-z0-9.-]+(:[0-9]{1,5})?$")

    _check_lists = field_validator("lists")(lambda v: [_web_address(x) for x in v])

    @model_validator(mode="after")
    def _somebody_stays(self) -> Detection:
        if self.isolate != "off" and not self.never:
            raise ValueError("detection: before devices are isolated by themselves, `never` has to name one that never is")
        return self


class AdBlocking(Strict):
    """Names of ad and tracking servers do not resolve (adblock-fast on the
    gateway, for every network that uses its DNS)."""
    enabled: bool = False
    lists: list[str] = []                  # URLs of blocklists
    allowed: list[str] = []                # names that resolve though a list has them
    blocked: list[str] = []                # names that do not, though no list has them

    _check_domains = field_validator("allowed", "blocked")(lambda v: [_host(x) for x in v])

    _check_lists = field_validator("lists")(lambda v: [_web_address(x) for x in v])


class Route(Strict):
    """A way to somewhere else, through a gateway in one of the networks."""
    target: ipaddress.IPv4Network          # "10.9.0.0/16"
    gateway: ipaddress.IPv4Address
    network: str                           # a network, or "wan"


WG_KEY = re.compile(r"^[A-Za-z0-9+/]{42}[AEIMQUYcgkosw048]=\Z")


def _wg_key(value: str | None) -> str | None:
    if value is not None and not WG_KEY.match(value):
        raise ValueError("not a WireGuard key")
    return value


class VpnPeer(Strict):
    """A phone or laptop that dials in. Its private key is made for it once
    and never kept here."""
    name: str
    host: int = Field(ge=1)                # its address in the VPN
    public_key: str
    preshared_key: str | None = None
    enabled: bool = True

    _check_keys = field_validator("public_key", "preshared_key")(_wg_key)


class Vpn(Strict):
    """WireGuard on the gateway: a network of its own that rules can name."""
    name: str = "vpn"
    address: ipaddress.IPv4Interface       # the gateway's in the VPN, with prefix
    port: int = Field(51820, ge=1, le=65535)
    private_key: str
    endpoint: str                          # what the peers dial: a public name or address
    zone: Zone = Zone(input="ACCEPT")
    peers: list[VpnPeer] = []

    _check_name = field_validator("name")(_name)
    _check_key = field_validator("private_key")(_wg_key)


class Link(Strict):
    """Another place at the other end: another site of ours, or anybody's
    network. Its networks are reached through it, and nothing else comes in."""
    name: str = Field(min_length=1, max_length=60)
    site: str | None = None                # if this controller looks after it
    public_key: str
    preshared_key: str | None = None
    endpoint: str | None = Field(None, max_length=253, pattern=r"^[A-Za-z0-9.:_-]+$")    # None: it calls us
    port: int = Field(51821, ge=1, le=65535)
    networks: list[ipaddress.IPv4Network] = Field(min_length=1, max_length=100)   # what is at the other end
    domain: str | None = Field(None, max_length=253, pattern=r"^[a-z0-9]([a-z0-9.-]*[a-z0-9])?$")    # its names, asked of `dns`
    dns: ipaddress.IPv4Address | None = None   # a server there
    enabled: bool = True

    _check_keys = field_validator("public_key", "preshared_key")(_wg_key)

    @model_validator(mode="after")
    def _names(self):
        if (self.domain is None) != (self.dns is None):
            raise ValueError(f"{self.name}: its names need both the domain and whom to ask")
        if self.dns and not any(self.dns in n for n in self.networks):
            raise ValueError(f"{self.name}: {self.dns} is in none of its networks")
        return self


class Links(Strict):
    """Lines to other places over the internet (WireGuard), a zone of their
    own that rules can name. The phones that dial in are in `vpn`."""
    name: str = "sites"
    port: int = Field(51821, ge=1, le=65535)
    private_key: str
    endpoint: str | None = None            # where the others find us; None: we call them
    share: list[str] = Field(min_length=1)               # our networks that take part
    zone: Zone = Zone()
    peers: list[Link] = Field([], max_length=200)

    _check_name = field_validator("name")(_name)
    _check_key = field_validator("private_key")(_wg_key)


class Exit(Strict):
    """A way out through a VPN provider, for whoever is to seem to be there.
    They have no other way out: while it is down they have no internet."""
    name: str = Field(pattern=r"^[a-z][a-z0-9]{0,10}$")                  # of the interface
    addresses: list[ipaddress.IPv4Interface | ipaddress.IPv6Interface] = Field(min_length=1, max_length=4)
    private_key: str
    public_key: str
    preshared_key: str | None = None
    endpoint: str = Field(max_length=253, pattern=r"^[A-Za-z0-9.:_-]+$")   # the provider's server
    port: int = Field(51820, ge=1, le=65535)
    dns: list[ipaddress.IPv4Address] = Field(min_length=1, max_length=2)       # asked through it, or the names would go past it
    mtu: int | None = Field(None, ge=1280, le=1500)
    who: list[str] = []                    # networks, "@client", "@group"
    without: list[str] = []                # "@client", "@group": straight out, though their network is in `who`
    enabled: bool = True                   # off: everybody goes straight out

    _check_keys = field_validator("private_key", "public_key", "preshared_key")(_wg_key)

    @model_validator(mode="after")
    def _four(self):
        if not any(a.version == 4 for a in self.addresses):
            raise ValueError(f"exit {self.name}: it needs an IPv4 address")
        return self

    @property
    def six(self) -> bool:
        return any(a.version == 6 for a in self.addresses)


class History(Strict):
    """What the controller remembers. Who was there when is kept unless
    `presence` is off; how much each device used needs nlbwmon on the gateway;
    which names it looked up is private, so it is off until a network is listed here."""
    presence: bool = True                  # who was there when
    usage: bool = False                    # how much each used
    names: list[str] = []                  # networks whose looked up names are kept
    days: int = Field(90, ge=1, le=1100)
    log_days: int = Field(30, ge=1, le=1100)       # the devices' own logs


EventKind = Literal["new", "away", "line", "box", "load", "attack", "firmware", "time", "applied", "login", "air", "outside", "backup", "dhcp", "agree", "blind"]


CLOCK = r"^([01]\d|2[0-3]):[0-5]\d$"


class Watched(Strict):
    """A client (or group) whose coming and going is worth a message."""
    who: str                               # "@client" or "@group"
    gone: bool = True
    back: bool = True
    minutes: int = Field(10, ge=1, le=10080)       # away this long before it counts


class Quiet(Strict):
    """Hours in which messages wait, unless something is broken."""
    start: str = Field(pattern=CLOCK)      # "22:00"
    stop: str = Field(pattern=CLOCK)
    urgent: bool = True                    # what is broken comes through anyway


MAIL = r"^[^\s@<>,;\"]+@[^\s@<>,;\"]+$"


class Mail(Strict):
    """A mail server that takes our messages, and who gets them."""
    server: str = Field(pattern=r"^[A-Za-z0-9.:_-]+$")
    port: int = Field(587, ge=1, le=65535)
    security: Literal["starttls", "tls", "none"] = "starttls"
    user: str | None = None
    password: str | None = None
    sender: str = Field(pattern=MAIL)
    to: list[Annotated[str, Field(pattern=MAIL)]] = Field(min_length=1, max_length=20)

    @model_validator(mode="after")
    def _check(self):
        if bool(self.user) != bool(self.password):
            raise ValueError("a mail server wants a user and a password, or neither")
        if self.password and self.security == "none":
            raise ValueError("a password for the mail server only goes over an encrypted connection")
        return self


class Alerts(Strict):
    """What is worth a message, and where it goes: a JSON POST to a web
    address, e.g. a webhook of Home Assistant, by mail, or both."""
    webhook: str | None = None
    mail: Mail | None = None
    kinds: list[EventKind] = ["new", "away", "line", "box", "load", "attack", "firmware", "login", "air", "outside", "backup", "dhcp", "agree", "blind"]
    watch: list[Watched] = []
    quiet: Quiet | None = None
    language: Literal["en", "de"] = "en"
    hot: int = Field(88, ge=40, le=120)    # degrees
    full: int = Field(95, ge=50, le=100)   # percent of the storage
    # Asked once a poll whether the internet answers. Empty: only the link counts.
    probe: list[ipaddress.IPv4Address] = [ipaddress.IPv4Address("9.9.9.9"), ipaddress.IPv4Address("1.1.1.1")]
    # Every night each access point listens who else uses our names. Its radios
    # leave their channel for some seconds for it.
    listen: bool = False

    @field_validator("webhook")
    @classmethod
    def _url(cls, value):
        if value is not None and not re.match(r"^https?://\S+\Z", value):
            raise ValueError("a web address, starting with http:// or https://")
        return value


class Section(Strict):
    """OpenWrt's own configuration, for whatever has no setting here."""
    _several_lines: ClassVar = True
    type: str = Field(pattern=r"^[A-Za-z0-9_-]+$")
    name: str | None = Field(None, pattern=r"^[A-Za-z0-9_]+$")
    index: int = Field(0, ge=0, le=999)    # without a name: which of its type
    options: dict[str, Value | None] = {}

    @field_validator("options")
    @classmethod
    def _options(cls, value):
        for k in value:
            if not re.match(r"^[A-Za-z0-9_]+\Z", k):
                raise ValueError(f"{k!r} is not an option name")
        return value


class Sqm(Strict):
    enabled: bool = False
    download_kbit: int
    upload_kbit: int
    qdisc: str = Field("cake", pattern=r"^[a-z0-9_]+$")                    # the kernel's
    script: str = Field("piece_of_cake.qos", pattern=r"^[A-Za-z0-9_][A-Za-z0-9_.-]*$")
    linklayer: str = "ethernet"            # "ethernet", "atm"
    overhead: int = 0                      # bytes a packet


class Priority(Strict):
    """Who goes first when a line with traffic shaping is full, and who last:
    clients and groups (`@name`), networks, and apps as in AdGuard's list
    (`app:youtube`). An app is known by the addresses its names lead to; what
    else is there goes along."""
    calls: bool = False                    # calls and meetings, known by their ports
    first: list[str] = []
    last: list[str] = []

    @model_validator(mode="after")
    def _one_place(self) -> Priority:
        if both := set(self.first) & set(self.last):
            raise ValueError(f"priority: {min(both).lstrip('@')} cannot be first and last")
        for x in (*self.first, *self.last):
            if x.startswith(APP) and not re.fullmatch(r"[a-z0-9_]{1,40}", x.removeprefix(APP)):
                raise ValueError(f"priority: {x!r} is not an app")
        return self


class Counter(Strict):
    """A firewall rule whose drops are counted and published."""
    topic: Topic                           # after `topic_prefix`
    rule: str                              # the rule's id


class HomeAssistant(Strict):
    """Reports clients and counters over MQTT, takes commands back, gives
    ha-openwrt a read-only rpcd login, and lets HA block clients."""
    client: str                            # the HA host, a client name
    mqtt_port: int = 1883
    # Encrypted, and only to the broker whose certificate has this name. The port is
    # usually 8883 then. The certificate has to come from an authority that browsers know.
    mqtt_tls: Host | None = None
    mqtt_user: str
    mqtt_password: str
    topic_prefix: Topic                    # of everything it says over MQTT
    counter_interval: int = 60             # seconds
    counters: list[Counter] = []
    rpcd_user: str = Field("homeassistant", pattern=r"^[A-Za-z0-9_.-]+$")
    rpcd_password_hash: Hash               # a crypt hash
    blocking: bool = True                  # it may cut off a client
    # A client not in the list that joins one of these networks is reported
    # (event/unknown).
    report_unknown: list[str] = []


class Integrations(Strict):
    homeassistant: HomeAssistant | None = None


class Packages(Strict):
    install: list[Package] = []
    remove: list[Package] = []


class Access(Strict):
    ssh_keys: list[str] = []
    root_password_hash: Hash               # a crypt hash, for the console; over SSH only keys count


class LogServer(Strict):
    host: str
    port: int = Field(514, ge=1, le=65535)
    proto: Literal["udp", "tcp"] = "udp"

    @field_validator("host")
    @classmethod
    def _a_host(cls, value):
        return _host(value)


class SystemSettings(Strict):
    timezone: str = Field("UTC", pattern=r"^[A-Za-z0-9+,./:<>_-]+$")                  # as OpenWrt writes it: "CET-1CEST,M3.5.0,M10.5.0/3"
    zonename: str = Field("UTC", pattern=r"^[A-Za-z0-9+/_ -]+$")                  # "Europe/Berlin"
    ntp_servers: list[Host] = [
        "0.openwrt.pool.ntp.org", "1.openwrt.pool.ntp.org",
        "2.openwrt.pool.ntp.org", "3.openwrt.pool.ntp.org",
    ]
    log_size: int = 128                    # KiB, in the device's memory
    log_server: LogServer | None = None    # gets every line of every device too, as syslog


class ApplySettings(Strict):
    """How a change is applied: a backup, a dead man's switch that restores it
    unless the controller confirms in time, and a check that the internet
    still works before confirming."""
    deadman_seconds: int = 300             # an apply that takes longer goes back by itself
    confirm_seconds: int = 240             # the device waits this long for the controller to get through again, or goes back
    internet_check_url: str = Field("https://downloads.openwrt.org/", pattern=r"^https?://[^\s'\"\\]+$")


# --- Devices -------------------------------------------------------------------

class Port(Strict):
    untagged: str | None = None            # the network of whatever is plugged in
    tagged: list[str] = []                 # networks with their VLAN tag
    label: Title | None = None
    beside: list[str] = Field([], max_length=7)            # more ports of the device: several cables to the same other end (LACP)
    # Whoever plugs in signs in first (802.1X), with a user or a certificate. A
    # login may lead to a network of its own. One port, one device.
    login: bool = False
    radius: str | None = None              # with `login`: which of `wifi.radius_servers` decides; None: the site's own
    others: str | None = None              # with `login`: the network of whoever does not sign in; None: nothing

    @model_validator(mode="after")
    def _door(self) -> Port:
        if self.login and (not self.untagged or self.tagged or self.beside):
            raise ValueError("a port with a login has one untagged network, no tagged ones, and one cable")
        if not self.login and (self.radius or self.others):
            raise ValueError("a RADIUS server or a network for others only makes sense at a port with a login")
        return self

    @model_validator(mode="before")
    @classmethod
    def _short(cls, data: Any) -> Any:
        return {"untagged": data} if isinstance(data, str) else data


BUNDLE = "lag-"


def in_bridge(port: str, spec: Port) -> str:
    """The name the networks see: the port's, or that of the bundle it leads."""
    return BUNDLE + port if spec.beside else port


class OwnFile(Strict):
    """A file of the site's own on a device: a script, a schedule, more
    firewall rules in nftables' words."""
    path: str
    content: str = Field(max_length=200_000)
    executable: bool = False

    @field_validator("path")
    @classmethod
    def _path(cls, v):
        if not re.match(r"^/[A-Za-z0-9._/+-]+[^/]\Z", v) or ".." in v.split("/"):
            raise ValueError(f"{v!r} is not the full path of a file")
        if v.startswith(("/etc/config/", "/etc/lcc/", "/usr/share/lcc/", "/proc/", "/sys/", "/dev/", "/rom/", "/tmp/", "/var/")):
            raise ValueError(f"{v} cannot be a file of your own: " + ("change its options instead" if "/etc/config/" in v else "the system keeps that place for itself"))
        if v in ("/etc/passwd", "/etc/shadow", "/etc/sysupgrade.conf", "/etc/dropbear/authorized_keys", "/etc/avahi/avahi-daemon.conf"):
            raise ValueError(f"the controller writes {v} itself")
        return v


class Wan(Strict):
    port: str
    vlan: int | None = Field(None, ge=1, le=4094)          # the tag the provider wants
    proto: Literal["dhcp", "static", "pppoe"] = "dhcp"
    username: str | None = None            # PPPoE
    password: str | None = None
    address: ipaddress.IPv4Interface | None = None   # with `static`, with prefix
    gateway: Host | None = None
    dns: list[Host] = []
    mac: str | None = None                 # shown to the provider instead of its own
    mtu: int | None = Field(None, ge=576, le=9200)
    ipv6: bool = True                      # DHCPv6 with prefix delegation
    nat: bool = True                       # off: the router in front knows the way to our networks
    sqm: Sqm | None = None

    @field_validator("mac")
    @classmethod
    def _mac(cls, value):
        if value is not None and not MAC.match(value):
            raise ValueError(f"{value!r} is not a MAC address")
        return value.lower() if value else None

    @model_validator(mode="after")
    def _static(self):
        if self.proto == "static" and not (self.address and self.gateway):
            raise ValueError("a static wan needs address and gateway")
        if self.proto == "pppoe" and not (self.username and self.password):
            raise ValueError("a wan with PPPoE needs a user name and a password")
        return self

    @property
    def link(self) -> str:
        """What the provider is spoken to over: the port, or its VLAN."""
        return f"{self.port}.{self.vlan}" if self.vlan else self.port

    def device(self, name: str = "wan") -> str:
        """Where packets to the internet leave, as the firewall sees it."""
        return f"pppoe-{name}" if self.proto == "pppoe" else self.link


TAKEN = {"wan", "wan6", "wan2", "wan26"}          # networks the lines make themselves


class SecondWan(Wan):
    """A line for the time the first one does not work, or for a share of what
    is asked for. IPv6 is only up on the line in use: addresses of the other
    one would lead nowhere."""
    nat: Literal[True] = True
    share: int | None = Field(None, ge=1, le=99)          # percent of the new connections; none: only a spare


# A name or an address, and nothing that ssh or a shell could take for more.
class Connect(Strict):
    """How the controller reaches a device, when not at its address on port 22
    (a port forward, or through another device as an SSH jump host)."""
    host: str = Field(pattern=HOST)
    port: int = Field(22, ge=1, le=65535)
    jump: str | None = None                # name of a device in this site


# A switch is an access point without Wi-Fi: it has an address in the
# management network and passes the networks on between its ports.
Role = Literal["gateway", "ap", "switch"]


class Device(Strict):
    name: str = Field(pattern=r"^[A-Za-z0-9][A-Za-z0-9_.-]{0,62}$")        # short, also its name in the API and of its files
    role: Role
    hardware: str | None = None            # the model, only to be read
    hostname: str | None = Field(None, pattern=r"^[A-Za-z0-9]([A-Za-z0-9._-]{0,62}[A-Za-z0-9])?$")
    # Where the controller reaches it: on an AP its fixed address in the
    # management network, on the gateway that network's router address.
    address: str
    ssh_port: int = 22                     # where dropbear listens
    connect: Connect | None = None
    ports: dict[str, Port]
    # Empty: take the radios the device found itself (facts).
    radios: dict[Band, Radio] = {}
    radio_settings: dict[Band, OwnRadio] = {}
    files: list[OwnFile] = []
    services: dict[Annotated[str, Field(pattern=r"^[A-Za-z0-9_.-]+$")], bool] = {}     # started at boot, or not
    wan: Wan | None = None
    wan2: SecondWan | None = None          # used while nobody answers through the first, or beside it
    # An access point that takes over while the router does not answer, and the
    # line it has to the internet then.
    stands_in: Wan | None = None
    ntp_server: bool | None = None         # default: the gateway serves time
    # A cable that leads back into the same device, or a second one between two:
    # one of the ports is closed instead of the network going round and round.
    loops: bool = False
    mqtt_broker: Host | None = None        # default: the HA client's address
    # config → sections laid over what the controller writes: an existing
    # section gets the options (null takes one out), a new one is added.
    extra: dict[str, list[Section]] = {}

    @model_validator(mode="after")
    def _role(self):
        for config in self.extra:
            if not re.match(r"^[a-z][a-z0-9_-]*\Z", config):
                raise ValueError(f"{self.name}: {config!r} is not a configuration name")
        if (self.role == "gateway") != (self.wan is not None):
            raise ValueError(f"{self.name}: a gateway has a wan, the others have none")
        if self.is_switch and (self.radios or self.radio_settings):
            raise ValueError(f"{self.name}: a switch has no Wi-Fi; as an access point (ap) it has")
        used = [*self.ports, *(w.port for w in (self.wan, self.wan2, self.stands_in) if w)]
        for port in (*used, *(x for p in self.ports.values() for x in p.beside)):
            if not PORT.match(port):
                raise ValueError(f"{self.name}: {port!r} is not the name of a port")
        for port, spec in self.ports.items():
            for x in spec.beside:
                if x in used:
                    raise ValueError(f"{self.name}: port {x} cannot run together with {port}, it is used already")
                used.append(x)
            if spec.beside and len(port) > 11:
                raise ValueError(f"{self.name}: the name of port {port} is too long for one of several cables")
        if self.stands_in:
            if self.role != "ap":
                raise ValueError(f"{self.name}: only an access point can take over for the router")
            if self.stands_in.port in self.ports:
                raise ValueError(f"{self.name}: to take over it needs a port of its own for the internet, {self.stands_in.port} has the networks")
        if self.wan2:
            one, two = self.wan, self.wan2
            if one is None:
                raise ValueError(f"{self.name}: a second line needs a first one")
            if two.link == one.link or two.port in self.ports:
                raise ValueError(f"{self.name}: the second line needs a port or VLAN of its own, {two.link} is taken")
            if two.port == one.port and (two.mac or two.mtu and two.proto != "pppoe"):
                raise ValueError(f"{self.name}: MAC and MTU belong to the port, and the first line has it")
            if not one.nat:
                raise ValueError(f"{self.name}: with two lines both need NAT")
        return self

    @property
    def lines(self) -> dict[str, Wan]:
        """The ways to the internet by the name of their network, the first one first."""
        return {n: w for n, w in (("wan", self.wan), ("wan2", self.wan2)) if w}

    @property
    def ways(self) -> list[str]:
        return [w.device(n) for n, w in self.lines.items()]

    @property
    def doors(self) -> dict[str, Port]:
        """Ports where somebody has to sign in."""
        return {n: p for n, p in self.ports.items() if p.login}

    @property
    def asks_own(self) -> bool:
        return any(not p.radius for p in self.doors.values())

    @property
    def is_gateway(self) -> bool:
        return self.role == "gateway"

    @property
    def is_switch(self) -> bool:
        return self.role == "switch"

    @property
    def serves_ntp(self) -> bool:
        return self.is_gateway if self.ntp_server is None else self.ntp_server


# --- Site ----------------------------------------------------------------------

# What of a site can come from another one (across.py): a section, all of a
# collection, or one of it as "wlans:guest".
FOLLOWED = ("wlans", "rules", "dns", "ad_blocking", "threat_blocking", "intrusion", "wifi", "alerts", "history", "system", "packages", "apply")


class Follows(Strict):
    site: str                              # the site it takes them from
    parts: list[str] = Field(min_length=1)   # "dns", or one thing: "wlans:guest"
    own: list[str] = Field([], max_length=500)             # single settings of these parts that stay as they are here: "wlans:guest.ssid", "dns.servers"

    @field_validator("own")
    @classmethod
    def _own(cls, value):
        for v in value:
            part, _, field = v.rpartition(".")
            coll, one, key = part.partition(":")
            if not field or coll not in FOLLOWED or bool(one) != (coll in ("wlans", "rules")) or one and not key:
                raise ValueError(f"{v!r} is no single setting. One looks like wlans:guest.ssid or dns.servers")
        return value

    @field_validator("parts")
    @classmethod
    def _parts(cls, value):
        for v in value:
            coll, one, key = v.partition(":")
            if coll not in FOLLOWED or one and (coll not in ("wlans", "rules") or not key):
                raise ValueError(f"{v!r} cannot come from another site. These can: {', '.join(FOLLOWED)}")
        return list(dict.fromkeys(value))


class Site(Strict):
    name: str = Field(pattern=r"^[^/\x00-\x1f]{1,64}$")          # short
    title: Title | None = None             # as the page shows it
    follows: Follows | None = None
    management_network: str                # the network the devices themselves are in
    system: SystemSettings = SystemSettings()
    dns: Dns = Dns()
    networks: list[Network] = Field(max_length=100)      # up to 100: the checks on the router are a client in each
    clients: list[Client] = []
    groups: list[Group] = []
    banned: list[Banned] = []
    priority: Priority = Priority()
    limits: list[Limit] = Field([], max_length=100)
    wifi: Wifi | None = None
    radius: Radius | None = None
    firewall: Firewall = Firewall()
    threat_blocking: ThreatBlocking = ThreatBlocking()
    intrusion: Intrusion = Intrusion()
    detection: Detection = Detection()
    ad_blocking: AdBlocking = AdBlocking()
    routes: list[Route] = []
    ddns: list[DynamicName] = Field([], max_length=50)
    vpn: Vpn | None = None
    links: Links | None = None
    exits: list[Exit] = Field([], max_length=20)
    history: History = History()
    alerts: Alerts = Alerts()
    wake_on_lan: bool = False              # the gateway can send wake packets
    # Networks between which mDNS is mirrored (avahi on the gateway).
    mdns_reflector: list[str] = []
    integrations: Integrations = Integrations()
    access: Access
    packages: dict[Role, Packages] = {}
    apply: ApplySettings = ApplySettings()
    devices: list[Device]
    _id: str = PrivateAttr("")

    @property
    def id(self) -> str:
        """Its folder, and its name in the API. Two sites can have the same `name`."""
        return self._id or self.name

    @model_validator(mode="after")
    def _refs(self):
        nets = {n.name for n in self.networks}
        if len(nets) != len(self.networks):
            raise ValueError("network names must be unique")
        if own := nets & (TAKEN | {"loopback"}):
            raise ValueError(f"a network cannot be called {min(own)}, that is the router's own")
        if self.management_network not in nets:
            raise ValueError(f"management_network {self.management_network!r} is not a network")
        if next(n for n in self.networks if n.name == self.management_network).welcome:
            raise ValueError(f"{self.management_network} has the devices in it, they cannot pass a welcome page")
        if self.network(self.management_network).apart != "off":
            raise ValueError(f"{self.management_network} has your routers and access points in it, so its devices cannot be kept apart")
        for c in self.clients:
            if c.network not in nets:
                raise ValueError(f"client {c.name}: unknown network {c.network!r}")
        for w in self.wifi.wlans if self.wifi else []:
            if w.network not in nets:
                raise ValueError(f"wlan {w.id}: unknown network {w.network!r}")
        for n in self.mdns_reflector:
            if n not in nets:
                raise ValueError(f"mdns_reflector: unknown network {n!r}")
        for n in self.detection.ports:
            if n not in {x.name for x in self.networks}:
                raise ValueError(f"detection.ports: unknown network {n!r}")
        for n in self.history.names:
            if n not in nets:
                raise ValueError(f"history.names: unknown network {n!r}")
        for d in self.devices:
            for port, spec in d.ports.items():
                for n in [spec.untagged, *spec.tagged, spec.others]:
                    if n is not None and n not in nets:
                        raise ValueError(f"{d.name} port {port}: unknown network {n!r}")
                if spec.radius and spec.radius not in {s.name for s in (self.wifi.radius_servers if self.wifi else [])}:
                    raise ValueError(f"{d.name} port {port}: unknown RADIUS server {spec.radius!r}")
                if spec.login and not spec.radius and not self.radius:
                    raise ValueError(f"{d.name} port {port}: 802.1X needs a RADIUS server")
        if sum(d.is_gateway for d in self.devices) != 1:
            raise ValueError("a site has exactly one gateway")
        self._addresses()
        zones = nets | {"wan", "*"}
        for r in self.routes:
            if r.network != "wan" and r.network not in nets:
                raise ValueError(f"route to {r.target}: unknown network {r.network!r}")
            if r.network != "wan" and r.gateway not in self.network(r.network).address.network:
                raise ValueError(f"route to {r.target}: {r.gateway} is not in {r.network}")
        if self.vpn:
            self._vpn(nets)
            zones |= {self.vpn.name}
        if self.links:
            self._links(nets)
            zones |= {self.links.name}
        self._exits(nets)
        for n in self.dns.names:
            if n.client is not None and n.client not in {c.name for c in self.clients}:
                raise ValueError(f"name {n.name}: unknown client {n.client!r}")
        clients = {c.name for c in self.clients}
        dialled = {f"{DIALS}{p.name}" for p in self.vpn.peers} if self.vpn else set()
        for g in self.groups:
            if g.name in clients or g.name in nets or sum(x.name == g.name for x in self.groups) > 1:
                raise ValueError(f"group {g.name}: something else is already called that")
            if g.name.startswith(DIALS):
                raise ValueError(f"group {g.name}: {DIALS} is how a device of the VPN is called")
            for m in g.members:
                if m not in clients | dialled:
                    raise ValueError(f"group {g.name}: unknown client {m!r}")
        people = clients | {g.name for g in self.groups}

        def known(who: str, what: str, network: bool = True) -> None:
            if who.startswith(f"@{DIALS}") or who.startswith("@") and self.peers(who):
                raise ValueError(f"{what}: {who[1:]} has a device of the VPN in it, and only rules of the firewall know those")
            if not (who.startswith("@") and who[1:] in people or network and who in nets):
                raise ValueError(f"{what}: there is no {who.lstrip('@')!r}")
        for x in self.dns.special:
            known(x.who, "dns")
            if sum(y.who == x.who for y in self.dns.special) > 1:
                raise ValueError(f"dns: {x.who} is there twice")
        for x in self.alerts.watch:
            known(x.who, "alerts", False)
        for x in self.ddns:
            if sum(y.name == x.name for y in self.ddns) > 1:
                raise ValueError(f"dynamic DNS {x.name}: is there twice")
            if x.line == "wan2" and not self.gateway.wan2:
                raise ValueError(f"dynamic DNS {x.name}: there is no second line")
            if x.ipv6 and x.line == "wan" and not self.gateway.wan.ipv6:
                raise ValueError(f"dynamic DNS {x.name}: the line has no IPv6")
            if x.ipv6 and x.line == "wan2" and not x.outside:
                raise ValueError(f"dynamic DNS {x.name}: the second line has IPv6 only while it is used")
        for who in (*self.priority.first, *self.priority.last):
            if not who.startswith(APP):
                known(who, "priority")
        for who in self.detection.never:
            known(who, "detection.never", False)
        slowed: dict[str, str] = {}
        for x in self.limits:
            known(x.who, "limits", False)
            if sum(y.who == x.who for y in self.limits) > 1:
                raise ValueError(f"limits: {x.who.lstrip('@')} is there twice")
            for c in self.people(x.who) if x.speed else []:
                if slowed.setdefault(c.name, x.who) != x.who:
                    raise ValueError(f"limits: {c.name} would have two speeds, from {slowed[c.name].lstrip('@')} and from {x.who.lstrip('@')}")
        for w in self.wifi.wlans if self.wifi else []:
            for x in [*w.only, *w.never]:
                known(x, f"wlan {w.id}", False)
            if w.only and w.never:
                raise ValueError(f"wlan {w.id}: either only some may join, or some may not")
            if w.enterprise and not w.radius and not self.radius:
                raise ValueError(f"wlan {w.id}: 802.1X needs a RADIUS server")
            for x in w.devices:
                if x not in {d.name for d in self.devices}:
                    raise ValueError(f"wlan {w.id}: unknown device {x!r}")
                if self.device(x).is_switch:
                    raise ValueError(f"wlan {w.id}: {x} is a switch and sends no Wi-Fi")
        self._linked()
        for f in self.firewall.forwardings:
            for z in (f.src, f.dest):
                if z not in zones:
                    raise ValueError(f"forwarding {f.src}->{f.dest}: unknown zone {z!r}")
        lists = [x.name for x in self.firewall.lists]
        if len(lists) != len(set(lists)):
            raise ValueError("two lists have the same name")
        for r in [*self.firewall.rules, *self.firewall.redirects]:
            for x in r.lists_of.values():
                if x not in lists:
                    raise ValueError(f"rule {r.id}: there is no list {x!r}")
            for key in ("src", "dest"):
                z = r.options.get(key)
                if z is not None and z not in zones:
                    raise ValueError(f"rule {r.id}: unknown zone {z!r} in {key}")
            z = r.options.get("src")
            if z in nets and z == r.options.get("dest") and self.network(z).apart == "on":
                raise ValueError(f"rule {r.id}: in {z} nobody reaches anybody. For rules inside it, its devices have to be apart with `rules`")
            for key in ("src_ip", "dest_ip", "src_mac"):
                v = r.options.get(key, [])
                for item in v if isinstance(v, list) else [v]:
                    if not (isinstance(item, str) and item.startswith("@")):
                        continue
                    if item[1:] not in people | dialled:
                        raise ValueError(f"rule {r.id}: {key} names unknown client {item!r}")
                    if key == "src_mac" and self.peers(item):
                        raise ValueError(f"rule {r.id}: {item[1:]} dials in through the VPN and has no MAC address. Name it in src_ip")
                    if item[1:] in dialled and r.options.get(key[:-3]) not in (self.vpn.name, "*"):
                        raise ValueError(f"rule {r.id}: {item[1:]} is in the VPN, so {key[:-3]} has to be {self.vpn.name}")
                    if isinstance(r, Redirect) and key != "src_mac" and item[1:] in people - clients:
                        raise ValueError(f"rule {r.id}: a port leads to one client, not to the group {item[1:]!r}")
        ids = [r.id for r in [*self.firewall.rules, *self.firewall.redirects]]
        if len(ids) != len(set(ids)):
            raise ValueError("rule and redirect ids must be unique")
        ha = self.integrations.homeassistant
        if ha:
            if ha.client not in {c.name for c in self.clients}:
                raise ValueError(f"homeassistant.client {ha.client!r} is not a client")
            for n in ha.report_unknown:
                if n not in nets:
                    raise ValueError(f"homeassistant.report_unknown: unknown network {n!r}")
            ids = {r.id for r in self.firewall.rules}
            for c in ha.counters:
                if c.rule not in ids:
                    raise ValueError(f"counter {c.topic}: no rule {c.rule!r}")
        return self

    def _vpn(self, nets: set[str]) -> None:
        v = self.vpn
        if v.name in nets or v.name in TAKEN:
            raise ValueError(f"vpn: {v.name!r} is already a network")
        for n in self.networks:
            if v.address.network.overlaps(n.address.network):
                raise ValueError(f"vpn: {v.address.network} overlaps {n.name}")
        seen: dict = {v.address.ip: "the router"}
        for what, items in (("name", [p.name for p in v.peers]), ("key", [p.public_key for p in v.peers])):
            if len(set(items)) != len(items):
                raise ValueError(f"vpn: two peers have the same {what}")
        for p in v.peers:
            ip = v.address.network.network_address + p.host
            if ip not in v.address.network or ip == v.address.network.broadcast_address:
                raise ValueError(f"vpn peer {p.name}: {ip} is not a host address in the VPN")
            if ip in seen:
                raise ValueError(f"vpn peer {p.name}: {ip} is already {seen[ip]}'s")
            seen[ip] = p.name

    def _exits(self, nets: set[str]) -> None:
        people = {c.name for c in self.clients} | {g.name for g in self.groups if not self.peers(g.name)}
        tunnels = {v.name for v in (self.vpn, self.links) if v}
        for i, e in enumerate(self.exits):
            if e.name in nets | tunnels | TAKEN | {"lo", "loopback"} or e.name in {x.name for x in self.exits[:i]}:
                raise ValueError(f"exit {e.name}: the name is taken")
            for w in [*e.who, *e.without]:
                if not (w[1:] in people if w.startswith("@") else w in nets and w in e.who):
                    raise ValueError(f"exit {e.name}: there is no {w.lstrip('@')!r}")
            if both := set(e.who) & set(e.without):
                raise ValueError(f"exit {e.name}: {sorted(both)[0].lstrip('@')} is both in it and left out")
            for x in self.exits[:i]:
                if x.enabled and e.enabled and (both := set(e.who) & set(x.who)):
                    raise ValueError(f"{sorted(both)[0].lstrip('@')} cannot go out through both {x.name} and {e.name}")

    def exit_of(self, client: Client) -> Exit | None:
        """The way out of a client: its own, else its group's, else its network's."""
        on, groups = [e for e in self.exits if e.enabled], {f"@{g.name}" for g in self.groups if client.name in g.members}
        for names in ({f"@{client.name}"}, groups, {client.network}):
            for e in on:
                if names & set(e.without):
                    return None
                if names & set(e.who):
                    return e
        return None

    def exit_of_network(self, name: str) -> Exit | None:
        return next((e for e in self.exits if e.enabled and name in e.who), None)

    def _links(self, nets: set[str]) -> None:
        l = self.links
        if l.name in nets | TAKEN or self.vpn and l.name == self.vpn.name:
            raise ValueError(f"links: {l.name!r} is already a network")
        if self.vpn and l.port == self.vpn.port:
            raise ValueError(f"links: port {l.port} is already the VPN's")
        if gone := set(l.share) - nets:
            raise ValueError(f"links: unknown network {sorted(gone)[0]!r}")
        for what, items in (("name", [p.name for p in l.peers]), ("key", [p.public_key for p in l.peers]), ("domain", [p.domain for p in l.peers if p.domain])):
            if len(set(items)) != len(items):
                raise ValueError(f"links: two places have the same {what}")
        taken = [(n.address.network, f"our network {n.name}") for n in self.networks]
        if self.vpn:
            taken.append((self.vpn.address.network, "our VPN"))
        taken += [(r.target, f"the route to {r.target}") for r in self.routes if r.target.prefixlen]
        for p in l.peers:
            if p.domain == self.dns.domain:
                raise ValueError(f"{p.name}: its names end in .{p.domain} like ours, so nobody could tell them apart")
            for n in p.networks:
                if not n.prefixlen:
                    raise ValueError(f"{p.name}: a network there, not the whole internet")
                if other := next((x for net, x in taken if n.overlaps(net)), None):
                    raise ValueError(f"{p.name}: {n} is also {other}. One of the two needs other addresses")
                taken.append((n, f"at {p.name}"))

    def _addresses(self) -> None:
        """Names, MACs and addresses unique; fixed addresses outside the pools."""
        for what, items in [("client", [c.name for c in self.clients]),
                            ("client MAC", [m for c in self.clients for m in c.all_macs]),
                            ("device", [d.name for d in self.devices]),
                            ("wlan", [w.id for w in self.wifi.wlans] if self.wifi else [])]:
            dup = {x for x in items if items.count(x) > 1}
            if dup:
                raise ValueError(f"{what} used twice: {sorted(dup)}")
        for i, n in enumerate(self.networks):
            net = n.address.network
            if n.address.ip in (net.network_address, net.broadcast_address):
                raise ValueError(f"network {n.name}: {n.address} is not an address a router can have")
            if n.dhcp and not (1 <= n.dhcp.start < net.num_addresses - 1 and n.dhcp.limit >= 1):
                raise ValueError(f"network {n.name}: its DHCP pool is not in {net}")
            for other in self.networks[:i]:
                if net.overlaps(other.address.network):
                    raise ValueError(f"network {n.name}: {net} overlaps {other.name}")
        taken: dict[ipaddress.IPv4Address, str] = {
            n.address.ip: f"the gateway in {n.name}" for n in self.networks}

        def claim(ip, who, net):
            if ip not in net.address.network or ip in (net.address.network.network_address,
                                                       net.address.network.broadcast_address):
                raise ValueError(f"{who}: {ip} is not a host address in {net.name}")
            if ip in taken:
                raise ValueError(f"{who}: {ip} is already {taken[ip]}")
            if net.pool and net.pool[0] <= ip <= net.pool[1]:
                raise ValueError(f"{who}: {ip} is in the DHCP pool of {net.name}")
            taken[ip] = who

        for ip in self.detection.decoys:
            net = next((n for n in self.networks if ip in n.address.network), None)
            if not net:
                raise ValueError(f"decoy {ip} is in none of the networks")
            claim(ip, f"decoy {ip}", net)
        for c in self.clients:
            claim(ipaddress.IPv4Address(self.client_ip(c.name)), f"client {c.name}",
                  self.network(c.network))
        mgmt = self.network(self.management_network)
        if sum(1 for d in self.devices if d.stands_in) > 1:
            raise ValueError("only one access point can take over for the router")
        for d in self.devices:
            if d.is_gateway:
                if ipaddress.IPv4Address(d.address) != mgmt.address.ip:
                    raise ValueError(f"{d.name}: a gateway's address is {mgmt.name}'s router "
                                     f"address, {mgmt.router_ip}")
                continue
            claim(ipaddress.IPv4Address(d.address), f"device {d.name}", mgmt)
            if not any(p.untagged == mgmt.name for p in d.ports.values()):
                raise ValueError(f"{d.name}: no port carries {mgmt.name} untagged")

    def network(self, name: str) -> Network:
        return next(n for n in self.networks if n.name == name)

    def client(self, name: str) -> Client:
        return next(c for c in self.clients if c.name == name)

    @property
    def counts(self) -> bool:
        """The gateway counts who uses how much: for the history or for a time limit."""
        return self.history.usage or any(x.minutes for x in self.limits)

    @property
    def notes_names(self) -> bool:
        """The gateway writes down which names are looked up, until the controller has read them."""
        return bool(self.history.names) or self.detection.names

    @property
    def ranked(self) -> bool:
        """Some traffic goes before other, on a line that is shaped."""
        return self.priority != Priority() and any(q.enabled and q.qdisc == "cake" for w in self.gateway.lines.values() if (q := w.sqm))

    def people(self, who: str) -> list[Client]:
        """The clients behind `@client` or `@group`."""
        return [self.client(n) for n in self._behind(who) if not n.startswith(DIALS)]

    def peers(self, who: str) -> list[VpnPeer]:
        """The devices of the VPN behind `@vpn:peer` or `@group`."""
        names = [n.removeprefix(DIALS) for n in self._behind(who) if n.startswith(DIALS)]
        return [p for n in names for p in (self.vpn.peers if self.vpn else []) if p.name == n]

    def _behind(self, who: str) -> list[str]:
        name = who.lstrip("@")
        return next((g.members for g in self.groups if g.name == name), [name])

    def addresses(self, who: str) -> list[str]:
        """Theirs, wherever they are."""
        return [*(self.client_ip(c.name) for c in self.people(who)), *(self.peer_ip(p) for p in self.peers(who))]

    def peer_ip(self, p: VpnPeer) -> str:
        return str(self.vpn.address.network.network_address + p.host)

    @property
    def movers(self) -> list[Client]:
        """Who can be known by a password of its own, whatever MAC address it
        comes with (lcc.moves)."""
        wlans = [w for w in self.wifi.wlans if w.ppsk] if self.wifi else []
        nets = {w.network for w in wlans}
        return [c for c in self.clients if c.network in nets or any(w.assign_network for w in wlans)]

    _learned: dict[str, list[str]] = PrivateAttr(default_factory=dict)     # client → addresses (lcc.moves)

    def macs_of(self, c: Client) -> list[str]:
        """All it is known by, with what was learned since. For whoever looks
        at what happens; what is written to a device goes by `all_macs`."""
        return [*c.all_macs, *self._learned.get(c.name, ())]

    def client_ip(self, name: str) -> str:
        c = self.client(name)
        net = self.network(c.network).address.network
        return str(net.network_address + c.host)

    def device(self, name: str) -> Device:
        got = next((d for d in self.devices if d.name == name), None)
        if got is None:
            raise KeyError(f"no device {name!r}")
        return got

    _stood: Device | None = PrivateAttr(None)

    @property
    def stood(self) -> Device | None:
        """The router that is gone, if this is the site as `stood_in` made it."""
        return self._stood

    @property
    def spare(self) -> Device | None:
        """Who takes over while the router does not answer."""
        return next((d for d in self.devices if d.stands_in), None)

    def stood_in(self, keep: bool = False) -> Site:
        """The site as it is while the spare one is the router. The real one is
        left out, or with `keep` just another device."""
        s = self.spare
        turned = s.model_copy(update={"role": "gateway", "wan": s.stands_in, "stands_in": None})
        rest = [d.model_copy(update={"role": "ap", "wan": None, "wan2": None}) if d.is_gateway else d
                for d in self.devices if d.name != s.name and (keep or not d.is_gateway)]
        out = self.model_copy(update={"devices": [turned, *rest]})
        out._stood = self.gateway
        return out

    def _linked(self) -> None:
        """Everybody in the mesh has to meet on one channel that stays."""
        m = self.wifi.mesh if self.wifi else None
        if m is None:
            return
        if m.band not in self.wifi.radios:
            raise ValueError(f"mesh: there is no radio for {m.band}")
        for x in m.devices:
            if x not in {d.name for d in self.devices}:
                raise ValueError(f"mesh: unknown device {x!r}")
            if self.device(x).is_switch:
                raise ValueError(f"mesh: {x} is a switch and has no radio")
        channel = self.wifi.radios[m.band].channel
        if channel == "auto":
            raise ValueError("The access points that are linked by radio need one fixed channel, automatic does not work there")
        if m.band == "5g" and channel in RADAR:
            raise ValueError(f"The access points that are linked by radio would lose each other on channel {channel} when there is a radar; take 36 to 48, or from 149")
        for d in self.devices:
            own = d.radio_settings.get(m.band)
            if self.meshed(d.name) and own and (own.off or own.channel not in (None, channel)):
                raise ValueError(f"{d.name} is linked by radio, so its radio has to be on and on channel {channel}, like the others")

    def meshed(self, device: str) -> Mesh | None:
        """The radio link this device is part of."""
        m = self.wifi.mesh if self.wifi else None
        return m if m and not self.device(device).is_switch and (not m.devices or device in m.devices) else None

    def sent_by(self, device: str | None = None) -> list[Wlan]:
        """The Wi-Fis a device sends; without a name, all of them."""
        every = self.wifi.wlans if self.wifi else []
        if device is None:
            return list(every)
        return [] if any(d.name == device and d.is_switch for d in self.devices) else [w for w in every if not w.devices or device in w.devices]

    @property
    def gateway(self) -> Device:
        return next(d for d in self.devices if d.is_gateway)

    @property
    def own_radius(self) -> bool:
        """Whether anything asks the gateway's own RADIUS server."""
        return self.radius is not None and (bool(self.radius.clients) or any(
            w.enterprise and not w.radius for w in (self.wifi.wlans if self.wifi else [])) or any(d.asks_own for d in self.devices))

    def rule(self, ident: str) -> Rule:
        return next(r for r in self.firewall.rules if r.id == ident)
