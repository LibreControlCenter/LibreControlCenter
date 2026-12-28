"""What a line of a device's log means, in a sentence.

A device writes for whoever programmed it, and six lines for one phone that
joins. One of them becomes the sentence, the others are routine: they are kept
and can be looked at, but nobody has to read past them. A line that nobody
here knows is never routine, it is shown as it is.

`{sta}` in a pattern is a client, `{at}` a Wi-Fi of the device, `{ip}` an
address: they become the names they have today. The page has the sentences in
other languages (`web/next/de-said.js`), so what is filled in goes there apart.
"""

from __future__ import annotations

import base64
import binascii
import hashlib
import re
from collections.abc import Callable, Iterable
from functools import cache
from typing import Any

PARTS = {"sta": r"(?P<sta>(?:[0-9a-f]{2}:){5}[0-9a-f]{2})", "at": r"(?P<at>[\w.-]+)", "ip": r"(?P<ip>[0-9a-fA-F.:]+?)"}

# (program, line, sentence, what is told with it, how bad: "" | "warn" | "bad")
KNOWN: list[tuple[str, str, str, str, str]] = [
    ("hostapd", r"{at}: AP-STA-CONNECTED {sta}(?: .*)?", "{sta} joined the {wifi} Wi-Fi", "{band}", ""),
    ("hostapd", r"{at}: AP-STA-DISCONNECTED {sta}", "{sta} left the {wifi} Wi-Fi", "{band}", ""),
    ("hostapd", r"{at}: AP-STA-POSSIBLE-PSK-MISMATCH {sta}", "{sta} tried a wrong password for the {wifi} Wi-Fi", "{band}", "warn"),
    ("hostapd", r"(?:{at}: )?STA {sta} PSK/passphrase no longer valid - disconnect", "{sta} was sent away: its Wi-Fi password is not valid any more", "", "warn"),
    ("hostapd", r"{at}: AP-ENABLED", "The {wifi} Wi-Fi is on the air", "{band}", ""),
    ("hostapd", r"{at}: AP-DISABLED", "The {wifi} Wi-Fi is off the air", "{band}", ""),
    ("hostapd", r"{at}: nl80211: kernel reports: key addition failed", "The radio did not take a key for the {wifi} Wi-Fi", "{band}", "warn"),
    ("dropbear", r"Pubkey auth succeeded for '(?P<user>[^']+)' with \S+ key (?P<key>SHA256:\S+) from {ip}:\d+", "SSH login from {ip}", "with the key {key}", ""),
    ("dropbear", r"Password auth succeeded for '(?P<user>[^']+)' from {ip}:\d+", "SSH login from {ip}", "with a password", ""),
    ("dropbear", r"Bad password attempt for '(?P<user>[^']+)' from {ip}:\d+", "Wrong SSH password from {ip}", "as {user}", "warn"),
    ("dropbear", r"Login attempt for nonexistent user from {ip}:\d+", "SSH login from {ip} as somebody who does not exist", "", "warn"),
    ("dropbear", r"Exit before auth.*? from <{ip}:\d+>.*", "SSH from {ip} ended without a login", "", ""),
    ("odhcpd", r"No default route present, setting ra_lifetime to 0!", "No IPv6 from the internet side", "the networks only have their own IPv6 addresses", "warn"),
    ("lcc-apply", r"kept: .*", "Settings applied, everything works", "", ""),
    ("lcc-apply", r"nothing: .*", "Nothing to apply, it was like that already", "", ""),
    ("lcc-apply", r"reload: Restarting what changed: (?P<what>.+)", "Restarted for new settings: {what}", "", ""),
    ("lcc-apply", r"packages: Installing (?P<what>.+)", "Installing {what}", "", ""),
    ("lcc-command|ucode", r"Connection error: Connection Refused: not authorised\.", "Home Assistant's MQTT refused the login", "", "bad"),
    ("lcc-command|ucode", r"Error: Host is unreachable", "Home Assistant's MQTT did not answer", "", "bad"),
    ("lcc-bridge", r"the broker cannot be reached.*", "Home Assistant's MQTT did not answer", "", "bad"),
    ("lcc-bridge", r"the broker is back", "Home Assistant's MQTT answers again", "", ""),
    ("banIP.*", r"add IP '{ip}' to local blocklist", "{ip} is on the threat blocking's own list for good", "after failed logins; it only counts on the internet side", "warn"),
    ("banIP.*", r"add IP '{ip}' \(cnt: \d+, expiry: (?!0\))(?P<time>\w+)\) to blocklist.*", "{ip} is on the threat blocking's own list for {time}",
     "after failed logins; it only counts on the internet side", "warn"),
    ("banIP.*", r"skip feed '(?P<what>[^']+)', no valid auth-key set", "Blocklist {what} is not used: it needs a key", "", "warn"),
    ("banIP.*", r"finish banIP processing", "Blocklists loaded", "", ""),
    ("nlbwmon", r"Unable to dump conntrack: .*|Netlink receive failure: .*", "The usage per client missed a moment", "", "warn"),
    ("", r"(?:\S+ \S+ )?(?P<port>(?:lan|wan|eth)\d*): Link is Up - (?P<speed>[\d.]+)(?P<unit>[MG])bps/(?P<duplex>\w+).*", "Port {port} is connected", "{speed} {unit}bit/s", ""),
    ("", r"(?:\S+ \S+ )?(?P<port>(?:lan|wan|eth)\d*): Link is Down", "Port {port} is not connected any more", "", ""),
    ("lcc-intrusion", r"(?P<what>\d+) rules", "Looking for {what} known attacks", "", ""),
]
# What stands beside one of those, or says nothing to anybody but its programmer.
ROUTINE: list[tuple[str, str]] = [
    ("dropbear", r"Child connection from .*|Exit \([^)]*\) from .*"),
    ("hostapd", r"{at}: STA {sta} (?:IEEE 802\.11|WPA|RADIUS|MLME|IEEE 802\.1X): .*|{at}: (?:EAPOL-4WAY-HS-COMPLETED|BSS-TM-RESP|WFA-GEN-CAPAB|STA-OPMODE-\S+|Prune association for) .*"),
    ("hostapd", r"{at}: (?:interface state .*|ACS-\S+.*|CTRL-EVENT-TERMINATING ?)|(?:Reloaded settings|Set new config|Add bss|Remove bss|Remove interface|Restart interface|Reload all|Set MLD|Configuration file:|ACS:|nl80211: deinit) ?.*"),
    ("hostapd", r"rmdir\[ctrl_interface=.*\]: Permission denied|nl80211: Failed to remove interface \S+ from bridge .*|20/40 MHz operation not permitted .*|Fallback to 20 MHz"),
    ("wpa_supplicant", r"(?:Set new config|Set MLD|Start pending MLD) ?.*"),
    ("usteer", r"station {sta} .*|band steering station .*|Kick canceled .*|(?:Connecting to|Creating) local node .*|Found nl80211 phy .*"),
    ("netifd", r"Network device '[^']+' link is (?:up|down)|radio_\S+ \(\d+\): wifi-scripts: .*"),
    ("", r"br-lan: port \d+\([^)]+\) entered \w+ state|(?:\S+ \S+ )?\S+(?: \(unregistering\))?: (?:entered|left) (?:promiscuous|allmulticast) mode|kmodloader: .*"),
    ("", r"https-dns-proxy \[\d+\]: .*✓+"),
    ("dnsmasq-dhcp", r"DHCP(?:DISCOVER|OFFER|REQUEST|ACK|INFORM|RELEASE)\(.*|read /.*"),
    ("dnsmasq", r"read /.*|exiting on receipt of SIGTERM"),
    ("lcc-apply", r"(?:look|files|backup|check|confirm|packages): .*"),
    ("lcc-check", r"looking"), ("lcc-bridge", r"started|watching .*"), ("lcc-command|ucode", r"Error: The connection was refused\."),
    ("banIP.*", r"(?:start|finish) .*|banIP default feed file loaded .*|add IP '.*' \(cnt: .*"),
    ("nlbwmon", r"The netlink receive buffer size .*|by the kernel\. .*|at least \d+ .*"),
    ("upgrade", r"Saving config files\.\.\."),
]
# What lcc-reload calls the parts it restarts, for a reader.
PIECES = {"wireless": "Wi-Fi", "dhcp": "addresses and names", "intrusion": "attack detection", "cut": "who is kept out", "banip": "threat blocking", "lists": "the daily fetching of lists", "asks": "the look whether names are found",
          "bridge": "Home Assistant", "own": "LCC's own parts", "service:nlbwmon": "usage counting", "service:https-dns-proxy": "encrypted DNS"}
# Why a client is gone, in a line beside the one that says so.
WHY = [("due to inactivity", "no answer any more"), ("local deauth request", "sent away by the device")]
# Clients that lcc-check makes to look at the networks from inside.
OWN = re.compile(r"\blcca?\d+\b|\b02:6c:63(?::[0-9a-f]{2}){3}\b")
# With fast roaming the key is there before the client is. The radio does not take it
# then, and gets it again a moment later: nothing went wrong if the client came.
EARLY = re.compile(r"([\w.-]+): nl80211: kernel reports: key addition failed$")
CAME = re.compile(r"([\w.-]+): AP-STA-CONNECTED ")
STAMP = re.compile(r"^\[\s*\d+\.\d+\]\s*")


def _made(pattern: str) -> re.Pattern:
    seen = set()

    def part(m: re.Match) -> str:                   # the second of a kind in one pattern needs no name
        again, _ = m[1] in seen, seen.add(m[1])
        return re.sub(r"\?P<\w+>", "?:", PARTS[m[1]]) if again else PARTS[m[1]]
    return re.compile(re.sub(r"\{(sta|at|ip)\}", part, pattern))


_KNOWN = [(re.compile(who), _made(line), say, more, bad) for who, line, say, more, bad in KNOWN]
_ROUTINE = [(re.compile(who), _made(line)) for who, line in ROUTINE]


def fingerprints(keys: Iterable[str]) -> dict[str, str]:
    """What dropbear calls the keys we let in → the name that stands behind each."""
    out = {}
    for k in keys:
        try:
            _, body, *name = k.split(None, 2)
            out["SHA256:" + base64.b64encode(hashlib.sha256(base64.b64decode(body, validate=True)).digest()).decode().rstrip("=")] = name[0] if name else ""
        except (ValueError, binascii.Error):
            continue
    return out


@cache
def _of(source: str) -> tuple[list, list]:
    """The patterns for what this program writes: a device has a few dozen programs and a hundred thousand lines."""
    return ([(line, say, more, bad) for who, line, say, more, bad in _KNOWN if who.fullmatch(source)],
            [line for who, line in _ROUTINE if who.fullmatch(source)])


def _find(source: str, text: str) -> tuple | None:
    return next(((m, say, more, bad) for line, say, more, bad in _of(source)[0] if (m := line.fullmatch(text))), None)


def routine(source: str, text: str, own_key: str = "") -> bool:
    """Whether nobody needs to see the line. `own_key`: the controller's, which comes in every minute."""
    text = STAMP.sub("", text)
    if OWN.search(text) or own_key and own_key in text:
        return True
    return not _find(source, text) and any(line.fullmatch(text) for line in _of(source)[1])


def sentence(source: str, text: str, name: Callable[[str], str], wifi: Callable[[str], tuple[str, str]], keys: dict[str, str]) -> dict[str, Any] | None:
    """{"say", "more", "with", "bad", "sta"} of a line, or None for one that nobody here knows.
    `name`: of a MAC or an address. `wifi`: (its name, its band) for an interface."""
    if not (found := _find(source, STAMP.sub("", text))):
        return None
    m, say, more, bad = found
    got = {k: v or "" for k, v in m.groupdict().items()}
    sta = got.get("sta", "")
    for k in ("sta", "ip"):
        if k in got:
            got[k] = name(got[k]) or got[k]
    if "at" in got:
        got["wifi"], got["band"] = wifi(got.pop("at"))
        more = more if got["band"] else ""
    if "key" in got and not (label := keys.get(got["key"])):
        got.pop("key")
        more = "with a key that nobody here knows"
    elif "key" in got:
        got["key"] = label
    if "what" in got:
        got["what"] = ", ".join(PIECES.get(w, w) for w in got["what"].split())
    used = set(re.findall(r"\{(\w+)\}", say + more))
    return {"say": say, "more": more, "with": {k: v for k, v in got.items() if k in used}, "bad": bad, "sta": sta}


def filled(said: dict[str, Any]) -> str:
    """All of a sentence, for who searches."""
    return f"{said['say']} {said['more']}".format(**said["with"]).strip()
