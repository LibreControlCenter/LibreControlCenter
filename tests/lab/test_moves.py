"""A phone that joins with a password of its own under a new address, on a
real router: hostapd, dnsmasq and the firewall have to agree at once."""
import json
import re
import time

from . import vm
from .test_lab import home  # noqa: F401

PHONE = {"mac": "02:11:11:11:11:01", "network": "visitors", "host": 50}
# w: a phone, d: another one. `join <who> <MAC>` says which address it got.
RADIO = r"""
cat > /tmp/phone.sh <<'X'
who=$1 mac=$2 key=$3
if ! ip netns list | grep -qw w; then
	PHY=$(for p in /sys/class/ieee80211/*; do readlink "$p/device" | grep -q 'hwsim2$' && echo "${p##*/}"; done)
	ip netns add w; iw phy "$PHY" set netns name w
	for x in w d; do ip netns exec w iw phy "$(ip netns exec w ls /sys/class/ieee80211 | head -n 1)" interface add "$x" type managed; done
fi
n() { ip netns exec w "$@"; }
[ -f /tmp/$who.pid ] && kill "$(cat /tmp/$who.pid)" 2>/dev/null && sleep 1
rm -f /tmp/$who.pid /tmp/$who.got /tmp/$who.log
[ "$mac" ] || exit 0
n ip addr flush dev "$who"; n ip link set "$who" down; n ip link set "$who" address "$mac"; n ip link set "$who" up
printf 'network={\n\tssid="Demo-Visitors"\n\tscan_ssid=1\n\tscan_freq=5180\n\tkey_mgmt=WPA-PSK\n\tpsk="%s"\n}\n' "$key" > /tmp/$who.conf
ip netns exec w wpa_supplicant -i "$who" -c /tmp/$who.conf > /tmp/$who.log 2>&1 < /dev/null &
echo $! > /tmp/$who.pid
for i in $(seq 150); do [ "$(n cat /sys/class/net/$who/operstate)" = up ] && break; sleep 0.1; done
printf '#!/bin/sh\n[ "$1" = bound ] && ip addr add "$ip/24" dev "$interface" && ip link set "$interface" up && echo "$ip" > /tmp/%s.got\nexit 0\n' "$who" > /tmp/$who.sh; chmod +x /tmp/$who.sh
n udhcpc -i "$who" -n -q -t 5 -T 1 ${4:+-x hostname:$4} -s /tmp/$who.sh > /dev/null 2>&1
cat /tmp/$who.got 2>/dev/null || { echo nothing; tail -n 5 /tmp/$who.log; }
X
"""


def join(r, who, mac, key="", name=""):
    return r.ssh(f"sh /tmp/phone.sh {who} '{mac}' '{key}' {name}", 60, check=False).strip()


def stands(r):
    """set → addresses, in both tables."""
    return {f"{t} {m[1]}": set(re.findall(r"(?:[0-9a-f]{2}:){5}[0-9a-f]{2}", m[2])) for t in ("lcc", "fw4")
            for m in re.finditer(r"set (\w+) \{(.*?)\n\t\}", r.ssh(f"nft list table inet {t}", check=False), re.S)}


def until(what, seconds=60):
    end = time.time() + seconds
    while not (got := what()) and time.time() < end:
        time.sleep(1)
    return got


def test_a_phone_with_a_new_address_every_day(home):
    r, new = home.router, [f"02:22:22:22:22:0{i}" for i in range(10)]
    home.api("POST", "/changes", {"message": "lab", "ops": [
        {"op": "put", "collection": "clients", "key": "phone", "value": PHONE},
        {"op": "put", "collection": "rules", "key": "phone_rule", "value": {"options": {"name": "Phone", "src": "visitors", "src_mac": "@phone", "dest": "lan", "proto": "tcp", "dest_port": 8123, "target": "ACCEPT"}}},
        {"op": "section", "section": "limits", "value": [{"who": "@phone", "down_kbit": 20000, "up_kbit": 5000}]}]})
    j = home.apply()
    assert j["state"] == "ok", j["log"][-1500:]
    c = home.api("POST", "/credentials", {"kind": "password", "name": "Anna", "wlan": "visitors"})
    assert c["failed"] == {}
    assert home.api("PATCH", f"/credentials/{c['id']}", {"client": "phone"})["failed"] == {}
    home.api("POST", "/who", {"do": "pause", "macs": [PHONE["mac"]], "minutes": 30})
    r.ssh(RADIO)
    why = lambda: r.ssh("cat /etc/lcc/movers /var/run/lcc-hosts/hosts /var/run/lcc-moves; grep -E '^(mine|is|not)' /etc/lcc/credentials; pgrep -af moves.uc; logread | grep -E 'dnsmasq-dhcp|AP-STA|moves' | tail -25", check=False)  # noqa: E731
    everywhere = lambda mac: [n for n, macs in stands(r).items() if PHONE["mac"] in macs and mac not in macs]     # noqa: E731
    mine = lambda: [n for n, macs in stands(r).items() if PHONE["mac"] in macs]     # noqa: E731

    # The controller is off. The router does it alone.
    home.kill()
    for mac in new[:2]:
        assert join(r, "w", mac, c["password"]) == "10.77.30.50", why()
        assert until(lambda: not everywhere(mac), 5), (everywhere(mac), stands(r), why())
    assert {"lcc paused", "lcc known"} < set(mine()) and {n.split("_")[0] for n in mine()} > {"lcc mac", "fw4 mac"}, stands(r)      # the rule and the limit
    # A start of the firewall takes nothing away.
    r.ssh("fw4 -q reload; /etc/lcc/cut.sh reset")
    assert not everywhere(new[1]), stands(r)
    # Whoever is isolated stays that (apart.sh), and who_* is only the controller's.
    r.ssh(f"""nft -f - <<'X'
table inet lcc_apart {{ set who {{ type ether_addr; flags timeout; elements = {{ {PHONE['mac']} timeout 600s }}; }}; set who_anna {{ type ether_addr; flags timeout; elements = {{ {PHONE['mac']} timeout 600s }}; }}; }}
X
ucode /etc/lcc/moves.uc""")
    apart = r.ssh("nft list table inet lcc_apart; nft delete table inet lcc_apart")
    assert apart.count(new[1]) == 1 and re.search(new[1] + r" timeout \S+ expires", apart), apart
    # Another one at the same time is not the same phone.
    assert join(r, "d", new[2], c["password"]) not in ("10.77.30.50", "nothing"), why()
    assert new[2] not in stands(r)["lcc paused"]
    join(r, "d", "")

    # The controller is back, and nobody was a stranger.
    home.serve()
    def seen():
        return next((x for x in home.api("GET", "/live").get("clients", []) if x["mac"] == new[1]), None)
    assert until(lambda: (seen() or {}).get("name") == "phone", 90), (seen(), why())
    assert seen()["moved"]
    assert not [e for e in home.api("GET", "/events") if e["kind"] == "new" and new[1] in str(e)], home.api("GET", "/events")
    assert home.api("GET", "/pending")["changes"] == []
    assert until(lambda: new[1] in r.ssh("grep '^is ' /etc/lcc/credentials", check=False)), why()
    # That one is not it.
    assert home.api("POST", "/moves", {"mac": new[0], "client": "phone", "is_it": False}) == {"failed": {}}
    assert new[0] not in set().union(*stands(r).values()), (stands(r), why())

    # What somebody does to that address later stays.
    home.api("POST", "/who", {"do": "pause", "macs": [new[0]], "minutes": 30})
    r.ssh("ucode /etc/lcc/moves.uc")
    assert new[0] in stands(r)["lcc paused"] and new[0] not in stands(r)["lcc known"]

    # Power fails, the controller is gone, and it comes with yet another one.
    home.kill()
    r.power_cut()
    r.settled()
    r.ssh(RADIO)
    assert join(r, "w", new[3], c["password"]) == "10.77.30.50", why()
    assert until(lambda: not everywhere(new[3]), 5), (everywhere(new[3]), stands(r), why())


def test_home_assistant_hears_of_one_phone(home):
    """Under each address it is the client with the one from the settings, and
    somebody who changes the address does not leave."""
    r, broker, new = home.router, vm.Broker(), [f"02:22:22:22:22:1{i}" for i in range(2)]
    own = "demo/gw/client/" + PHONE["mac"].replace(":", "")
    state = lambda: json.loads(broker.got.get(own) or "{}").get("state")      # noqa: E731
    why = lambda: (broker.order[-25:], r.ssh("logread -e lcc-bridge | tail; cat /var/run/lcc-moves", check=False))      # noqa: E731
    try:
        ha = home.api("GET", "")["integrations"]
        home.api("PUT", "/sections/integrations", ha | {"homeassistant": ha["homeassistant"] | {"mqtt_port": broker.port}})
        home.api("POST", "/changes", {"message": "lab", "ops": [{"op": "put", "collection": "clients", "key": "phone", "value": PHONE}]})
        home.change(gw={"mqtt_broker": f"{vm.WAN}.2"})
        j = home.apply()
        assert j["state"] == "ok", j["log"][-1500:]
        c = home.api("POST", "/credentials", {"kind": "password", "name": "Anna", "wlan": "visitors"})
        assert home.api("PATCH", f"/credentials/{c['id']}", {"client": "phone"})["failed"] == {}
        r.ssh(RADIO)
        assert until(lambda: "demo/gw/status" in broker.got), why()
        home.kill()
        for mac in new:
            assert join(r, "w", mac, c["password"]) == "10.77.30.50", why()
            assert until(lambda: state() == "home", 15), why()
        # The second one is it now; what is still said about the first changes nothing.
        time.sleep(5)
        assert state() == "home" and not [t for t in broker.got if any(t.endswith(m.replace(":", "")) for m in new)], why()
        assert json.loads(broker.got["demo/gw/event/connect"])["name"] == "phone", broker.got
        join(r, "w", "")
        assert until(lambda: state() == "not_home", 30), why()
    finally:
        broker.close()
