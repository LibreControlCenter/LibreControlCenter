"""The devices' log in sentences: what is said, what is routine, and that nothing unknown is hidden."""

from lcc.said import KNOWN, ROUTINE, filled, fingerprints, routine, sentence

PHONE = "02:00:00:00:00:30"
KEY = "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIAABAgMEBQYHCAkKCwwNDg8QERITFBUWFxgZGhscHR4f admin laptop"


def read(source, text, keys=None):
    return sentence(source, text, {PHONE: "Phone", "192.168.10.5": "Laptop"}.get, lambda at: {"phy0-ap0": ("office", "2.4 GHz")}.get(at, (at, "")), keys or {})


def told(source, text, keys=None):
    s = read(source, text, keys)
    return s["say"].format(**s["with"]), s["more"].format(**s["with"])


def test_one_join_is_one_sentence():
    lines = [f"phy0-ap0: STA {PHONE} IEEE 802.11: authenticated", f"phy0-ap0: STA {PHONE} IEEE 802.11: associated (aid 1)",
             f"phy0-ap0: AP-STA-CONNECTED {PHONE} keyid=x auth_alg=open", f"phy0-ap0: STA {PHONE} RADIUS: starting accounting session 880BC4ECFAF14873",
             f"phy0-ap0: STA {PHONE} WPA: pairwise key handshake completed (RSN)", f"phy0-ap0: EAPOL-4WAY-HS-COMPLETED {PHONE}"]
    shown = [x for x in lines if not routine("hostapd", x)]
    assert len(shown) == 1
    assert told("hostapd", shown[0]) == ("Phone joined the office Wi-Fi", "2.4 GHz")
    s = read("hostapd", shown[0])
    assert (s["say"], s["with"], s["bad"], s["sta"]) == ("{sta} joined the {wifi} Wi-Fi", {"sta": "Phone", "wifi": "office", "band": "2.4 GHz"}, "", PHONE)
    assert filled(s) == "Phone joined the office Wi-Fi 2.4 GHz"


def test_what_nobody_knows_is_shown_as_it_is():
    for source, text in (("hostapd", "phy0-ap0: something new"), ("", "[ 12.345678] Oops: 0000 [#1] SMP"), ("newthing", "started"), ("dnsmasq-dhcp", "no address range available for DHCP request via br-lan.10")):
        assert not routine(source, text)
        assert read(source, text) is None


def test_a_client_without_a_name_keeps_its_address():
    assert told("hostapd", "phy9-ap0: AP-STA-DISCONNECTED 02:00:00:00:00:99")== ("02:00:00:00:00:99 left the phy9-ap0 Wi-Fi", "")


def test_who_logged_in_over_ssh_and_with_which_key():
    keys = fingerprints([KEY, "not a key", "ssh-ed25519 %%% broken"])
    (mark, label), = keys.items()
    said = f"Pubkey auth succeeded for 'root' with ssh-ed25519 key {mark} from 192.168.10.5:40000"
    assert label == "admin laptop"
    assert told("dropbear", said, keys) == ("SSH login from Laptop", "with the key admin laptop")
    assert told("dropbear", said)[1] == "with a key that nobody here knows"
    assert routine("dropbear", said, own_key=mark) and not routine("dropbear", said)
    assert routine("dropbear", "Child connection from 192.168.10.5:40000")
    wrong = "Bad password attempt for 'root' from 192.168.10.9:40000"
    assert not routine("dropbear", wrong) and read("dropbear", wrong)["bad"] == "warn"


def test_the_controllers_own_test_clients_are_routine():
    assert routine("", "[170559.567873] br-lan: port 13(lcc3) entered disabled state")
    assert routine("netifd", "Network device 'lcca10' link is up")
    assert not routine("", "[1.5] mt7530-mdio mdio-bus:1f lan2: Link is Down")


def test_what_restarted_is_said_in_words():
    assert told("lcc-apply", "reload: Restarting what changed: wireless dhcp newpart")[0] == "Restarted for new settings: Wi-Fi, addresses and names, newpart"


def test_whom_the_threat_blocking_has_on_its_list():
    day = sentence("banIP-1.9.2-r6", "add IP '192.168.10.5' (cnt: 3, expiry: 24h) to blocklist.v4 Set", {"192.168.10.5": "nas"}.get, lambda i: (i, ""), {})
    assert (day["say"], day["with"]["ip"], day["with"]["time"]) == ("{ip} is on the threat blocking's own list for {time}", "nas", "24h")
    assert routine("banIP-1.9.2-r6", "add IP '192.168.10.5' (cnt: 1, expiry: 0) to blocklist.v4 Set")            # the next line says it


def test_a_sentence_wins_over_routine():
    """A line that says something may not disappear because a routine pattern fits it too."""
    assert not routine("banIP-1.9.2-r6", "finish banIP processing")
    assert told("banIP-1.9.2-r6", "skip feed 'x', no valid auth-key set")[0] == "Blocklist x is not used: it needs a key"
    assert KNOWN and ROUTINE
