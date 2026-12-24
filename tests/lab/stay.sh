#!/bin/sh
# Runs on the lab's router: somebody who is in the Wi-Fi and stays there, and
# comes back when sent away. Beside the one of probe.sh, on the same radio.
#   stay.sh <ssid> <key> [busy]   → "in" as soon as it is
PHY=$(for p in /sys/class/ieee80211/*; do readlink "$p/device" | grep -q 'hwsim2$' && echo "${p##*/}"; done)
ip netns list | grep -q '^c' || { ip netns add c; iw phy "$PHY" set netns name c; }
[ -n "$PHY" ] || PHY=$(ip netns exec c iw phy | sed -n 's/^Wiphy //p' | head -1)
ip netns exec c iw phy "$PHY" interface add w9 type managed
ip netns exec c ip link set w9 address 02:00:00:00:00:77
ip netns exec c ip link set w9 up
printf 'network={\n\tssid="%s"\n\tscan_ssid=1\n\tkey_mgmt=SAE\n\tsae_password="%s"\n\tieee80211w=2\n}\n' "$1" "$2" > /tmp/stay.conf
ip netns exec c wpa_supplicant -i w9 -c /tmp/stay.conf > /tmp/stay.log 2>&1 < /dev/null &
for i in $(seq 40); do grep -q CTRL-EVENT-CONNECTED /tmp/stay.log && { echo in; [ "$3" != busy ] || busy=1; break; }; sleep 1; done
# With something to say, as every phone has, it soon notices that it was dropped.
[ "$busy" ] && { ip netns exec c ip addr add 10.77.10.240/24 dev w9; ip netns exec c ping -q -I w9 10.77.10.1 > /dev/null 2>&1 < /dev/null & exit; }
grep -q CTRL-EVENT-CONNECTED /tmp/stay.log ||
tail -n 5 /tmp/stay.log
