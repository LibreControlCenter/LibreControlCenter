#!/bin/sh
# Does Snort see what a client does?   sh -s <network> <vlan> <address of a server> <path>
# As a client of its own on the bridge, like the check after an apply
# (lcc-check): what the router asks for itself never goes past Snort. The one
# request is harmless, and Snort's rule only looks at the name of the page.
# Says "client <its address>", "asked", "found <Snort's line>" and "done".
net=$1 v=$2 url=$3 path=$4
exec 9> /tmp/lcc-trial.lock
flock -n 9 || exit 1                  # one at a time
a=lcc1999 ns=lcc-trial
d=$(mktemp -d)
mac=02:6c:63:$(cut -d: -f5,6 /sys/class/net/br-lan/address):7f
plug() { ubus call "network.interface.$net" "$1" "{\"name\":\"$a\",\"vlan\":[\"$v:u*\"]}" > /dev/null 2>&1; }
out() { plug remove_device; ip link del "$a"; ip netns del "$ns"; nft delete element inet lcc known "{ $mac }"; } > /dev/null 2>&1
in_it() { ip netns exec "$ns" "$@"; }
trap 'out; rm -rf "$d"' EXIT
out

host=${url#http://}; host=${host%%/*}; port=${host##*:}; [ "$port" != "$host" ] || port=80
host=${host%:*}
case "$host" in
*[!0-9.]*) ip=$(nslookup "$host" 127.0.0.1 2>/dev/null | awk '/^Name:/ { n = 1 } n && /^Address/ { print $NF }' | grep -m 1 -E '^[0-9.]+$') ;;
*) ip=$host ;;
esac
[ "$ip" ] || { echo "no name"; echo "done"; exit; }

if ! { ip netns add "$ns" && ip link add "$a" type veth peer name "${a}c" && ip link set "${a}c" netns "$ns"; } 2> /dev/null; then
	echo "no tools"; echo "done"; exit
fi
in_it ip link set "${a}c" address "$mac"
in_it ip link set lo up; in_it ip link set "${a}c" up; ip link set "$a" up; plug add_device
nft add element inet lcc known "{ $mac }" 2> /dev/null         # where strangers wait for a yes
# shellcheck disable=SC2016
printf '#!/bin/sh\n[ "$1" != bound ] || echo "$ip ${mask:-24} $router" > %s\n' "$d/lease" > "$d/said"; chmod 700 "$d/said"
in_it udhcpc -i "${a}c" -f -n -q -t 15 -T 1 -s "$d/said" > /dev/null 2>&1
[ -s "$d/lease" ] || { echo "no address"; echo "done"; exit; }
read -r mine mask way < "$d/lease"
in_it ip addr add "$mine/$mask" dev "${a}c"; in_it ip route add default via "${way%% *}"
echo "client $mine"
# The client gets the same address every time, so the line of the last test may still be there.
line() { logread | grep "snort\[" | grep -F "} $mine:" | tail -n 1; }
old=$(line)
# Any answer will do, and one that is cut off as well.
in_it uclient-fetch -q -T 5 -O /dev/null "http://$ip:$port$path" > /dev/null 2>&1
echo "asked"
n=0
while [ $n -lt 10 ]; do
	got=$(line)
	[ -z "$got" ] || [ "$got" = "$old" ] || { echo "found ${got#*: }"; break; }
	sleep 1; n=$((n + 1))
done
echo "done"
