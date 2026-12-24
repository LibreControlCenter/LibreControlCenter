#!/bin/sh
# Who else hands out addresses?   sh -s <network>:<vlan> ...
# As a client of its own on the bridge, like the check after an apply
# (lcc-check): what goes from port to port there is what a real client would
# hear. Only the router itself is kept from hearing the question.
# Says "<vlan> <server> <its MAC>" for each that answered, and "done".
set -f
exec 9> /tmp/lcc-ask.lock
flock -n 9 || exit 1                  # it is being asked already
d=$(mktemp -d)
mac=02:6c:63:$(cut -d: -f5,6 /sys/class/net/br-lan/address)

cat > "$d/said" <<'X'
#!/bin/sh
[ "$1" != bound ] || echo "$serverid $ip/${mask:-24}" > "$OUT"
X
chmod 700 "$d/said"

out() {
	ubus call "network.interface.$1" remove_device "{\"name\":\"lcca$2\",\"vlan\":[\"$2:u*\"]}"
	ip link del "lcca$2"
	ip netns del "lcc-ask$2"
} > /dev/null 2>&1

one() {
	net=$1 v=$2 a=lcca$2 ns=lcc-ask$2
	out "$net" "$v"
	if ! { ip netns add "$ns" && ip link add "$a" type veth peer name "${a}c" && ip link set "${a}c" netns "$ns"; }; then
		echo "$v ?"
		return
	fi
	in_it() { ip netns exec "$ns" "$@"; }
	in_it ip link set "${a}c" address "$mac:$(printf %02x "$3")"
	in_it ip link set lo up; in_it ip link set "${a}c" up; ip link set "$a" up
	ubus call "network.interface.$net" add_device "{\"name\":\"$a\",\"vlan\":[\"$v:u*\"]}" > /dev/null
	OUT=$d/$v; export OUT
	# 12 s: with protection against loops the first 8 lead nowhere.
	in_it udhcpc -i "${a}c" -f -n -q -t 12 -T 1 -s "$d/said" > /dev/null 2>&1
	[ -s "$OUT" ] || return
	read -r server ip < "$OUT"
	in_it ip addr add "$ip" dev "${a}c"
	in_it ping -c 1 -W 1 "$server" > /dev/null 2>&1
	echo "$v $server $(in_it cat /proc/net/arp | awk -v s="$server" '$1 == s { print $4 }')"
}

nft -f - <<X || exit 1
table inet lcc_ask
delete table inet lcc_ask
table inet lcc_ask {
	chain input {
		type filter hook input priority -300;
		ether saddr & ff:ff:ff:ff:ff:00 == $mac:00 ether saddr & 00:00:00:00:00:80 == 00:00:00:00:00:80 udp dport 67 drop
	}
}
X
n=128
for x; do
	(one "${x%%:*}" "${x#*:}" "$n" 2> /dev/null; out "${x%%:*}" "${x#*:}") &
	n=$((n + 1))
done
wait
nft delete table inet lcc_ask
rm -rf "$d"
echo "done"
