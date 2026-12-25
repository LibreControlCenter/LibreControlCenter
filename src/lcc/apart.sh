#!/bin/sh
# Who is isolated on this device: nobody hears from them any more, neither the
# internet nor another network nor, where it can be done, whoever is beside them.
# They keep their address, so that they can still be seen.
#   sh -s [<mac>/<seconds> ...] [port:<name>/<seconds> ...]
# It is always the whole list, and it runs out by itself. In tables of its own:
# neither an apply nor a restart of the firewall touches them.
STATE=/var/run/lcc-apart
el='' ports=' '
for x in "$@"; do
	case "$x" in
	port:*) x=${x#port:}; ports="$ports$x " ;;
	*) el="$el${el:+, }${x%/*} timeout ${x#*/}s" ;;
	esac
done
now() { cut -d. -f1 /proc/uptime; }
mkdir -p "$STATE"

# A port that only leads to them is switched off: what a switch chip passes on by itself
# never comes by a firewall. Whoever watches it switches it on again, also without the controller.
for f in "$STATE"/port-*; do
	[ -e "$f" ] || continue
	p=${f##*/port-}
	case "$ports" in *" $p/"*) ;; *) rm -f "$f"; ip link set dev "$p" up ;; esac
done
for x in $ports; do
	p=${x%/*}
	[ -e "/sys/class/net/$p" ] || continue
	watched=; [ -e "$STATE/port-$p" ] && watched=1
	echo $(($(now) + ${x#*/})) > "$STATE/port-$p"
	ip link set dev "$p" down
	# shellcheck disable=SC2016
	[ "$watched" ] || sh -c 'while sleep 20; do
		end=$(cat "$1" 2>/dev/null) || exit
		[ "$(cut -d. -f1 /proc/uptime)" -lt "$end" ] || { rm -f "$1"; ip link set dev "$2" up; exit; }
	done' lcc-apart "$STATE/port-$p" "$p" > /dev/null 2>&1 < /dev/null &
done

{ nft add table inet lcc_apart; nft delete table inet lcc_apart; } 2> /dev/null
{ nft add table bridge lcc_apart; nft delete table bridge lcc_apart; } 2> /dev/null
if [ -z "$el" ]; then
	[ "$ports" != ' ' ] || rm -rf "$STATE"
	echo "done"; exit
fi
nft -f - <<EOF || { echo "nft does not take it"; exit 1; }
table inet lcc_apart {
	set who { type ether_addr; flags timeout; elements = { $el }; }
	chain input {
		type filter hook input priority -6;
		ether saddr @who udp dport { 67, 547 } accept
		ether saddr @who limit rate 1/second log prefix "lcc isolated: "
		ether saddr @who drop
	}
	chain forward {
		type filter hook forward priority -6;
		ether saddr @who limit rate 1/second log prefix "lcc isolated: "
		ether saddr @who drop
	}
}
EOF
# Between two ports, or from the air to the cable. Without kmod-nft-bridge there is none.
nft -f - 2> /dev/null <<EOF
table bridge lcc_apart {
	set who { type ether_addr; flags timeout; elements = { $el }; }
	chain forward {
		type filter hook forward priority -10;
		ether saddr @who udp dport 67 accept
		ether daddr @who udp sport 67 accept
		ether saddr @who drop
		ether daddr @who drop
	}
}
EOF
# A connection handed to the fast path never comes by here again; reloading the firewall brings it back.
! nft list flowtables 2> /dev/null | grep -q flowtable || fw4 -q reload
echo "done"
