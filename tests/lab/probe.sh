#!/bin/sh
# Runs on the lab's router: a client nobody has seen before joins the Wi-Fi,
# asks for an address, looks a name up and goes where it may and may not.
# Every line is "<what> ok" or "<what> no". Never an old connection: those
# survive what keeps new ones out.
#   probe.sh <url of "the internet"> [ssid key sae|psk|peap|tls network]
# With peap the key is <user>:<password>, with tls <user>; /tmp/lab.ca, .crt and
# .key are there already.
URL=$1; SSID=${2:-Demo}; KEY=${3:-demo-main-key}; HOW=${4:-sae}; NET=${5:-10.77.10}
say() { w=$1; shift; if "$@" >/dev/null 2>&1; then echo "$w ok"; else echo "$w no"; fi; }

PHY=$(for p in /sys/class/ieee80211/*; do readlink "$p/device" | grep -q 'hwsim2$' && echo "${p##*/}"; done)
ip netns list | grep -q '^c' || { ip netns add c; iw phy "$PHY" set netns name c; }
in_c() { ip netns exec c "$@"; }
[ -n "$PHY" ] || PHY=$(in_c iw phy | sed -n 's/^Wiphy //p' | head -1)
in_c ip link set lo up
come() {
in_c iw dev w0 del 2>/dev/null
in_c iw phy "$PHY" interface add w0 type managed
MAC=$(head -c 5 /dev/urandom | hexdump -e '5/1 ":%02x"'); in_c ip link set w0 address "02$MAC"
in_c ip link set w0 up
if [ "$HOW" = sae ]; then auth="key_mgmt=SAE
	sae_password=\"$KEY\"
	ieee80211w=2"; elif [ "$HOW" = psk ]; then auth="key_mgmt=WPA-PSK
	psk=\"$KEY\""; else auth="key_mgmt=WPA-EAP WPA-EAP-SHA256
	ieee80211w=1
	identity=\"${KEY%%:*}\"
	ca_cert=\"/tmp/lab.ca\""
	if [ "$HOW" = peap ]; then auth="$auth
	eap=PEAP
	phase2=\"auth=MSCHAPV2\"
	password=\"${KEY#*:}\""; else auth="$auth
	eap=TLS
	client_cert=\"/tmp/lab.crt\"
	private_key=\"/tmp/lab.key\""; fi
	fi
printf 'network={\n\tssid="%s"\n\tscan_ssid=1\n\t%s\n}\n' "$SSID" "$auth" > /tmp/c.conf
rm -f /tmp/c.log
# Not through in_c: $! has to be the program. The router runs one of its own,
# and ending that restarts the Wi-Fi.
ip netns exec c wpa_supplicant -i w0 -c /tmp/c.conf > /tmp/c.log 2>&1 </dev/null &
WPA=$!
}
come
joined=no tries=0
for i in $(seq 25); do grep -q CTRL-EVENT-CONNECTED /tmp/c.log 2>/dev/null && { joined=ok; break; }
	# The client's own driver would not: the router has not heard of it yet.
	if grep -q 'request to the driver failed' /tmp/c.log && ! grep -q REJECT /tmp/c.log && [ $tries -lt 3 ]; then
		tries=$((tries + 1)); kill $WPA; wait $WPA 2>/dev/null; echo "again: the client's driver refused"; come
	fi
	sleep 1
done
echo "join $joined"
gone() { kill $WPA 2>/dev/null; wait $WPA 2>/dev/null; in_c iw dev w0 del 2>/dev/null; rm -f /tmp/c.*; }
if [ $joined = no ]; then
	echo "why: $(grep -v DSCP /tmp/c.log | tail -n 6 | tr '\n' '|')"
	# Who is not in does not get anywhere, and trying takes most of a minute.
	for w in dhcp dns internet router; do echo "$w no"; done
	gone; exit
fi
cat > /tmp/c.dhcp <<'EOF'
#!/bin/sh
case "$1" in bound|renew)
	ip addr flush dev "$interface"; ip addr add "$ip/${mask:-24}" dev "$interface"
	ip route replace default via "$router" dev "$interface"; echo "$serverid" > /tmp/c.server ;;
esac
EOF
chmod +x /tmp/c.dhcp; 
say dhcp in_c udhcpc -i w0 -q -n -t 15 -T 2 -s /tmp/c.dhcp
[ -s /tmp/c.server ] && [ "$(cat /tmp/c.server)" != "$NET.1" ] && echo "why: address from $(cat /tmp/c.server)"
say dns in_c nslookup demo-gw.lan "$NET.1"
say internet in_c uclient-fetch -q -T 6 -O /dev/null "$URL"
# The first line of the router's SSH; what is dropped would wait for ever.
( in_c nc "$NET.1" 22 </dev/null > /tmp/c.ssh 2>/dev/null & N=$!; sleep 2; kill $N 2>/dev/null )
say router grep -q SSH /tmp/c.ssh
gone
