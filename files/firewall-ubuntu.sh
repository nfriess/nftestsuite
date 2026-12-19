#!/bin/sh
#
# The example firewall of files/firewall.sh, for a general Linux host (e.g.
# Debian or Ubuntu) instead of OpenWRT.  Run it as root (the nftestsuite
# script runs as root with 'sudo: true'):
#
#   sh /tmp/firewall-linux.sh [start]   - setupFirewall hook
#   sh /tmp/firewall-linux.sh stop      - cleanupFirewall hook
#
# The rules for the test networks are the same as in files/firewall.sh.  The
# differences:
#
# - Everything arriving on an interface that is not a test network's veth is
#   accepted, whatever it is called (enp6s18, eth0, wlan0, ...).  On OpenWRT
#   that is br-lan; a Linux host's management interface has no fixed name,
#   and dropping it would cut the SSH connection nftestsuite runs over (and
#   lock you out of the host).  So the test networks' device-side veths
#   (local.ifname in the test suite configuration) must start with "test",
#   as testlan and testwan do, or the TEST_IFACES pattern below must be
#   changed to match them.  That rule is added before the INPUT policy is set
#   to DROP, so the host stays reachable even if a later rule fails.
# - No OpenWRT firewall (fw4) to stop.
# - "stop" puts the host back the way it was before "start", assuming it had
#   no iptables rules of its own: it removes all the rules, sets every policy
#   to ACCEPT and restores IP forwarding to what it was.
#
# Like files/firewall.sh it flushes every iptables table, so do not use it
# on a host whose own iptables rules (e.g. ufw's or Docker's) must stay.

set -e

# iptables interface pattern for the test networks' device-side veths
TEST_IFACES='test+'
# IP forwarding as it was before "start", restored by "stop"
SAVED_FORWARDING=/run/nftestsuite-firewall-forwarding

flush_all() {
	for table in filter nat mangle raw; do
		iptables -t "$table" -F 2>/dev/null || true
		iptables -t "$table" -X 2>/dev/null || true
	done
	for table in filter mangle raw; do
		ip6tables -t "$table" -F 2>/dev/null || true
		ip6tables -t "$table" -X 2>/dev/null || true
	done
}

case "${1:-start}" in
start) ;;
stop)
	# Policies first, so nothing is dropped while the rules go
	for chain in INPUT OUTPUT FORWARD; do
		iptables -P "$chain" ACCEPT
		ip6tables -P "$chain" ACCEPT
	done
	flush_all
	if [ -f "$SAVED_FORWARDING" ]; then
		read -r ipv4 ipv6 <"$SAVED_FORWARDING"
		echo "$ipv4" >/proc/sys/net/ipv4/ip_forward
		echo "$ipv6" >/proc/sys/net/ipv6/conf/all/forwarding
		rm -f "$SAVED_FORWARDING"
	fi
	echo "Firewall removed: no iptables rules, all policies ACCEPT"
	exit 0
	;;
*)
	echo "Usage: $0 [start|stop]" >&2
	exit 2
	;;
esac

# Save IP forwarding as it is before the first start (a second start, e.g.
# after a run with --prevent-cleanup, must not save the value set below)
if [ ! -f "$SAVED_FORWARDING" ]; then
	echo "$(cat /proc/sys/net/ipv4/ip_forward) $(cat /proc/sys/net/ipv6/conf/all/forwarding)" >"$SAVED_FORWARDING"
fi

# Start from a clean slate.  Policies are ACCEPT until the rules that keep
# the host reachable are in place.
iptables -P INPUT ACCEPT
ip6tables -P INPUT ACCEPT
flush_all

# Loopback, and everything not from a test network: the host's management
# interface(s), including the SSH connection nftestsuite runs over
iptables -A INPUT -i lo -j ACCEPT
iptables -A INPUT ! -i "$TEST_IFACES" -j ACCEPT
ip6tables -A INPUT -i lo -j ACCEPT
ip6tables -A INPUT ! -i "$TEST_IFACES" -j ACCEPT

iptables -P INPUT DROP
iptables -P OUTPUT ACCEPT
iptables -P FORWARD DROP

iptables -t nat -P PREROUTING ACCEPT
iptables -t nat -P POSTROUTING ACCEPT

iptables -A FORWARD -m conntrack --ctstate RELATED,ESTABLISHED -j ACCEPT
iptables -A FORWARD -i testlan -o testwan -p tcp --dport 22 -j ACCEPT
iptables -A FORWARD -i testlan -o testwan -p tcp --dport 80 -j ACCEPT
iptables -A FORWARD -i testlan -o testwan -p tcp --dport 443 -j ACCEPT
iptables -A FORWARD -i testlan -o testwan -p tcp --dport 1234 -j ACCEPT
# Multicast test (conf/testcases/20-multicast.yaml): the stream 239.1.2.3 udp/5000
# from the wan host into lan (routed by smcrouted, see files/smcroute.conf)
iptables -A FORWARD -i testwan -o testlan -s 1.2.3.5 -d 239.1.2.3 -p udp --dport 5000 -j ACCEPT
# ICMP test (conf/testcases/30-icmp.yaml): pings from lan to wan are allowed
# (and masqueraded, below), pings from wan into lan are dropped, and pings
# from wan to the router itself are rejected
iptables -A FORWARD -i testlan -o testwan -p icmp --icmp-type echo-request -j ACCEPT
iptables -A FORWARD -i testwan -o testlan -p icmp --icmp-type echo-request -j DROP
iptables -A INPUT -i testwan -p icmp --icmp-type echo-request -j REJECT --reject-with icmp-admin-prohibited
# Broadcast test (conf/testcases/40-broadcast.yaml): broadcasts from lan to the
# router are accepted on udp/9999 and rejected on udp/9998.  The kernel never
# sends an ICMP error about a broadcast, so the REJECT behaves like a DROP:
# the sender sees nothing (a timeout).
iptables -A INPUT -i testlan -p udp --dport 9999 -j ACCEPT
iptables -A INPUT -i testlan -p udp --dport 9998 -j REJECT --reject-with icmp-port-unreachable

iptables -t nat -A POSTROUTING -o testwan -j MASQUERADE

echo 1 > /proc/sys/net/ipv4/ip_forward

# IPv6 (ip6tables).  No NAT: lan's addresses (fd00:10:1::/64) reach wan
# unchanged.  The same policies and allowed services as for IPv4 above.
ip6tables -P INPUT DROP
ip6tables -P OUTPUT ACCEPT
ip6tables -P FORWARD DROP

# ICMPv6 that IPv6 cannot work without (RFC 4890): neighbour discovery (IPv6's
# ARP) and router discovery.  These never leave the link they are sent on.
ip6tables -A INPUT -p icmpv6 --icmpv6-type neighbour-solicitation -j ACCEPT
ip6tables -A INPUT -p icmpv6 --icmpv6-type neighbour-advertisement -j ACCEPT
ip6tables -A INPUT -p icmpv6 --icmpv6-type router-solicitation -j ACCEPT
ip6tables -A INPUT -p icmpv6 --icmpv6-type router-advertisement -j ACCEPT
# Replies, and ICMPv6 errors (e.g. "packet too big") about allowed connections
ip6tables -A FORWARD -m conntrack --ctstate RELATED,ESTABLISHED -j ACCEPT
ip6tables -A FORWARD -i testlan -o testwan -p tcp --dport 22 -j ACCEPT
ip6tables -A FORWARD -i testlan -o testwan -p tcp --dport 80 -j ACCEPT
ip6tables -A FORWARD -i testlan -o testwan -p tcp --dport 443 -j ACCEPT
ip6tables -A FORWARD -i testlan -o testwan -p tcp --dport 1234 -j ACCEPT
# IPv6 test: the firewall itself refuses tcp/25 from lan to wan (a TCP reset
# back to the sender); anything else not allowed above, e.g. tcp/445, is
# dropped by the policy
ip6tables -A FORWARD -i testlan -o testwan -p tcp --dport 25 -j REJECT --reject-with tcp-reset
# ICMPv6 test (conf/testcases/30-icmp.yaml): pings from lan to wan are allowed,
# pings from wan into lan are dropped, and pings from wan to the router itself
# are rejected
ip6tables -A FORWARD -i testlan -o testwan -p icmpv6 --icmpv6-type echo-request -j ACCEPT
ip6tables -A FORWARD -i testwan -o testlan -p icmpv6 --icmpv6-type echo-request -j DROP
ip6tables -A INPUT -i testwan -p icmpv6 --icmpv6-type echo-request -j REJECT --reject-with icmp6-adm-prohibited

echo 1 > /proc/sys/net/ipv6/conf/all/forwarding
