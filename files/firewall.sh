#!/bin/sh

set -e

iptables -F INPUT
iptables -F OUTPUT
iptables -F FORWARD

iptables -P INPUT DROP
iptables -P OUTPUT ACCEPT
iptables -P FORWARD DROP

iptables -t nat -F PREROUTING
iptables -t nat -F POSTROUTING

iptables -t nat -P PREROUTING ACCEPT
iptables -t nat -P POSTROUTING ACCEPT

# Loopback: the router's own services (e.g. dnsmasq on 127.0.0.1, used by apk)
iptables -A INPUT -i lo -j ACCEPT
iptables -A INPUT -i br-lan -j ACCEPT
iptables -A OUTPUT -o br-lan -j ACCEPT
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

iptables -t nat -A POSTROUTING -o testwan -j MASQUERADE

echo 1 > /proc/sys/net/ipv4/ip_forward

# IPv6 (ip6tables).  No NAT: lan's addresses (fd00:10:1::/64) reach wan
# unchanged.  The same policies and allowed services as for IPv4 above.
ip6tables -F INPUT
ip6tables -F OUTPUT
ip6tables -F FORWARD

ip6tables -P INPUT DROP
ip6tables -P OUTPUT ACCEPT
ip6tables -P FORWARD DROP

# Loopback: the router's own services (e.g. dnsmasq on ::1, used by apk)
ip6tables -A INPUT -i lo -j ACCEPT
ip6tables -A INPUT -i br-lan -j ACCEPT
ip6tables -A OUTPUT -o br-lan -j ACCEPT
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
# IPv6 test (conf/testcases/test1.yaml): the firewall itself refuses tcp/25
# from lan to wan (a TCP reset back to the sender); anything else not allowed
# above, e.g. tcp/445, is dropped by the policy
ip6tables -A FORWARD -i testlan -o testwan -p tcp --dport 25 -j REJECT --reject-with tcp-reset
# ICMPv6 test (conf/testcases/30-icmp.yaml): pings from lan to wan are allowed,
# pings from wan into lan are dropped, and pings from wan to the router itself
# are rejected
ip6tables -A FORWARD -i testlan -o testwan -p icmpv6 --icmpv6-type echo-request -j ACCEPT
ip6tables -A FORWARD -i testwan -o testlan -p icmpv6 --icmpv6-type echo-request -j DROP
ip6tables -A INPUT -i testwan -p icmpv6 --icmpv6-type echo-request -j REJECT --reject-with icmp6-adm-prohibited

echo 1 > /proc/sys/net/ipv6/conf/all/forwarding
