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

iptables -A INPUT -i br-lan -j ACCEPT
iptables -A OUTPUT -o br-lan -j ACCEPT
iptables -A FORWARD -m conntrack --ctstate RELATED,ESTABLISHED -j ACCEPT
iptables -A FORWARD -i testlan -o testwan -p tcp --dport 22 -j ACCEPT
iptables -A FORWARD -i testlan -o testwan -p tcp --dport 80 -j ACCEPT
iptables -A FORWARD -i testlan -o testwan -p tcp --dport 443 -j ACCEPT
iptables -A FORWARD -i testlan -o testwan -p tcp --dport 1234 -j ACCEPT

iptables -t nat -A POSTROUTING -o testwan -j MASQUERADE

echo 1 > /proc/sys/net/ipv4/ip_forward
