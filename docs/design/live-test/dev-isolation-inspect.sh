#!/bin/bash
# READ-ONLY inspection of the dev manager container's network exposure on KMS.
# It changes nothing: no iptables/ip6tables rule is added, flushed or edited, and it never
# touches the production manager, NPMplus or the live KMS firewall.
# It then PRINTS a proposed DOCKER-USER ruleset for the operator to review. NOT EXECUTED by Claude.
#
# usage: dev-isolation-inspect.sh [container] [npm-ip] [agent-ip ...]
set -u
C=${1:-aa-dev-manager}; NPM=${2:-10.0.10.115}; shift 2 2>/dev/null || true
AGENTS=${*:-10.0.1.170 10.0.1.175 10.0.1.180 10.0.1.185}
echo "== container and published ports"; docker port "$C"
echo "== networks"; docker inspect -f '{{range $n,$v := .NetworkSettings.Networks}}{{$n}} ip4={{$v.IPAddress}} ip6={{$v.GlobalIPv6Address}} gw={{$v.Gateway}}{{"\n"}}{{end}}' "$C"
IP4=$(docker inspect -f '{{range .NetworkSettings.Networks}}{{.IPAddress}}{{end}}' "$C")
CPORT=$(docker inspect -f '{{range $p,$b := .NetworkSettings.Ports}}{{if $b}}{{$p}}{{"\n"}}{{end}}{{end}}' "$C" | head -1 | cut -d/ -f1)
echo "container ipv4=$IP4 published container port=$CPORT"
echo "== bridge definition"; docker network inspect "$(docker inspect -f '{{range $n,$v := .NetworkSettings.Networks}}{{$n}}{{end}}' "$C")" -f '{{json .IPAM.Config}} ipv6={{.EnableIPv6}}'; echo
echo "== DOCKER-USER (v4, v6) and the DNAT rules for the published port"
iptables -S DOCKER-USER 2>&1; ip6tables -S DOCKER-USER 2>&1
iptables -t nat -S DOCKER 2>&1 | grep -E "$CPORT|$IP4" ; ip6tables -t nat -S DOCKER 2>&1 | grep -E "$CPORT" || echo "(no IPv6 DNAT for the port)"
echo "== listeners for the published port"; ss -lntp 2>/dev/null | grep -E ":8082\b" || true
echo "== leftover AA-DNS-DEV chain (must be absent after the earlier removal)"; iptables -S 2>&1 | grep AA-DNS-DEV || echo none
SUBNET=$(docker network inspect "$(docker inspect -f '{{range $n,$v := .NetworkSettings.Networks}}{{$n}}{{end}}' "$C")" -f '{{range .IPAM.Config}}{{.Subnet}} {{end}}' | awk '{print $1}')
cat <<RULES

== PROPOSED (printed only; review, then apply by hand). DOCKER-USER sees traffic AFTER DNAT:
# inserted in this order; each with a comment so it is removable and idempotent (use -C before -I)
iptables -I DOCKER-USER 1 -s $SUBNET -m conntrack --ctstate ESTABLISHED,RELATED -m comment --comment aa-dev -j RETURN
iptables -I DOCKER-USER 1 -d $SUBNET -m conntrack --ctstate ESTABLISHED,RELATED -m comment --comment aa-dev -j RETURN
iptables -I DOCKER-USER 3 -s $NPM -d $IP4 -p tcp --dport $CPORT -m comment --comment aa-dev -j RETURN
RULES
for a in $AGENTS; do echo "iptables -I DOCKER-USER 4 -s $IP4 -d $a -p tcp --dport 8443 -m comment --comment aa-dev -j RETURN"; done
cat <<RULES
# resolver and registry: add only the addresses the container really uses (look at 'docker logs'); otherwise they are denied.
iptables -A DOCKER-USER -s $SUBNET -m comment --comment aa-dev-drop -j DROP
iptables -A DOCKER-USER -d $SUBNET -m comment --comment aa-dev-drop -j DROP
# IPv6: if the network has IPv6 or the port is published on [::], the same set is needed with ip6tables; otherwise confirm it is disabled above.
# Rollback: delete every rule carrying the aa-dev / aa-dev-drop comments.
RULES
