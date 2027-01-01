#!/bin/bash
# SPDX-License-Identifier: Apache-2.0
# Copyright (c) 2026 mp0rta and mqvpn contributors
# run_inner_ttl_test.sh — E2E test for the inner TTL / hop limit over real TUNs.
#
# LAN host L -- client C == tunnel == server S -- host E, IPv4 and IPv6 in the
# tunnel. C masquerades L behind its tunnel address. The tunnel is one link,
# and only a kernel that forwards a packet decrements it:
#   1. between the two tunnel addresses a packet arrives with the TTL it left
#      with (ping at 1 and 255, and TCP to port 179 with TTL 1 on both ends);
#   2. L -> E loses one at C and one at S, nothing in the tunnel, and the
#      reply the same;
#   3. a packet expires once, at the router where it reaches 1, and that
#      kernel's Time Exceeded gets back to the sender;
#   4. with FRR installed, a directly connected eBGP session between the
#      tunnel addresses (TTL 1, no ebgp-multihop, no ttl-security) reaches
#      Established and each end receives the other's one permitted route;
#      then the TTL that ebgp-multihop 2 and 3 send with is reported.
# Without FRR, part 4 is skipped; MQVPN_E2E_REQUIRE_FRR=1 makes that a failure.
#
# Usage: sudo ./run_inner_ttl_test.sh [path-to-mqvpn] [--log-level LEVEL]

set -e

source "$(dirname "$0")/sanitizer_check.sh"

SCRIPT_DIR="$(cd "$(dirname "$0")" && pwd)"
MQVPN=""
LOG_LEVEL="info"

while [ $# -gt 0 ]; do
    case "$1" in
        --log-level) LOG_LEVEL="$2"; shift 2 ;;
        *) [ -z "$MQVPN" ] && MQVPN="$1"; shift ;;
    esac
done

MQVPN="${MQVPN:-${SCRIPT_DIR}/../../build/mqvpn}"

if [ ! -f "$MQVPN" ]; then
    echo "error: mqvpn binary not found at $MQVPN"
    exit 1
fi
for tool in tcpdump python3 ss iptables ip6tables; do
    if ! command -v "$tool" >/dev/null 2>&1; then
        echo "error: $tool not found"
        exit 1
    fi
done

MQVPN="$(realpath "$MQVPN")"
WORK_DIR="$(mktemp -d)"

NS_L="vpn-lan-ttl"
NS_C="vpn-client-ttl"
NS_S="vpn-server-ttl"
NS_E="vpn-host-ttl"
L="ip netns exec $NS_L"
C="ip netns exec $NS_C"
S="ip netns exec $NS_S"
E="ip netns exec $NS_E"
BGPD=/usr/lib/frr/bgpd

SERVER_PID=""
CLIENT_PID=""
CAP_PIDS=""
AUX_PIDS=""
SANITIZER_FAIL=0
FAIL=0

cleanup() {
    echo ""
    echo "Cleaning up..."
    kill $CAP_PIDS $AUX_PIDS 2>/dev/null || true
    stop_and_check_sanitizer "$CLIENT_PID" "client" \
        "${WORK_DIR}/client.log" || SANITIZER_FAIL=1
    stop_and_check_sanitizer "$SERVER_PID" "server" \
        "${WORK_DIR}/server.log" || SANITIZER_FAIL=1
    sleep 1
    for ns in "$NS_L" "$NS_C" "$NS_S" "$NS_E"; do
        ip netns del "$ns" 2>/dev/null || true
    done
    if [ -n "${MQVPN_E2E_LOG_DIR:-}" ]; then
        mkdir -p "$MQVPN_E2E_LOG_DIR"
        cp "${WORK_DIR}/client.log" "${MQVPN_E2E_LOG_DIR}/inner-ttl-client.log" 2>/dev/null || true
        cp "${WORK_DIR}/server.log" "${MQVPN_E2E_LOG_DIR}/inner-ttl-server.log" 2>/dev/null || true
    fi
    rm -rf "$WORK_DIR"
    if [ "$SANITIZER_FAIL" -ne 0 ]; then
        echo "FAIL: sanitizer errors detected"
        exit 1
    fi
}
trap cleanup EXIT

for ns in "$NS_L" "$NS_C" "$NS_S" "$NS_E"; do
    ip netns del "$ns" 2>/dev/null || true
done

PSK=$("$MQVPN" --genkey 2>/dev/null)
openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:prime256v1 \
    -keyout "${WORK_DIR}/server.key" -out "${WORK_DIR}/server.crt" \
    -days 365 -nodes -subj "/CN=mqvpn-ttl-test" 2>/dev/null

for ns in "$NS_L" "$NS_C" "$NS_S" "$NS_E"; do
    ip netns add "$ns"
    ip netns exec "$ns" ip link set lo up
done
ip link add tt-l0 type veth peer name tt-c1
ip link set tt-l0 netns "$NS_L"
ip link set tt-c1 netns "$NS_C"
ip link add tt-c0 type veth peer name tt-s0
ip link set tt-c0 netns "$NS_C"
ip link set tt-s0 netns "$NS_S"
ip link add tt-s1 type veth peer name tt-e0
ip link set tt-s1 netns "$NS_S"
ip link set tt-e0 netns "$NS_E"
$L ip addr add 192.168.50.2/24 dev tt-l0
$L ip -6 addr add fd00:50::2/64 dev tt-l0 nodad
$C ip addr add 192.168.50.1/24 dev tt-c1
$C ip -6 addr add fd00:50::1/64 dev tt-c1 nodad
$C ip addr add 192.168.111.1/24 dev tt-c0
$S ip addr add 192.168.111.2/24 dev tt-s0
$S ip addr add 172.16.0.1/24 dev tt-s1
$S ip -6 addr add fd00:172::1/64 dev tt-s1 nodad
$E ip addr add 172.16.0.2/24 dev tt-e0
$E ip -6 addr add fd00:172::2/64 dev tt-e0 nodad
$L ip link set tt-l0 up
$C ip link set tt-c1 up
$C ip link set tt-c0 up
$S ip link set tt-s0 up
$S ip link set tt-s1 up
$E ip link set tt-e0 up
$L ip route add default via 192.168.50.1
$L ip -6 route add default via fd00:50::1
$E ip route add 10.0.0.0/24 via 172.16.0.1
$E ip -6 route add fd00:abcd::/112 via fd00:172::1
$C sysctl -qw net.ipv4.ip_forward=1 net.ipv6.conf.all.forwarding=1
$S sysctl -qw net.ipv4.ip_forward=1 net.ipv6.conf.all.forwarding=1

$S "$MQVPN" \
    --mode server \
    --listen 192.168.111.2:4433 \
    --subnet 10.0.0.0/24 \
    --subnet6 fd00:abcd::/112 \
    --cert "${WORK_DIR}/server.crt" \
    --key "${WORK_DIR}/server.key" \
    --auth-key "$PSK" \
    --log-level "$LOG_LEVEL" >"${WORK_DIR}/server.log" 2>&1 &
SERVER_PID=$!
for _ in $(seq 50); do
    $S ss -lun "sport = :4433" | grep -q 4433 && break
    sleep 0.1
done

$C "$MQVPN" \
    --mode client \
    --server 192.168.111.2:4433 \
    --auth-key "$PSK" \
    --insecure \
    --log-level "$LOG_LEVEL" >"${WORK_DIR}/client.log" 2>&1 &
CLIENT_PID=$!

for _ in $(seq 60); do
    $C ip addr show mqvpn0 2>/dev/null | grep -q "inet6 fd00:abcd::2" && break
    sleep 0.25
done
$C ip route replace 172.16.0.2/32 dev mqvpn0
$C ip -6 route replace fd00:172::2/128 dev mqvpn0
# the server accepts only the client's own address as a source
$C iptables -t nat -A POSTROUTING -o mqvpn0 -j MASQUERADE
$C ip6tables -t nat -A POSTROUTING -o mqvpn0 -j MASQUERADE
up=0
for _ in $(seq 20); do
    if $L ping -c 1 -W 1 172.16.0.2 >/dev/null 2>&1 && $L ping -6 -c 1 -W 1 fd00:172::2 >/dev/null 2>&1; then
        up=1
        break
    fi
    sleep 0.25
done
if [ "$up" -ne 1 ]; then
    echo "FAIL: tunnel did not come up"
    tail -5 "${WORK_DIR}/client.log" "${WORK_DIR}/server.log"
    exit 1
fi
echo "PASS: tunnel up, IPv4 and IPv6, L reaches E"

# ── helpers ──

# cap_start <tag>: capture mqvpn0 at C and S and E's link until cap_stop
cap_start() {
    local spec ns dev
    CAP_TAG=$1
    CAP_PIDS=""
    for spec in "$NS_C mqvpn0" "$NS_S mqvpn0" "$NS_E tt-e0"; do
        set -- $spec
        # -Z root and the .pcap suffix: see run_icmp_errors_test.sh. Without
        # --immediate-mode the last second of packets is lost at cap_stop.
        ip netns exec "$1" tcpdump -Z root --immediate-mode -U -n -i "$2" \
            -w "${WORK_DIR}/${CAP_TAG}-${1}.pcap" 2>"${WORK_DIR}/${CAP_TAG}-${1}.tcpdump" &
        CAP_PIDS="$CAP_PIDS $!"
    done
    for ns in "$NS_C" "$NS_S" "$NS_E"; do
        for _ in $(seq 50); do
            grep -q "listening on" "${WORK_DIR}/${CAP_TAG}-${ns}.tcpdump" && break
            sleep 0.1
        done
    done
}

cap_stop() {
    sleep 0.3 # packets still on their way
    kill -INT $CAP_PIDS 2>/dev/null || true
    wait $CAP_PIDS 2>/dev/null || true
    CAP_PIDS=""
}

# seen <ns> <filter>: the TTLs / hop limits of the matching packets in that
# namespace's capture, as "63" or "62,63"; "none" if there are none
seen() {
    local out
    out=$(tcpdump -v -n -r "${WORK_DIR}/${CAP_TAG}-${1}.pcap" "$2" 2>/dev/null |
        grep -oE '^[0-9:.]+ IP6? \([^)]*(ttl|hlim) [0-9]+' | grep -oE '[0-9]+$' | sort -un | paste -sd, -)
    echo "${out:-none}"
}

count() { # <ns> <filter>
    tcpdump -n -r "${WORK_DIR}/${CAP_TAG}-${1}.pcap" "$2" 2>/dev/null | wc -l
}

# echo_req <family> <payload size>: BPF filter for the requests of the ping
# sent with that -s, which tells the probes apart
echo_req() {
    if [ "$1" = 4 ]; then
        echo "icmp[0] == 8 and ip[2:2] == $(($2 + 28))"
    else
        echo "icmp6 and ip6[40] == 128 and ip6[4:2] == $(($2 + 8))"
    fi
}

echo_rep() {
    if [ "$1" = 4 ]; then
        echo "icmp[0] == 0 and ip[2:2] == $(($2 + 28))"
    else
        echo "icmp6 and ip6[40] == 129 and ip6[4:2] == $(($2 + 8))"
    fi
}

time_exceeded() { # <family>
    if [ "$1" = 4 ]; then echo "icmp[0] == 11"; else echo "icmp6 and ip6[40] == 3"; fi
}

# a SYN and a SYN-ACK; tcp[] does not reach into IPv6
SYN4="tcp[13] == 2"
SYN6="ip6[53] == 2"
SYNACK4="tcp[13] == 18"
SYNACK6="ip6[53] == 18"

check() { # <description> <got> <want>
    if [ "$2" = "$3" ]; then
        echo "PASS: $1 ($2)"
    else
        echo "FAIL: $1 (got $2, want $3)"
        FAIL=1
    fi
}

# TCP on port 179 with TTL / hop limit 1 on every packet of both ends
TCP_PY='
import socket, sys
role, addr = sys.argv[1], sys.argv[2]
fam = socket.AF_INET6 if ":" in addr else socket.AF_INET
s = socket.socket(fam, socket.SOCK_STREAM)
s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
if fam == socket.AF_INET:
    s.setsockopt(socket.IPPROTO_IP, socket.IP_TTL, 1)
else:
    s.setsockopt(socket.IPPROTO_IPV6, socket.IPV6_UNICAST_HOPS, 1)
if role == "listen":
    s.bind((addr, 179))
    s.listen(4)
    while True:
        c, _ = s.accept()
        c.sendall(c.recv(16))
        c.close()
s.settimeout(3)
try:
    s.connect((addr, 179))
    s.sendall(b"ttl")
    print("ok" if s.recv(16) == b"ttl" else "no echo")
except OSError as e:
    print("failed: %s" % e)
'

SIZE=100
for fam in 4 6; do
    if [ "$fam" = 4 ]; then
        host=172.16.0.2 client=10.0.0.2 srv_tun=10.0.0.1 lan_gw=192.168.50.1 srv_wan=172.16.0.1
    else
        host=fd00:172::2 client=fd00:abcd::2 srv_tun=fd00:abcd::1 lan_gw=fd00:50::1 srv_wan=fd00:172::1
    fi

    # ── 1. between the tunnel addresses the TTL is kept ──
    cap_start "local$fam"
    for ttl in 1 255; do
        SIZE=$((SIZE + 1))
        $C ping -"$fam" -n -c 1 -W 2 -t "$ttl" -s "$SIZE" "$srv_tun" >/dev/null 2>&1 && ok=answered || ok=lost
        check "IPv$fam: ping C -> S with TTL $ttl" "$ok" answered
        eval "c2s_$ttl=$SIZE"
        SIZE=$((SIZE + 1))
        $S ping -"$fam" -n -c 1 -W 2 -t "$ttl" -s "$SIZE" "$client" >/dev/null 2>&1 && ok=answered || ok=lost
        check "IPv$fam: ping S -> C with TTL $ttl" "$ok" answered
        eval "s2c_$ttl=$SIZE"
    done
    $S python3 -c "$TCP_PY" listen "$srv_tun" &
    AUX_PIDS="$AUX_PIDS $!"
    $C python3 -c "$TCP_PY" listen "$client" &
    AUX_PIDS="$AUX_PIDS $!"
    for ns in "$NS_S" "$NS_C"; do
        for _ in $(seq 50); do
            [ -n "$(ip netns exec "$ns" ss -ltnH "sport = :179")" ] && break
            sleep 0.1
        done
    done
    check "IPv$fam: TCP to port 179, C -> S, TTL 1 on both ends" \
        "$($C python3 -c "$TCP_PY" connect "$srv_tun")" ok
    check "IPv$fam: TCP to port 179, S -> C, TTL 1 on both ends" \
        "$($S python3 -c "$TCP_PY" connect "$client")" ok
    cap_stop
    kill $AUX_PIDS 2>/dev/null || true
    wait $AUX_PIDS 2>/dev/null || true
    AUX_PIDS=""
    for ttl in 1 255; do
        eval "size=\$c2s_$ttl"
        check "IPv$fam: C -> S TTL $ttl as it arrives on S's TUN" \
            "$(seen "$NS_S" "$(echo_req "$fam" "$size")")" "$ttl"
        eval "size=\$s2c_$ttl"
        check "IPv$fam: S -> C TTL $ttl as it arrives on C's TUN" \
            "$(seen "$NS_C" "$(echo_req "$fam" "$size")")" "$ttl"
    done
    # SYNs and SYN-ACKs only: once a connection is closed the kernel sends
    # its last ACK itself, with the default TTL, not the socket's
    eval "hs=\"tcp port 179 and (\$SYN$fam or \$SYNACK$fam)\""
    check "IPv$fam: TTL of the TCP SYNs and SYN-ACKs on S's TUN" "$(seen "$NS_S" "$hs")" 1
    check "IPv$fam: TTL of the TCP SYNs and SYN-ACKs on C's TUN" "$(seen "$NS_C" "$hs")" 1

    # ── 2. forwarded: one hop per kernel, none in the tunnel ──
    cap_start "fwd$fam"
    SIZE=$((SIZE + 1))
    out=$($L ping -"$fam" -n -c 1 -W 2 -t 64 -s "$SIZE" "$host" 2>&1 || true)
    cap_stop
    req=$(echo_req "$fam" "$SIZE")
    rep=$(echo_rep "$fam" "$SIZE")
    check "IPv$fam: L -> E sent with 64, on C's TUN after C forwarded it" "$(seen "$NS_C" "$req")" 63
    check "IPv$fam: L -> E as it arrives on S's TUN" "$(seen "$NS_S" "$req")" 63
    check "IPv$fam: L -> E at E after S forwarded it" "$(seen "$NS_E" "$req")" 62
    check "IPv$fam: E's reply sent with 64, on S's TUN after S forwarded it" "$(seen "$NS_S" "$rep")" 63
    check "IPv$fam: E's reply as it arrives on C's TUN" "$(seen "$NS_C" "$rep")" 63
    check "IPv$fam: E's reply at L after C forwarded it" \
        "$(grep -oE 'ttl=[0-9]+' <<<"$out" || echo lost)" ttl=62

    # ── 3. a packet expires once, where it reaches 1 ──
    te=$(time_exceeded "$fam")
    hop=1
    for want in "$lan_gw" "$srv_tun"; do
        cap_start "exp$fam$hop"
        out=$($L ping -"$fam" -n -c 1 -W 2 -t "$hop" "$host" 2>&1 || true)
        cap_stop
        check "IPv$fam: L -> E with TTL $hop expires at hop $hop" \
            "$(grep -oE "From [0-9a-f.:]+ .*exceeded" <<<"$out" | awk '{ print $2 }' || true)" "$want"
        hop=$((hop + 1))
    done
    # hop 2's Time Exceeded, S's kernel's, crossed the tunnel once
    check "IPv$fam: one Time Exceeded for it on C's TUN" "$(count "$NS_C" "$te")" 1
    $L ping -"$fam" -n -c 1 -W 2 -t 3 "$host" >/dev/null 2>&1 && ok=answered || ok=lost
    check "IPv$fam: L -> E with TTL 3 reaches E" "$ok" answered
    out=$($E ping -"$fam" -n -c 1 -W 2 -t 1 "$client" 2>&1 || true)
    check "IPv$fam: E -> C with TTL 1 expires at S" \
        "$(grep -oE "From [0-9a-f.:]+ .*exceeded" <<<"$out" | awk '{ print $2 }' || true)" "$srv_wan"
    $E ping -"$fam" -n -c 1 -W 2 -t 2 "$client" >/dev/null 2>&1 && ok=answered || ok=lost
    check "IPv$fam: E -> C with TTL 2 reaches C" "$ok" answered
done

# ── 4. directly connected eBGP between the tunnel addresses (FRR) ──

# bgp_start <ns> <asn> <router id> <peer v4> <peer v6> <peer asn> <net4> <net6>
#           <peer net4> <peer net6>: announces its own net, accepts the peer's
bgp_start() {
    local d="${WORK_DIR}/frr-$1"
    mkdir -p "$d"
    cat >"$d/bgpd.conf" <<EOF
log file $d/bgpd.log
ip prefix-list OUT4 permit $7
ipv6 prefix-list OUT6 permit $8
ip prefix-list IN4 permit $9
ipv6 prefix-list IN6 permit ${10}
route-map OUT4 permit 10
 match ip address prefix-list OUT4
route-map OUT6 permit 10
 match ipv6 address prefix-list OUT6
route-map IN4 permit 10
 match ip address prefix-list IN4
route-map IN6 permit 10
 match ipv6 address prefix-list IN6
router bgp $2
 bgp router-id $3
 no bgp network import-check
 neighbor $4 remote-as $6
 neighbor $4 timers connect 2
 neighbor $5 remote-as $6
 neighbor $5 timers connect 2
 address-family ipv4 unicast
  network $7
  neighbor $4 route-map IN4 in
  neighbor $4 route-map OUT4 out
  no neighbor $5 activate
 exit-address-family
 address-family ipv6 unicast
  network $8
  neighbor $5 activate
  neighbor $5 route-map IN6 in
  neighbor $5 route-map OUT6 out
 exit-address-family
EOF
    # No zebra, nothing installed in the kernel, stays root inside the netns.
    # -z: a netns shares the filesystem, so without it bgpd finds the zebra
    # of an installed frr service, which knows nothing of these routes.
    ip netns exec "$1" "$BGPD" -Z -n -S -f "$d/bgpd.conf" -i "$d/bgpd.pid" \
        -z "$d/zserv.api" --vty_socket "$d" >"$d/bgpd.out" 2>&1 &
    AUX_PIDS="$AUX_PIDS $!"
}

vty() { # <ns> <command>...
    local ns=$1 args=()
    shift
    for c in "$@"; do args+=(-c "$c"); done
    ip netns exec "$ns" vtysh --vty_socket "${WORK_DIR}/frr-$ns" -d bgpd "${args[@]}" 2>/dev/null
}

# bgp_state <ns> <peer>: "Established 1" is the session up with one route in
bgp_state() {
    vty "$1" "show bgp neighbors $2 json" | python3 -c '
import json, sys
try:
    p = next(iter(json.load(sys.stdin).values()))
    afi = next(iter(p.get("addressFamilyInfo", {}).values()), {})
    print(p.get("bgpState"), afi.get("acceptedPrefixCounter"))
except Exception:
    print("unknown")
'
}

bgp_wait() { # <peer of S> <peer of C>: both sessions up with one route each
    local s c
    for _ in $(seq 60); do
        s=$(bgp_state "$NS_S" "$1")
        c=$(bgp_state "$NS_C" "$2")
        [ "$s" = "Established 1" ] && [ "$c" = "Established 1" ] && break
        sleep 0.5
    done
    echo "S: $s, C: $c"
}

if [ -x "$BGPD" ] && command -v vtysh >/dev/null 2>&1; then
    cap_start bgp
    bgp_start "$NS_S" 65001 10.0.0.1 10.0.0.2 fd00:abcd::2 65002 \
        192.0.2.0/24 2001:db8:1::/48 198.51.100.0/24 2001:db8:2::/48
    bgp_start "$NS_C" 65002 10.0.0.2 10.0.0.1 fd00:abcd::1 65001 \
        198.51.100.0/24 2001:db8:2::/48 192.0.2.0/24 2001:db8:1::/48
    want="S: Established 1, C: Established 1"
    check "eBGP over IPv4, directly connected (TTL 1)" "$(bgp_wait 10.0.0.2 10.0.0.1)" "$want"
    check "eBGP over IPv6, directly connected (hop limit 1)" \
        "$(bgp_wait fd00:abcd::2 fd00:abcd::1)" "$want"
    cap_stop
    # The session runs between the two bgpd, not through a TCP proxy: its
    # SYNs cross both TUNs with the TTL 1 bgpd gave them. (bgpd answers from
    # its listening socket, whose TTL it sets to 255.)
    for ns in "$NS_S" "$NS_C"; do
        check "eBGP: TTL of the IPv4 session's SYNs on $ns's TUN" \
            "$(seen "$ns" "ip and tcp port 179 and $SYN4")" 1
        check "eBGP: hop limit of the IPv6 session's SYNs on $ns's TUN" \
            "$(seen "$ns" "ip6 and tcp port 179 and $SYN6")" 1
    done
    echo "INFO: TTLs of the SYN-ACKs on S's TUN: IPv4" \
        "$(seen "$NS_S" "ip and tcp port 179 and $SYNACK4"), IPv6" \
        "$(seen "$NS_S" "ip6 and tcp port 179 and $SYNACK6")"
    check "eBGP: C's table has S's route" \
        "$(vty "$NS_C" "show bgp ipv4 unicast" | grep -c '192\.0\.2\.0/24' || true)" 1
    check "eBGP: S's table has C's route" \
        "$(vty "$NS_S" "show bgp ipv4 unicast" | grep -c '198\.51\.100\.0/24' || true)" 1

    # for comparison: what ebgp-multihop sends with
    for hops in 2 3; do
        cap_start "bgp$hops"
        vty "$NS_S" "configure terminal" "router bgp 65001" "neighbor 10.0.0.2 ebgp-multihop $hops" >/dev/null
        vty "$NS_C" "configure terminal" "router bgp 65002" "neighbor 10.0.0.1 ebgp-multihop $hops" >/dev/null
        sleep 1 # the change resets the session
        check "eBGP over IPv4 with ebgp-multihop $hops" "$(bgp_wait 10.0.0.2 10.0.0.1)" "$want"
        cap_stop
        echo "INFO: ebgp-multihop $hops: TTLs of the session's SYNs on S's TUN:" \
            "$(seen "$NS_S" "ip and tcp port 179 and $SYN4")"
    done
    kill $AUX_PIDS 2>/dev/null || true
    wait $AUX_PIDS 2>/dev/null || true
    AUX_PIDS=""
elif [ "${MQVPN_E2E_REQUIRE_FRR:-0}" = 1 ]; then
    echo "FAIL: FRR (bgpd, vtysh) is not installed"
    FAIL=1
else
    echo "SKIP: FRR (bgpd, vtysh) is not installed, eBGP not tested"
fi

if [ "$FAIL" -ne 0 ]; then
    echo "=== Inner TTL test FAILED ==="
    exit 1
fi
echo "=== Inner TTL test PASSED ==="
