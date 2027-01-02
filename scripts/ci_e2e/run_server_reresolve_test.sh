#!/bin/bash
# SPDX-License-Identifier: Apache-2.0
# Copyright (c) 2026 mp0rta and mqvpn contributors
# run_server_reresolve_test.sh — the client follows its server's name
#
# The client is given a name. Everything runs with the kill switch on, which
# has to let the address in use through and nothing else.
#   1. the name has an IPv6 address first, where nobody answers: the client
#      connects over IPv4. Once on an unpinned path, once on a pinned one.
#   2. the server moves and the name with it: the next reconnect gets there
#   3. the server restarts on the same address while the name does not
#      resolve: the client uses the address it knows
#
# Topology:
#   client (192.168.100.1, 2001:db8:77::1) ── veth ── server (.2 and .3)
#
# Usage: sudo ./scripts/ci_e2e/run_server_reresolve_test.sh [path-to-mqvpn-binary]

set -e

source "$(dirname "$0")/sanitizer_check.sh"

SCRIPT_DIR="$(cd "$(dirname "$0")" && pwd)"
MQVPN="${1:-${SCRIPT_DIR}/../../build/mqvpn}"
if [ ! -f "$MQVPN" ]; then
    echo "error: mqvpn binary not found at $MQVPN"
    exit 1
fi
MQVPN="$(realpath "$MQVPN")"
WORK_DIR="$(mktemp -d)"

NS_SVR="vpn-server-rr"
NS_CLI="vpn-client-rr"
ETC_CLI="/etc/netns/${NS_CLI}" # `ip netns exec` mounts its files over /etc
NAME="vpn.mqvpn.test"
DEAD_V6="2001:db8:77::2"

# cleanup removes it, so it must not be somebody else's
if [ -e "$ETC_CLI" ]; then
    echo "error: $ETC_CLI exists; remove it if an earlier run left it"
    exit 1
fi

SERVER_PID=""
CLIENT_PID=""
CLIENT_LOG=""
SANITIZER_FAIL=0

cleanup() {
    echo ""
    echo "Cleaning up..."
    stop_and_check_sanitizer "$CLIENT_PID" "client" "$CLIENT_LOG" || SANITIZER_FAIL=1
    stop_and_check_sanitizer "$SERVER_PID" "server" "${WORK_DIR}/server.log" || SANITIZER_FAIL=1
    ip netns del "$NS_SVR" 2>/dev/null || true
    ip netns del "$NS_CLI" 2>/dev/null || true
    rm -rf "$ETC_CLI" "$WORK_DIR"
    if [ "$SANITIZER_FAIL" -ne 0 ]; then
        echo "FAIL: sanitizer errors detected"
        exit 1
    fi
}
trap cleanup EXIT

ip netns del "$NS_SVR" 2>/dev/null || true
ip netns del "$NS_CLI" 2>/dev/null || true

PSK=$("$MQVPN" --genkey 2>/dev/null)
openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:prime256v1 \
    -keyout "${WORK_DIR}/server.key" -out "${WORK_DIR}/server.crt" \
    -days 365 -nodes -subj "/CN=mqvpn-reresolve-test" 2>/dev/null

echo "=== Setting up network namespaces ==="
ip netns add "$NS_SVR"
ip netns add "$NS_CLI"
ip link add veth-c netns "$NS_CLI" type veth peer name veth-s netns "$NS_SVR"
ip netns exec "$NS_CLI" ip addr add 192.168.100.1/24 dev veth-c
ip netns exec "$NS_CLI" ip addr add 2001:db8:77::1/64 dev veth-c nodad
ip netns exec "$NS_SVR" ip addr add 192.168.100.2/24 dev veth-s
ip netns exec "$NS_SVR" ip addr add 192.168.100.3/24 dev veth-s
for l in lo veth-c; do ip netns exec "$NS_CLI" ip link set "$l" up; done
for l in lo veth-s; do ip netns exec "$NS_SVR" ip link set "$l" up; done

# No DNS server answers at all: a name that is not in the hosts file fails.
mkdir -p "$ETC_CLI"
echo "nameserver 192.168.100.9" > "${ETC_CLI}/resolv.conf"
: > "${ETC_CLI}/hosts"

# set_name [address...]: written in place, the running client has it mounted
set_name() {
    local a
    for a in "$@"; do echo "$a $NAME"; done > "${ETC_CLI}/hosts"
}

start_server() {
    ip netns exec "$NS_SVR" "$MQVPN" --mode server --listen "$1:4433" \
        --subnet 10.0.0.0/24 --cert "${WORK_DIR}/server.crt" \
        --key "${WORK_DIR}/server.key" --auth-key "$PSK" \
        --log-level info > "${WORK_DIR}/server.log" 2>&1 &
    SERVER_PID=$!
}

stop_server() {
    stop_and_check_sanitizer "$SERVER_PID" "server" "${WORK_DIR}/server.log" || SANITIZER_FAIL=1
    SERVER_PID=""
}

# start_client <log name> [option...]
start_client() {
    CLIENT_LOG="${WORK_DIR}/$1.log"
    shift
    ip netns exec "$NS_CLI" "$MQVPN" --mode client --server "${NAME}:4433" \
        --auth-key "$PSK" --insecure --kill-switch "$@" \
        --log-level info > "$CLIENT_LOG" 2>&1 &
    CLIENT_PID=$!
}

stop_client() {
    stop_and_check_sanitizer "$CLIENT_PID" "client" "$CLIENT_LOG" || SANITIZER_FAIL=1
    CLIENT_PID=""
}

fail() {
    echo "=== FAIL: $1 ==="
    echo "--- client log ---"
    tail -150 "$CLIENT_LOG"
    echo "--- server log ---"
    tail -40 "${WORK_DIR}/server.log"
    exit 1
}

# wait_connected <n> <seconds>: the client's nth tunnel is up and carries a ping
wait_connected() {
    local want="$1" t0=$SECONDS n
    while [ $((SECONDS - t0)) -le "$2" ]; do
        kill -0 "$CLIENT_PID" 2>/dev/null || fail "the client exited"
        n=$(grep -c "state: .* → ESTABLISHED" "$CLIENT_LOG" || true)
        if [ "$n" -ge "$want" ] &&
            ip netns exec "$NS_CLI" ping -c 1 -W 1 10.0.0.1 >/dev/null 2>&1; then
            echo "connected after $((SECONDS - t0)) s"
            return 0
        fi
        sleep 0.5
    done
    fail "tunnel $want not up within $2 s"
}

# The kill switch lets UDP through to this address and to no other.
expect_ks_server() {
    local got
    got=$({ ip netns exec "$NS_CLI" iptables-save
            ip netns exec "$NS_CLI" ip6tables-save; } |
        awk '/-A MQVPN-KS-/ && /--dport 4433/ { for (i = 1; i < NF; i++) if ($i == "-d") print $(i + 1) }')
    [ "$got" = "$1" ] || fail "kill switch lets through '$got', want '$1'"
}

start_server 192.168.100.2
sleep 1

for opts in "" "--path veth-c"; do
    echo ""
    echo "=== Test 1: unreachable IPv6 address first (${opts:-no --path}) ==="
    set_name "$DEAD_V6" 192.168.100.2
    first=$(ip netns exec "$NS_CLI" getent ahosts "$NAME" | awk 'NR == 1 { print $1 }')
    [ "$first" = "$DEAD_V6" ] || { echo "FAIL: resolver lists '$first' first"; exit 1; }
    [ -z "$CLIENT_PID" ] || stop_client
    # shellcheck disable=SC2086 # two words
    start_client "client${opts:+-pinned}" $opts
    wait_connected 1 25
    expect_ks_server 192.168.100.2/32
    echo "=== Test 1: PASS ==="
done

echo ""
echo "=== Test 2: the server moves to another address ==="
# The new server also listens on the old address, only so that its stateless
# reset ends the old connection now and not after the 120 s idle timeout.
stop_server
set_name 192.168.100.3
start_server 0.0.0.0
wait_connected 2 40
expect_ks_server 192.168.100.3/32
echo "=== Test 2: PASS ==="

echo ""
echo "=== Test 3: server restart while the name does not resolve ==="
stop_server
set_name
start_server 0.0.0.0
wait_connected 3 60
grep -q "could not resolve ${NAME} again" "$CLIENT_LOG" || fail "the name did resolve"
expect_ks_server 192.168.100.3/32
echo "=== Test 3: PASS ==="

stop_client
stop_server
[ "$SANITIZER_FAIL" -eq 0 ] || exit 1
echo ""
echo "=== All server re-resolution tests PASSED ==="
