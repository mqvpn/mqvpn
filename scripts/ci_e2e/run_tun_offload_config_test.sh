#!/bin/bash
# SPDX-License-Identifier: Apache-2.0
# Copyright (c) 2026 mp0rta and mqvpn contributors
# run_tun_offload_config_test.sh — E2E test for the [Advanced] TunOffload,
# TunGro and TunTxQueueLen config keys (Linux TUN with IFF_VNET_HDR + TSO/USO
# reads, the write-side TCP GRO, and the TUN's txqueuelen,
# src/platform/linux/tun.c / tun_offload.c).
#
# The keys have no CLI flag; the INI passed with -C is their only input, as
# for UdpGso / UdpGro (run_udp_gso_config_test.sh, whose shape this follows).
#
# Log wording is pinned: the arms assert on these lines in
# src/platform/linux/tun.c:
#     "TUN device %s created (fd=%d, offloads: csum tso4 tso6[ uso4 uso6][ gro])"
#     "TUN device %s created (fd=%d)"                   /* plain TUN */
#     "TUN %s: MTU=%d"
#     "TUN %s: txqueuelen=%d"                           /* TunTxQueueLen set */
# If you reword them, update the "offloads: csum tso4" and " gro)" patterns
# and the sed expressions in iperf3_tcp below in the same change. Both lines
# are logged before the tunnel can come up, so checking them after tunnel-up
# is race-free.
#
# Arms (fresh netns, PSK and cert each; -C goes to both endpoints):
#   A. default: offloads on and gro on, on both ends.
#   B. TunOffload = false: plain TUN on both ends (no offloads, so no gro).
#   C. TunGro = false: offloads on, gro off, on both ends.
#   D. TunTxQueueLen = 64: both TUNs queue 64 packets (A-C keep the kernel's
#      500, and log no txqueuelen line).
#   E. as A on persistent TUNs, which keep their offloads when closed: they are
#      off once mqvpn has stopped.
#   F. as B on persistent TUNs whose offloads a killed mqvpn left on.
#   G. a server that may not configure its persistent TUN (no CAP_NET_ADMIN)
#      gives it back with the offloads off. No tunnel, so no TCP.
# Arms A-F then push TCP both ways through the tunnel with iperf3, since
# TSO reads, GRO writes and their checksum handling only show up on TCP.
# tcpdump on the receiving TUN counts packets longer than the TUN MTU: only
# GRO writes them, so the gro arms must see some and the others none. This
# proves GRO merges real traffic without comparing speeds, which vary too
# much on CI runners to assert on.
#
# REQUIRES: root (netns + TUN), openssl, iperf3, jq, tcpdump, ethtool.
#
# Run manually:
#   sudo bash scripts/ci_e2e/run_tun_offload_config_test.sh [path/to/mqvpn]
#
# Exit code: 0 if all arms pass and no sanitizer error fired, 1 otherwise.

set -e

SCRIPT_DIR="$(cd "$(dirname "$0")" && pwd)"
source "${SCRIPT_DIR}/sanitizer_check.sh"
source "${SCRIPT_DIR}/../../benchmarks/bench_env_setup.sh"

MQVPN="${1:-${MQVPN:-${SCRIPT_DIR}/../../build/mqvpn}}"
LOG_DIR="$(mktemp -d)"
SANITIZER_FAIL=0
IPERF_SECONDS=3
MIN_MBPS=1

cleanup() {
    local _rc=$?
    bench_cleanup
    if (( _rc != 0 || SANITIZER_FAIL != 0 )); then
        echo "Logs preserved at: $LOG_DIR" >&2
    else
        rm -rf "$LOG_DIR"
    fi
    if (( SANITIZER_FAIL != 0 )); then
        echo "FAIL: sanitizer errors detected" >&2
        exit 1
    fi
}
trap cleanup EXIT
echo "Logs: $LOG_DIR"

if [[ "$EUID" -ne 0 ]]; then
    echo "ERROR: must run as root (sudo)" >&2
    exit 2
fi

bench_check_test_deps openssl iperf3 jq tcpdump ethtool

PASS=0
FAIL=0

run_test() {
    local name="$1"
    shift
    echo ""
    echo "--- Test: $name ---"
    if "$@"; then
        echo "  PASS: $name"
        PASS=$((PASS + 1))
    else
        echo "  FAIL: $name"
        FAIL=$((FAIL + 1))
    fi
}

# Same flag set as bench_start_vpn_client, plus an extra_flags passthrough.
start_client() {
    local extra_flags="$1"
    local client_log="$2"

    # shellcheck disable=SC2086  # extra_flags is intentionally word-split
    ip netns exec "$NS_CLIENT" "$MQVPN" \
        --mode client \
        --server "${IP_A_SERVER_ADDR}:${VPN_LISTEN_PORT}" \
        --path "$VETH_A0" --path "$VETH_B0" \
        --auth-key "$_BENCH_PSK" \
        --scheduler "$BENCH_SCHEDULER" \
        --insecure \
        --log-level "$BENCH_LOG_LEVEL" \
        $extra_flags \
        >"$client_log" 2>&1 &
    _BENCH_CLIENT_PID=$!
    sleep 2

    if ! kill -0 "$_BENCH_CLIENT_PID" 2>/dev/null; then
        echo "  ERROR: client process died; tail of $client_log:" >&2
        tail -30 "$client_log" >&2
        return 1
    fi
    return 0
}

finish_arm() {
    local desc="$1" server_log="$2" client_log="$3"
    stop_and_check_sanitizer "$_BENCH_CLIENT_PID" "${desc} client" "$client_log" \
        || SANITIZER_FAIL=1
    stop_and_check_sanitizer "$_BENCH_SERVER_PID" "${desc} server" "$server_log" \
        || SANITIZER_FAIL=1
    _BENCH_CLIENT_PID=""
    _BENCH_SERVER_PID=""
}

# check_marker <pattern> <expect_present:0|1> <server_log> <client_log>
# Greps the files directly: `writer | grep -q` can SIGPIPE under pipefail.
check_marker() {
    local pattern="$1" expect_present="$2" server_log="$3" client_log="$4"
    local server_hits client_hits
    server_hits=$(grep -c -- "$pattern" "$server_log" 2>/dev/null || true)
    client_hits=$(grep -c -- "$pattern" "$client_log" 2>/dev/null || true)
    server_hits="${server_hits:-0}"
    client_hits="${client_hits:-0}"

    if [ "$expect_present" -eq 1 ]; then
        if [ "$server_hits" -eq 0 ] || [ "$client_hits" -eq 0 ]; then
            echo "  FAIL: '$pattern' missing (server_hits=$server_hits client_hits=$client_hits)"
            grep "TUN device" "$server_log" "$client_log" || true
            return 1
        fi
        echo "  OK: '$pattern' present on both ends"
    else
        if [ "$server_hits" -ne 0 ] || [ "$client_hits" -ne 0 ]; then
            echo "  FAIL: '$pattern' unexpectedly present (server_hits=$server_hits client_hits=$client_hits)"
            grep "TUN device" "$server_log" "$client_log" || true
            return 1
        fi
        echo "  OK: '$pattern' absent on both ends"
    fi
    return 0
}

# check_qlen <expect_qlen> <server_log> <client_log>
# The txqueuelen of the TUN each end logged, as the kernel reports it.
check_qlen() {
    local expect="$1" server_log="$2" client_log="$3" ns log tun qlen
    for ns in "$NS_SERVER" "$NS_CLIENT"; do
        log="$server_log"
        [ "$ns" = "$NS_CLIENT" ] && log="$client_log"
        tun=$(sed -n 's/.*TUN device \([^ ]*\) created.*/\1/p' "$log" | tail -1)
        qlen=$(ip netns exec "$ns" ip -o link show dev "$tun" 2>/dev/null |
            sed -n 's/.* qlen \([0-9]*\).*/\1/p')
        if [ "$qlen" != "$expect" ]; then
            echo "  FAIL: $tun in $ns has qlen '${qlen}', expected $expect"
            return 1
        fi
    done
    echo "  OK: qlen $expect on both ends"
    return 0
}

# iperf3_tcp <label> <expect_gro:0|1> <rx_ns> <rx_log> [-R]
# One TCP run through the tunnel; fails below MIN_MBPS, or when the count of
# over-MTU packets on the receiving end's TUN does not match expect_gro.
iperf3_tcp() {
    local label="$1" expect_gro="$2" rx_ns="$3" rx_log="$4" reverse="${5:-}"
    local json="${LOG_DIR}/iperf3_${label}.json" pcap="${LOG_DIR}/${label}.pcap"
    local tun mtu mbps big

    tun=$(sed -n 's/.*TUN device \([^ ]*\) created.*/\1/p' "$rx_log" | tail -1)
    mtu=$(sed -n 's/.*TUN [^ ]*: MTU=\([0-9]*\).*/\1/p' "$rx_log" | tail -1)
    if [ -z "$tun" ] || [ -z "$mtu" ]; then
        echo "  FAIL: no TUN name/MTU in $rx_log (tun='$tun' mtu='$mtu')"
        return 1
    fi
    # .pcap suffix: Ubuntu's tcpdump AppArmor profile only writes such files.
    ip netns exec "$rx_ns" tcpdump -Z root -i "$tun" -s 64 -w "$pcap" \
        "tcp and greater $((mtu + 1))" >/dev/null 2>&1 &
    local dump_pid=$!

    ip netns exec "$NS_SERVER" iperf3 -s -B "$TUNNEL_SERVER_IP" -1 >/dev/null 2>&1 &
    local srv_pid=$!
    sleep 1
    # shellcheck disable=SC2086  # reverse is empty or -R
    timeout $((IPERF_SECONDS + 15)) ip netns exec "$NS_CLIENT" iperf3 \
        -c "$TUNNEL_SERVER_IP" -t "$IPERF_SECONDS" $reverse --json \
        >"$json" 2>&1 || true
    # tcpdump must have run through the whole transfer, or an empty capture
    # would pass the gro-off arms; it exits 0 on SIGINT.
    local dump_alive=1 dump_rc=0
    kill -0 "$dump_pid" 2>/dev/null || dump_alive=0
    kill "$srv_pid" 2>/dev/null || true
    wait "$srv_pid" 2>/dev/null || true
    kill -INT "$dump_pid" 2>/dev/null || true
    wait "$dump_pid" 2>/dev/null || dump_rc=$?

    mbps=$(jq -r '(.end.sum_received.bits_per_second // 0) / 1e6 | floor' "$json" 2>/dev/null || echo 0)
    mbps="${mbps:-0}"
    if [ "$mbps" -lt "$MIN_MBPS" ]; then
        echo "  FAIL: iperf3 $label ${mbps} Mbps (< ${MIN_MBPS}); output:"
        tail -20 "$json"
        return 1
    fi
    echo "  OK: iperf3 $label ${mbps} Mbps"

    if [ "$dump_alive" -eq 0 ] || [ "$dump_rc" -ne 0 ] || [ ! -f "$pcap" ]; then
        echo "  FAIL: tcpdump on $tun in $rx_ns did not capture the whole transfer" \
            "(alive_at_end=$dump_alive rc=$dump_rc)"
        return 1
    fi
    # A failed read would count 0 and pass the gro-off arms silently.
    if ! tcpdump -Z root -r "$pcap" -nn >"${pcap}.txt" 2>/dev/null; then
        echo "  FAIL: tcpdump could not read $pcap"
        return 1
    fi
    big=$(wc -l <"${pcap}.txt")
    if [ "$expect_gro" -eq 1 ] && [ "$big" -eq 0 ]; then
        echo "  FAIL: no packet over MTU $mtu on $tun: GRO merged nothing"
        return 1
    fi
    if [ "$expect_gro" -eq 0 ] && [ "$big" -ne 0 ]; then
        echo "  FAIL: $big packets over MTU $mtu on $tun with GRO off"
        return 1
    fi
    echo "  OK: $big packets over MTU $mtu on $tun"
    return 0
}

# Owned by root, so that root can open them without CAP_NET_ADMIN too (arm G).
add_persistent_tuns() {
    ip netns exec "$NS_SERVER" ip tuntap add mode tun name mqvpn0 user root || return 1
    ip netns exec "$NS_CLIENT" ip tuntap add mode tun name mqvpn0 user root || return 1
}

# check_tun_offloads <on|off>: checksum, TSO4 and TSO6 of the persistent TUNs.
check_tun_offloads() {
    local want="$1" ns got
    for ns in "$NS_SERVER" "$NS_CLIENT"; do
        got=$(ip netns exec "$ns" ethtool -k mqvpn0 |
            sed -nE 's/^\s*tx-(checksum-ip-generic|tcp6?-segmentation): (on|off).*/\2/p' | xargs)
        if [ "$got" != "$want $want $want" ]; then
            echo "  FAIL: offloads of mqvpn0 in $ns: '$got' (want all $want)"
            return 1
        fi
    done
    echo "  OK: offloads of mqvpn0 on both ends: $want"
    return 0
}

add_tuns_of_killed_mqvpn() {
    add_persistent_tuns || return 1
    bench_start_vpn_server "" "${LOG_DIR}/killed_server.log" || return 1
    start_client "" "${LOG_DIR}/killed_client.log" || return 1
    bench_wait_tunnel 15 || return 1
    kill -KILL "$_BENCH_CLIENT_PID" "$_BENCH_SERVER_PID"
    bench_stop_vpn
    check_tun_offloads on
}

# run_arm <arm_id> <expect_offload> <expect_gro> <expect_qlen> <extra_flags>
#         [prepare_fn]
run_arm() {
    local arm_id="$1" expect_offload="$2" expect_gro="$3" expect_qlen="$4"
    local extra_flags="$5"
    local prepare="${6:-true}"
    local server_log="${LOG_DIR}/${arm_id}_server.log"
    local client_log="${LOG_DIR}/${arm_id}_client.log"
    local rc=0

    bench_cleanup
    bench_setup_netns
    if ! "$prepare"; then
        echo "  FAIL: $prepare"
        return 1
    fi

    if ! bench_start_vpn_server "$extra_flags" "$server_log"; then
        echo "  FAIL: server did not start; tail of $server_log:"
        tail -30 "$server_log" 2>/dev/null
        return 1
    fi
    if ! start_client "$extra_flags" "$client_log"; then
        return 1
    fi
    if ! bench_wait_tunnel 15; then
        echo "  --- server log ---"
        cat "$server_log"
        echo "  --- client log ---"
        cat "$client_log"
        return 1
    fi

    check_marker "offloads: csum tso4" "$expect_offload" "$server_log" "$client_log" || rc=1
    check_marker " gro)" "$expect_gro" "$server_log" "$client_log" || rc=1
    local qlen_logged=1
    [ "$expect_qlen" = 500 ] && qlen_logged=0
    check_marker ": txqueuelen=" "$qlen_logged" "$server_log" "$client_log" || rc=1
    check_qlen "$expect_qlen" "$server_log" "$client_log" || rc=1
    if [ "$rc" -eq 0 ]; then
        iperf3_tcp "${arm_id}_ul" "$expect_gro" "$NS_SERVER" "$server_log" || rc=1
        iperf3_tcp "${arm_id}_dl" "$expect_gro" "$NS_CLIENT" "$client_log" -R || rc=1
    fi

    finish_arm "$arm_id" "$server_log" "$client_log"
    return "$rc"
}

test_arm_default() {
    run_arm "default" 1 1 500 ""
}

test_arm_offload_off() {
    local ini="${LOG_DIR}/tun_offload_false.ini"
    printf '[Advanced]\nTunOffload = false\n' >"$ini"
    run_arm "offload_off" 0 0 500 "-C $ini"
}

test_arm_gro_off() {
    local ini="${LOG_DIR}/tun_gro_false.ini"
    printf '[Advanced]\nTunGro = false\n' >"$ini"
    run_arm "gro_off" 1 0 500 "-C $ini"
}

test_arm_tx_queue_len() {
    local ini="${LOG_DIR}/tun_tx_queue_len_64.ini"
    printf '[Advanced]\nTunTxQueueLen = 64\n' >"$ini"
    run_arm "txqlen_64" 1 1 64 "-C $ini"
}

test_arm_persistent() {
    run_arm "persistent" 1 1 500 "" add_persistent_tuns && check_tun_offloads off
}

test_arm_persistent_offload_off() {
    local ini="${LOG_DIR}/tun_offload_false.ini"
    printf '[Advanced]\nTunOffload = false\n' >"$ini"
    run_arm "persistent_offload_off" 0 0 500 "-C $ini" add_tuns_of_killed_mqvpn
}

test_arm_persistent_setup_failure() {
    local log="${LOG_DIR}/setup_failure_server.log"
    local unprivileged="${LOG_DIR}/mqvpn_without_net_admin"
    printf '#!/bin/sh\nexec setpriv --inh-caps=-net_admin --bounding-set=-net_admin "%s" "$@"\n' \
        "$MQVPN" >"$unprivileged"
    chmod +x "$unprivileged"

    bench_cleanup
    bench_setup_netns
    add_persistent_tuns || return 1
    MQVPN="$unprivileged" bench_start_vpn_server "" "$log" || return 1

    if ! grep -q "offloads: csum tso4" "$log" || ! grep -q "ioctl SIOCSIFADDR: " "$log"; then
        echo "  FAIL: the setup did not fail after the offloads were on; tail of $log:"
        tail -20 "$log"
        return 1
    fi
    check_tun_offloads off || return 1
    stop_and_check_sanitizer "$_BENCH_SERVER_PID" "setup failure server" "$log" \
        || SANITIZER_FAIL=1
    _BENCH_SERVER_PID=""
}

echo ""
echo "================================================================"
echo " TunOffload / TunGro / TunTxQueueLen config-key E2E"
echo " Binary: $MQVPN"
echo "================================================================"

run_test "Arm A — default: offloads + gro on both ends, TCP both ways" test_arm_default
run_test "Arm B — TunOffload = false: plain TUN, TCP both ways"         test_arm_offload_off
run_test "Arm C — TunGro = false: offloads without gro, TCP both ways"  test_arm_gro_off
run_test "Arm D — TunTxQueueLen = 64: 64-packet TUN queues, TCP both ways" test_arm_tx_queue_len
run_test "Arm E — persistent TUN: offloads off after mqvpn stops"       test_arm_persistent
run_test "Arm F — persistent TUN of a killed mqvpn, TunOffload = false" test_arm_persistent_offload_off
run_test "Arm G — persistent TUN the server cannot configure"           test_arm_persistent_setup_failure

echo ""
echo "================================================================"
echo " Results: PASS=$PASS  FAIL=$FAIL"
echo "================================================================"

if (( FAIL > 0 )); then
    exit 1
fi
exit 0
