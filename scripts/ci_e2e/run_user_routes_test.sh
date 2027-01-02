#!/bin/bash
# SPDX-License-Identifier: Apache-2.0
# Copyright (c) 2026 mp0rta and mqvpn contributors
# run_user_routes_test.sh — E2E test for UserRoutes: LANs behind site clients,
# routed through the server without NAT.
#
#   TL 192.168.100.0/24 -- tokyo T --+
#   OL 192.168.200.0/24 -- osaka O --+-- server S -- E 172.20.50.0/24
#                          alice A --+
#
# OL also has 192.168.100.77, a /32 of osaka inside tokyo's LAN, and
# 198.51.100.7 is a second address of TL that no row names until phase 5.
# mqvpn installs no LAN route, so the script does. Phases:
#   1. TL, OL and E reach each other from either side, with their own addresses
#   2. a site cannot send from another site's LAN
#   3. a killed site client comes back, the other site loses nothing
#   4. an address without a row reaches no client
#   5. 0.0.0.0/0, and sites that are offline
#   6. [Hybrid]: a site's TCP stays plain packets, a normal user's does not
#   7. ManageRoutes unset, true and false on a site client
#   8. the control API cannot change a site user
#   9. the same prefix twice: the server does not start
#
# Usage: sudo ./run_user_routes_test.sh [path-to-mqvpn]

set -e

SCRIPT_DIR="$(cd "$(dirname "$0")" && pwd)"
source "${SCRIPT_DIR}/sanitizer_check.sh"
source "${SCRIPT_DIR}/e2e_lib.sh"

MQVPN="${1:-${SCRIPT_DIR}/../../build/mqvpn}"
if [ ! -f "$MQVPN" ]; then
    echo "error: mqvpn binary not found at $MQVPN"
    exit 1
fi
for tool in tcpdump python3 ss ping openssl; do
    if ! command -v "$tool" >/dev/null 2>&1; then
        echo "error: $tool not found"
        exit 1
    fi
done
MQVPN="$(realpath "$MQVPN")"
WORK_DIR="$(mktemp -d)"
PY="${WORK_DIR}/helper.py"

ALL_NS="S T O A E TL OL"
declare -A DEV=([S]=mqvpn0 [T]=mqvpn0 [O]=mqvpn0 [A]=mqvpn0 [E]=lan0 [TL]=lan0 [OL]=lan0)
declare -A USER_OF=([T]=tokyo [O]=osaka [A]=alice)
declare -A PID LOG KEY ADDR=([T]=10.0.0.2 [O]=10.0.0.3)
SERVER_IP=203.0.113.1
E_IP=172.20.50.2
TL_IP=192.168.100.2
OL_IP=192.168.200.2
NO_ROW_IP=198.51.100.7

CAP_PIDS=""
AUX_PIDS=""
PING_PID=""
RUNS=0
FAIL=0
PHASE_FAIL=0
SANITIZER_FAIL=0

on() { # <namespace> <command>...
    local ns="ur-$1"
    shift
    ip netns exec "$ns" "$@"
}

# For "on_bg ... &": $! is the command itself, not a shell that waits for it.
on_bg() {
    local ns="ur-$1"
    shift
    exec ip netns exec "$ns" "$@"
}

stop() { # <S|T|O|A>
    if [ -n "${PID[$1]:-}" ]; then
        stop_and_check_sanitizer "${PID[$1]}" "$1" "${LOG[$1]}" || SANITIZER_FAIL=1
        PID[$1]=""
    fi
}

cleanup() {
    local rc=$?
    echo ""
    echo "Cleaning up..."
    kill $CAP_PIDS $AUX_PIDS $PING_PID 2>/dev/null || true
    for n in T O A S; do stop "$n"; done
    if [ "$rc" -ne 0 ]; then
        for n in S T O A; do
            echo "--- $n: ${LOG[$n]:-not started} (last 15 lines) ---"
            tail -15 "${LOG[$n]:-/dev/null}"
        done
    fi
    for n in $ALL_NS; do ip netns del "ur-$n" 2>/dev/null || true; done
    if [ -n "${MQVPN_E2E_LOG_DIR:-}" ]; then
        mkdir -p "$MQVPN_E2E_LOG_DIR"
        for f in "$WORK_DIR"/*.log; do
            cp "$f" "${MQVPN_E2E_LOG_DIR}/user-routes-$(basename "$f")" 2>/dev/null || true
        done
    fi
    rm -rf "$WORK_DIR"
    if [ "$SANITIZER_FAIL" -ne 0 ]; then
        echo "FAIL: a process did not exit cleanly"
        exit 1
    fi
    exit "$rc"
}
trap cleanup EXIT

die() {
    echo "FAIL: $*"
    exit 1
}

check() { # <description> <got> <want>
    if [ "$2" = "$3" ]; then
        echo "PASS: $1 ($2)"
    else
        echo "FAIL: $1 (got '$2', want '$3')"
        FAIL=1
        PHASE_FAIL=1
    fi
}

phase() {
    echo ""
    echo "=== Phase $1 (${SECONDS}s) ==="
    PHASE=$1
    PHASE_FAIL=0
}

phase_end() {
    if [ "$PHASE_FAIL" -eq 0 ]; then echo "PASS: phase $PHASE"; else echo "FAIL: phase $PHASE"; fi
}

# until_ok <seconds> <command>...: retry until it succeeds
until_ok() {
    local end=$((SECONDS + $1))
    shift
    until "$@" >/dev/null 2>&1; do
        if [ "$SECONDS" -ge "$end" ]; then return 1; fi
        sleep 0.1
    done
}

# ── hosts, traffic and control socket ──

cat >"$PY" <<'EOF'
import hashlib, json, os, socket, socketserver, sys, threading

PORT, SIZE = 7777, 20 * 1024 * 1024

def read_all(s):
    out = bytearray()
    while True:
        b = s.recv(65536)
        if not b:
            return bytes(out)
        out += b

def digest(data):
    return hashlib.sha256(data).hexdigest().encode()

def serve(name, addr):
    """Tell every peer who answered and which address it came from."""
    class Tcp(socketserver.BaseRequestHandler):
        def handle(self):
            op = self.request.recv(1)
            if op == b"P":
                self.request.sendall(digest(read_all(self.request)))
            elif op == b"G":
                data = os.urandom(SIZE)
                self.request.sendall(digest(data) + data)
            else:
                self.request.sendall(f"{name} {self.client_address[0]}".encode())

    class Server(socketserver.ThreadingTCPServer):
        allow_reuse_address = True

    u = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    u.bind((addr, PORT))
    threading.Thread(target=Server(("", PORT), Tcp).serve_forever).start()
    while True:
        peer = u.recvfrom(64)[1]
        u.sendto(f"{name} {peer[0]}".encode(), peer)

def connect(kind, dst):
    s = socket.socket(socket.AF_INET, kind)
    s.settimeout(3)
    s.connect((dst, PORT))
    return s

def ask(proto, dst):
    s = connect(socket.SOCK_DGRAM if proto == "udp" else socket.SOCK_STREAM, dst)
    s.sendall(b"A")
    return s.recv(64).decode()

def bulk(op, dst):
    s = connect(socket.SOCK_STREAM, dst)
    s.settimeout(30)
    if op == "put":
        data = os.urandom(SIZE)
        s.sendall(b"P" + data)
        s.shutdown(socket.SHUT_WR)
        want = read_all(s)
    else:
        s.sendall(b"G")
        got = read_all(s)
        want, data = got[:64], got[64:]
    same = len(data) == SIZE and digest(data) == want
    return "same checksum" if same else f"{len(data)} bytes, checksums differ"

def send_from(src, dst):
    """One UDP packet to port 7779 from an address this host need not have."""
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    s.setsockopt(socket.IPPROTO_IP, 19, 1)  # IP_TRANSPARENT
    s.bind((src, 7779))
    s.sendto(b"x", (dst, 7779))
    return "sent"

def ctl(request):
    s = socket.create_connection(("127.0.0.1", 9090), 5)
    s.sendall(request.encode() + b"\n")
    return read_all(s).decode().strip()

def users():
    return ",".join(sorted(json.loads(ctl('{"cmd":"list_users"}'))["users"]))

def flows():
    return json.loads(ctl('{"cmd":"get_stats"}'))["tcp_flows_total"]

def session(user, field):
    for c in json.loads(ctl('{"cmd":"get_status"}'))["clients"]:
        if c["user"] == user:
            return c[field]
    return "none"

try:
    print(globals()[sys.argv[1]](*sys.argv[2:]))
except (OSError, ValueError) as e:
    print(f"failed: {e}")
EOF

ask() { # <from> <udp|tcp> <address>: "<who answered> <the address it saw>"
    on "$1" python3 "$PY" ask "$2" "$3"
}

pings() { # <from> <address>
    if on "$1" ping -n -c 1 -W 3 "$2" >/dev/null 2>&1; then echo answered; else echo lost; fi
}

ctl() { on S python3 "$PY" ctl "$1"; }
session() { on S python3 "$PY" session "$1" "$2"; }
flows() { on S python3 "$PY" flows; }

# A failed read is text. In $((...)) that is an error which skips the whole
# command, check included, and the script goes on.
need_number() { # <what> <value>
    case "$2" in
        '' | *[!0-9]*) die "$1 is not a number: '$2'" ;;
    esac
}

is_offline() { [ "$(session "$1" vpn_ip)" = none ]; }

# A ping that runs while something else happens.
ping_start() { # <from> <address>
    on_bg "$1" ping -n -i 0.2 "$2" >"${WORK_DIR}/ping.out" 2>&1 &
    PING_PID=$!
}

ping_replies() { grep -c 'bytes from' "${WORK_DIR}/ping.out" || true; }
ping_passed() { [ "$(ping_replies)" -ge "$1" ]; }

# Two more replies, and every sequence number up to the last one in order.
ping_state() {
    if ! until_ok 5 ping_passed $(($(ping_replies) + 2)); then
        echo "no replies"
        return
    fi
    sed -n 's/.*bytes from.*icmp_seq=\([0-9]*\).*/\1/p' "${WORK_DIR}/ping.out" | awk '
        $1 != NR + gap { bad = bad " " $1; gap = $1 - NR }
        END { print bad == "" ? "nothing lost" : "a gap or a duplicate before seq" bad }'
}

ping_stop() {
    kill "$PING_PID" 2>/dev/null || true
    wait "$PING_PID" 2>/dev/null || true
    PING_PID=""
}

# ── captures: the TUN of S, T, O and A, the LAN side of E, TL and OL ──

pcap() { echo "${WORK_DIR}/cap-$1.pcap"; }

is_listening() { grep -q "listening on" "$1"; }

cap_start() { # <namespace>...
    CAP_PIDS=""
    for n in "$@"; do
        # a file left by the last capture would look like this one's
        rm -f "$(pcap "$n")" "${WORK_DIR}/cap-$n.err"
        # -Z root and the .pcap suffix: see run_icmp_errors_test.sh
        on_bg "$n" tcpdump -Z root --immediate-mode -U -n -i "${DEV[$n]}" \
            -w "$(pcap "$n")" 2>"${WORK_DIR}/cap-$n.err" &
        CAP_PIDS="$CAP_PIDS $!"
    done
    for n in "$@"; do
        until_ok 10 is_listening "${WORK_DIR}/cap-$n.err" || die "no capture on $n"
    done
}

cap_stop() {
    kill $CAP_PIDS 2>/dev/null || true
    wait $CAP_PIDS 2>/dev/null || true
    CAP_PIDS=""
}

count() { # <namespace> <filter>
    tcpdump -n -r "$(pcap "$1")" "$2" 2>/dev/null | wc -l
}

has_packets() { [ "$(count "$1" "$2")" -ge "$3" ]; }

# A last packet to each client: once its capture has it, all that the server
# sent the client before is there too, so "none" means none.
cap_sync() { # <client>...
    for n in "$@"; do
        on S ping -n -c 1 -W 3 -s 333 "${ADDR[$n]}" >/dev/null 2>&1 || true
        until_ok 5 has_packets "$n" "icmp[0] == 8 and ip[2:2] == 361" 1 ||
            check "the last packet of the capture on $n" missing seen
    done
}

# Who sent what to whom, without cap_sync's pings and the ICMP redirects of S's
# kernel, which forwards between two sites in and out of the same TUN.
talkers() { # <namespace>
    local out
    out=$(tcpdump -n -r "$(pcap "$1")" \
        "ip and not (host 10.0.0.1 and (icmp[0] == 0 or icmp[0] == 8 or icmp[0] == 5))" \
        2>/dev/null | awk '
        { sub(/:$/, "", $5); split($3, s, "."); split($5, d, ".")
          print s[1] "." s[2] "." s[3] "." s[4] ">" d[1] "." d[2] "." d[3] "." d[4],
                /ICMP/ ? "icmp" : /Flags/ ? "tcp" : "udp" }' | sort -u | paste -sd, -)
    echo "${out:-none}"
}

talkers_are() { [ "$(talkers "$1")" = "$2" ]; }

# ── server and clients ──

# Every static route of a side: they go away with its TUN.
routes() { # <S|T|O|A>
    local nets
    case "$1" in
        S) nets="192.168.100.0/24 192.168.200.0/24 198.51.100.0/24" ;;
        T) nets="172.20.50.0/24 192.168.200.0/24" ;;
        O) nets="172.20.50.0/24 192.168.100.0/24" ;;
        A) nets="172.20.50.0/24" ;;
    esac
    for net in $nets; do on "$1" ip route replace "$net" dev mqvpn0; done
}

SITE_ROWS="UserRoutes = tokyo:192.168.100.0/24
UserRoutes = osaka:192.168.200.0/24
UserRoutes = osaka:192.168.100.77/32"

server_conf() { # <file> <UserRoutes lines> <[Hybrid] Enabled>
    cat >"$1" <<EOF
[Interface]
Listen = ${SERVER_IP}:4433
Subnet = 10.0.0.0/24
TunName = mqvpn0
[TLS]
Cert = ${WORK_DIR}/server.crt
Key = ${WORK_DIR}/server.key
[Auth]
User = tokyo:${KEY[tokyo]}:${ADDR[T]}
User = osaka:${KEY[osaka]}:${ADDR[O]}
User = alice:${KEY[alice]}
$2
[Control]
Listen = 127.0.0.1:9090
[Hybrid]
Enabled = $3
EgressAllow = 172.20.50.0/24
EOF
}

# Stops every process, then starts the server alone.
server_start() { # <UserRoutes lines> [<[Hybrid] Enabled>]
    for n in T O A S; do stop "$n"; done
    RUNS=$((RUNS + 1))
    LOG[S]="${WORK_DIR}/server-${RUNS}.log"
    server_conf "${WORK_DIR}/server.conf" "$1" "${2:-false}"
    on_bg S "$MQVPN" --config "${WORK_DIR}/server.conf" >"${LOG[S]}" 2>&1 &
    PID[S]=$!
    wait_for_log "${LOG[S]}" "mqvpn server ready" || die "the server did not start"
    routes S
}

# Starts a client and waits for its tunnel; adds no route.
client_run() { # <T|O|A> [<[Hybrid] Enabled>] [<ManageRoutes line>] [<user>]
    local user="${4:-${USER_OF[$1]}}" addr
    RUNS=$((RUNS + 1))
    LOG[$1]="${WORK_DIR}/${user}-${RUNS}.log"
    cat >"${WORK_DIR}/${user}.conf" <<EOF
[Server]
Address = ${SERVER_IP}:4433
Insecure = true
[Auth]
Key = ${KEY[$user]}
[Interface]
TunName = mqvpn0
${3-ManageRoutes = false}
[Hybrid]
Enabled = ${2:-false}
Tcp = stream
EOF
    on_bg "$1" "$MQVPN" --config "${WORK_DIR}/${user}.conf" >"${LOG[$1]}" 2>&1 &
    PID[$1]=$!
    wait_for_log "${LOG[$1]}" "state: .*ESTABLISHED$" || die "$user did not connect"
    addr=$(session "$user" vpn_ip)
    if [ "$1" = A ]; then
        ADDR[A]=$addr # from the pool
    else
        check "$user has its fixed address" "$addr" "${ADDR[$1]}"
    fi
}

client_start() { # as client_run
    client_run "$@"
    routes "$1"
    until_ok 5 on "$1" ping -n -c 1 -W 1 "$E_IP" || echo "NOTE: $1 cannot ping E"
}

go_offline() { # <client>
    stop "$1"
    until_ok 10 is_offline "${USER_OF[$1]}" || die "the server still has ${USER_OF[$1]}"
}

# Packets from E to an address that no client may receive.
check_nobody_gets() { # <address> <client>...
    local dst=$1
    shift
    cap_start S "$@"
    on E ping -n -c 3 -i 0.2 -W 1 "$dst" >/dev/null 2>&1 || true
    until_ok 5 has_packets S "dst host $dst" 3 || true
    cap_sync "$@"
    cap_stop
    check "E -> $dst: packets on the TUN of S" "$(count S "dst host $dst")" 3
    for n in "$@"; do
        check "E -> $dst: packets on the TUN of ${USER_OF[$n]}" "$(count "$n" "dst host $dst")" 0
    done
}

# ── setup ──

for n in $ALL_NS; do
    ip netns del "ur-$n" 2>/dev/null || true
    ip netns add "ur-$n"
    on "$n" ip link set lo up
done

link() { # <ns> <dev> <address> <ns> <dev> <address>
    ip link add "$2" netns "ur-$1" type veth peer name "$5" netns "ur-$4"
    on "$1" ip addr add "$3" dev "$2"
    on "$4" ip addr add "$6" dev "$5"
    on "$1" ip link set "$2" up
    on "$4" ip link set "$5" up
}
link T wan0 192.168.111.1/24 S t0 192.168.111.254/24
link O wan0 192.168.112.1/24 S o0 192.168.112.254/24
link A wan0 192.168.113.1/24 S a0 192.168.113.254/24
link E lan0 ${E_IP}/24 S lan0 172.20.50.1/24
link TL lan0 ${TL_IP}/24 T lan0 192.168.100.1/24
link OL lan0 ${OL_IP}/24 O lan0 192.168.200.1/24
on S ip addr add ${SERVER_IP}/32 dev lo
# The clients know only the way to the server, so nothing gets past the tunnel.
on T ip route add ${SERVER_IP}/32 via 192.168.111.254
on O ip route add ${SERVER_IP}/32 via 192.168.112.254
on A ip route add ${SERVER_IP}/32 via 192.168.113.254
on E ip route add default via 172.20.50.1
on TL ip route add default via 192.168.100.1
on OL ip route add default via 192.168.200.1
on TL ip addr add 192.168.100.76/24 dev lan0
on TL ip addr add ${NO_ROW_IP}/32 dev lan0
on T ip route add 198.51.100.0/24 via ${TL_IP}
on OL ip addr add 192.168.100.77/32 dev lan0
on O ip route add 192.168.100.77/32 via ${OL_IP}
for n in S T O; do on "$n" sysctl -qw net.ipv4.ip_forward=1; done

openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:prime256v1 \
    -keyout "${WORK_DIR}/server.key" -out "${WORK_DIR}/server.crt" \
    -days 365 -nodes -subj "/CN=mqvpn-user-routes-test" 2>/dev/null
for u in tokyo osaka alice carol eve; do KEY[$u]=$("$MQVPN" --genkey 2>/dev/null); done

is_serving() { [ -n "$(on "$1" ss -ltnH "sport = :7777")" ]; }
for h in "E $E_IP" "TL $TL_IP" "OL $OL_IP"; do
    set -- $h
    on_bg "$1" python3 "$PY" serve "$1" "$2" &
    AUX_PIDS="$AUX_PIDS $!"
    until_ok 10 is_serving "$1" || die "no service on $1"
done

server_start "$SITE_ROWS"
for n in T O A; do client_start "$n"; done

# ── 1 ──
phase 1

check_pair() { # <host> <its address> <host> <its address> <TUNs in between> <other TUNs>
    local want
    cap_start $ALL_NS
    for dir in "$1 $2 $3 $4" "$3 $4 $1 $2"; do
        local from from_ip to to_ip
        read -r from from_ip to to_ip <<<"$dir"
        check "$from -> $to: ping" "$(pings "$from" "$to_ip")" answered
        for proto in udp tcp; do
            check "$from -> $to: $proto, answered by and seen as" \
                "$(ask "$from" "$proto" "$to_ip")" "$to $from_ip"
        done
    done
    want=$(for p in icmp tcp udp; do echo "$2>$4 $p"; echo "$4>$2 $p"; done | sort | paste -sd, -)
    for n in S $5 "$1" "$3"; do until_ok 5 talkers_are "$n" "$want" || true; done
    cap_sync T O A
    cap_stop
    for n in S $5 "$1" "$3"; do check "$1 <-> $3: packets at $n" "$(talkers "$n")" "$want"; done
    for n in $6; do check "$1 <-> $3: packets at $n" "$(talkers "$n")" none; done
    for op in put get; do
        check "$1 -> $3: 20 MB over TCP, $op" "$(on "$1" python3 "$PY" bulk "$op" "$4")" \
            "same checksum"
    done
}
check_pair TL $TL_IP E $E_IP "T" "O A"
check_pair OL $OL_IP E $E_IP "O" "T A"
check_pair TL $TL_IP OL $OL_IP "T O" "A"
for row in "192.168.100.77 OL" "192.168.100.76 TL"; do
    read -r addr host <<<"$row"
    check "E -> $addr: ping" "$(pings E "$addr")" answered
    check "E -> $addr: tcp, answered by" "$(ask E tcp "$addr")" "$host $E_IP"
done
phase_end

# Every later phase needs these paths, and would only time out without them.
if [ "$PHASE_FAIL" -ne 0 ]; then die "phase 1 failed, the others are not run"; fi

# ── 2 ──
phase 2
cap_start S T E
for src in 192.168.200.99 192.168.100.77 192.168.100.99; do
    check "T -> E from $src" "$(on T python3 "$PY" send_from "$src" "$E_IP")" sent
done
# the last one is allowed, and arrives after anything sent before it
until_ok 5 has_packets E "udp port 7779 and src host 192.168.100.99" 1 || true
cap_stop
for row in "192.168.200.99 0" "192.168.100.77 0" "192.168.100.99 1"; do
    read -r src want <<<"$row"
    check "from $src: packets on the TUN of T" "$(count T "udp port 7779 and src host $src")" 1
    check "from $src: packets on the TUN of S" "$(count S "udp port 7779 and src host $src")" "$want"
    check "from $src: packets at E" "$(count E "udp port 7779 and src host $src")" "$want"
done
phase_end

# ── 3 ──
phase 3
ping_start OL $E_IP
check "OL -> E before the kill" "$(ping_state)" "nothing lost"
log_lines=$(wc -l <"${LOG[S]}")
kill -9 "${PID[T]}"
wait "${PID[T]}" 2>/dev/null || true
PID[T]=""
client_start T
wait_for_log_after "${LOG[S]}" \
    "user tokyo reconnected: closing the previous session holding" "$log_lines" 5 &&
    got=yes || got=no
check "the server closed tokyo's old session" "$got" yes
check "TL -> E: tcp" "$(ask TL tcp $E_IP)" "E $TL_IP"
check "E -> TL: tcp" "$(ask E tcp $TL_IP)" "TL $E_IP"
check "TL -> OL: tcp" "$(ask TL tcp $OL_IP)" "OL $TL_IP"
check "OL -> E all the time" "$(ping_state)" "nothing lost"
ping_stop
phase_end

# ── 4 ──
phase 4
check_nobody_gets $NO_ROW_IP T O A
phase_end

# ── 5 ──
phase 5
server_start "$SITE_ROWS
UserRoutes = tokyo:0.0.0.0/0"
for n in T O A; do client_start "$n"; done
check "E -> $NO_ROW_IP: ping" "$(pings E $NO_ROW_IP)" answered
check "E -> $NO_ROW_IP: tcp, answered by" "$(ask E tcp $NO_ROW_IP)" "TL $E_IP"
go_offline O
check_nobody_gets $OL_IP T A
client_start O
go_offline T
check_nobody_gets $NO_ROW_IP O A
check "OL -> E: tcp" "$(ask OL tcp $E_IP)" "E $OL_IP"
check "E -> OL: tcp" "$(ask E tcp $OL_IP)" "OL $E_IP"
phase_end

# ── 6 ──
phase 6
server_start "$SITE_ROWS" true
for n in T O A; do client_start "$n" true; done
before=$(flows)
check "A -> E: tcp, seen as the server" "$(ask A tcp $E_IP)" "E 172.20.50.1"
need_number "tcp_flows_total before alice" "$before"
after=$(flows)
need_number "tcp_flows_total after alice" "$after"
check "connect-tcp flows opened by alice" "$((after - before))" 1
check "TL -> E: tcp" "$(ask TL tcp $E_IP)" "E $TL_IP"
check "T -> E: tcp" "$(ask T tcp $E_IP)" "E ${ADDR[T]}"
total=$(flows)
need_number "tcp_flows_total after tokyo" "$total"
check "connect-tcp flows opened by tokyo" "$((total - after))" 0
check "A -> E: udp" "$(ask A udp $E_IP)" "E ${ADDR[A]}"
check "TL -> E: udp" "$(ask TL udp $E_IP)" "E $TL_IP"
for server_hybrid in true false; do
    if [ "$server_hybrid" = false ]; then server_start "$SITE_ROWS" false; fi
    for client_hybrid in true false; do
        stop T
        client_start T "$client_hybrid"
        what="hybrid $server_hybrid on the server, $client_hybrid on tokyo"
        check "$what: TL -> E, tcp" "$(ask TL tcp $E_IP)" "E $TL_IP"
        check "$what: E -> TL, tcp" "$(ask E tcp $TL_IP)" "TL $E_IP"
    done
done
phase_end

# ── 7 ──
phase 7
host_routes() { # without the trailing blanks of `ip route`
    { on T ip -4 route; on T ip -4 rule; } | sed 's/ *$//'
}
changed() { diff <(echo "$before") <(echo "$1") || true; } # since before connecting
stop T
before=$(host_routes)
declare -A DURING
for mode in "" "ManageRoutes = true" "ManageRoutes = false"; do
    client_run T false "$mode"
    DURING[${mode:-unset}]=$(host_routes)
    check "'$mode': tokyo's tunnel address" \
        "$(on T ip -4 -o addr show dev mqvpn0 | awk '{ print $4 }')" "${ADDR[T]}"
    stop T
    check "'$mode': changed routes and rules after disconnecting" "$(changed "$(host_routes)")" ""
done
check "unset and true differ in" \
    "$(diff <(echo "${DURING[unset]}") <(echo "${DURING[ManageRoutes = true]}") || true)" ""
tun_routes() { awk '/ dev mqvpn0/ { print $1 }' <<<"${DURING[$1]}" | paste -sd, -; }
server_rules() { grep -c "to $SERVER_IP " <<<"${DURING[$1]}" || true; }
check "true: routes to the TUN" "$(tun_routes "ManageRoutes = true")" "0.0.0.0/1,10.0.0.1,128.0.0.0/1"
check "true: rules for the server" "$(server_rules "ManageRoutes = true")" 1
check "false: routes to the TUN" "$(tun_routes "ManageRoutes = false")" 10.0.0.1
check "false: rules for the server" "$(server_rules "ManageRoutes = false")" 0
check "false: changed routes and rules without the TUN" \
    "$(changed "$(grep -v ' dev mqvpn0' <<<"${DURING[ManageRoutes = false]}")")" ""
phase_end

# ── 8 ──
phase 8
client_start T
client_start A
endpoint=$(session tokyo endpoint)
users=$(on S python3 "$PY" users)
check "users before" "$users" "alice,osaka,tokyo"
ping_start TL $E_IP
check_site_user_kept() { # <description> <request> <reply>
    local age age_after
    age=$(session tokyo connected_sec)
    need_number "tokyo's connected_sec before $1" "$age"
    check "$1" "$(ctl "$2")" "$3"
    age_after=$(session tokyo connected_sec)
    need_number "tokyo's connected_sec after $1" "$age_after"
    check "$1: users" "$(on S python3 "$PY" users)" "$users"
    check "$1: tokyo's session" \
        "$(session tokyo endpoint) $([ "$age_after" -ge "$age" ] && echo kept)" \
        "$endpoint kept"
    check "$1: TL -> E all the time" "$(ping_state)" "nothing lost"
}
check_site_user_kept "add_user tokyo" \
    "{\"cmd\":\"add_user\",\"name\":\"tokyo\",\"key\":\"${KEY[eve]}\"}" \
    '{"ok":false,"error":"add_user failed (-13)"}'
check_site_user_kept "add_user eve with tokyo's key" \
    "{\"cmd\":\"add_user\",\"name\":\"eve\",\"key\":\"${KEY[tokyo]}\"}" \
    '{"ok":false,"error":"add_user failed (-13)"}'
check_site_user_kept "add_user eve with tokyo's address" \
    "{\"cmd\":\"add_user\",\"name\":\"eve\",\"key\":\"${KEY[eve]}\",\"ip\":\"${ADDR[T]}\"}" \
    '{"ok":false,"error":"add_user failed (-1)"}'
check_site_user_kept "remove_user tokyo" \
    '{"cmd":"remove_user","name":"tokyo"}' '{"ok":false,"error":"user has UserRoutes"}'
ping_stop
go_offline T
client_start T
check "tokyo is back with its key: TL -> E, tcp" "$(ask TL tcp $E_IP)" "E $TL_IP"
check "add_user carol" \
    "$(ctl "{\"cmd\":\"add_user\",\"name\":\"carol\",\"key\":\"${KEY[carol]}\"}")" '{"ok":true}'
go_offline A
client_start A false "ManageRoutes = false" carol
check "carol -> E: tcp" "$(ask A tcp $E_IP)" "E ${ADDR[A]}"
check "remove_user carol" "$(ctl '{"cmd":"remove_user","name":"carol"}')" '{"ok":true}'
check "carol's session" "$(session carol vpn_ip)" none
check "users after" "$(on S python3 "$PY" users)" "$users"
phase_end

# ── 9 ──
phase 9
for n in T O A S; do stop "$n"; done
server_conf "${WORK_DIR}/twice.conf" "UserRoutes = tokyo:0.0.0.0/0
UserRoutes = osaka:0.0.0.0/0" false
rc=0
on S timeout 20 "$MQVPN" --config "${WORK_DIR}/twice.conf" >"${WORK_DIR}/twice.log" 2>&1 || rc=$?
check "0.0.0.0/0 given to both sites: exit status" "$rc" 1
check "the reason" \
    "$(grep -o 'UserRoutes .* is given twice .*' "${WORK_DIR}/twice.log" || tail -3 "${WORK_DIR}/twice.log")" \
    "UserRoutes 0.0.0.0/0 is given twice (users tokyo and osaka)"
# the sanitizers exit with 1 as well
check "sanitizer reports" "$(grep -cE "$_SANITIZER_RE" "${WORK_DIR}/twice.log" || true)" 0
phase_end

echo ""
if [ "$FAIL" -ne 0 ] || [ "$SANITIZER_FAIL" -ne 0 ]; then
    echo "=== User routes test FAILED (${SECONDS}s) ==="
    exit 1
fi
echo "=== User routes test PASSED (${SECONDS}s) ==="
