#!/usr/bin/env bash
# SPDX-License-Identifier: Apache-2.0
# Copyright (c) 2026 mp0rta and mqvpn contributors
#
# bench_server_mt.sh — Multi-client netns benchmark comparing mqvpn server
# Workers=1 (single-threaded) vs Workers=N (1 I/O dispatcher + N workers).
#
# Usage (requires root / --privileged container):
#   WORKERS_LIST="1 2 4" N_CLIENTS=4 DURATION=8 MULTIPATH=1 \
#       bash benchmarks/bench_server_mt.sh [path-to-mqvpn-binary]

set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "$0")" && pwd)"
REPO_ROOT="$(cd "${SCRIPT_DIR}/.." && pwd)"
MQVPN="${1:-${REPO_ROOT}/build/mqvpn}"
WORKERS_LIST="${WORKERS_LIST:-1 2 4}"
N_CLIENTS="${N_CLIENTS:-4}"
DURATION="${DURATION:-8}"
DIRECTION="${DIRECTION:-uplink}"   # uplink | downlink | bidir
MULTIPATH="${MULTIPATH:-1}"        # 1 = 2 veth paths per client, 0 = 1 path
PARALLEL="${PARALLEL:-1}"          # iperf3 -P streams per client

if [ ! -x "$MQVPN" ]; then
    echo "error: mqvpn binary not found or not executable: $MQVPN" >&2
    exit 1
fi
MQVPN="$(realpath "$MQVPN")"

TS="$(date +%Y%m%d_%H%M%S)"
OUT_DIR="${REPO_ROOT}/ci_sweep_results/server_mt_${TS}"
mkdir -p "$OUT_DIR"

# Generate shared cert + PSK once
PSK="$("$MQVPN" --genkey 2>/dev/null)"
openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:prime256v1 \
    -keyout "${OUT_DIR}/server.key" -out "${OUT_DIR}/server.crt" \
    -days 365 -nodes -subj "/CN=mqvpn-mt-bench" 2>/dev/null

cleanup_netns() {
    for p in $(jobs -p 2>/dev/null || true); do
        kill "$p" 2>/dev/null || true
    done
    ip netns del mt-server 2>/dev/null || true
    for i in $(seq 1 "$N_CLIENTS"); do
        ip netns del "mt-c${i}" 2>/dev/null || true
        ip link del "vmt-c${i}a" 2>/dev/null || true
        ip link del "vmt-c${i}b" 2>/dev/null || true
    done
}
trap cleanup_netns EXIT

setup_netns() {
    cleanup_netns
    ip netns add mt-server
    ip netns exec mt-server ip link set lo up
    ip netns exec mt-server sysctl -w net.ipv4.ip_forward=1 >/dev/null

    for i in $(seq 1 "$N_CLIENTS"); do
        ip netns add "mt-c${i}"
        ip netns exec "mt-c${i}" ip link set lo up

        # Path A
        local sub_a=$(( i * 2 ))
        ip link add "vmt-c${i}a" type veth peer name "vmt-s${i}a"
        ip link set "vmt-c${i}a" netns "mt-c${i}"
        ip link set "vmt-s${i}a" netns mt-server
        ip netns exec "mt-c${i}" ip addr add "192.168.${sub_a}.1/24" dev "vmt-c${i}a"
        ip netns exec mt-server ip addr add "192.168.${sub_a}.2/24" dev "vmt-s${i}a"
        ip netns exec "mt-c${i}" ip link set "vmt-c${i}a" up
        ip netns exec mt-server ip link set "vmt-s${i}a" up

        if [ "$MULTIPATH" -eq 1 ]; then
            # Path B
            local sub_b=$(( i * 2 + 1 ))
            ip link add "vmt-c${i}b" type veth peer name "vmt-s${i}b"
            ip link set "vmt-c${i}b" netns "mt-c${i}"
            ip link set "vmt-s${i}b" netns mt-server
            ip netns exec "mt-c${i}" ip addr add "192.168.${sub_b}.1/24" dev "vmt-c${i}b"
            ip netns exec mt-server ip addr add "192.168.${sub_b}.2/24" dev "vmt-s${i}b"
            ip netns exec "mt-c${i}" ip link set "vmt-c${i}b" up
            ip netns exec mt-server ip link set "vmt-s${i}b" up
        fi
    done
}

snapshot_proc_threads() {
    local pid="$1"
    local out_file="$2"
    python3 - "$pid" "$out_file" <<'PY'
import glob, os, sys, time
pid, out_file = sys.argv[1], sys.argv[2]
clk = os.sysconf(os.sysconf_names['SC_CLK_TCK'])
now = time.monotonic()
rows = []
for p in sorted(glob.glob(f"/proc/{pid}/task/*/stat")):
    try:
        with open(p) as f:
            s = f.read()
        rp = s.rfind(')')
        fields = s[rp+2:].split()
        tid = os.path.basename(os.path.dirname(p))
        utime = int(fields[11])
        stime = int(fields[12])
        rows.append(f"{tid} {utime} {stime}")
    except OSError:
        pass
with open(out_file, "w") as f:
    f.write(f"TIME {now:.6f} {clk}\n")
    for r in rows:
        f.write(r + "\n")
PY
}

RESULTS_CSV="${OUT_DIR}/summary.csv"
echo "workers,clients,multipath,direction,total_mbps,server_cpu_pct,max_thread_cpu_pct,n_threads,udp_rx_dgrams,mt_drops" > "$RESULTS_CSV"

echo "================================================================"
echo "mqvpn Server Multi-Thread Benchmark"
echo "  Binary     : ${MQVPN}"
echo "  Workers    : ${WORKERS_LIST}"
echo "  Clients    : ${N_CLIENTS} (multipath=${MULTIPATH}, streams/client=${PARALLEL})"
echo "  Direction  : ${DIRECTION}, duration=${DURATION}s"
echo "  Output dir : ${OUT_DIR}"
echo "================================================================"

for W in $WORKERS_LIST; do
    RUN_DIR="${OUT_DIR}/w${W}"
    mkdir -p "$RUN_DIR"
    echo ""
    echo "--- Running Workers=${W} ---"
    setup_netns

    cat > "${RUN_DIR}/server.conf" <<EOF
[Interface]
Listen = 0.0.0.0:4433
Subnet = 10.100.0.0/24
LogLevel = info

[TLS]
Cert = ${OUT_DIR}/server.crt
Key = ${OUT_DIR}/server.key

[Auth]
Key = ${PSK}
MaxClients = 64

[Advanced]
Workers = ${W}
EOF

    # Start server
    ip netns exec mt-server "$MQVPN" --config "${RUN_DIR}/server.conf" \
        > "${RUN_DIR}/server.log" 2>&1 &
    SVR_PID=$!

    # Wait for server ready
    ready=0
    for _ in $(seq 1 50); do
        if grep -q "mqvpn server ready" "${RUN_DIR}/server.log" 2>/dev/null; then
            ready=1
            break
        fi
        if ! kill -0 "$SVR_PID" 2>/dev/null; then
            echo "ERROR: server exited early for Workers=${W}:" >&2
            cat "${RUN_DIR}/server.log" >&2
            exit 1
        fi
        sleep 0.1
    done
    if [ "$ready" -ne 1 ]; then
        echo "ERROR: server did not become ready in time for Workers=${W}" >&2
        cat "${RUN_DIR}/server.log" >&2
        exit 1
    fi

    # Start iperf3 servers in mt-server
    IPERF_SVR_PIDS=()
    for i in $(seq 1 "$N_CLIENTS"); do
        port=$(( 5200 + i ))
        ip netns exec mt-server iperf3 -s -B 10.100.0.1 -p "$port" -D \
            --pidfile "${RUN_DIR}/iperf_s${i}.pid" >/dev/null 2>&1
    done

    # Start N clients
    CLI_PIDS=()
    for i in $(seq 1 "$N_CLIENTS"); do
        sub_a=$(( i * 2 ))
        PATH_ARGS=(--path "vmt-c${i}a")
        if [ "$MULTIPATH" -eq 1 ]; then
            PATH_ARGS+=(--path "vmt-c${i}b")
        fi
        ip netns exec "mt-c${i}" "$MQVPN" \
            --mode client \
            --server "192.168.${sub_a}.2:4433" \
            --insecure \
            --auth-key "$PSK" \
            --log-level info \
            "${PATH_ARGS[@]}" \
            > "${RUN_DIR}/client_${i}.log" 2>&1 &
        CLI_PIDS+=($!)
    done

    # Wait for all clients to establish tunnel & ping gateway
    for i in $(seq 1 "$N_CLIENTS"); do
        ok=0
        for _ in $(seq 1 80); do
            if ip netns exec "mt-c${i}" ping -c 1 -W 1 10.100.0.1 >/dev/null 2>&1; then
                ok=1
                break
            fi
            sleep 0.1
        done
        if [ "$ok" -ne 1 ]; then
            echo "ERROR: client ${i} failed to reach 10.100.0.1 (Workers=${W})" >&2
            tail -n 30 "${RUN_DIR}/client_${i}.log" >&2
            tail -n 30 "${RUN_DIR}/server.log" >&2
            exit 1
        fi
    done
    echo "  All ${N_CLIENTS} clients connected and pinged 10.100.0.1"

    # Snapshot server thread CPU before iperf3
    snapshot_proc_threads "$SVR_PID" "${RUN_DIR}/cpu_before.txt"

    # Run concurrent iperf3 across all clients
    IPERF_EXTRA=()
    if [ "$DIRECTION" = "downlink" ]; then
        IPERF_EXTRA+=(-R)
    elif [ "$DIRECTION" = "bidir" ]; then
        IPERF_EXTRA+=(--bidir)
    fi

    IPERF_CLI_PIDS=()
    for i in $(seq 1 "$N_CLIENTS"); do
        port=$(( 5200 + i ))
        ip netns exec "mt-c${i}" iperf3 -c 10.100.0.1 -p "$port" \
            -t "$DURATION" -P "$PARALLEL" "${IPERF_EXTRA[@]}" -J \
            > "${RUN_DIR}/iperf_c${i}.json" 2>&1 &
        IPERF_CLI_PIDS+=($!)
    done
    for pid in "${IPERF_CLI_PIDS[@]}"; do
        wait "$pid" || true
    done

    snapshot_proc_threads "$SVR_PID" "${RUN_DIR}/cpu_after.txt"

    # Stop clients then server cleanly (SIGINT so server prints teardown stats)
    for pid in "${CLI_PIDS[@]}"; do
        kill -INT "$pid" 2>/dev/null || true
    done
    for pid in "${CLI_PIDS[@]}"; do
        wait "$pid" 2>/dev/null || true
    done
    for i in $(seq 1 "$N_CLIENTS"); do
        if [ -f "${RUN_DIR}/iperf_s${i}.pid" ]; then
            kill "$(cat "${RUN_DIR}/iperf_s${i}.pid")" 2>/dev/null || true
        fi
    done
    kill -INT "$SVR_PID" 2>/dev/null || true
    wait "$SVR_PID" 2>/dev/null || true

    # Summarize run
    python3 - "$W" "$N_CLIENTS" "$MULTIPATH" "$DIRECTION" "$RUN_DIR" "$RESULTS_CSV" <<'PY'
import glob, json, re, sys

W, n_clients, mp, direction, run_dir, csv_path = sys.argv[1:7]

def parse_cpu(path):
    with open(path) as f:
        lines = [l.strip() for l in f if l.strip()]
    _, t, clk = lines[0].split()
    d = {}
    for l in lines[1:]:
        tid, u, s = l.split()
        d[tid] = int(u) + int(s)
    return float(t), float(clk), d

t0, clk, c0 = parse_cpu(f"{run_dir}/cpu_before.txt")
t1, _, c1 = parse_cpu(f"{run_dir}/cpu_after.txt")
dt = max(t1 - t0, 1e-6)
per_tid = []
for tid, v1 in c1.items():
    dv = max(0, v1 - c0.get(tid, 0))
    pct = 100.0 * (dv / clk) / dt
    per_tid.append((tid, pct))
total_cpu = sum(p for _, p in per_tid)
max_thr_cpu = max((p for _, p in per_tid), default=0.0)

total_mbps = 0.0
for jf in sorted(glob.glob(f"{run_dir}/iperf_c*.json")):
    try:
        with open(jf) as f:
            j = json.load(f)
        end = j.get("end", {})
        if direction == "downlink":
            bps = end.get("sum_received", {}).get("bits_per_second", 0.0)
        elif direction == "bidir":
            bps = (end.get("sum_sent", {}).get("bits_per_second", 0.0) +
                   end.get("sum_received", {}).get("bits_per_second", 0.0))
        else:
            bps = end.get("sum_received", {}).get("bits_per_second", 0.0) or \
                  end.get("sum_sent", {}).get("bits_per_second", 0.0)
        total_mbps += bps / 1e6
    except Exception:
        pass

with open(f"{run_dir}/server.log") as f:
    log = f.read()
m_rx = re.search(r"udp-rx: receives=\d+ datagrams=(\d+)", log)
rx_dgrams = int(m_rx.group(1)) if m_rx else 0
m_drops = re.search(r"mt-drops: udp_ring=(\d+) tun_ring=(\d+) unknown_cid=(\d+) rxq_ovfl=(\d+)", log)
drops = sum(int(x) for x in m_drops.groups()) if m_drops else 0

print(f"  Workers={W}: total_goodput={total_mbps:.1f} Mbps | server_cpu={total_cpu:.1f}% "
      f"(max_thread={max_thr_cpu:.1f}%, threads={len(per_tid)}) | "
      f"udp_rx_dgrams={rx_dgrams} | mt_drops={drops}")
with open(csv_path, "a") as f:
    f.write(f"{W},{n_clients},{mp},{direction},{total_mbps:.2f},{total_cpu:.1f},{max_thr_cpu:.1f},{len(per_tid)},{rx_dgrams},{drops}\n")
PY
done

echo ""
echo "================================================================"
echo "Summary CSV (${RESULTS_CSV}):"
column -t -s, "$RESULTS_CSV" 2>/dev/null || cat "$RESULTS_CSV"
echo "================================================================"
