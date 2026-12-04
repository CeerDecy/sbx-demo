#!/usr/bin/env bash
# Network performance benchmark: TC eBPF datapath vs iptables SNAT.
#
# Measures sandbox egress traffic in two modes:
#   ebpf      - sbxd running, TC classifiers attached (current implementation)
#   iptables  - sbxd stopped, host forwards and SNATs with netfilter
#
# Metrics:
#   latency          ICMP echo RTT inside the sandbox (busybox ping)
#   throughput       raw TCP download of --blob-mb MiB (busybox nc)
#   connection_rate  sequential short-lived HTTP requests (busybox wget)
#   softirq          host CPU softirq jiffies consumed during each throughput run
#
# The sandbox image is Alpine/busybox, so only ping/nc/wget/time are used;
# no iperf3 or wrk inside the sandbox.
#
# The endpoint needs two listeners (see benchmark/README.md):
#   - TCP 9000: /tmp/blast_server.py (sends --blob-mb MiB per connection)
#   - TCP 80:   python3 -m http.server serving a small file "tiny"
#
# The endpoint can also run on this host, inside a network namespace reached
# over a veth pair (--local-endpoint). Nothing physical is involved then, so
# the measurement is the datapath and nothing else. The eBPF programs bake the
# egress interface at load time, so --local-endpoint restarts sbxd with a
# temporary default route over that veth and removes the route right after.
#
# Usage:
#   sudo ./benchmark/network-benchmark.sh --remote-host 192.168.0.109
#   sudo ./benchmark/network-benchmark.sh --local-endpoint
#
# Options:
#   --remote-host <ip>      endpoint reachable from the sandbox (required
#                           unless --local-endpoint is given)
#   --http-port <p>         HTTP port for the connection-rate test (default 80)
#   --blast-port <p>        raw TCP port for the throughput test (default 9000)
#   --sandbox-id <id>       sandbox to use (default demo1)
#   --egress-iface <if>     host egress interface (default: auto-detect)
#   --runs <n>              runs per metric (default 5)
#   --ping-count <n>        pings per latency run (default 10)
#   --conn-count <n>        requests per connection-rate run (default 50)
#   --parallel <n>          concurrent request loops for that run (default 1)
#   --blob-mb <n>           MiB of payload per throughput run (default 256)
#   --local-endpoint        run the endpoint in a netns on this host
#   --output <file>         JSON output (default ./result.json)
#   --sbx <path>            sbx CLI path (default ./target/release/sbx)
#   --sbxd <path>           sbxd daemon path (default ./target/release/sbxd)
#   --runsc <path>          runsc path (default /opt/gvisor/runsc)
#   --runsc-root <dir>      runsc root (default /var/run/runsc-gpu)
#   --skip-ebpf             skip the eBPF mode
#   --skip-iptables         skip the iptables mode
#   --help

set -euo pipefail

REMOTE_HOST=""
HTTP_PORT=80
BLAST_PORT=9000
SANDBOX_ID="demo1"
EGRESS_IFACE=""
RUNS=5
PING_COUNT=10
CONN_COUNT=50
PARALLEL=1
BLOB_MB=256
LOCAL_ENDPOINT=false
OUTPUT_FILE="result.json"
SBX="./target/release/sbx"
SBXD="./target/release/sbxd"
RUNSC="/opt/gvisor/runsc"
RUNSC_ROOT="/var/run/runsc-gpu"
SKIP_EBPF=false
SKIP_IPTABLES=false

while [[ $# -gt 0 ]]; do
    case $1 in
        --remote-host) REMOTE_HOST="$2"; shift 2 ;;
        --http-port) HTTP_PORT="$2"; shift 2 ;;
        --blast-port) BLAST_PORT="$2"; shift 2 ;;
        --sandbox-id) SANDBOX_ID="$2"; shift 2 ;;
        --egress-iface) EGRESS_IFACE="$2"; shift 2 ;;
        --runs) RUNS="$2"; shift 2 ;;
        --ping-count) PING_COUNT="$2"; shift 2 ;;
        --conn-count) CONN_COUNT="$2"; shift 2 ;;
        --parallel) PARALLEL="$2"; shift 2 ;;
        --blob-mb) BLOB_MB="$2"; shift 2 ;;
        --local-endpoint) LOCAL_ENDPOINT=true; shift ;;
        --output) OUTPUT_FILE="$2"; shift 2 ;;
        --sbx) SBX="$2"; shift 2 ;;
        --sbxd) SBXD="$2"; shift 2 ;;
        --runsc) RUNSC="$2"; shift 2 ;;
        --runsc-root) RUNSC_ROOT="$2"; shift 2 ;;
        --skip-ebpf) SKIP_EBPF=true; shift ;;
        --skip-iptables) SKIP_IPTABLES=true; shift ;;
        --help)
            grep '^#' "$0" | grep -v '^#!/' | sed 's/^# \{0,1\}//'
            exit 0
            ;;
        *) echo "unknown option: $1" >&2; exit 1 ;;
    esac
done

die() { echo "error: $*" >&2; exit 1; }
log() { echo "[bench] $*" >&2; }

# Local endpoint: a network namespace on this host, reached over a veth pair
# the benchmark creates and removes.
LOCAL_NS="bench-ep"
LOCAL_HOST_IF="bench0"
LOCAL_PEER_IF="bench1"
LOCAL_HOST_IP="192.168.100.1"
LOCAL_PEER_IP="192.168.100.2"
LOCAL_ACTIVE=false
EGRESS_ROUTE_ACTIVE=false

if [[ "$LOCAL_ENDPOINT" == true ]]; then
    REMOTE_HOST="$LOCAL_PEER_IP"
else
    [[ -n "$REMOTE_HOST" ]] || die "--remote-host is required"
fi
for tool in jq awk grep; do
    command -v "$tool" >/dev/null || die "$tool not found"
done
[[ -x "$SBX" ]] || die "sbx CLI not found at $SBX"
[[ -x "$SBXD" ]] || die "sbxd not found at $SBXD"
SBX=$(realpath "$SBX")
SBXD=$(realpath "$SBXD")

# --- Host facts ---------------------------------------------------------

# Resolved after the local endpoint's veth exists: `ip route get` can only name
# the bench interface once that interface is up, and a local endpoint must not
# be SNATed onto the physical NIC by mistake.
resolve_host_facts() {
    if [[ -z "$EGRESS_IFACE" ]]; then
        EGRESS_IFACE=$(ip route get "$REMOTE_HOST" | grep -oP 'dev \K\S+' | head -1)
        [[ -n "$EGRESS_IFACE" ]] || die "cannot determine egress interface"
    fi
    HOST_IP=$(ip route get "$REMOTE_HOST" | grep -oP 'src \K\S+' | head -1)
    [[ -n "$HOST_IP" ]] || die "cannot determine host source address"

    SANDBOX_ADDR=$("$SBX" ls | awk -v id="$SANDBOX_ID" '$1 == id {print $3}')
    [[ -n "$SANDBOX_ADDR" ]] || die "sandbox $SANDBOX_ID not found (or not running)"
    VETH="$SANDBOX_ADDR"      # veth on the host is named after the address
    GW_IP="169.254.0.1"
    GW_MAC="02:53:42:58:00:01"
    SBX_IP="169.254.0.21"
}

# --- Sandbox exec -------------------------------------------------------

# In eBPF mode the daemon is up and `sbx run` works. In iptables mode the
# daemon is stopped, so we go through runsc directly. The mode is a keyword,
# not a shell function, so that `timeout` can wrap the real binary.
EXEC=""
RUN_TIMEOUT=600

sandbox_exec() {
    case $EXEC in
        ebpf) "$SBX" run "$SANDBOX_ID" "$@" ;;
        runsc) "$RUNSC" --root "$RUNSC_ROOT" exec "$SANDBOX_ID" "$@" ;;
    esac
}

# --- Remote endpoint checks --------------------------------------------

check_endpoint() {
    if sandbox_exec sh -c "wget -q -T 5 -O /dev/null http://$REMOTE_HOST:$HTTP_PORT/tiny" 2>/dev/null; then
        log "endpoint OK: http://$REMOTE_HOST:$HTTP_PORT/tiny"
        return 0
    fi
    log "WARNING: http://$REMOTE_HOST:$HTTP_PORT/tiny unreachable"
    return 1
}

# --- Metrics ------------------------------------------------------------

# --- latency: busybox ping -------------------------------------------------
metric_latency() {
    local out
    out=$(sandbox_exec ping -c "$PING_COUNT" -W 2 "$REMOTE_HOST" 2>&1) || true
    if ! grep -qE 'round-trip|rtt' <<<"$out"; then
        echo '{"error":"ping failed"}'
        return
    fi
    local min avg max
    read -r min avg max < <(grep -E 'round-trip|rtt' <<<"$out" |
        sed -E 's/.*= //; s/[[:space:]]*ms$//' | tr '/' ' ')
    jq -n --arg min "$min" --arg avg "$avg" --arg max "$max" \
        '{min_ms:($min|tonumber), avg_ms:($avg|tonumber), max_ms:($max|tonumber)}'
}

# --- throughput: raw TCP download of BLOB_MB -------------------------------
BLOB_BYTES=$((BLOB_MB * 1048576))

# `sbx run` / `runsc exec` takes tens of milliseconds to start the process
# inside the sandbox; subtract that from every timed run so a fast datapath is
# not charged for the harness. Measured once per mode.
EXEC_OVERHEAD_MS=0
measure_exec_overhead() {
    local best=999999 s e ms
    for _ in 1 2 3; do
        s=$(date +%s%N)
        sandbox_exec true >/dev/null 2>&1 || true
        e=$(date +%s%N)
        ms=$(( (e - s) / 1000000 ))
        (( ms < best )) && best=$ms
    done
    EXEC_OVERHEAD_MS=$best
}

# Timed wall clock of one sandbox command, minus the measured exec overhead.
# A command that stalls (a connect that never completes) is killed instead of
# hanging the whole run. Results: ELAPSED (seconds, overhead removed) and
# RUN_OUTPUT (its stdout).
ELAPSED=0
RUN_OUTPUT=""
timed_run() {
    local s e
    s=$(date +%s%N)
    case $EXEC in
        ebpf) timeout "$RUN_TIMEOUT" "$SBX" run "$SANDBOX_ID" -- sh -c "$1" \
                  >/tmp/bench-run.out 2>/dev/null || true ;;
        runsc) timeout "$RUN_TIMEOUT" "$RUNSC" --root "$RUNSC_ROOT" exec "$SANDBOX_ID" \
                  sh -c "$1" >/tmp/bench-run.out 2>/dev/null || true ;;
    esac
    e=$(date +%s%N)
    RUN_OUTPUT=$(cat /tmp/bench-run.out 2>/dev/null || true)
    ELAPSED=$(awk -v a="$s" -v b="$e" -v o="$EXEC_OVERHEAD_MS" \
        'BEGIN {d=((b-a)/1e9)-(o/1000); if (d < 0.001) d = 0.001; printf "%.3f", d}')
}

metric_throughput() {
    # Both modes run the same command and are timed the same way, so whatever
    # nc and gVisor cost is a constant across the two.
    timed_run "nc $REMOTE_HOST $BLAST_PORT > /dev/null"
    if awk -v s="$ELAPSED" 'BEGIN {exit !(s < 0.05)}'; then
        echo '{"error":"transfer did not happen (listener missing?)"}'
        return
    fi
    jq -n --arg s "$ELAPSED" --argjson bytes "$BLOB_BYTES" \
        '{elapsed_s:($s|tonumber), mbps:(($bytes*8)/($s|tonumber)/1e6)}'
}

# --- connection rate: short-lived HTTP requests ----------------------------
# With --parallel N the requests run in N concurrent loops, so the flow table
# (conntrack) is touched by many live connections at once, not just many
# serialized ones.
PER_WORKER=$(( (CONN_COUNT + PARALLEL - 1) / PARALLEL ))
metric_conn_rate() {
    timed_run "w=0; while [ \$w -lt $PARALLEL ]; do ( i=0; ok=0; while [ \$i -lt $PER_WORKER ]; do wget -q -T 5 -O /dev/null http://$REMOTE_HOST:$HTTP_PORT/tiny && ok=\$((ok+1)); i=\$((i+1)); done; echo OK=\$ok ) & w=\$((w+1)); done; wait"
    local ok
    ok=$(grep -o 'OK=[0-9]*' <<<"$RUN_OUTPUT" | cut -d= -f2 | awk '{s+=$1} END {print s+0}')
    ok=${ok:-0}
    if (( ok == 0 )); then
        echo '{"error":"no request completed"}'
        return
    fi
    jq -n --arg s "$ELAPSED" --argjson n "$ok" \
        '{requests:$n, elapsed_s:($s|tonumber), req_per_sec:($n/($s|tonumber))}'
}

softirq_jiffies() { awk '/^cpu /{print $8}' /proc/stat; }

# --- Mode setup/teardown ------------------------------------------------

DAEMON_PID=""
IPTABLES_ACTIVE=false
VETH_MAC_SAVED=""

# The eBPF programs bake the egress interface, its MAC and the source address
# at load time. For the local endpoint that interface must be the bench veth,
# which is only the default route for the moment sbxd starts.
egress_route_add() {
    [[ "$LOCAL_ENDPOINT" == true ]] || return 0
    ip route replace default via "$LOCAL_PEER_IP" dev "$LOCAL_HOST_IF" metric 1
    EGRESS_ROUTE_ACTIVE=true
}

egress_route_del() {
    [[ "$EGRESS_ROUTE_ACTIVE" == true ]] || return 0
    ip route del default via "$LOCAL_PEER_IP" dev "$LOCAL_HOST_IF" metric 1 2>/dev/null || true
    EGRESS_ROUTE_ACTIVE=false
}

# start_daemon [bench]  - "bench" binds the datapath to the local endpoint's
# veth; the default restores ordinary egress.
start_daemon() {
    local mode=${1:-normal}
    log "starting sbxd ($mode egress)"
    [[ "$mode" == bench ]] && egress_route_add
    setsid nohup "$SBXD" --no-gpu >/tmp/sbxd-bench.log 2>&1 </dev/null &
    local started=false
    for _ in $(seq 1 20); do
        sleep 0.5
        if daemon_running; then egress_route_del; return 0; fi
    done
    egress_route_del
    die "sbxd did not start"
}

stop_daemon() {
    DAEMON_PID=$(pgrep -x sbxd | head -1 || true)
    [[ -n "$DAEMON_PID" ]] || { log "sbxd not running"; return 0; }
    log "stopping sbxd (pid $DAEMON_PID)"
    kill "$DAEMON_PID"
    for _ in $(seq 1 20); do
        sleep 0.5
        daemon_running || return 0
    done
    die "sbxd did not stop"
}

setup_iptables() {
    log "iptables mode: forwarding + SNAT $SBX_IP -> $HOST_IP on $EGRESS_IFACE"

    # The sandbox's ARP for the gateway must be answered, and its cached
    # neighbour entry names the eBPF gateway MAC. Put that MAC on the veth
    # and give the veth the gateway address so the host kernel answers ARP.
    VETH_MAC_SAVED=$(cat "/sys/class/net/$VETH/address")
    ip link set dev "$VETH" address "$GW_MAC"
    ip addr add "$GW_IP/32" dev "$VETH" 2>/dev/null || true
    # Replies are de-NATed to the shared sandbox address; route them back in.
    ip route add "$SBX_IP/32" dev "$VETH" 2>/dev/null || true

    sysctl -qw net.ipv4.ip_forward=1
    iptables -C FORWARD -s "$SBX_IP" -j ACCEPT 2>/dev/null ||
        iptables -I FORWARD 1 -s "$SBX_IP" -j ACCEPT
    iptables -t nat -C POSTROUTING -s "$SBX_IP" -o "$EGRESS_IFACE" -j SNAT \
        --to-source "$HOST_IP" 2>/dev/null ||
        iptables -t nat -A POSTROUTING -s "$SBX_IP" -o "$EGRESS_IFACE" -j SNAT \
            --to-source "$HOST_IP"
    IPTABLES_ACTIVE=true
}

teardown_iptables() {
    [[ "$IPTABLES_ACTIVE" == true ]] || return 0
    log "iptables mode: removing rules"
    iptables -D FORWARD -s "$SBX_IP" -j ACCEPT 2>/dev/null || true
    iptables -t nat -D POSTROUTING -s "$SBX_IP" -o "$EGRESS_IFACE" -j SNAT \
        --to-source "$HOST_IP" 2>/dev/null || true
    ip route del "$SBX_IP/32" dev "$VETH" 2>/dev/null || true
    ip addr del "$GW_IP/32" dev "$VETH" 2>/dev/null || true
    if [[ -n "$VETH_MAC_SAVED" ]]; then
        ip link set dev "$VETH" address "$VETH_MAC_SAVED" 2>/dev/null || true
    fi
    IPTABLES_ACTIVE=false
}

# --- Local endpoint (netns on this host) --------------------------------

setup_local_endpoint() {
    [[ "$LOCAL_ENDPOINT" == true ]] || return 0
    log "local endpoint: $LOCAL_NS ($LOCAL_PEER_IP) over $LOCAL_HOST_IF <-> $LOCAL_PEER_IF"
    ip netns add "$LOCAL_NS" 2>/dev/null || true
    ip link add "$LOCAL_HOST_IF" type veth peer name "$LOCAL_PEER_IF" 2>/dev/null || true
    ip link set "$LOCAL_PEER_IF" netns "$LOCAL_NS" 2>/dev/null || true
    ip addr add "$LOCAL_HOST_IP/24" dev "$LOCAL_HOST_IF" 2>/dev/null || true
    ip link set "$LOCAL_HOST_IF" up
    ip netns exec "$LOCAL_NS" ip link set lo up
    ip netns exec "$LOCAL_NS" ip addr add "$LOCAL_PEER_IP/24" dev "$LOCAL_PEER_IF" 2>/dev/null || true
    ip netns exec "$LOCAL_NS" ip link set "$LOCAL_PEER_IF" up

    mkdir -p /tmp/bench
    echo hello > /tmp/bench/tiny
    cat > /tmp/blast_server.py <<'PY'
import os, socket, threading

BLOB = int(float(os.environ.get("BLOB_MB", "256")) * 1024 * 1024)
CHUNK = b"x" * (1024 * 1024)


def serve(conn):
    try:
        left = BLOB
        while left > 0:
            n = min(left, len(CHUNK))
            conn.sendall(CHUNK[:n])
            left -= n
    except Exception:
        pass
    finally:
        conn.close()


srv = socket.socket()
srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
srv.bind(("0.0.0.0", int(os.environ.get("BLAST_PORT", "9000"))))
srv.listen(64)
while True:
    conn, _ = srv.accept()
    threading.Thread(target=serve, args=(conn,), daemon=True).start()
PY
    setsid nohup env BLAST_PORT="$BLAST_PORT" BLOB_MB="$BLOB_MB" \
        ip netns exec "$LOCAL_NS" python3 /tmp/blast_server.py \
        </dev/null >/tmp/ep-blast.log 2>&1 &
    setsid nohup ip netns exec "$LOCAL_NS" python3 -m http.server "$HTTP_PORT" \
        --directory /tmp/bench </dev/null >/tmp/ep-http.log 2>&1 &
    LOCAL_ACTIVE=true
    for _ in $(seq 1 40); do
        local listening
        listening=$(ip netns exec "$LOCAL_NS" ss -tln 2>/dev/null || true)
        if grep -q ":$BLAST_PORT " <<<"$listening" && grep -q ":$HTTP_PORT " <<<"$listening"; then
            log "local endpoint listening: $LOCAL_PEER_IP:$HTTP_PORT and :$BLAST_PORT"
            return 0
        fi
        sleep 0.25
    done
    die "local endpoint servers did not come up"
}

teardown_local_endpoint() {
    [[ "$LOCAL_ACTIVE" == true ]] || return 0
    log "local endpoint: removing $LOCAL_NS"
    ip netns pids "$LOCAL_NS" 2>/dev/null | xargs -r kill 2>/dev/null || true
    sleep 1
    ip link del "$LOCAL_HOST_IF" 2>/dev/null || true
    ip netns del "$LOCAL_NS" 2>/dev/null || true
    LOCAL_ACTIVE=false
}

daemon_running() { pgrep -x sbxd >/dev/null 2>&1; }

restore() {
    set +e
    teardown_iptables
    egress_route_del
    if [[ "$LOCAL_ENDPOINT" == true ]]; then
        # The datapath is bound to the bench veth; put it back on real egress.
        stop_daemon
        start_daemon normal
    elif [[ "$SKIP_EBPF" == false ]] && ! daemon_running; then
        start_daemon normal
    fi
    teardown_local_endpoint
}

trap 'echo "interrupted" >&2; restore; exit 130' INT TERM
trap restore EXIT

# --- Run one metric RUNS times -----------------------------------------

# run_metric <name> <function> [wraps with softirq accounting]
run_metric() {
    local name=$1 fn=$2 out="[]"
    for i in $(seq 1 "$RUNS"); do
        log "  $name run $i/$RUNS"
        local s0 s1 result
        s0=$(softirq_jiffies)
        result=$("$fn")
        s1=$(softirq_jiffies)
        if ! jq -e . >/dev/null 2>&1 <<<"$result"; then
            result=$(jq -n --arg r "$result" '{error:"metric produced no JSON", raw:$r}')
        fi
        result=$(jq -c --argjson sq "$((s1 - s0))" '. + {softirq_jiffies:$sq}' <<<"$result")
        out=$(jq -c --argjson r "$result" '. += [$r]' <<<"$out")
    done
    echo "$out"
}

run_mode() {
    local mode=$1
    log "===== $mode ====="
    measure_exec_overhead
    log "  exec overhead ${EXEC_OVERHEAD_MS} ms (subtracted from timed runs)"
    check_endpoint || log "continuing despite endpoint warnings"
    sandbox_exec ping -c 1 -W 2 "$REMOTE_HOST" >/dev/null 2>&1 || true  # warm ARP
    sleep 1

    local latency="" throughput="" connrate=""
    latency=$(run_metric latency metric_latency)
    throughput=$(run_metric throughput metric_throughput)
    connrate=$(run_metric conn_rate metric_conn_rate)

    jq -n --argjson lat "$latency" --argjson thr "$throughput" --argjson con "$connrate" \
        '{latency:$lat, throughput:$thr, connection_rate:$con}'
}

# --- Main ---------------------------------------------------------------

main() {
    setup_local_endpoint
    resolve_host_facts
    log "remote=$REMOTE_HOST egress=$EGRESS_IFACE host_ip=$HOST_IP"
    log "sandbox=$SANDBOX_ID veth=$VETH sandbox_addr=$SBX_IP"
    log "benchmark started: runs=$RUNS ping=$PING_COUNT conn=$CONN_COUNT blob=${BLOB_MB}MiB"

    local result
    result=$(jq -n \
        --arg host "$REMOTE_HOST" --arg sandbox "$SANDBOX_ID" \
        --arg iface "$EGRESS_IFACE" --arg host_ip "$HOST_IP" \
        --arg ts "$(date -u +%Y-%m-%dT%H:%M:%SZ)" \
        --argjson runs "$RUNS" --argjson ping "$PING_COUNT" --argjson conn "$CONN_COUNT" \
        --argjson blob "$BLOB_BYTES" --argjson local "$LOCAL_ENDPOINT" \
        '{benchmark:"network-performance", timestamp:$ts,
          remote_host:$host, sandbox:$sandbox, egress_interface:$iface,
          host_ip:$host_ip, local_endpoint:$local, blob_bytes:$blob,
          runs:$runs, ping_count:$ping, conn_count:$conn}')

    if [[ "$SKIP_EBPF" == false ]]; then
        EXEC=ebpf
        # A local endpoint needs the datapath bound to the bench veth, so sbxd
        # is restarted with that default route even if it is already up.
        if [[ "$LOCAL_ENDPOINT" == true ]]; then
            stop_daemon
            start_daemon bench
        elif ! daemon_running; then
            start_daemon normal
        fi
        local ebpf
        ebpf=$(run_mode ebpf)
        result=$(jq -c --argjson r "$ebpf" '.ebpf = $r' <<<"$result")
    fi

    if [[ "$SKIP_IPTABLES" == false ]]; then
        stop_daemon
        setup_iptables
        EXEC=runsc
        local ipt
        ipt=$(run_mode iptables)
        result=$(jq -c --argjson r "$ipt" '.iptables = $r' <<<"$result")
        teardown_iptables
    fi

    # Restore the datapath before writing the report.
    if [[ "$SKIP_EBPF" == false ]]; then
        if [[ "$LOCAL_ENDPOINT" == true ]]; then
            stop_daemon
            start_daemon normal
        elif ! daemon_running; then
            start_daemon normal
        fi
        sleep 2
    fi

    jq . <<<"$result" > "$OUTPUT_FILE"
    log "results written to $OUTPUT_FILE"

    jq -r '
      def avg: if length == 0 then "n/a" else (add/length) end;
      def vals(m; f): [m[] | f | select(type=="number")];
      "latency avg (ms):   ebpf=\(vals(.ebpf.latency // []; .avg_ms) | avg)  iptables=\(vals(.iptables.latency // []; .avg_ms) | avg)",
      "throughput (Mbps):  ebpf=\(vals(.ebpf.throughput // []; .mbps) | avg)  iptables=\(vals(.iptables.throughput // []; .mbps) | avg)",
      "conn rate (req/s):  ebpf=\(vals(.ebpf.connection_rate // []; .req_per_sec) | avg)  iptables=\(vals(.iptables.connection_rate // []; .req_per_sec) | avg)",
      "softirq (jiffies):  ebpf=\(vals(.ebpf.throughput // []; .softirq_jiffies) | avg)  iptables=\(vals(.iptables.throughput // []; .softirq_jiffies) | avg)  per throughput run",
      "                    ebpf=\(vals(.ebpf.connection_rate // []; .softirq_jiffies) | avg)  iptables=\(vals(.iptables.connection_rate // []; .softirq_jiffies) | avg)  per connection-rate run"
    ' "$OUTPUT_FILE"
}

main
