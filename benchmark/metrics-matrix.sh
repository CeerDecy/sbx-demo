#!/usr/bin/env bash
# Per-datapath metric matrix: fills in the rows benchmark/network-benchmark.sh
# does not cover (per-program cost, per-packet cost, packet forwarding rate,
# latency percentiles, flow-table scale, resource breakdown, soak).
#
# Same two paths as network-benchmark.sh:
#   ebpf      - sbxd running, TC classifiers attached
#   iptables  - sbxd stopped, host forwards and SNATs with netfilter
# and the endpoint lives in a namespace on this host (--local-endpoint is
# always on; it is the only way to keep a physical NIC out of the numbers).
#
# The client is a small static C binary (clients/bench_client.c) compiled on
# the host, copied into the sandbox bundle's rootfs and run *inside* the
# sandbox. Every request is therefore a real gVisor round trip — the same
# traffic network-benchmark.sh measures — while the ~40 ms `sbx run` startup is
# paid once per batch instead of once per request, which is what makes
# per-request percentiles possible at all.
#
# The obvious alternative, running the client in the sandbox's network
# namespace with `nsenter`, does not work here: gVisor holds an AF_PACKET
# socket on that netns's eth0 and owns the address, so a kernel-stack socket in
# the same namespace gets its connections reset by gVisor.
#
# Rows:
#   micro     per-program cost from real traffic (kernel BPF stats:
#             run_time_ns / run_cnt per program). `bpftool prog profile` is
#             available with --with-prog-profile but runs the program against a
#             synthetic skb, so our classifiers only take their parse-failure
#             path; treat those numbers as a lower bound, not a measurement.
#   percost   host cycles / packets via `perf stat -a` around a fixed transfer,
#             plus cache-misses; falls back to task-clock when the VM exposes no
#             PMU.
#   pps       zero-loss forwarding rate at 64 / 512 / 1514 bytes: UDP from the
#             sandbox into the endpoint namespace, ramped until the sink stops
#             receiving everything. pktgen/TRex are not used (they need a
#             physical NIC and a dedicated kernel module). The generator's own
#             ceiling (gVisor + one thread) is measured first and reported, so
#             a flat ramp can be attributed to the right side.
#   flows     sequential connection rate and maximum simultaneous connections.
#   latency   p50/p90/p99/p99.9 of a TCP round trip, not a ping average.
#   scale     session-table size: insert rate, memory per flow, and the effect
#             of a full table (--flows entries) on request rate.
#   resource  per-CPU softirq, softnet backlog/drops, PSI cpu stall, during one
#             standard burst.
#   soak      time series of sbxd RSS, per-map memory (element growth) and
#             conntrack count over --soak-minutes.
#
# The client file is removed from the bundle rootfs on exit.
#
# Usage:
#   sudo ./benchmark/metrics-matrix.sh --sections all
#   sudo ./benchmark/metrics-matrix.sh --sections pps,latency --mode both
#
# Options:
#   --sections <list>       comma list of the rows above, or "all" (default all)
#   --mode <m>              ebpf | iptables | both (default both)
#   --sandbox-id <id>       sandbox to use (default demo1)
#   --bundle <dir>          sandbox bundle (default: from the runsc cmdline)
#   --egress-iface <if>     host egress interface (default: auto-detect)
#   --flows <n>             entries to prefill per session map (default 1000000)
#   --pps-max <n>           highest pps step in the ramp (default 100000)
#   --pps-sizes <list>      frame sizes for the ramp (default "64 512 1400";
#                           a 1514-byte frame is IP-fragmented by the sandbox
#                           stack and the datapath does not reassemble)
#   --rr-count <n>          round trips for the latency row (default 2000)
#   --burst <n>             round trips used for per-program cost (default 2000)
#   --conc <list>           simultaneous connections to try (default 100,500,1000)
#   --blob-mb <n>           MiB transferred for the per-packet row (default 64)
#   --soak-minutes <n>      soak duration (default 10)
#   --with-prog-profile     also run bpftool prog profile (synthetic skb)
#   --output <file>         JSON output (default ./result-matrix.json)
#   --sbx/--sbxd/--runsc/--runsc-root <path>   same as network-benchmark.sh
#   --help

set -euo pipefail

HERE=$(cd "$(dirname "$0")" && pwd)
CLIENTS="$HERE/clients"

SECTIONS="all"
MODE="both"
SANDBOX_ID="demo1"
BUNDLE=""
EGRESS_IFACE=""
FLOWS=1000000
PPS_MAX=100000
PPS_SIZES="64 512 1400"
RR_COUNT=2000
BURST=2000
CONC_LIST="100,500,1000"
BLOB_MB=64
SOAK_MINUTES=10
WITH_PROG_PROFILE=false
OUTPUT_FILE="result-matrix.json"
SBX="./target/release/sbx"
SBXD="./target/release/sbxd"
RUNSC="/opt/gvisor/runsc"
RUNSC_ROOT="/var/run/runsc-gpu"

while [[ $# -gt 0 ]]; do
    case $1 in
        --sections) SECTIONS="$2"; shift 2 ;;
        --mode) MODE="$2"; shift 2 ;;
        --sandbox-id) SANDBOX_ID="$2"; shift 2 ;;
        --bundle) BUNDLE="$2"; shift 2 ;;
        --egress-iface) EGRESS_IFACE="$2"; shift 2 ;;
        --flows) FLOWS="$2"; shift 2 ;;
        --pps-max) PPS_MAX="$2"; shift 2 ;;
        --pps-sizes) PPS_SIZES="$2"; shift 2 ;;
        --rr-count) RR_COUNT="$2"; shift 2 ;;
        --burst) BURST="$2"; shift 2 ;;
        --conc) CONC_LIST="$2"; shift 2 ;;
        --blob-mb) BLOB_MB="$2"; shift 2 ;;
        --soak-minutes) SOAK_MINUTES="$2"; shift 2 ;;
        --with-prog-profile) WITH_PROG_PROFILE=true; shift ;;
        --output) OUTPUT_FILE="$2"; shift 2 ;;
        --sbx) SBX="$2"; shift 2 ;;
        --sbxd) SBXD="$2"; shift 2 ;;
        --runsc) RUNSC="$2"; shift 2 ;;
        --runsc-root) RUNSC_ROOT="$2"; shift 2 ;;
        --help) grep '^#' "$0" | grep -v '^#!/' | sed 's/^# \{0,1\}//'; exit 0 ;;
        *) echo "unknown option: $1" >&2; exit 1 ;;
    esac
done

die() { echo "error: $*" >&2; exit 1; }
log() { echo "[matrix] $*" >&2; }
have() { command -v "$1" >/dev/null 2>&1; }

want_section() {
    [[ "$SECTIONS" == all ]] && return 0
    [[ ",$SECTIONS," == *",$1,"* ]]
}

# ---------------------------------------------------------------------------
# Endpoint namespace and datapath plumbing (same layout as
# network-benchmark.sh: bench0 <-> bench1 over bench-ep, 192.168.100.0/24)
# ---------------------------------------------------------------------------
NS="bench-ep"
NS_HOST_IF="bench0"
NS_PEER_IF="bench1"
NS_HOST_IP="192.168.100.1"
NS_PEER_IP="192.168.100.2"
UDP_PORT=9100
ROUTE_ACTIVE=false

for t in jq awk grep ip python3 gcc; do have "$t" || die "$t not found"; done
[[ -x "$SBX" ]] || die "sbx CLI not found at $SBX"
[[ -x "$SBXD" ]] || die "sbxd not found at $SBXD"
SBX=$(realpath "$SBX"); SBXD=$(realpath "$SBXD")

setup_endpoint() {
    log "endpoint namespace $NS ($NS_PEER_IP) over $NS_HOST_IF <-> $NS_PEER_IF"
    ip netns add "$NS" 2>/dev/null || true
    ip link add "$NS_HOST_IF" type veth peer name "$NS_PEER_IF" 2>/dev/null || true
    ip link set "$NS_PEER_IF" netns "$NS" 2>/dev/null || true
    ip addr add "$NS_HOST_IP/24" dev "$NS_HOST_IF" 2>/dev/null || true
    ip link set "$NS_HOST_IF" up
    ip netns exec "$NS" ip link set lo up
    ip netns exec "$NS" ip addr add "$NS_PEER_IP/24" dev "$NS_PEER_IF" 2>/dev/null || true
    ip netns exec "$NS" ip link set "$NS_PEER_IF" up

    mkdir -p /tmp/bench
    head -c 4096 /dev/zero | tr '\0' 'x' > /tmp/bench/tiny
    cat > /tmp/matrix_blast.py <<'PY'
import os, socket, threading
BLOB = int(float(os.environ.get("BLOB_MB", "64")) * 1024 * 1024)
CHUNK = b"x" * (1 << 20)
def serve(c):
    try:
        left = BLOB
        while left > 0:
            n = min(left, len(CHUNK)); c.sendall(CHUNK[:n]); left -= n
    except Exception:
        pass
    finally:
        c.close()
srv = socket.socket()
srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
srv.bind(("0.0.0.0", int(os.environ.get("BLAST_PORT", "9000"))))
srv.listen(256)
while True:
    c, _ = srv.accept()
    threading.Thread(target=serve, args=(c,), daemon=True).start()
PY
    setsid nohup env BLAST_PORT=9000 BLOB_MB="$BLOB_MB" \
        ip netns exec "$NS" python3 /tmp/matrix_blast.py \
        </dev/null >/tmp/ep-blast.log 2>&1 &
    setsid nohup ip netns exec "$NS" python3 -m http.server 80 \
        --directory /tmp/bench </dev/null >/tmp/ep-http.log 2>&1 &
    for _ in $(seq 1 40); do
        local l
        l=$(ip netns exec "$NS" ss -tln 2>/dev/null || true)
        if grep -q ":9000 " <<<"$l" && grep -q ":80 " <<<"$l"; then
            log "endpoint listening: $NS_PEER_IP:80 and :9000"
            return 0
        fi
        sleep 0.25
    done
    die "endpoint servers did not come up"
}

teardown_endpoint() {
    log "removing endpoint namespace $NS"
    ip netns pids "$NS" 2>/dev/null | xargs -r kill 2>/dev/null || true
    sleep 1
    ip link del "$NS_HOST_IF" 2>/dev/null || true
    ip netns del "$NS" 2>/dev/null || true
}

daemon_running() { pgrep -x sbxd >/dev/null 2>&1; }

# `sbx ls` needs the daemon's socket, which comes up a moment after the process.
sandbox_addr() {
    local a=""
    for _ in $(seq 1 60); do
        a=$("$SBX" ls 2>/dev/null | awk -v id="$SANDBOX_ID" '$1 == id {print $3}' || true)
        [[ -n "$a" ]] && { echo "$a"; return 0; }
        sleep 0.5
    done
    log "sbx ls gave no address for $SANDBOX_ID (daemon pid: $(pgrep -x sbxd | head -1 || echo none))"
    log "raw: $("$SBX" ls 2>&1 | head -3 | tr '\n' ' ')"
    return 1
}

route_add() {
    ip route replace default via "$NS_PEER_IP" dev "$NS_HOST_IF" metric 1
    ROUTE_ACTIVE=true
}
route_del() {
    [[ "$ROUTE_ACTIVE" == true ]] || return 0
    ip route del default via "$NS_PEER_IP" dev "$NS_HOST_IF" metric 1 2>/dev/null || true
    ROUTE_ACTIVE=false
}

# A restarted daemon needs the previous one's socket, TC filters and map fds
# gone; polling the CLI (not the process) is what tells us it is actually
# serving.
start_daemon() {
    [[ "${1:-normal}" == bench ]] && route_add
    : >/tmp/sbxd-matrix.log
    setsid nohup "$SBXD" --no-gpu >/tmp/sbxd-matrix.log 2>&1 </dev/null &
    for _ in $(seq 1 120); do
        sleep 0.5
        if "$SBX" ls >/dev/null 2>&1; then route_del; return 0; fi
        if ! daemon_running; then
            route_del
            log "sbxd exited during startup; last log lines:"
            tail -8 /tmp/sbxd-matrix.log >&2
            die "sbxd did not start"
        fi
    done
    route_del
    die "sbxd did not start (socket never became ready)"
}

stop_daemon() {
    local pid
    pid=$(pgrep -x sbxd | head -1 || true)
    [[ -n "$pid" ]] || return 0
    log "stopping sbxd (pid $pid)"
    kill "$pid"
    for _ in $(seq 1 40); do sleep 0.5; daemon_running || { sleep 0.5; return 0; }; done
    die "sbxd did not stop"
}

IPTABLES_ACTIVE=false
VETH_MAC=""
setup_iptables() {
    local veth=$1
    VETH="$veth"
    VETH_MAC=$(cat "/sys/class/net/$veth/address")
    ip link set dev "$veth" address 02:53:42:58:00:01
    ip addr add 169.254.0.1/32 dev "$veth" 2>/dev/null || true
    ip route add 169.254.0.21/32 dev "$veth" 2>/dev/null || true
    sysctl -qw net.ipv4.ip_forward=1
    iptables -C FORWARD -s 169.254.0.21 -j ACCEPT 2>/dev/null ||
        iptables -I FORWARD 1 -s 169.254.0.21 -j ACCEPT
    iptables -t nat -C POSTROUTING -s 169.254.0.21 -o "$EGRESS_IFACE" -j SNAT \
        --to-source "$HOST_IP" 2>/dev/null ||
        iptables -t nat -A POSTROUTING -s 169.254.0.21 -o "$EGRESS_IFACE" -j SNAT \
            --to-source "$HOST_IP"
    IPTABLES_ACTIVE=true
}

teardown_iptables() {
    [[ "$IPTABLES_ACTIVE" == true ]] || return 0
    iptables -D FORWARD -s 169.254.0.21 -j ACCEPT 2>/dev/null || true
    iptables -t nat -D POSTROUTING -s 169.254.0.21 -o "$EGRESS_IFACE" -j SNAT \
        --to-source "$HOST_IP" 2>/dev/null || true
    ip route del 169.254.0.21/32 dev "${VETH:-none}" 2>/dev/null || true
    ip addr del 169.254.0.1/32 dev "${VETH:-none}" 2>/dev/null || true
    [[ -n "$VETH_MAC" ]] && ip link set dev "${VETH:-none}" address "$VETH_MAC" 2>/dev/null || true
    IPTABLES_ACTIVE=false
}

# ---------------------------------------------------------------------------
# The client: static binary inside the sandbox
# ---------------------------------------------------------------------------
CLIENT_IN_SANDBOX=/bench_client
CLIENT_PATH="$CLIENT_IN_SANDBOX"

bundle_root() {
    [[ -n "$BUNDLE" ]] || return 1
    echo "$BUNDLE/rootfs"
}

detect_bundle() {
    [[ -n "$BUNDLE" ]] && return 0
    local p b
    p=$(pgrep -f "runsc-sandbox.*--network=sandbox" | head -1 || true)
    if [[ -n "$p" ]]; then
        b=$(tr '\0' '\n' <"/proc/$p/cmdline" | sed -n 's/^--bundle=//p' | head -1)
        if [[ -n "$b" && -d "$b/rootfs" ]] &&
           tr '\0' '\n' <"/proc/$p/cmdline" | grep -qx -- "--bundle=$b" >/dev/null; then
            BUNDLE="$b"
        fi
    fi
    [[ -n "$BUNDLE" ]] || BUNDLE="/opt/gvisor/bundles/sbx-$SANDBOX_ID"
    [[ -d "$BUNDLE/rootfs" ]] || die "sandbox bundle not found (use --bundle)"
}

install_client() {
    detect_bundle
    log "building client and copying it into $BUNDLE/rootfs$CLIENT_IN_SANDBOX"
    gcc -O2 -static -pthread -o /tmp/bench_client "$CLIENTS/bench_client.c" ||
        die "client build failed"
    cp /tmp/bench_client "$BUNDLE/rootfs$CLIENT_IN_SANDBOX" ||
        die "cannot write the client into the bundle rootfs"
    CLIENT_INSTALLED=true
}

remove_client() {
    [[ "${CLIENT_INSTALLED:-false}" == true ]] || return 0
    rm -f "$BUNDLE/rootfs$CLIENT_IN_SANDBOX" 2>/dev/null || true
    CLIENT_INSTALLED=false
}

EXEC=""

# client <mode> [args] - run inside the sandbox, one JSON line on stdout.
client() {
    case $EXEC in
        ebpf) timeout 300 "$SBX" run "$SANDBOX_ID" -- "$CLIENT_PATH" "$@" 2>/dev/null ;;
        runsc) timeout 300 "$RUNSC" --root "$RUNSC_ROOT" exec "$SANDBOX_ID" \
                  "$CLIENT_PATH" "$@" 2>/dev/null ;;
    esac
}

# ---------------------------------------------------------------------------
# Host-side probes
# ---------------------------------------------------------------------------
read_veth_packets() {
    local d=/sys/class/net/$1/statistics
    echo $(( $(cat $d/rx_packets) + $(cat $d/tx_packets) ))
}

# /proc/net/softnet_stat columns are hex, and per-CPU.
softnet_snapshot() {
    python3 - <<'EOF'
import sys
p = d = s = 0
with open("/proc/net/softnet_stat") as f:
    for line in f:
        c = line.split()
        if len(c) < 3:
            continue
        p += int(c[0], 16); d += int(c[1], 16); s += int(c[2], 16)
print(p, d, s)
EOF
}

memlock_of() {
    # `map show name X` answers with one object, `map show` with a list.
    bpftool -j map show name "$1" 2>/dev/null |
        jq -r 'if type=="array" then (.[0].bytes_memlock // 0) else (.bytes_memlock // 0) end'         2>/dev/null || echo 0
}

prog_stats() {
    bpftool -j prog show 2>/dev/null |
        jq -c '[.[] | select(((.name // "")|startswith("sbxd"))) |
                {name:.name, runs:(.run_cnt//0), ns:(.run_time_ns//0)}]' 2>/dev/null ||
        echo '[]'
}

prog_stats_delta() {
    jq -n --argjson b "${1:-[]}" --argjson a "${2:-[]}" '
      [ $a[] as $x | ($b[] | select(.name==$x.name)) as $y
        | { name: $x.name,
            packets: ($x.runs - $y.runs),
            ns_per_pkt: (if ($x.runs - $y.runs) > 0
                         then (($x.ns - $y.ns) / ($x.runs - $y.runs)) | floor
                         else null end) } ]'
}

# ---------------------------------------------------------------------------
# Rows
# ---------------------------------------------------------------------------
section_micro() {
    local prev
    prev=$(sysctl -n kernel.bpf_stats_enabled 2>/dev/null || echo 0)
    sysctl -qw kernel.bpf_stats_enabled=1

    local b a delta
    b=$(prog_stats)
    client rr "$NS_PEER_IP" 80 "$BURST" >/dev/null || true
    a=$(prog_stats)
    delta=$(prog_stats_delta "$b" "$a")

    local prof='[]'
    if [[ "$WITH_PROG_PROFILE" == true ]]; then
        local id raw
        for pr in sbxd_from_sandbox sbxd_from_world sbxd_from_host sbxd_arp; do
            id=$(bpftool -j prog show 2>/dev/null |
                jq -r --arg n "$pr" '.[] | select(.name==$n) | .id' | head -1)
            [[ -n "$id" ]] || continue
            raw=$(bpftool prog profile id "$id" duration 2 \
                    cycles instructions l2_misses llc_misses 2>&1 | grep -E '^[ ]*[0-9]' |
                    tr -s ' ' | paste -sd';' - || true)
            prof=$(jq -c --arg n "$pr" --arg r "$raw" '. += [{name:$n, raw:$r}]' <<<"$prof")
        done
    fi

    sysctl -qw kernel.bpf_stats_enabled="$prev"
    jq -n --argjson d "$delta" --argjson p "$prof" '
      { programs: $d,
        prog_profile: (if ($p|length) == 0
                       then { skipped:"pass --with-prog-profile" }
                       else { note:"synthetic skb: our classifiers take the parse-failure path only; lower bound, not a measurement",
                              runs:$p } end) }'
}

section_percost() {
    if ! have perf; then echo '{"skipped":"perf not installed"}'; return; fi
    local before after pkts err csv runner
    case $EXEC in
        ebpf) runner=(timeout 300 "$SBX" run "$SANDBOX_ID" --) ;;
        runsc) runner=(timeout 300 "$RUNSC" --root "$RUNSC_ROOT" exec "$SANDBOX_ID") ;;
    esac
    before=$(read_veth_packets "$VETH")
    err=$(mktemp)
    local csvfile=/tmp/matrix-perf.csv
    : >"$csvfile"
    # The client's own JSON goes to /dev/null: perf writes its report to the
    # file, but the child's stdout would otherwise land in this section's JSON.
    perf stat -a -x, -o "$csvfile" \
        -e cycles,instructions,cache-references,cache-misses \
        -- "${runner[@]}" "$CLIENT_PATH" bulk "$NS_PEER_IP" 9000 "$BLOB_MB" \
        >/dev/null 2>"$err" || true
    csv=$(cat "$csvfile" 2>/dev/null || true)
    after=$(read_veth_packets "$VETH")
    pkts=$(( after - before ))

    local unsupported=false
    grep -qi 'not supported\|not counted\|<not' "$err" && unsupported=true

    # Hybrid CPUs report one line per PMU (cpu_core/cycles/, cpu_atom/cycles/);
    # sum every line whose event name contains the counter.
    sum_ev() { awk -F, -v k="$1" 'index($3,k){s+=$1} END {printf "%.0f", s}' <<<"$csv"; }
    local cyc ins cm clock
    cyc=$(sum_ev cycles); ins=$(sum_ev instructions)
    cm=$(sum_ev cache-misses); clock=$(sum_ev task-clock)
    [[ "$cyc" == "0" ]] && cyc=""
    [[ "$ins" == "0" ]] && ins=""
    [[ "$cm" == "0" ]] && cm=""
    [[ "$clock" == "0" ]] && clock=""
    rm -f "$err"
    local bytes=$(( BLOB_MB * 1048576 ))

    # Per-byte, not per-packet: the veth sees TSO super-segments (tens of KiB),
    # so "packets" there is not a wire packet count. Everything is sized from
    # the transferred byte count instead.
    jq -n --argjson p "$pkts" --argjson b "$bytes" --arg c "${cyc:-}" --arg i "${ins:-}" \
          --arg m "${cm:-}" --arg t "${clock:-}" --argjson u "$unsupported" '
      def n: if . == "" or . == "0" then null else tonumber end;
      { bytes: $b,
        segments_on_veth: $p,
        pmu_available: ($u|not),
        cycles: ($c|n), instructions: ($i|n), cache_misses: ($m|n),
        task_clock_ms: ($t|n),
        cycles_per_byte: (if ($c|n) then (($c|n)/$b*1000|round)/1000 else null end),
        instr_per_byte:  (if ($i|n) then (($i|n)/$b*1000|round)/1000 else null end),
        cycles_per_kib:  (if ($c|n) then (($c|n)/$b*1024|round) else null end),
        cache_miss_per_kib: (if ($m|n) then (($m|n)/$b*1024|round) else null end),
        note: ("counted system-wide on the host; veth segments are TSO-sized, hence per-byte"
                + (if $u then "; no PMU: counters unavailable" else "" end)) }'
}

run_udp_once() {
    local size=$1 rate=$2 dur=$3
    local sink_json=/tmp/sink.json
    : >"$sink_json"
    setsid nohup ip netns exec "$NS" python3 "$CLIENTS/udp_sink.py" --port "$UDP_PORT" \
        </dev/null >"$sink_json" 2>/dev/null &
    local sink_pid=$!
    sleep 0.5
    local gen
    gen=$(client udp "$NS_PEER_IP" "$UDP_PORT" "$size" "$rate" "$(( dur * 1000 ))" ||
          echo '{}')
    sleep 0.5
    kill -TERM "$sink_pid" 2>/dev/null || true
    wait "$sink_pid" 2>/dev/null || true
    local sink
    sink=$(cat "$sink_json" 2>/dev/null || echo '{}')
    jq -n --argjson g "$gen" --argjson s "$sink" '
      { size:$g.size, target_pps:$g.target_pps, sent:($g.sent//0), pps:($g.pps//0),
        received:($s.received//0), lost: (($g.sent//0) - ($s.received//0)),
        loss_pct: (if ($g.sent//0) > 0 then
                     ((($g.sent//0) - ($s.received//0)) * 100 / ($g.sent//0) * 1000 | round) / 1000
                   else null end) }'
}

section_pps() {
    local out="[]" size rate best
    local ceiling
    ceiling=$(run_udp_once 64 0 3)
    ceiling=$(jq -c '. + {note:"generator ceiling: gVisor + one thread, unpaced"}' <<<"$ceiling")

    for size in $PPS_SIZES; do
        best=null
        for rate in 5000 10000 25000 50000 75000 100000 150000 200000 300000; do
            if (( rate > PPS_MAX )); then continue; fi
            local r loss sent_rate reached
            r=$(run_udp_once "$size" "$rate" 5)
            out=$(jq -c --argjson r "$r" '. += [$r]' <<<"$out")
            loss=$(jq -r '.loss_pct // 100' <<<"$r")
            sent_rate=$(jq -r '.pps // 0' <<<"$r")
            # A step only counts if the generator actually hit the target:
            # pacing that never reaches it shows zero loss for free.
            reached=$(awk -v a="$sent_rate" -v t="$rate" 'BEGIN{print (a >= 0.9*t) ? 1 : 0}')
            if awk -v l="$loss" 'BEGIN{exit !(l > 0.1)}'; then break; fi
            if [[ "$reached" != 1 ]]; then
                out=$(jq -c --argjson s "$size" --argjson t "$rate" --argjson a "$sent_rate" \
                      '. += [{size:$s, generator_limited_at:$t, achieved_pps:$a}]' <<<"$out")
                break
            fi
            best=$rate
        done
        out=$(jq -c --argjson s "$size" --argjson b "$best" \
              '. += [{size:$s, max_zero_loss_pps:$b}]' <<<"$out")
    done
    jq -n --argjson c "$ceiling" --argjson r "$out" '{generator_ceiling:$c, ramp:$r}'
}

section_flows() {
    local rate conc="[]" n
    rate=$(client rr "$NS_PEER_IP" 80 "$RR_COUNT" || echo '{"error":"rr failed"}')
    IFS=',' read -ra _c <<<"$CONC_LIST"
    for n in "${_c[@]}"; do
        local r
        r=$(client conc "$NS_PEER_IP" 80 "$n" 2000 || echo '{"error":"conc failed"}')
        conc=$(jq -c --argjson r "$r" '. += [$r]' <<<"$conc")
    done
    jq -n --argjson r "$rate" --argjson c "$conc" '
      { serial_conn_per_sec: ($r.req_per_sec // null),
        round_trip: ($r | del(.mode,.req_per_sec)),
        simultaneous: $c,
        note: "serial rate includes connect+close; the SNAT port space is 30000..60000" }'
}

section_latency() {
    client rr "$NS_PEER_IP" 80 "$RR_COUNT" || echo '{"error":"rr failed"}'
}

section_resource() {
    local s0 s1 c0 c1 psi0=0 psi1=0
    s0=$(softnet_snapshot)
    c0=$(grep '^cpu[0-9]' /proc/stat)
    [[ -r /proc/pressure/cpu ]] && psi0=$(awk '/^some/{sub("avg10=","",$2); print $2+0}' /proc/pressure/cpu)

    client rr "$NS_PEER_IP" 80 "$RR_COUNT" >/dev/null || true

    s1=$(softnet_snapshot)
    c1=$(grep '^cpu[0-9]' /proc/stat)
    [[ -r /proc/pressure/cpu ]] && psi1=$(awk '/^some/{sub("avg10=","",$2); print $2+0}' /proc/pressure/cpu)

    local per_cpu
    per_cpu=$(paste <(echo "$c0") <(echo "$c1") | awk '
        { n=split($0,a,"\t"); split(a[1],o," "); split(a[2],nn," ");
          printf "%s%s:%d", (NR>1?",":""), o[1], nn[8]-o[8] }')

    jq -n --arg s0 "$s0" --arg s1 "$s1" --arg pc "$per_cpu" \
          --argjson p0 "$psi0" --argjson p1 "$psi1" '
      ($s0|split(" ")|map(tonumber)) as $a | ($s1|split(" ")|map(tonumber)) as $b |
      { softnet: { processed: ($b[0]-$a[0]), dropped: ($b[1]-$a[1]), time_squeeze: ($b[2]-$a[2]) },
        psi_cpu_some_avg10: { before:$p0, after:$p1 },
        per_cpu_softirq_jiffies: (
          ($pc|split(",")) | map(select(length>0) | split(":") |
            { cpu: .[0], softirq: (.[1]|tonumber) }) | map(select(.softirq > 0))) }'
}

section_scale() {
    # The session maps live in sbxd; with the daemon stopped (iptables mode)
    # there is nothing to prefill and nothing to measure.
    if [[ "$EXEC" != ebpf ]]; then
        echo '{"skipped":"iptables mode has no sbxd session maps"}'
        return
    fi
    # Warm the endpoint and the connection state first: the first burst after
    # a daemon restart is measurably slower for reasons unrelated to the table.
    client rr "$NS_PEER_IP" 80 "$BURST" >/dev/null || true
    client rr "$NS_PEER_IP" 80 "$BURST" >/dev/null || true
    # Back-to-back bursts are slower than a burst after a pause: the endpoint's
    # TIME_WAIT sockets have not aged out. Give both measurements the same gap.
    sleep 5
    local empty_rate
    empty_rate=$(client rr "$NS_PEER_IP" 80 "$BURST" | jq -c '{req_per_sec, p50_ms}' || echo '{}')

    local fill_e fill_i mem_e mem_i
    fill_e=$(python3 "$CLIENTS/map_fill.py" --map EGRESS_SESSION --count "$FLOWS" --action fill |
        jq -c '{inserted:.done, failed:.failed, elapsed_s, ops_per_sec, key_size, value_size}' ||
        echo '{"error":"fill EGRESS_SESSION failed"}')
    fill_i=$(python3 "$CLIENTS/map_fill.py" --map INGRESS_SESSION --count "$FLOWS" --action fill |
        jq -c '{inserted:.done, failed:.failed, elapsed_s, ops_per_sec}' ||
        echo '{"error":"fill INGRESS_SESSION failed"}')
    mem_e=$(memlock_of EGRESS_SESSION)
    mem_i=$(memlock_of INGRESS_SESSION)

    sleep 5
    local full_rate
    full_rate=$(client rr "$NS_PEER_IP" 80 "$BURST" | jq -c '{req_per_sec, p50_ms}' || echo '{}')

    python3 "$CLIENTS/map_fill.py" --map EGRESS_SESSION --count "$FLOWS" --action drain >/dev/null 2>&1 || true
    python3 "$CLIENTS/map_fill.py" --map INGRESS_SESSION --count "$FLOWS" --action drain >/dev/null 2>&1 || true

    jq -n --argjson fe "$fill_e" --argjson fi "$fill_i" --argjson me "$mem_e" \
          --argjson mi "$mem_i" --argjson e "$empty_rate" --argjson f "$full_rate" \
          --argjson n "$FLOWS" '
      { flows_per_map:$n, insert:$fe, insert_ingress:$fi,
        bytes_memlock: { egress:$me, ingress:$mi,
                         per_flow: (if $n>0 then (($me+$mi)/$n*10|round)/10 else null end) },
        empty_table: $e, full_table: $f,
        note: "bursts after prefill are misses into a large table; the hit path at 1M flows is not reproduced" }'
}

section_soak() {
    local end=$(( $(date +%s) + SOAK_MINUTES * 60 ))
    local series="[]"
    while (( $(date +%s) < end )); do
        local r pid rss ct
        r=$(client rr "$NS_PEER_IP" 80 500 || echo '{}')
        pid=$(pgrep -x sbxd | head -1 || true)
        rss=0; [[ -n "$pid" ]] && rss=$(ps -o rss= -p "$pid" | tr -d ' ')
        ct=$(conntrack -C 2>/dev/null || echo 0)
        series=$(jq -c --argjson r "$r" --argjson rss "$rss" --argjson ct "$ct" \
                 --argjson me "$(memlock_of EGRESS_SESSION)" \
                 --argjson mi "$(memlock_of INGRESS_SESSION)" \
                 --argjson t "$(date +%s)" '
          . += [{t:$t, sbxd_rss_kb:$rss, egress_memlock:$me, ingress_memlock:$mi,
                 conntrack:$ct, req_per_sec:($r.req_per_sec//null), p99_ms:($r.p99_ms//null)}]' <<<"$series")
        sleep 10
    done
    jq -n --argjson s "$series" '
      { samples:$s,
        drift: { rss_kb: (if ($s|length)>1 then $s[-1].sbxd_rss_kb - $s[0].sbxd_rss_kb else 0 end),
                 egress_memlock: (if ($s|length)>1 then $s[-1].egress_memlock - $s[0].egress_memlock else 0 end) } }'
}

# ---------------------------------------------------------------------------
# Mode plumbing
# ---------------------------------------------------------------------------
restore() {
    set +e
    teardown_iptables
    route_del
    if daemon_running; then stop_daemon; fi
    start_daemon normal
    teardown_endpoint
    remove_client
}
trap 'echo interrupted >&2; restore; exit 130' INT TERM
trap restore EXIT

run_mode() {
    local mode=$1 out="{}"
    log "===== $mode ====="
    client rr "$NS_PEER_IP" 80 5 >/dev/null 2>&1 || true  # warm ARP

    if want_section micro;    then out=$(jq -c --argjson r "$(section_micro)"    '.micro=$r'    <<<"$out"); fi
    if want_section percost;  then out=$(jq -c --argjson r "$(section_percost)"  '.percost=$r'  <<<"$out"); fi
    if want_section pps;      then out=$(jq -c --argjson r "$(section_pps)"      '.pps=$r'      <<<"$out"); fi
    if want_section flows;    then out=$(jq -c --argjson r "$(section_flows)"    '.flows=$r'    <<<"$out"); fi
    if want_section latency;  then out=$(jq -c --argjson r "$(section_latency)"  '.latency=$r'  <<<"$out"); fi
    if want_section scale;    then out=$(jq -c --argjson r "$(section_scale)"    '.scale=$r'    <<<"$out"); fi
    if want_section resource; then out=$(jq -c --argjson r "$(section_resource)" '.resource=$r' <<<"$out"); fi
    if want_section soak;     then out=$(jq -c --argjson r "$(section_soak)"     '.soak=$r'     <<<"$out"); fi
    echo "$out"
}

main() {
    setup_endpoint
    detect_bundle
    install_client
    if [[ -z "$EGRESS_IFACE" ]]; then
        EGRESS_IFACE=$(ip route get "$NS_PEER_IP" | grep -oP 'dev \K\S+' | head -1)
    fi
    HOST_IP=$(ip route get "$NS_PEER_IP" | grep -oP 'src \K\S+' | head -1)
    [[ -n "$HOST_IP" ]] || die "cannot determine host source address"
    log "egress=$EGRESS_IFACE host_ip=$HOST_IP sections=$SECTIONS"

    local result
    result=$(jq -n --arg ts "$(date -u +%Y-%m-%dT%H:%M:%SZ)" --arg mode "$MODE" \
        --arg sec "$SECTIONS" --argjson flows "$FLOWS" --argjson blob "$BLOB_MB" \
        '{benchmark:"metrics-matrix", timestamp:$ts, modes:$mode, sections:$sec,
          flows:$flows, blob_mb:$blob, local_endpoint:true, client:"static C, inside the sandbox"}')

    if [[ "$MODE" == ebpf || "$MODE" == both ]]; then
        stop_daemon
        start_daemon bench
        SANDBOX_ADDR=$(sandbox_addr) || die "sandbox $SANDBOX_ID not found"
        VETH="$SANDBOX_ADDR"
        EXEC=ebpf
        result=$(jq -c --argjson r "$(run_mode ebpf)" '.ebpf=$r' <<<"$result")
        stop_daemon
    fi

    if [[ "$MODE" == iptables || "$MODE" == both ]]; then
        start_daemon normal
        SANDBOX_ADDR=$(sandbox_addr) || die "sandbox $SANDBOX_ID not found"
        stop_daemon
        setup_iptables "$SANDBOX_ADDR"
        EXEC=runsc
        result=$(jq -c --argjson r "$(run_mode iptables)" '.iptables=$r' <<<"$result")
        teardown_iptables
    fi

    jq . <<<"$result" >"$OUTPUT_FILE"
    log "results written to $OUTPUT_FILE"

    jq -r '
      ["ebpf","iptables"][] as $m |
      (. as $root | $root[$m]) as $x |
      if $x == null then empty else
        "\($m): p50=\($x.latency.p50_ms)ms p99=\($x.latency.p99_ms)ms p999=\($x.latency.p999_ms)ms  rr=\($x.latency.req_per_sec)/s",
        "\($m): serial conn/s=\($x.flows.serial_conn_per_sec)  prog ns/pkt=\($x.micro.programs|tostring)"
      end' "$OUTPUT_FILE"
}

main
