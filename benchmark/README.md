# Network Performance Benchmark

Compares the TC eBPF datapath against an iptables SNAT setup for **sandbox
egress** traffic.

## `network-benchmark.sh`

Runs the same workload twice — once with sbxd and its TC classifiers attached,
once with sbxd stopped and the host forwarding + SNATing through netfilter —
and writes `result.json`.

### Metrics

The sandbox image is Alpine/busybox (`ping`, `nc`, `wget`, `time`), so the
tests use only those tools:

| Metric | How it is measured |
| --- | --- |
| latency | `ping` ×10 inside the sandbox; min/avg/max RTT |
| throughput | raw TCP download of `--blob-mb` MiB with `nc`; wall clock on the host |
| connection rate | sequential short-lived HTTP GETs of a small file with `wget` (default 50) |
| softirq | host `/proc/stat` softirq jiffies consumed during each run |

Every metric runs `--runs` times (default 5). `result.json` keeps every run and
the script prints the averages at the end.

`sbx run` / `runsc exec` costs tens of milliseconds before the command starts
inside the sandbox. The script measures that once per mode (best of three
`true` runs) and subtracts it from every timed run, so a fast datapath is not
charged for the harness.

### Endpoint: remote host or local namespace

By default the endpoint is a second machine (`--remote-host`). Pass
`--local-endpoint` to run it on the benchmark host instead, inside the
`bench-ep` network namespace reached over a `bench0`/`bench1` veth pair:

```bash
sudo ./benchmark/network-benchmark.sh --local-endpoint --conn-count 300 --blob-mb 512
```

The script creates the namespace, the veth pair, the `tiny` file and the blast
server, and removes all of it on exit. Then the only path between sandbox and
endpoint is the datapath under test — no NIC, no Wi-Fi, no switch.

The eBPF programs bake the egress interface, its MAC and the NAT source
address at load time, so a local endpoint needs sbxd started while `bench0` is
the default route. The script adds a metric-1 default route via `bench1`,
starts sbxd, and deletes that route immediately; the host keeps its real
default route throughout tens of milliseconds. On exit sbxd is restarted on
ordinary egress and the namespace is torn down.

### Remote endpoint

Two listeners on a host reachable from the sandbox (e.g. a machine on the
same LAN):

1. **HTTP server on port 80**, serving a small file named `tiny`:

   ```bash
   mkdir -p /tmp/bench && echo hello > /tmp/bench/tiny
   cd /tmp/bench && python3 -m http.server 80
   ```

2. **Raw TCP blast server on port 9000**, sending `--blob-mb` MiB per
   connection:

   ```bash
   cat > /tmp/blast_server.py <<'EOF'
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
   EOF
   BLOB_MB=512 python3 /tmp/blast_server.py &
   ```

Both servers must stay up for the whole run. `--local-endpoint` writes and
starts both by itself.

### Host requirements

- root (iptables, sysctl, eBPF detachment)
- `jq`, `ip`, `iptables`, `sysctl`
- a running sandbox (`--sandbox-id`, default `demo1`)
- `runsc` at `/opt/gvisor/runsc` (override with `--runsc`)

### Usage

```bash
sudo ./benchmark/network-benchmark.sh --remote-host 192.168.0.109
```

Options:

| Option | Default | Description |
| --- | --- | --- |
| `--remote-host <ip>` | *(required)* | endpoint reachable from the sandbox |
| `--local-endpoint` | off | run the endpoint in a netns on this host instead |
| `--http-port <p>` | 80 | HTTP port for the connection-rate test |
| `--blast-port <p>` | 9000 | raw TCP port for the throughput test |
| `--sandbox-id <id>` | `demo1` | sandbox to benchmark |
| `--egress-iface <if>` | auto | host egress interface |
| `--runs <n>` | 5 | runs per metric |
| `--ping-count <n>` | 10 | pings per latency run |
| `--conn-count <n>` | 50 | requests per connection-rate run |
| `--blob-mb <n>` | 256 | MiB per throughput run |
| `--output <file>` | `result.json` | JSON output path |
| `--sbx <path>` | `./target/release/sbx` | sbx CLI |
| `--sbxd <path>` | `./target/release/sbxd` | sbxd daemon |
| `--runsc <path>` | `/opt/gvisor/runsc` | runsc binary |
| `--skip-ebpf` | off | only measure iptables |
| `--skip-iptables` | off | only measure eBPF |

### What the script changes, and what it restores

eBPF mode needs nothing beyond a running daemon.

iptables mode stops sbxd, then:

1. sets the veth's MAC to the gateway MAC `02:53:42:58:00:01` and adds
   `169.254.0.1/32` to the veth, so the host kernel answers the sandbox's ARP
   for its gateway (the eBPF ARP responder is gone);
2. adds `169.254.0.21/32 dev <veth>` so de-NATed replies are routed back into
   the sandbox;
3. enables `ip_forward`, inserts `-I FORWARD 1 -s 169.254.0.21 -j ACCEPT`
   (Docker/Tailscale FORWARD chains would otherwise drop the flow);
4. adds `-t nat -A POSTROUTING -s 169.254.0.21 -o <egress> -j SNAT
   --to-source <host ip>`.

The script runs commands inside the sandbox through `sbx run` in eBPF mode and
through `runsc --root /var/run/runsc-gpu exec` in iptables mode, since the
daemon is down then.

Every rule, route, address and MAC change is removed on exit — including on
`Ctrl-C` — and sbxd is restarted.

### Sandbox tooling note

The bundled busybox `nc` is enough for the throughput test (it reads the
stream to stdout). If you want `nc -z`-style connect checks inside the sandbox,
install the fuller implementation once:

```bash
sbx run demo1 -- apk add netcat-openbsd
```

The benchmark itself does not depend on it.

### Results from the reference runs

**Local endpoint** — endpoint in the `bench-ep` netns on the benchmark host,
512 MiB per throughput run, 300 requests per connection-rate run, exec overhead
subtracted. Full data in [result-local.json](result-local.json).

```text
latency avg (ms):   ebpf=0.95   iptables=0.87
throughput (Mbps):  ebpf=6443   iptables=6279
conn rate (req/s):  ebpf=109.4  iptables=116.8
softirq (jiffies):  ebpf=6.0    iptables=10.0   per throughput run
                    ebpf=8.8    iptables=12.4   per connection-rate run
```

**Reading these numbers:** latency and throughput are identical because
neither is bound by the datapath — ~6.4 Gbps is the ceiling of gVisor's
userspace netstack plus the Python endpoint, and the connection rate sits in
the same 100–125 req/s band on both. The difference shows up in host CPU:
iptables consumes ~1.5–1.7× the softirq time per byte and per connection,
because every packet walks `PREROUTING` → route → `FORWARD` → conntrack →
`POSTROUTING` while eBPF redirects it out of the ingress hook. Multiply that by
the number of sandboxes a host carries.

**Wi-Fi LAN endpoint** — Raspberry Pi on the same wireless LAN (≈116 Mbps link
ceiling), 64 MiB per throughput run, 50 requests per connection-rate run. Full
data in [result.json](result.json).

```text
latency avg (ms):   ebpf=7.61   iptables=7.84
throughput (Mbps):  ebpf=114.0  iptables=116.6
conn rate (req/s):  ebpf=55.1   iptables=54.9
softirq (jiffies):  ebpf=25.6   iptables=26.0
```

Here the link saturates far below either datapath's cost, so the two are
indistinguishable. That run shows the iptables fallback is functionally
equivalent for plain SNAT egress; it cannot show a performance difference.

### Known limits

- **Secret proxy is not exercised.** The iptables path has no equivalent of
  the transparent-proxy branch (rewrite source to the sandbox's host-side
  address, port 443→8443, mark + policy route). A sandbox with secrets would
  not behave the same in iptables mode; use a sandbox without secrets.
- **One sandbox at a time.** All sandboxes share `169.254.0.21`, and the
  iptables mode routes replies for that address to a single veth.
- **Sandbox image must have `ping`, `nc`, `wget`, `time`** (any Alpine/busybox
  image qualifies).
