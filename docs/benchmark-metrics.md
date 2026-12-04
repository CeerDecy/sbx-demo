# Benchmark: metric matrix

[English](benchmark-metrics.md) | [中文](benchmark-metrics.zh-CN.md)

`benchmark/network-benchmark.sh` answers one question — is the TC eBPF datapath
faster than iptables SNAT for ordinary sandbox traffic — and answers it
end-to-end: latency, throughput, connection rate, host softirq. This document
covers `benchmark/metrics-matrix.sh`, which fills in the rows that script does
not reach, and states plainly what each row does *not* measure.

Both scripts measure the same two paths:

- `ebpf` — `sbxd` running, TC classifiers attached;
- `iptables` — `sbxd` stopped, the host forwards and SNATs with netfilter.

The endpoint always lives in a network namespace on the host (`bench-ep`,
`192.168.100.2`), so no physical NIC is in the path.

## How traffic is generated

The client is a small static C binary (`benchmark/clients/bench_client.c`). It
is compiled on the host, copied into the sandbox bundle's rootfs, and run
*inside* the sandbox. Every request is a real gVisor round trip, exactly the
traffic `network-benchmark.sh` measures, but the ~40 ms `sbx run` startup is
paid once per batch instead of once per request. That is what makes
per-request percentiles possible at all.

The obvious alternative — running the client in the sandbox's *network
namespace* with `nsenter` — does not work on this datapath, and the reason is
worth recording: gVisor holds an `AF_PACKET` socket on that namespace's `eth0`
and owns the address there, so frames are delivered to the sentry's netstack
and to the kernel stack at the same time. A kernel-stack socket in that
namespace gets its connections reset by gVisor before they complete. Giving the
kernel stack `169.254.0.21` makes it worse: the kernel then answers replies
addressed to that address with RST, stealing them from gVisor.

## Rows and how they are measured

| Row | Metric | How | What it does not tell you |
| --- | --- | --- | --- |
| `micro` | ns per packet, per eBPF program | kernel BPF stats (`run_cnt`, `run_time_ns`), delta across a fixed burst | the kernel's own timing wrapper inflates short programs; treat single-digit-microsecond numbers as an upper bound, not a cycle count |
| `percost` | host cycles / instructions / cache-misses per byte | `perf stat -a` around a fixed 64 MiB transfer | system-wide: includes the sandbox, the endpoint and the harness. Hybrid CPUs report separate `cpu_core` / `cpu_atom` counters; the script sums them |
| `pps` | zero-loss forwarding rate at 64 / 512 / 1400 bytes | UDP from the sandbox into the endpoint namespace, ramped until the sink stops receiving everything | the generator is gVisor plus one thread; its own ceiling is measured first and reported next to the ramp |
| `flows` | sequential connections/s, simultaneous connections | one round trip per connection, then N threads holding connections open | serial rate includes connect + close; the SNAT port space is 30000..60000 |
| `latency` | p50 / p90 / p99 / p99.9 of a TCP round trip | per-request timing inside the client | numbers include gVisor; the datapath alone is faster |
| `scale` | insert rate, bytes per flow, effect of a full table | the session maps are prefilled to `--flows` entries through the `bpf(2)` syscall, then the same burst runs again | the burst after prefill is a *miss* into a large table. A 1M-flow hit path needs 1M live flows and is not reproduced |
| `resource` | per-CPU softirq, softnet drops/squeeze, PSI | `/proc/stat`, `/proc/net/softnet_stat` (hex columns), `/proc/pressure/cpu`, sampled around one burst | jiffy granularity on the softirq counters |
| `soak` | RSS, per-map memory, conntrack count over time | sampled every 10 s for `--soak-minutes` | an idle-shaped load; it finds leaks, not contention |

### Why `bpftool prog profile` is not the default

The matrix lists `bpftool prog profile` for micro benchmarks. It runs the
program against a synthetic skb, and these classifiers reject anything that is
not a well-formed IPv4/TCP/UDP/ICMP frame — so the profile measures the
parse-failure path, which is not what the datapath does in service. The script
uses real traffic plus kernel BPF stats instead and keeps `--with-prog-profile`
for anyone who wants the synthetic number as a lower bound.

### Why the ramp stops at 1400, not 1514

A 1500-byte IP packet is the largest the 1500-byte MTU carries, and the sandbox
stack fragments anything above ~1460 bytes of IP. The datapath translates the
first fragment of a flow and drops the rest (a documented limitation), so a
1514-byte frame is lost entirely rather than slowly delivered. Measured
boundary on the test host: IP 1450 arrives, IP 1470 does not. The ramp
therefore uses 64 / 512 / 1400, and the 1514 column can only be filled once
fragment handling exists.

### Why pktgen / TRex are not used

They need a real NIC and a dedicated kernel module; this host runs the endpoint
in a namespace over a veth pair. What they would add — a sender that is not the
measured stack — is partly recovered by measuring the generator's own ceiling
and reporting it alongside every ramp.

## Running it

```bash
sudo ./benchmark/metrics-matrix.sh --sections all --mode both
sudo ./benchmark/metrics-matrix.sh --sections pps,latency --mode ebpf
```

The script restarts `sbxd` with a temporary default route over `bench0` so the
datapath binds to the bench veth, and restores ordinary egress on exit. It also
copies the client into the sandbox bundle's rootfs and removes it again on
exit — the file is only there while the benchmark runs.

## Results

Measured on the test host (16 vCPU, kernel 6.8.0-149, local endpoint over a
veth pair, sandbox `demo1`). Raw JSON is in `benchmark/result-matrix.json`,
`result-fix2.json`, `result-fix3.json` and `result-fix5.json`.

| Row | eBPF | iptables |
| --- | --- | --- |
| TCP round trip p50 / p99 / p99.9 | 1.58 / 2.16 / 5.63 ms | 1.68 / 2.56 / **209** ms |
| sequential requests/s | 547 | 396 |
| sequential connections/s | 696 | 435 |
| simultaneous connections | 1000 open, 0 failed | 1000 open, 0 failed |
| host cycles / byte (system-wide) | 3.96 | 3.67 |
| instructions / byte | 3.45 | 3.25 |
| cache misses / KiB | 17 | 14 |
| ns per packet, `sbxd_from_sandbox` | 3.6 µs | — |
| ns per packet, `sbxd_from_world` | 1.9 µs | — |
| host softirq, 1000 round trips | 22 jiffies | 37 jiffies |
| softnet drops | 0 | 0 |
| zero-loss pps, 64 / 512 / 1400 B | 150k / 150k / 150k | 200k / 200k / 150k |
| generator ceiling (gVisor, one thread) | 163k pps | 182k pps |
| session insert rate | 403k entries/s | — |
| session memory | 226 B per flow | — |
| 1000 round trips, empty vs 1M-entry table | 697 → 641 req/s (−8%) | — |

What the numbers say:

- **The datapath is not the pps limit.** Both paths carry 150k pps
  zero-loss at every size; past that the generator (gVisor plus one thread)
  tops out at 160–180k pps and the ramp stops on `generator_limited`, not on
  loss. Filling the pps row needs a sender outside the measured stack — pktgen
  on a real NIC, or several sandboxes in parallel.
- **The iptables tail is real, but it is a shared ~208 ms stall.** Five
  repeated runs of 2000 round trips each put iptables p99.9 at 208-210 ms
  every time, with a handful of requests per run in that band. eBPF hit the
  same ~208 ms figure in two of the five runs, one request each, so its
  p99.9 stayed at 2.8-4.2 ms. The magnitude is identical on both paths, so
  the stall is not the SNAT path's own cost; what differs is frequency,
  roughly an order of magnitude. Attribution (conntrack GC, sentry GC, host
  scheduling) needs a per-request histogram, which these runs did not keep.
- **Per-byte cost is a wash.** eBPF is within noise of iptables for host
  cycles and instructions per byte on this workload — gVisor, the endpoint and
  `perf` overhead dominate. What separates the paths is not throughput, it is
  the host-side softirq bill (22 vs 37 jiffies per 1000 round trips) and the
  tail latency.
- **A full session table costs little.** Prefilling both maps to 1M entries
  (226 B/flow) moved the 1000-round-trip rate by 8%, and the insertion rate is
  400k entries/s. The measurement is a miss path into a large table, as noted
  above — it shows the table's *size* is not a tax, not what a hit at scale
  costs.
- **`micro` numbers are an upper bound.** Kernel BPF stats wrap each program
  in timing machinery; 1.9–3.6 µs is what that machinery reports, and the
  program's own work is a fraction of it. The reliable reading is the ratio
  between programs (egress does more than ingress) and how it moves with load,
  not the absolute value.

