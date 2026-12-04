# Benchmark report: eBPF datapath vs iptables SNAT

[English](benchmark-report.md) | [中文](benchmark-report.zh-CN.md)

This report states, for each dimension, how it was measured and what the two
paths measured against each other. Method notes live in
[benchmark-metrics.md](benchmark-metrics.md); raw JSON is in `benchmark/`.

**Test bed**: 16 vCPU, kernel 6.8.0-149. The endpoint runs in a network
namespace on the host (`bench-ep`, 192.168.100.2) over a veth pair, so no
physical NIC is in the path. The client is a static C binary run *inside*
sandbox `demo1`, so every request is a real gVisor round trip.

Two paths:

- **eBPF** — `sbxd` running, TC classifiers attached;
- **iptables** — `sbxd` stopped, the host forwards and SNATs with netfilter.

> **Not a rigorous benchmark.** These runs come from a single personal
> machine: one sandbox, one local endpoint over a veth pair, no physical NIC,
> and a generator that tops out around 180k pps. They describe this setup and
> **do not represent production performance**. A rigorous measurement would
> drive **several sandboxes concurrently** — many clients, many flows, real
> NIC and softirq contention — and would inject traffic from outside the
> measured stack.

---

## 1. Micro: cost per packet, per program

**How.** Kernel BPF statistics (`run_cnt`, `run_time_ns`) read before and
after a fixed 6000-packet burst; the delta gives nanoseconds per packet for
each attached program. `bpftool prog profile` is not the default: it drives
the classifier with a synthetic skb, which these programs reject at the parse
step, so it measures the failure path.

**Result** (eBPF only — iptables has no programs to attribute):

| Program | Packets | ns / packet |
| --- | --- | --- |
| `sbxd_from_sandbox` | 6044 | 3641 |
| `sbxd_from_world` | 6483 | 1939 |
| `sbxd_arp` | 1 | 1696 |

**Reading it.** Egress costs about twice ingress. The absolute numbers are an
upper bound — the kernel's statistics wrapper adds its own timing overhead to
every invocation, so the program's own work is a fraction of these figures.
Trust the ratio between programs and its behavior under load, not the
microseconds.

## 2. Per-packet cost: host cycles, instructions, cache misses

**How.** `perf stat -a` around a 64 MiB transfer, system-wide. The veth
aggregates with TSO, so the transfer produces only ~1400 segments; metrics are
per byte, not per packet. Hybrid CPUs report `cpu_core` and `cpu_atom`
separately; the numbers below sum both.

**Result:**

| Metric | eBPF | iptables |
| --- | --- | --- |
| cycles / byte | 3.96 | 3.67 |
| instructions / byte | 3.45 | 3.25 |
| cache misses / KiB | 17 | 14 |

**Reading it.** A wash. gVisor, the endpoint and `perf` itself dominate the
system-wide count; the datapath is not what separates the two paths here.

## 3. Forwarding: zero-loss packets per second

**How.** UDP from the sandbox into the endpoint namespace, ramped from 5k to
300k pps at 64, 512 and 1400-byte frames, stopping where the sink starts
losing packets. The generator's own ceiling is measured first (unpaced, one
thread) and reported alongside, so a flat plateau cannot be mistaken for a
datapath limit.

**Result:**

| Frame size | eBPF (zero loss) | iptables (zero loss) |
| --- | --- | --- |
| 64 B | 150k pps | 200k pps |
| 512 B | 150k pps | 200k pps |
| 1400 B | 150k pps | 150k pps |
| generator ceiling | 163k pps | 182k pps |

**Reading it.** Both paths run to the generator's ceiling without dropping a
packet; the datapath is not the limit. 1514-byte frames are absent because the
sandbox stack fragments anything above ~1460 bytes of IP and the datapath
translates only the first fragment.

## 4. Flow handling: connection rate and concurrency

**How.** One round trip per connection, back to back, with connect and close
included; then N threads holding connections open simultaneously.

**Result:**

| Metric | eBPF | iptables |
| --- | --- | --- |
| sequential connections / s | 696 | 435 |
| 100 / 500 / 1000 simultaneous | all opened, 0 failed | all opened, 0 failed |

**Reading it.** eBPF handles 60% more new connections per second; both accept
1000 simultaneous connections without a failure.

## 5. Latency: percentiles and tail stability

**How.** Per-request timing inside the client, 2000 round trips per run, five
runs per path.

**Result** (median of five runs):

| Percentile | eBPF | iptables |
| --- | --- | --- |
| p50 | 1.57 ms | 1.66 ms |
| p90 | 1.90 ms | 2.06 ms |
| p99 | 2.16 ms | 2.87 ms |
| p99.9 | 3.66 ms (2.84–4.19) | 209.9 ms (208.1–210.3) |
| requests / s | 621 (602–662) | 408 (327–519) |

**Reading it.** Through p99 the paths differ by under a millisecond. At
p99.9 they diverge by 57×, but the tail event is not unique to iptables:
five runs put iptables p99.9 at 208–210 ms every time, while eBPF hit the
same ~208 ms figure in two of the five runs, one request each. The stall's
magnitude is identical, so it is not the SNAT path's own per-packet cost;
what differs is frequency, roughly an order of magnitude. The throughput gap
(621 vs 408 requests/s) is the more stable difference.

## 6. State scale: a full session table

**How.** Both session maps are prefilled to 1,000,000 entries through the
`bpf(2)` syscall, then the same round-trip burst runs and is compared with an
empty table. Insertion rate and memory come from the same fill.

**Result** (eBPF only — iptables mode has no sbxd session maps):

| Metric | Value |
| --- | --- |
| insert rate | 403k entries / s |
| memory per flow | 226 B |
| 1000 round trips, empty table | 697 requests / s |
| 1000 round trips, 1M-entry table | 641 requests / s (−8%) |

**Reading it.** A million-entry table costs 8%, so table size is not a tax in
itself. The burst after prefill is a *miss* into a large table; a million-flow
*hit* path needs a million live flows and is not reproduced.

## 7. Host resources: softirq, softnet, pressure

**How.** Sampled around a fixed burst: `/proc/stat` per-CPU softirq counters,
`/proc/net/softnet_stat` (hex columns), `/proc/pressure/cpu`.

**Result** (1000 round trips):

| Metric | eBPF | iptables |
| --- | --- | --- |
| host softirq | 22 jiffies | 37 jiffies |
| softnet processed | 25,302 | 25,767 |
| softnet dropped / squeezed | 0 / 0 | 0 / 0 |
| PSI cpu some, avg10 | 0.05–0.06 | 0.00 |

**Reading it.** eBPF's host-side interrupt bill is 41% lower for the same
traffic; neither path drops or squeezes a packet, and neither puts measurable
pressure on the host CPU. Softirq counts are in jiffies (10 ms), so this is a
coarse but consistent difference.

## 8. Stability: soak

**Method implemented, not run.** The `soak` section samples RSS, per-map
memory and the conntrack count every 10 seconds for `--soak-minutes`, which
would surface leaks across a long run. No soak result is reported here; the
numbers above come from short, back-to-back bursts.

---

## What the numbers do not cover

- **pps** is bounded by the generator (gVisor, one thread), not by either
  datapath.
- **1514-byte frames** cannot be measured until the datapath handles
  fragments.
- **Per-program microseconds** are an upper bound inflated by kernel timing.
- **Everything includes gVisor**, so the figures describe what an application
  inside the sandbox sees, not the datapath's bare cost.
- **1M-flow hit path** is not reproduced; only a miss into a large table is.
- **The ~208 ms stall** is measured but not explained; attribution needs a
  per-request histogram and timestamps, which these runs did not keep.
