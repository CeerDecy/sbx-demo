# sbx-demo

A gVisor sandbox manager written in Rust: a long-running daemon (`sbxd`) manages the
lifecycle of `runsc` sandboxes, a CLI (`sbx`) talks to it, and packet forwarding is done
by a hand-written TC eBPF datapath.

[English](README.md) | [中文](README.zh-CN.md)

```
sbx (CLI) ──unix socket──▶ sbxd ──▶ runsc (gVisor, --network=sandbox)
                             │
                             └──▶ sbxd-ebpf: TC classifiers, SNAT / DNAT / session tables / ARP replies
```

> The network plane mainly follows **CubeSandbox**'s eBPF network design: veth/TAP
> carriers, telling sandboxes apart by ifindex rather than by IP, host-side addresses
> encoded in interface names, all rewriting and redirection done in TC classifiers, and no
> iptables rules on the host. **The secret transparent proxy and the reverse proxy are
> layers this project adds on top of that datapath.**

## Crates

| Crate | Description |
| --- | --- |
| `sbxd` | daemon: sandbox create/delete, netns and veth setup, bundle generation, eBPF loading, session expiry, secret transparent proxy, reverse proxy |
| `sbx-cli` | the `sbx` command-line client |
| `sbx-proto` | request/response types between CLI and daemon |
| `sbxd-ebpf` | the eBPF datapath (separate workspace, built only for `bpfel-unknown-none`) |

## Three flows

The whole network plane is three paths; every other feature is layered on them.

| # | Flow | Scenario | Key path | Docs |
| --- | --- | --- | --- | --- |
| 1 | egress + reply | a sandbox reaches a public service | veth ingress SNAT → egress interface; `from_world` looks up the session and restores | [ebpf-datapath.md](docs/ebpf-datapath.md) · [network-architecture.md](docs/network-architecture.md) |
| 2 | egress + transparent proxy | a sandbox calls an external API, placeholders swapped for secrets | veth ingress rewrites source/port + mark → transparent listener `:8443` → peek SNI → injection → reply port rewritten | [egress-secret-flow.html](docs/egress-secret-flow.html) · [egress-secret-design.md](docs/egress-secret-design.md) · [egress-secret-proxy.md](docs/egress-secret-proxy.md) |
| 3 | ingress + reply | a sandbox exposes an HTTP port to the outside | `sbx0` egress looks up `IP_TO_IFINDEX` → veth; reply `to_host` looks up `IFINDEX_TO_META` | [host-ingress.md](docs/host-ingress.md) · [reverseproxy.md](docs/reverseproxy.md) |

### 1. Sandbox egress and reply: reaching public services

The sandbox believes it is connected directly; its source address is SNATed to the host's
egress address, and replies are restored from the session table.

```text
sandbox eth0 169.254.0.21 ──veth──▶ TC ingress: sbxd_from_sandbox
                                    SNAT → host egress address + a port
                                    record EGRESS_SESSION
                                    bpf_redirect(egress interface)
                                        │
                                        ▼
                                  public service (1.1.1.1:443 …)

host egress interface ◀── from_world reply: look up INGRESS_SESSION
                           restore destination address/port → bpf_redirect(veth)
```

- All sandboxes share `169.254.0.21/32` and one MAC; they are told apart by veth index.
- Sessions carry TCP/UDP/ICMP state; a userspace thread clears both sides every 5 seconds
  according to each state's lifetime.
- There is not a single iptables/nftables rule on this path.

Design details: [docs/ebpf-datapath.md](docs/ebpf-datapath.md), carriers and address plan:
[docs/network-architecture.md](docs/network-architecture.md).

### 2. Sandbox egress + transparent proxy: swapping secrets

The sandbox only ever writes the placeholder `<proxy-secret-<name>>`; the real value stays
on the host and is swapped in before the request leaves it.

```text
sandbox curl https://api.openai.com
   │  169.254.0.21:52344 → 104.18.34.5:443
   ▼
TC ingress: source → 10.88.0.3 (which sandbox), destination port 443 → 8443
            skb->mark = 0x53005801, redirect back to the host stack
   ▼
ip rule ─ fwmark → table 100 ─ local 0.0.0.0/0 dev lo
   ▼
transparent listener 0.0.0.0:8443 (IP_TRANSPARENT)
   ├─ peek ClientHello for the SNI
   ├─ no rule ──▶ splice through, TLS untouched end to end
   └─ rule exists ──▶ terminate TLS (leaf signed by the sbxd CA)
                       Host == SNI → substitute header values → connect upstream by SNI
   ▼
reply: sbxd_from_host keeps the source IP, source port 8443 → 443, destination → 169.254.0.21
```

- The destination IP never changes, so no conntrack and no `SO_ORIGINAL_DST` are needed.
- Three gates: `Host == SNI`, a rule for `(sandbox, domain)`, and upstream certificate
  verification against the SNI.
- Only header values are substituted; body and query are untouched; QUIC is not
  intercepted (the failure is a 401, not a leak).

Full-path diagram: [docs/egress-secret-flow.html](docs/egress-secret-flow.html); design and
decision order: [docs/egress-secret-design.md](docs/egress-secret-design.md); usage and
operations: [docs/egress-secret-proxy.md](docs/egress-secret-proxy.md).

### 3. Sandbox ingress and reply: exposing an HTTP port

When the host dials into a sandbox the path is a different, stateless one: the destination
address picks the sandbox, and the veth the reply arrives on identifies it.

```text
host curl http://10.88.0.3:8080/
   ▼  kernel route: 10.88.0.0/24 dev sbx0
sbx0 TC egress: sbxd_from_host
   look up IP_TO_IFINDEX → destination 169.254.0.21, source 169.254.0.1
   bpf_redirect(veth)
   ▼
sandbox service replies → gateway 169.254.0.1
   ▼
veth TC ingress: to_host branch
   look up IFINDEX_TO_META → source 10.88.0.3, destination 10.88.0.1
   bpf_redirect(sbx0, BPF_F_INGRESS) → host socket
```

- Host-side addresses exist only in veth names and two eBPF maps; they are not configured
  on any interface.
- No session table and no port rewriting: inbound looks up the destination address,
  outbound the veth — both lookups are stateless.
- To reach a sandbox from another machine, use the built-in reverse proxy:
  `--proxy-listen` defaults to `0.0.0.0:5017` and resolves `Host: 8080-demo1.<domain>` to
  a sandbox and port, then follows the same path.

Data path and isolation boundary: [docs/host-ingress.md](docs/host-ingress.md); reaching by
domain: [docs/reverseproxy.md](docs/reverseproxy.md).

## Network design notes

Each sandbox gets one netns and one veth pair, with the stack inside gVisor sentry. All
sandboxes **deliberately share** the same address `169.254.0.21/32` and the same MAC
`02:53:42:58:00:21`, and are distinguished by veth index rather than by IP. The host
installs no iptables/nftables rules at all:

- the host gives each sandbox a locally unique address (default `10.88.0.0/24`), names the
  host end of the veth after it, and registers it in the `IP_TO_IFINDEX` /
  `IFINDEX_TO_META` maps;
- outbound `from_sandbox`: SNAT, create a session, `bpf_redirect` straight out the egress
  interface;
- inbound `from_world`: look up the session to find the sandbox, restore addresses and
  ports, redirect back into the matching veth;
- `arp`: answers ARP for the gateway `169.254.0.1`;
- `from_host`: attached to `sbx0`'s egress, so the host can reach a sandbox at its
  host-side address (`curl http://10.88.0.3:8080/`), with only replies allowed in the
  other direction;
- sessions carry TCP/UDP/ICMP state, and a userspace thread clears both sides every 5
  seconds according to state lifetimes (ESTABLISHED 3h → CLOSE 10s).

## Build

Requires an ordinary toolchain (not nightly), plus `bpf-linker` and `llvm` (for the eBPF
target):

```bash
cargo install bpf-linker
cargo build --release
```

The eBPF target builds separately:

```bash
cd sbxd-ebpf
RUSTFLAGS="-C debuginfo=2 -C link-arg=--btf" \
  cargo build --release --target bpfel-unknown-none -Z build-std=core
```

The flags make the object carry BTF, which the kernel needs to see the
`bpf_spin_lock` inside a map value. `sbxd/build.rs` passes them for the build
that embeds the object in the daemon.

`sbxd/build.rs` compiles the eBPF object as part of the daemon build.

## Run

Requires root (to load eBPF, create netns and run `runsc`):

```bash
sudo ./target/release/sbxd --no-gpu &
sudo ./target/release/sbx new demo1 --bundle /opt/gvisor/bundles/base
sudo ./target/release/sbx run demo1 -- ping -c 2 1.1.1.1
sudo ./target/release/sbx ls                      # the ADDRESS column is the host-side address
curl http://10.88.0.2:8080/                       # reach a service listening inside the sandbox
sudo ./target/release/sbx rm demo1
```

Secrets and the reverse proxy:

```bash
sbx secret set demo1 api.openai.com openai sk-xxxxxxxx
sbx run demo1 -- curl -H 'Authorization: Bearer <proxy-secret-openai>' https://api.openai.com/v1/models

curl -H 'Host: 8080-demo1.sbx.test' http://127.0.0.1:5017/
```

Debugging the datapath:

```bash
bpftool map dump name EGRESS_SESSION
bpftool map dump name INGRESS_SESSION
```

## Performance

A few informal benchmark runs compared eBPF with iptables on a personal machine.
Only one sandbox was running, so the numbers may not reflect production; treat
them as a rough reference. Method and the full result set:
[docs/benchmark-report.md](docs/benchmark-report.md).

### Connection rate and concurrency

| Metric | eBPF | iptables |
| --- | --- | --- |
| Sequential connections / s | 696 | 435 |
| 100 / 500 / 1000 simultaneous | all opened, 0 failed | all opened, 0 failed |

### Percentiles and tail stability

Across several runs, iptables p99.9 landed at 200+ ms every time; the cause is
not known yet. eBPF shows the same stall occasionally but is considerably more
stable overall.

| Percentile | eBPF | iptables |
| --- | --- | --- |
| p50 | 1.57 ms | 1.66 ms |
| p90 | 1.90 ms | 2.06 ms |
| p99 | 2.16 ms | 2.87 ms |
| p99.9 | 3.66 ms | 209.9 ms |
| Requests / s | 621 (602–662) | 408 (327–519) |

## Known boundaries

ICMP only translates echo request/reply (error messages are not handled); TTL is not
decremented; IPv6, IP options and fragmentation are unsupported; the SNAT port counter is
not atomic; one egress interface. Secrets only cover TCP 443, only rewrite headers, and
only speak HTTP/1.1. See §12 of the datapath document and each document's "Known
limitations".
