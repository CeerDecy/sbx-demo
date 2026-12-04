# eBPF Datapath: Network Forwarding for gVisor Sandboxes

[English](ebpf-datapath.md) | [中文](ebpf-datapath.zh-CN.md)

This document describes how `sbxd` moves packets between sandboxes and the
outside world with eBPF. It covers the topology, the programs and their attach
points, the maps and their layouts, the translation done in each direction, the
session lifecycle, and the operational limits that are not implemented yet.

## 1. Topology

Every sandbox runs gVisor (`runsc`) in its own network namespace and is
connected to the host by a veth pair. The host side is named after the
sandbox's **host-side address** (for example `10.88.0.2`, written `<addr>`
below; see §4); the sandbox side is `eth0`.

All sandboxes are configured identically, on purpose:

| Property | Value | Why one value for everyone |
| --- | --- | --- |
| Sandbox address | `169.254.0.21/32` | The datapath, not the address, tells flows apart |
| Sandbox MAC | `02:53:42:58:00:21` | Same |
| Default gateway | `169.254.0.1` | Answered by eBPF; the host, as a sandbox sees it |
| Gateway MAC | `02:53:42:58:00:01` | Answered by the ARP responder |

```
        sandbox netns                         host                          world
 ┌──────────────────────┐        ┌──────────────────────────────┐
 │  eth0                │  veth  │  <addr>          wlo1        │
 │  169.254.0.21/32  ───┼────────┼──▶ [TC ingress] ─────────────┼──▶ next hop
 │  gw 169.254.0.1      │        │      from_sandbox             │      (router)
 │  └─ ARP → sbxd_arp   │        │      arp                      │
 │                      │        │                               │
 │                      │        │  sbx0 (dummy, 10.88.0.1/24)   │
 │                      │        │    [TC egress] from_host      │
 │                      │        │                               │
 │   reply path         │        │  [TC ingress on wlo1]         │
 │   ◀──────────────────┼────────┼── from_world (redirect)       │◀── replies
 └──────────────────────┘        └──────────────────────────────┘
```

Because the address and MAC are shared, **a five tuple alone does not identify
a sandbox**. The session tables key on it anyway, and where that is ambiguous
the veth index is added to the key (see `EgressSessionKey`).

## 2. Why TC eBPF instead of iptables/nftables

- **Per-flow state at the edge.** The daemon owns one translation table per
  direction and can inspect it at any time (`bpftool map dump`); there is no
  second copy of the truth in conntrack.
- **One redirect, no host stack.** A translated frame is handed straight from
  the veth to the egress interface with `bpf_redirect`, so the host routing
  table, netfilter and `ip_forward` are not on the path at all.
- **Scale.** Sessions are a `BPF_F_NO_PREALLOC` hash map with a one-million
  ceiling that costs nothing until entries exist.
- **Sandboxes keep their own stack.** gVisor stays the only IP stack in the
  namespace; nothing in the sandbox has to understand NAT.

## 3. Programs and attach points

All four are TC classifiers (`sched_cls`). The first three are attached to an
**ingress** hook; `sbxd_from_host` is attached to **egress**.

| Program | Hook | Job |
| --- | --- | --- |
| `sbxd_from_sandbox` | TC ingress on every `<addr>` | SNAT, session creation, redirect out the egress interface |
| `sbxd_arp` | TC ingress on every `<addr>` | Answer ARP for `169.254.0.1` |
| `sbxd_from_world` | TC ingress on the egress interface (`wlo1`) | De-NAT, redirect into the owning veth |
| `sbxd_from_host` | TC **egress** on `sbx0` | Frames the host sends to a sandbox: rewrite addresses, redirect into the owning veth (§10) |

`sbxd_from_sandbox` is attached **before** `sbxd_arp`: classifiers on one hook
run in attach order, and the ARP responder redirects the frames it handles, so a
program attached after it would never see them.

The return codes matter:

| Return | Meaning | Used for |
| --- | --- | --- |
| `TC_ACT_REDIRECT` | Frame is consumed by `bpf_redirect` | Translated frames |
| `TC_ACT_UNSPEC` | Next classifier on the hook, then the host stack | Frames we do not own |
| `TC_ACT_SHOT` | Dropped | Stray segments, full tables, failed rewrites |

`TC_ACT_UNSPEC` (not `TC_ACT_OK`) is what lets a non-TCP/UDP frame fall through
to the ARP responder behind it.

Links are TCX, i.e. owned by an fd. Dropping the `Datapath` detaches every
program, so the datapath lives exactly as long as the daemon.

### Load-time constants

Values the daemon resolves once and bakes into `.rodata` as aya `Global<T>`
statics before the programs are verified:

| Symbol | Source | Consumer |
| --- | --- | --- |
| `NEXT_HOP_MAC` | `/proc/net/arp` after a UDP probe wakes ARP | source MAC of rewritten frames |
| `EGRESS_MAC` | `/sys/class/net/<if>/address` | source MAC of rewritten frames |
| `EGRESS_IFINDEX` | `if_nametoindex` | target of `bpf_redirect` |
| `SANDBOX_IP` | daemon config (`169.254.0.21`) | destination of returning frames |
| `GATEWAY_IFINDEX` | `if_nametoindex("sbx0")` | device a sandbox's answer to the host is injected into |
| `HOST_IP` | first host of the sandbox network (`10.88.0.1`) | source address when the host talks to a sandbox |

The source port counter and egress address live in a map instead, because the
counter has to change at runtime: `SNAT_IPLIST` is an `Array` of one
`SnatEntry { lock, ip: [u8; 4], current_port: u16 }`, seeded by userspace with
the egress address and port `30000`. The counter is read-modify-written by
every CPU, so it sits behind a `bpf_spin_lock` in the value; the map is
declared as a BTF map so that the kernel can see that field.

## 4. Maps

| Map | Type | Key | Value | Ceiling |
| --- | --- | --- | --- | --- |
| `SNAT_IPLIST` | `Array` (BTF) | `u32` (only 0) | `SnatEntry`, 12 bytes | 1 |
| `INGRESS_SESSION` | `HashMap`, `BPF_F_NO_PREALLOC` | `SessionKey`, 14 bytes | `IngressSessionValue`, 24 bytes | 1 048 576 |
| `EGRESS_SESSION` | `HashMap`, `BPF_F_NO_PREALLOC` | `EgressSessionKey`, 20 bytes | `EgressSessionValue`, 16 bytes | 1 048 576 |
| `IP_TO_IFINDEX` | `HashMap`, `BPF_F_NO_PREALLOC` | `[u8; 4]` | `u32` | 65 536 |
| `IFINDEX_TO_META` | `HashMap`, `BPF_F_NO_PREALLOC` | `u32` | `SandboxMeta`, 4 bytes | 65 536 |
| `FRAMES` | `RingBuf` | — | `FrameEvent`, 48 bytes | 256 KiB |

```text
SessionKey           src_ip[4] dst_ip[4] src_port u16 dst_port u16 protocol u8 _pad u8
IngressSessionValue  access_time u64 | sbx_mac[6] sbx_port u16 | veth_ifindex u32 | state u8 _pad[3]
EgressSessionKey     veth_ifindex u32 | flow: SessionKey | _pad u16
EgressSessionValue   access_time u64 | snat_port u16 | state u8 _pad[5]
SandboxMeta          ip[4]
```

All structs are `repr(C)` with explicit padding and a `const _: () =
assert!(size_of::<T>() == N)` both in the eBPF crate and in its userspace
mirror, so a layout drift fails the build rather than corrupting the map.

Ports inside keys and values are stored in **network byte order**, exactly as
they appear on the wire, so a key can be built from a frame without swapping.

### Why two session tables

- `INGRESS_SESSION` is keyed by the **reply's** tuple: `{peer, peer_port,
  egress_ip, snat_port, proto}`. A returning frame finds its sandbox with one
  lookup on its own headers.
- `EGRESS_SESSION` is keyed by the **sandbox's** tuple plus the veth index:
  `{veth_ifindex, {sandbox_ip, sandbox_port, peer, peer_port, proto}}`. It is
  what makes a retransmitted SYN reuse the port it was already given. The veth
  index is required because every sandbox shares one address and one MAC.

### The sandbox registry

Every sandbox carries the same address inside, so an address in a frame never
says which sandbox it belongs to. The host gives each sandbox a second address
that is unique on this host (allocated from `10.88.0.0/24` by default, starting
at `.2`), and two maps tie it to the sandbox's veth, one per direction:

| Map | Key | Value | Question it answers |
| --- | --- | --- | --- |
| `IP_TO_IFINDEX` | host-side address, 4 bytes as in the IP header | veth ifindex, `u32`, host byte order | Which veth does a frame for this address go into? |
| `IFINDEX_TO_META` | veth ifindex, `u32`, host byte order | `SandboxMeta { ip: [u8; 4] }` | Which sandbox did a frame from this veth come from? |

In `bpftool map dump`, sandbox `10.88.0.2` on veth index 94 looks like this:

```text
IP_TO_IFINDEX     key: 0a 58 00 02   value: 5e 00 00 00
IFINDEX_TO_META   key: 5e 00 00 00   value: 0a 58 00 02
```

The daemon owns both maps; the datapath only reads them.

- **Insert:** when a sandbox is created, before the classifiers are attached
  to its veth, so no frame is classified on a veth the datapath cannot name.
- **Remove:** when a sandbox is removed, or a failed create is rolled back.
  The ifindex is looked up in `IP_TO_IFINDEX`, so removal works after the
  veth is gone.
- **Rebuild:** the maps live and die with the daemon and start empty. The host
  end of each veth is named after its address, so on startup the daemon
  refills both maps from the interface list alone, without the state file.

The host-to-sandbox path (§10) is what reads them: `sbxd_from_host` looks up
`IP_TO_IFINDEX` on the way in, `sbxd_from_sandbox` looks up `IFINDEX_TO_META`
on the way back.

## 5. Egress path — `sbxd_from_sandbox`

A frame addressed to the gateway, `169.254.0.1`, is taken out before any of
this: it is a sandbox's answer to the host and goes down the return path of
§10, not through SNAT.

Everything else is parsed by the shared `flow::ipv4_flow`, which accepts IPv4
without options carrying TCP, UDP, or an ICMP echo (see §8). Anything else is
passed on untouched.

1. Read the veth index from `__sk_buff.ifindex`.
2. Read the egress address from `SNAT_IPLIST[0].ip`.
3. Build the `EgressSessionKey` and look up `EGRESS_SESSION`.
   - Miss and TCP without SYN → **drop**. A segment that belongs to no session
     and opens none is stray and must not mint one.
   - Miss otherwise → take the next port from `SNAT_IPLIST` under the value's
     `bpf_spin_lock` (wrap: `(p + 1) % 30000 + 30000`), insert
     `EgressSessionValue { access_time, snat_port, state = initial_state(proto) }`.
   - Hit → reuse the recorded `snat_port`.
4. Rewrite the link header: source = `EGRESS_MAC`, destination = `NEXT_HOP_MAC`.
5. Rewrite the IP source to the egress address and recompute the IPv4 header
   checksum; adjust the transport checksum incrementally for the address and
   port; store the SNAT port (or ICMP identifier) at `flow.src_field()`.
6. Build the reply-direction key `{src: dst_ip, src_port: dst_port, dst:
   egress_ip, dst_port: snat_port}`.
7. New session: insert `IngressSessionValue { access_time, sbx_mac =
   SANDBOX_MAC, sbx_port = original source port/identifier, veth_ifindex,
   state }`. Existing session: move the state with `sandbox_packet()` and
   refresh `access_time` on both halves.
8. `bpf_redirect(EGRESS_IFINDEX, 0)`; success → `TC_ACT_REDIRECT`, failure →
   `TC_ACT_SHOT`.

Nothing is ever removed here. A finished flow is left in `TIME_WAIT`/`CLOSE`
so late segments still translate; expiry is the userspace sweep's job (§9).

## 6. Ingress path — `sbxd_from_world`

Attached to the egress interface's ingress hook, this sees **all** inbound
frames, most of which belong to the host itself.

1. Parse; only an ICMP echo **reply** is considered among ICMP (`type 0`).
2. Look the frame's own five tuple up in `INGRESS_SESSION`.
   - Miss → `TC_ACT_UNSPEC`: the host stack gets the frame untouched.
3. Copy `veth_ifindex`, `sbx_mac`, `sbx_port` and the current state out of the
   entry before any further helper call.
4. Rewrite the link header: source = `GATEWAY_MAC` (as if it came from the
   sandbox's gateway), destination = the sandbox's MAC.
5. Rewrite the destination address to `SANDBOX_IP`, adjust checksums, store
   `sbx_port` at `flow.dst_field()`.
6. Build the matching `EgressSessionKey` (reverse flow, sandbox address and
   port in place of the egress address and SNAT port) and refresh
   `access_time` and the state in **both** tables with `world_packet()`.
7. `bpf_redirect(veth_ifindex, 0)`.

## 7. Checksums

- **IPv4 header:** recomputed from the 20 header bytes with the checksum field
  zeroed first (`flow::set_ip`). Using an incremental fix here would be trivial
  too, but the header is already on the stack for the address rewrite.
- **TCP/UDP:** adjusted incrementally, RFC 1624 equation 3, for the two
  16-bit words of the address that changed in the pseudo-header plus the port
  word. The payload is never read.
  - UDP with checksum `0` (sender did not compute one) is left at `0`.
  - A UDP checksum that computes to `0` is stored as `0xffff`.
- **ICMP echo:** no pseudo-header; only the identifier word is replaced.

That is the SNAT path (§5, §6). The host-to-sandbox path (§10) rewrites
addresses only and goes through the kernel's `bpf_l3_csum_replace` /
`bpf_l4_csum_replace` instead, for the reason given there.

A caveat worth knowing: gVisor hands TCP segments (other than the SYN) to the
host with a **partial/offload** checksum — the value in the header is not valid
for its bytes. The incremental adjustment is still arithmetically right (it
preserves whatever relation the sender had), and the NIC's TX offload
recomputes the final value, which is why multi-megabyte transfers pass. The
alternative, `bpf_l4_csum_replace`/`bpf_l3_csum_replace`, understands offload
state and would remove the implicit dependency; the SNAT path does not use it
yet.

## 8. ICMP

ICMP has no ports. Echo messages carry a 16-bit **identifier** that the peer
copies verbatim into its reply, so the datapath treats it as the port the
session tables key on:

- A request's identifier sits where a flow's source port would (`src_port`), a
  reply's where the destination port would (`dst_port`).
- On the way out the identifier is replaced by a value from the **same**
  `SNAT_IPLIST` counter TCP/UDP use — one 16-bit space that is unique per
  egress address, exactly like conntrack.
- The original identifier is recorded in `sbx_port` and restored on the way in.

Only echo request/reply are translated. ICMP **error** messages (destination
unreachable, TTL exceeded) refer to a flow they embed in their payload; those
are passed through untouched and are not yet supported.

## 9. Session lifecycle and expiry

### TCP

The state is the **client's** (the sandbox is always the side that opens), and
both classifiers move it:

| Event | From | To |
| --- | --- | --- |
| sandbox SYN (new session) | — | `SYN_SENT` |
| world SYN+ACK | `SYN_SENT` | `SYN_RECV` |
| sandbox ACK | `SYN_RECV` | `ESTABLISHED` |
| world FIN | `ESTABLISHED` | `CLOSE_WAIT` |
| world FIN | `FIN_WAIT` | `TIME_WAIT` |
| sandbox FIN | `ESTABLISHED` | `FIN_WAIT` |
| sandbox FIN | `CLOSE_WAIT` | `LAST_ACK` |
| world ACK | `LAST_ACK` | `CLOSE` |
| RST either side | any | `CLOSE` |

Retransmitted SYNs keep a handshake where it is; a SYN on a session that had
progressed past the handshake starts the cycle over on the same tuple.

### UDP and ICMP

- UDP starts in `UDP_UNREPLIED` and becomes `UDP_REPLIED` on the first
  returning datagram.
- ICMP echo has one state, `ICMP_PENDING`; the reply changes nothing.

### Expiry (userspace, every 5 s)

A thread in the daemon walks `EGRESS_SESSION`, and for each entry older than
its state allows, removes **both** halves. The ingress key is rebuilt from the
egress one: `{peer, peer_port → egress_ip, snat_port}`.

| State | Timeout |
| --- | --- |
| TCP ESTABLISHED | 3 h |
| TCP SYN_SENT / SYN_RECV / CLOSE_WAIT | 1 min |
| TCP FIN_WAIT / TIME_WAIT | 2 min |
| TCP LAST_ACK | 30 s |
| TCP CLOSE | 10 s |
| UDP unreplied / replied | 30 s / 180 s |
| ICMP | 30 s |

Two implementation notes:

- **Never delete while iterating.** aya's iterator asks the kernel for the key
  after the last one it returned (`bpf_map_get_next_key(prev)`), and for a key
  that is no longer in the map the kernel restarts from the first element. A
  deletion mid-pass can send the sweep back to the beginning. Expired keys are
  collected into a `Vec` first, then removed in a second pass.
- The daemon reads `CLOCK_MONOTONIC`, the same clock `bpf_ktime_get_ns` uses;
  no conversion is needed.

## 10. Host to sandbox

The host reaches a sandbox by its **host-side address** and the port the
service listens on inside:

```bash
curl http://10.88.0.3:8080/      # the address is the ADDRESS column of `sbx ls`
```

### What the kernel does

`sbx0` carries the host's own address in the sandbox network (`10.88.0.1/24`),
so the kernel routes the whole network to it:

```text
$ ip route get 10.88.0.3
10.88.0.3 dev sbx0 src 10.88.0.1
```

That is all the routing table is for: getting the frame to `sbx0`. `sbx0` is a
dummy device and would discard a frame that actually left through it; the TC
egress hook runs before the device does, and `sbxd_from_host` takes the frame
there. The hop from `sbx0` to a veth happens entirely in eBPF.

The veths carry no address and need none: the kernel never routes to them.

### Way in — `sbxd_from_host` (TC egress on `sbx0`)

1. IPv4 without options only, and the source must be `HOST_IP`. The way back
   restores exactly that one destination, so a frame sent from any other
   address could never be answered.
2. Look the destination up in `IP_TO_IFINDEX`; miss → `TC_ACT_UNSPEC`, and the
   dummy device discards the frame as it would have anyway.
3. Link header: destination = `SANDBOX_MAC`, source = `GATEWAY_MAC`. `sbx0`
   does no ARP, so the kernel cannot fill in the sandbox's MAC; every sandbox
   has the same one, so a constant does it and no per-sandbox neighbour entry
   is needed.
4. Destination → `SANDBOX_IP` (`169.254.0.21`), source → `169.254.0.1`. The
   sandbox sees a connection from its gateway.
5. `bpf_redirect(veth, 0)`.

### Way back — the first branch of `sbxd_from_sandbox`

A frame addressed to `169.254.0.1` goes here, **before** the SNAT logic. The
order is required: a sandbox's SYN+ACK has SYN set, and in the SNAT logic it
would be taken for a new outbound connection, given a port and sent out the
egress interface.

1. Filter: only ICMP and TCP that is not a bare SYN pass; the rest is dropped.
2. Look up `IFINDEX_TO_META` with the index of the veth the frame arrived on,
   which gives the sandbox's host-side address.
3. Source → the host-side address, destination → `HOST_IP`.
4. `bpf_redirect(sbx0, BPF_F_INGRESS)`: the frame is treated as received on
   `sbx0`, its destination is a local address, and it is delivered to the
   socket.

Step 1 makes the path **one-way**: the host can open a connection to a sandbox,
a sandbox cannot open one to the host — nothing running in a sandbox reaches a
service listening on the host. Without a session UDP cannot tell a request from
an answer, so it is refused as a whole.

### Why there is no session table

Each direction already has an identity: the destination address on the way in,
the arrival veth on the way back. The two registry maps are those two lookups,
the rewrite is stateless, and ports are never touched.

### Checksums

This path rewrites addresses only, and does it through the kernel's
`bpf_l3_csum_replace` and `bpf_l4_csum_replace` (with `BPF_F_PSEUDO_HDR`), not
through the `adjust_csum` of §7.

The reason: a frame the host's own stack sends carries an **unfinished**
TCP/UDP checksum (`CHECKSUM_PARTIAL`) — the field holds the pseudo-header sum
and the device is expected to complete it. The kernel helpers know which state
a frame is in and handle each; arithmetic on the field alone gets the unfinished
kind wrong. UDP also passes `BPF_F_MARK_MANGLED_0`, which keeps "zero means not
computed" intact.

## 11. ARP responder — `sbxd_arp`

The sandbox ARPs for `169.254.0.1` like any host would. The program sees the
request on the veth's ingress hook, rewrites it into a reply (swapped
sender/target hardware and protocol addresses, opcode 2), and redirects it back
out the same veth. `sbx0` receives nothing on this path; the reply only borrows
its MAC.

## 12. Debugging

- **Frame log.** `sbxd_from_sandbox` copies a 48-byte `FrameEvent` summary into
  the `FRAMES` ring buffer *after* translation, so a translated line shows the
  headers the frame actually leaves with (egress MAC, next-hop MAC, SNAT
  address and port). Untranslated frames look unchanged, by definition. The
  daemon drains it on a thread at a 200 lines/s budget.
- **Inspect the tables.** `bpftool map dump name EGRESS_SESSION` (and
  `INGRESS_SESSION`); decode `EgressSessionValue` as `u64 access_time |
  u16 snat_port (network order) | u8 state | 5 bytes pad`.
- **Wire truth.** `tcpdump -l -n -e -i wlo1 'host <peer>'` shows the
  post-rewrite frames.

## 13. Known gaps

- ICMP error messages are not translated (see §8).
- TTL is not decremented; the host's routing does not see these frames.
- No IPv6, no IP options (the parser requires `ip[0] == 0x45`), no fragments —
  a fragmented flow beyond the first fragment will not match.
- The object must be linked with BTF (`-C debuginfo=2 -C link-arg=--btf`,
  which `sbxd/build.rs` does). Without it the kernel cannot see the
  `bpf_spin_lock` in `SNAT_IPLIST` and the verifier rejects the program.
- One egress interface per daemon; `EGRESS_IFINDEX` and both MACs are baked in.
- The sandbox is assumed to be the client: connections are only translated
  when the sandbox opens them, which is also what the TCP state machine
  assumes.
- Host to sandbox (§10) carries TCP and ICMP that the host opens; UDP does not
  pass, and a sandbox cannot open a connection to the host.
- Only this host can use a host-side address. Reaching a sandbox from another
  machine needs a port mapping (host port → veth + sandbox port), which is not
  implemented.
- That path runs through the host stack and therefore through netfilter:
  iptables rules on the host that match the sandbox network affect it.

## 14. Verifier notes (for the next person editing the datapath)

- The BPF stack is 512 bytes and a struct passed **by reference** into a
  non-inlined subprogram is copied onto it. Passing `&Flow` down the call chain
  overflowed it (`R11 is invalid`); the fixes were scalar-only helper
  arguments and `#[inline(always)]` on the small `flow`/`csum`/`skb` helpers.
- Unbounded-looking loops are rejected (`the sequence of 8193 jumps is too
  complex`). The checksum fold is two unconditional rounds, not a loop.
- `bpf_skb_load_bytes` needs a **constant** size; aya's `load_bytes` with a
  runtime length fails verification. `skb::load` keeps the size constant.
- Do not carry an `Option<usize>` in a struct that is passed along. The payload
  of `None` is undefined, the compiler copies it all the same, and the verifier
  rejects the read of an uninitialised register (`R3 !read_ok`).
  `Addresses::l4_csum` uses `0` as a sentinel instead of an `Option` for this
  reason.

## 15. Source map

| File | Contents |
| --- | --- |
| `sbxd/src/net.rs` | Default route, gateway MAC via ARP probe, egress MAC/address, host-side address pool |
| `sbxd/src/ebpf.rs` | Object loading, global overrides, `SNAT_IPLIST` seed, sandbox registry, attach |
| `sbxd/src/session.rs` | Userspace mirrors, expiry sweep |
| `sbxd-ebpf/src/consts.rs` | Protocol numbers, TCP flags, fixed MACs |
| `sbxd-ebpf/src/skb.rs` | Constant-size `bpf_skb_load_bytes` wrapper |
| `sbxd-ebpf/src/csum.rs` | RFC 1071 fold, RFC 1624 replace |
| `sbxd-ebpf/src/flow.rs` | IPv4/TCP/UDP/ICMP parsing and rewriting; `replace_address` |
| `sbxd-ebpf/src/sandbox.rs` | Sandbox registry: `IP_TO_IFINDEX`, `IFINDEX_TO_META` |
| `sbxd-ebpf/src/session.rs` | Keys, values, state machine |
| `sbxd-ebpf/src/snat.rs` | `SNAT_IPLIST` and the port range |
| `sbxd-ebpf/src/from_sandbox.rs` | Egress translation, the sandbox-to-host way back, frame log |
| `sbxd-ebpf/src/from_world.rs` | Ingress translation |
| `sbxd-ebpf/src/from_host.rs` | Host-to-sandbox address rewrite |
| `sbxd-ebpf/src/arp.rs` | Gateway ARP responder |
