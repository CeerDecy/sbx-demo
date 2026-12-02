# Host Ingress: Reaching into a Sandbox from the Host

[English](host-ingress.md) | [中文](host-ingress.zh-CN.md)

This document describes how the host actively reaches services inside a sandbox: how
addresses are allocated, which part the kernel does and which part eBPF does, how a
packet is rewritten on the way in and on the way back, and how large the opening this
path leaves a sandbox is.

Sandbox egress (SNAT out the egress interface) is a different path, see
[ebpf-datapath.md](ebpf-datapath.md). Device and namespace setup is described in
[network-architecture.md](network-architecture.md).

## 1. Usage

```bash
sbx ls                           # the ADDRESS column is the sandbox's host-side address
curl http://10.88.0.3:8080/      # use that address plus the port the service listens on
ping 10.88.0.3
```

A service inside a sandbox must listen on `0.0.0.0` or `169.254.0.21`; listening only on
`127.0.0.1` receives nothing.

## 2. Address model

Every sandbox uses the same address and the same MAC internally, so the addresses in a
packet header cannot say which sandbox it belongs to. The host gives each sandbox a
separate address that is valid only on this machine, precisely to tell them apart.

| Name | Default | Held by | Purpose |
|---|---|---|---|
| Sandbox internal address | `169.254.0.21/32` | every sandbox's eth0, all identical | the address a sandbox sees for itself |
| Sandbox gateway | `169.254.0.1` | no interface | next hop of the sandbox's default route; to the sandbox it is the host |
| Host-side range | `10.88.0.0/24` | the daemon's `--network` | pool for host-side addresses |
| Host address | `10.88.0.1` | `sbx0` | source address the host uses when reaching a sandbox, first address of the range |
| A sandbox's host-side address | from `10.88.0.2` | no interface | how the host names one sandbox |
| Sandbox MAC | `02:53:42:58:00:21` | every sandbox's eth0, all identical | |
| Gateway MAC | `02:53:42:58:00:01` | `sbx0` | what a sandbox gets when it ARPs for the gateway |

A sandbox's host-side address exists in three places only: the veth's name, two eBPF
maps, and `state.json`. It is not configured on the host's veth, and it is invisible
inside the sandbox.

## 3. Address allocation

`sbxd` allocates it when the sandbox is created; the code is in `sbxd/src/net.rs`.

- **Pool**: the range given by `--network`, default `10.88.0.0/24`, accepting `/16`
  through `/30`. The network address, the first address (reserved for `sbx0`) and the
  broadcast address are removed from it; the rest is allocatable. A `/24` holds 253
  sandboxes.
- **Rule**: take the lowest free address.
- **What counts as taken**: host interfaces named after an address in the range, plus
  the addresses recorded in `state.json` — the union of both. As long as either one
  survives, the same address is never handed out twice.
- **How it is recorded**: the host end of the veth is named after the address itself,
  e.g. `10.88.0.3`. A dotted IPv4 address is at most 15 bytes, exactly the interface-name
  length the kernel allows. The interface list is therefore the occupancy record, and it
  survives the daemon exiting.
- **Reclaim**: deleting a sandbox takes the namespace and the veth with it, and the
  address becomes free. The kernel needs a moment to tear down a veth, so an address
  deleted just now may not be picked up by the very next creation.

A record in `state.json`:

```json
{
  "id": "demo1",
  "bundle": "/opt/gvisor/bundles/sbx-demo1",
  "netns": "sbx-demo1",
  "veth": "10.88.0.3",
  "ident": "169.254.0.21",
  "address": "10.88.0.3"
}
```

Because the interface name is an address, every `ip` command must spell out `name` or
`dev`, otherwise `ip` treats it as an address argument.

## 4. The sandbox registry

Two eBPF maps bind a host-side address to a veth, one per direction. They are defined in
`sbxd-ebpf/src/sandbox.rs` and mirrored in userspace by `sbxd/src/ebpf.rs`.

| Map | Type | Key | Value | Read by |
|---|---|---|---|---|
| `IP_TO_IFINDEX` | HASH, 65536 entries, `BPF_F_NO_PREALLOC` | `[u8; 4]`: host-side address, in the byte order of the IP header | `u32`: the veth's ifindex, host byte order | inbound |
| `IFINDEX_TO_META` | HASH, 65536 entries, `BPF_F_NO_PREALLOC` | `u32`: the veth's ifindex | `SandboxMeta` | outbound |

```rust
#[repr(C)]
pub struct SandboxMeta {
    pub ip: [u8; 4],   // host-side address, in the byte order of the IP header
}
```

Both sides assert that `SandboxMeta` is 4 bytes. A sandbox with address `10.88.0.3` and
ifindex 97 looks like this in the maps:

```text
$ bpftool map dump name IP_TO_IFINDEX
key: 0a 58 00 03  value: 61 00 00 00
$ bpftool map dump name IFINDEX_TO_META
key: 61 00 00 00  value: 0a 58 00 03
```

The daemon writes the maps, the datapath only reads them. The write happens **before**
the classifier is attached to the veth, so the very first frame the program sees already
finds its entry.

The program also uses three constants filled in at load time (`Global`):

| Constant | Value | Source |
|---|---|---|
| `HOST_IP` | `10.88.0.1` | first address of the range |
| `SANDBOX_IP` | `169.254.0.21` | the daemon's `--ident` |
| `GATEWAY_IFINDEX` | ifindex of `sbx0` | resolved at startup |

## 5. Data path

```text
                     host
  ┌──────────────────────────────────────────────────────────┐
  │  curl / socket                                           │
  │    │ ① kernel routing: 10.88.0.0/24 dev sbx0 src 10.88.0.1│
  │    ▼                                         ▲           │
  │  sbx0 (dummy, 10.88.0.1/24)                  │ ⑥ treated  │
  │    │ tc egress: sbxd_from_host               │  as arriving│
  │    │ ② look up IP_TO_IFINDEX, rewrite addr+MAC│ from sbx0  │
  │    │ ③ bpf_redirect(veth, 0)                 │           │
  │    ▼                                         │           │
  │  veth "10.88.0.3"  ── tc ingress: sbxd_from_sandbox      │
  │    │                  ⑤ look up IFINDEX_TO_META, rewrite │
  └────┼─────────────────────────────────────────▲───────────┘
       ▼                                         │
     eth0 @ sandbox (169.254.0.21)   ④ service replies, sent to gateway 169.254.0.1
```

### 5.1 What the kernel does

`sbx0` is a dummy device carrying the host's address in the sandbox range. Giving it
`10.88.0.1/24` makes the kernel generate a directly connected route for the whole range:

```text
$ ip route get 10.88.0.3
10.88.0.3 dev sbx0 src 10.88.0.1
```

The routing table does one thing: steer the frame to `sbx0` and make the kernel pick
`10.88.0.1` as the source address. This is the kernel's own table, not an eBPF map.

`sbx0` is a NOARP device, so the kernel sends no ARP for it, and both the source and the
destination MAC of a frame are filled with `sbx0`'s own address. The dummy driver drops
every frame handed to it; the TC egress hook runs before the driver, and that is where
the eBPF program takes the frame away. The hop from `sbx0` to some veth happens entirely
inside eBPF.

The veth has no address, and needs none: the kernel never routes to it.

### 5.2 Inbound: `sbxd_from_host`

Attached to the TC egress of `sbx0`; the code is in `sbxd-ebpf/src/from_host.rs`.

1. Handles only IPv4 without options, and the source address must be `HOST_IP`. The
   reply path only ever restores the destination to this one address, so a frame sent
   from any other source would never get an answer.
2. Looks up the destination address in `IP_TO_IFINDEX`. On a miss it returns
   `TC_ACT_UNSPEC` and the frame goes to the dummy driver to be dropped unchanged.
3. Link header: destination is set to the sandbox MAC, source to the gateway MAC. Both
   are compile-time constants.
4. The destination address becomes `SANDBOX_IP`, the source becomes `169.254.0.1`. The
   sandbox sees a connection coming from its gateway.
5. `bpf_redirect(veth, 0)`: the frame leaves through that veth and enters the sandbox
   through the eth0 on the other end.

### 5.3 Outbound: the branch at the top of `sbxd_from_sandbox`

Attached to the TC ingress of every veth; the reply branch is `to_host` in
`sbxd-ebpf/src/from_sandbox.rs`. Frames whose destination is `169.254.0.1` take it.

1. Filtering: ICMP passes; TCP passes only when it is not "SYN set, ACK clear";
   everything else is dropped.
2. Looks up the ifindex of the veth the frame arrived on in `IFINDEX_TO_META` to get the
   sandbox's host-side address. A miss drops the frame. The ifindex is filled in by the
   kernel in `skb->ifindex` and a sandbox cannot change it.
3. The source address becomes the host-side address, the destination becomes `HOST_IP`.
   The MACs are untouched: the destination MAC is already `sbx0`'s.
4. `bpf_redirect(sbx0, BPF_F_INGRESS)`: the frame is treated as having arrived on `sbx0`
   with a local destination, and the host stack delivers it to the socket.

This branch sits before the egress SNAT logic, and the order matters. A sandbox's
SYN-ACK carries the SYN bit, so if it fell into the SNAT logic it would be mistaken for a
new outbound connection, given a port, and sent out the egress interface.

### 5.4 How the packet header changes

The first two packets of a `curl http://10.88.0.3:8080/` handshake, with source port
52344 as an example:

| Point | Source MAC | Destination MAC | Source | Destination |
|---|---|---|---|---|
| SYN leaves the host stack | `…:00:01` | `…:00:01` | `10.88.0.1:52344` | `10.88.0.3:8080` |
| SYN after `sbxd_from_host` | `…:00:01` | **`…:00:21`** | **`169.254.0.1`**`:52344` | **`169.254.0.21`**`:8080` |
| SYN-ACK leaves the sandbox | `…:00:21` | `…:00:01` | `169.254.0.21:8080` | `169.254.0.1:52344` |
| SYN-ACK after `sbxd_from_sandbox` | `…:00:21` | `…:00:01` | **`10.88.0.3`**`:8080` | **`10.88.0.1`**`:52344` |

Ports never change. After rewriting, SYNs aimed at two different sandboxes are identical
apart from the source port; the only thing that decides which sandbox a frame enters is
the `bpf_redirect` target, and a sandbox's replies differ only in the destination port
before rewriting — the only thing that tells them apart is the veth the frame arrived on.

## 6. Design trade-offs

**The routing anchor is a dummy device plus a connected route.** A packet the host sends
must first be routed to some device before eBPF can take it over. Giving `sbx0` an
address yields both the route and the source address at once, and the daemon does not
have to maintain a routing entry separately.

**The host-side address lives in the interface name, not on the interface.** veth and TAP
both support having an address configured, but giving an interface an address tells the
kernel "this address is mine". When the host then reaches it, the kernel hands the packet
straight to itself and it never leaves through the veth. This address means the sandbox
on the other side of the veth, not this end of the host.

Measured in a temporary network namespace (2026-12-01; `gw0` is a dummy with
`10.88.0.1/24`, `v0` is a veth):

| Approach | `ip route get 10.88.0.3` | Meaning |
|---|---|---|
| no address on the veth (current) | `dev gw0 src 10.88.0.1` | goes through the gateway device, eBPF takes over |
| `ip addr add 10.88.0.3/32 dev v0` | `local 10.88.0.3 dev lo` | became a local address, ping is answered by the host itself |
| `ip addr add 10.88.0.1 peer 10.88.0.3/32 dev v0` | `dev v0 src 10.88.0.1` | routes to this veth |
| `ip route add 10.88.0.3/32 dev v0` | `dev v0 src 10.88.0.1` | routes to this veth |

The last two let the kernel route to the veth by itself, and the inbound path could then
do without `sbx0` and `IP_TO_IFINDEX`, but they were not chosen:

- The sandbox's internal address is `169.254.0.21`, so the destination still has to be
  rewritten, which needs another program on every veth's egress.
- The kernel would ARP on the veth for the host-side address; nobody inside the sandbox
  holds that address and nothing answers, so every sandbox would need a permanent
  neighbour entry.
- TC programs have no helper to read an interface's address by ifindex, so the reply
  direction would still depend on `IFINDEX_TO_META`.
- Every sandbox would need one more route and one more neighbour entry, both maintained
  on create and delete. The current scheme is one route for the whole range and one map
  lookup.

The interface name is only a record for userspace; the eBPF programs never read it.
Recording it in the name has two benefits: the name lives in the kernel alongside the
device, so the daemon can recover the address from it after a restart, and the record
disappears when the device does; and the kernel forbids duplicate interface names, so a
second allocation of the same address fails outright when the interface is created.
CubeSandbox's TAP serves the same purpose and recovers the address from the name via
`parseCubeTapIP` and `listCubeTaps` after a restart. Its code and docs do not state why
the address is not configured on the TAP; the reasons above were inferred from the
mechanism and confirmed by measurement.

**Destination MACs are constants, not a neighbour table.** All sandboxes share one MAC,
so it can simply be written in eBPF. The alternative, a permanent neighbour entry per
sandbox, would add one more piece of kernel state to maintain on every create and delete.

**No session table.** Each direction already has an identity available: the inbound
direction has the destination address, the outbound direction has the veth the frame
arrived on. The two registries are those two lookups; rewriting is stateless, ports never
change, so there is no port allocation, no session expiry and no table-full condition.

**Checksums are left to kernel helpers.** This path uses `bpf_l3_csum_replace` and
`bpf_l4_csum_replace` (with `BPF_F_PSEUDO_HDR`) instead of the incremental arithmetic the
egress path does itself. The reason is that frames emitted by the host stack itself
carry incomplete TCP/UDP checksums (`CHECKSUM_PARTIAL`): the field holds only the
pseudo-header sum and is completed by the device. The kernel helpers know which state a
frame is in and handle each accordingly; arithmetic on the field alone would corrupt the
incomplete kind. UDP also gets `BPF_F_MARK_MANGLED_0`.

**It goes through the host stack.** Inbound packets are sent by the host stack and
outbound packets are received by it, so both directions pass netfilter. A reply frame's
source address belongs to `sbx0`'s directly connected range and it arrived on `sbx0`, so
reverse-path filtering does not drop it.

## 7. Isolation boundary: what a sandbox can reach on the host

Once the host opens a connection into a sandbox, the sandbox holds a path to the host
stack: frames it sends to `169.254.0.1` are rewritten and handed up. This section records
what that path blocks and what it lets through.

### Blocked: a sandbox reaching services listening on the host

- The first segment of a new TCP connection must carry SYN without ACK, and that is
  exactly what step 1 of the outbound direction drops (`flags & (SYN|ACK) == SYN`). Only
  those two bits are examined, so SYN combined with ECE/CWR, FIN, PSH or any other flag
  is dropped just the same.
- A forged segment carrying ACK does pass the filter, but no such connection exists on
  the host, so the kernel answers with RST per TCP rules and the connection never
  establishes.
- UDP is dropped entirely. Without a session there is no way to tell a request from a
  reply.
- The source address is not up to the sandbox: step 3 of the reply direction writes it as
  the address registered in `IFINDEX_TO_META`, keyed by the veth the frame arrived on. All
  a sandbox can touch is the connection between the host and itself; it cannot impersonate
  another sandbox.

### Allowed

- TCP segments belonging to an existing connection. That is the whole point of this path.
- ICMP, regardless of type or direction. A sandbox can ping `169.254.0.1`, and it can send
  the host ICMP of any type, including forged error messages. This rule follows
  CubeSandbox's `from_cube` gateway branch.

### Two related points that are not this path

- The host's other addresses (`sbx0`'s, the egress interface's, other interfaces') are
  not `169.254.0.1`, so frames sent to them take the egress SNAT path and go from the
  egress interface to the next hop. Measurements show they are unreachable, but no rule
  guarantees that, and another network environment might behave differently.
- Egress SNAT applies no destination policy, so a sandbox can reach other devices on the
  LAN the host sits on.

### Measured

2026-12-01, sandbox `demo1`, with the host listening on `0.0.0.0:22` and `0.0.0.0:8000`.

| Run inside the sandbox | Result |
|---|---|
| `nc -w 3 169.254.0.1 22` | cannot connect |
| `nc -w 3 169.254.0.1 8000` | cannot connect |
| `nc -w 3 10.88.0.1 22` (`sbx0`'s address) | cannot connect |
| `nc -w 3 <egress interface address> 22` | cannot connect |
| `nc -w 3 <Tailscale address> 22` | cannot connect |
| `ping -c 2 169.254.0.1` | works, 0% loss |
| `nc -w 3 <LAN gateway> 80` | connects |
| `nc -w 3 example.com 80` (control) | connects |

"An ACK-carrying segment gets an RST" is kernel behaviour and was not measured
separately.

## 8. Lifecycle

**Daemon start**

1. `net::ensure_gateway_link`: create `sbx0` if missing, fix its MAC, disable IPv6, bring
   it up, clear old IPv4 addresses and configure `<first address of the range>/<prefix>`.
   It runs on every start, so the machine self-heals after a reboot or after someone
   deletes `sbx0` by hand.
2. `ebpf::Datapath::load`: fill in `HOST_IP`, `SANDBOX_IP`, `GATEWAY_IFINDEX`, load the
   programs, attach `sbxd_from_host` to `sbx0`'s TC egress.
3. `Daemon::attach_existing`: scan interfaces named after addresses in the range, rewrite
   the registries one by one and attach the classifiers. The registries are empty after a
   restart and are rebuilt from the veth names, without relying on `state.json`.

**Sandbox create**

Allocate an address → create the namespace → create the veth named after the address →
write the two registries → attach the classifier → start runsc → write `state.json`. If
any step fails, the rollback deletes the namespace and removes the registry entries.

**Sandbox delete**

Stop runsc → delete the namespace (the veth goes with it) → look up the ifindex by
address in `IP_TO_IFINDEX` and remove the entries from both maps. The ifindex comes from
the registry itself, so the entries can be cleared even after the veth is gone. Reaching
that address afterwards misses the inbound lookup, and the frame is dropped by the dummy
driver.

The datapath lives with the daemon process: while the daemon is not running, this path
does not work.

## 9. Correspondence with CubeSandbox

This design follows CubeSandbox's CubeNet.

| CubeSandbox | sbxd | Difference |
|---|---|---|
| `cube-dev` (dummy) plus a range route | `sbx0` (dummy) plus a range route | same |
| `from_envoy`, attached to `cube-dev`'s TC egress | `sbxd_from_host`, attached to `sbx0`'s TC egress | same |
| `mvmip_to_ifindex` | `IP_TO_IFINDEX` | same |
| `ifindex_to_mvmmeta` | `IFINDEX_TO_META` | sbxd's value holds only the address |
| `from_cube`'s gateway branch: allow only ICMP and TCP that is not bare SYN | `to_host`: the same rules | same |
| TAPs named with a dotted IPv4 address | veths named with a dotted IPv4 address | same |
| one permanent neighbour entry per sandbox | destination MAC written as a constant in eBPF | sbxd keeps no neighbour table |
| the bitmap allocator inside Cubelet | `sbxd` takes the lowest free address | sbxd keeps no separate allocation state; interface names plus `state.json` are authoritative |
| port mapping for access from other machines | none | see §10 |

## 10. Known limitations

- **Only this machine can reach a sandbox.** Host-side addresses are valid only on this
  host. Reaching a sandbox from another machine needs port mapping (host port → veth +
  sandbox port), not implemented.
- **UDP does not work.** The reply direction drops UDP wholesale.
- **Only option-free IPv4.** Packets carrying IP options and IPv6 are not handled.
- **The host must use `10.88.0.1` as the source address.** The kernel picks it from the
  route; a packet sent from a socket explicitly bound to another address is not
  forwarded.
- **Reply ICMP is not filtered by type.** See §7.
- **Egress has no destination policy.** See §7.
- **Subject to host netfilter.** iptables rules on the host that match the sandbox range
  apply to this path.
- **Depends on the daemon process.** Nothing works while the daemon is stopped.

Tightening that is not implemented yet: allow only echo replies for reply ICMP; make
egress SNAT refuse private ranges and the host's own addresses.

## 11. Verification

```bash
sbx new d1
sbx ls                                    # note ADDRESS; 10.88.0.2 is used below
ip -4 addr show dev sbx0                  # 10.88.0.1/24
ip route get 10.88.0.2                    # dev sbx0 src 10.88.0.1
ip -o link show dev 10.88.0.2             # host veth, name is the address, no IP on it
bpftool net show | grep sbx               # tcx/egress sbxd_from_host on sbx0
bpftool map dump name IP_TO_IFINDEX       # 0a 58 00 02 → veth ifindex
bpftool map dump name IFINDEX_TO_META     # veth ifindex → 0a 58 00 02
ping -c 1 10.88.0.2                       # host → sandbox, works
ping -c 1 -W 1 10.88.0.99                 # unregistered address, does not work
sbx run d1 -- nc -w 2 169.254.0.1 22      # sandbox → host, should fail
sbx rm d1
bpftool map dump name IP_TO_IFINDEX       # d1's entry is gone
```

## 12. Source index

| File | Contents |
|---|---|
| `sbxd-ebpf/src/sandbox.rs` | the two registries and `SandboxMeta` |
| `sbxd-ebpf/src/from_host.rs` | the inbound program `sbxd_from_host` |
| `sbxd-ebpf/src/from_sandbox.rs` | the reply branch `to_host`, and the redirect for `Verdict::ToHost` |
| `sbxd-ebpf/src/flow.rs` | `ipv4_addresses`, `replace_address`, `set_macs` |
| `sbxd-ebpf/src/egress.rs` | `HOST_IP`, `GATEWAY_IFINDEX`, `SANDBOX_IP` |
| `sbxd-ebpf/src/consts.rs` | `GATEWAY_IP` and the two MACs |
| `sbxd/src/net.rs` | `Network`, `allocate_address`, `veth_name`, `sandbox_veths`, `ensure_gateway_link` |
| `sbxd/src/ebpf.rs` | `Datapath::load`, `attach`, `forget` |
| `sbxd/src/daemon.rs` | `attach_existing` |
| `sbxd/src/sandbox.rs` | create, delete and failure rollback |
