# Sandbox Network Architecture

[English](network-architecture.md) | [中文](network-architecture.zh-CN.md)

> Records **what the current code actually does** (after sbxd was modularised, 2026-11-25).
> The forwarding plane (eBPF) is designed and implemented elsewhere — see
> [ebpf-datapath.md](ebpf-datapath.md); §7 points there.

## 1. In one sentence

Every sandbox runs in its own network namespace, but TCP/IP is **not** in the host
kernel: gVisor sentry's netstack holds `eth0` and its address. The host sees only a
veth end and raw Ethernet frames. All sandboxes share the same address
`169.254.0.21/32` and the same MAC `02:53:42:58:00:21`; ARP replies for the default
gateway `169.254.0.1` and all forwarding are left to eBPF. The host additionally gives
each sandbox a locally unique **host-side address** (default range `10.88.0.0/24`), and
the host end of the veth is named after it — written `<addr>` below (e.g. `10.88.0.2`).

## 2. Topology

```
                  ┌──────────────────────── host netns ───────────────────────┐
                  │                                                           │
  eBPF datapath   │   <addr>   veth host end: random kernel MAC, no IPv4       │
  (TC classifiers)◄┼───  ▲                                                     │
                  │      │  raw Ethernet frames (src MAC 02:53:42:58:00:21)   │
                  │   ┌──┴───────┐                                            │
                  │   │  sbx0    │   dummy L2, MAC 02:53:42:58:00:01, 10.88.0.1│
                  │   └──────────┘                                            │
                  └──────┬────────────────────────────────────────────────────┘
                         │ veth pair (moved inside the kernel, no userspace)
                  ┌──────▼────────── netns sbx-<id> ─────────┐
                  │   eth0   MAC 02:53:42:58:00:21, no IPv4  │
                  │     ▲  AF_PACKET (FDBasedLink's outlet)  │
                  └─────┼────────────────────────────────────┘
                        │
                ┌───────▼───────── gVisor sentry ──────────┐
                │  netstack                                │
                │    eth0  169.254.0.21/32 scope global    │
                │    default via 169.254.0.1 dev eth0      │
                │             onlink, scope link           │
                └──────────────────────────────────────────┘
```

## 3. Components

### 3.1 `sbx0`: the gateway-side L2 device

`net::ensure_gateway_link()` guarantees it exists on every daemon start:

| Property | Value |
|---|---|
| Type | `dummy` |
| Name | `sbx0` (constant `GATEWAY_LINK`) |
| MAC | `02:53:42:58:00:01` (constant `GATEWAY_MAC`), locally administered + unicast |
| Address | the host's own address inside the sandbox range, default `10.88.0.1/24`; no IPv6 (`net.ipv6.conf.sbx0.disable_ipv6=1`, otherwise the kernel adds a link-local address when the link comes up) |
| State | `UP,LOWER_UP`, no peer |

It has no peer, so a frame that really leaves through it is dropped. It serves two purposes:

- It gives eBPF a **stable L2 endpoint with a fixed name and MAC** — the gateway ARP
  reply uses exactly this MAC.
- It carries the host's address inside the sandbox range, so the kernel routes the whole
  range to it. Frames the host sends to a sandbox therefore reach its TC egress hook,
  where the datapath intercepts them and pushes them into the right veth; a sandbox's
  replies are injected back into the host stack from here.

### 3.2 The veth pair: what carries a sandbox

`net::attach_interface()` runs once per sandbox created:

```text
ip link add name <addr> type veth peer name eth0 netns sbx-<id>
ip link set dev <addr> up
ip -n sbx-<id> link set lo up
ip -n sbx-<id> link set eth0 address 02:53:42:58:00:21
ip -n sbx-<id> addr add 169.254.0.21/32 dev eth0
ip -n sbx-<id> link set eth0 up
ip -n sbx-<id> route add default via 169.254.0.1 dev eth0 onlink
```

- The host end's **name is the sandbox's host-side address** (§6.3), e.g. `10.88.0.2`.
  A dotted IPv4 address is at most 15 bytes, exactly the kernel's interface-name limit.
  Because the name is an address, every command must spell out `name` / `dev` so that
  `ip` does not guess which argument is the device.
- Its MAC is assigned randomly by the kernel (observed values like
  `7e:c9:fe:57:25:75`), and the device has **no IP configured** — the address lives only
  in the name and in the datapath's registries. The interface is just the frame's door,
  it takes no part in routing.
- The peer is named `eth0` and placed directly into the sandbox's own netns; it is
  invisible from the host's root netns.
- `onlink` is required: eth0 has only a `/32`, `169.254.0.1` is not in any directly
  connected subnet, and without `onlink` the route is rejected.

### 3.3 The netns: a container for devices only

The `sbx-<id>` netns exists for exactly two reasons:

1. gVisor refuses to enable networking in the root netns
   (`cannot run with network enabled in root network namespace`);
2. to give netstack a real `eth0` device on which to open `AF_PACKET`.

While a sandbox runs the netns holds **no IPv4 address at all** — runsc moves it out, see §5.3.

### 3.4 netstack: the actual protocol stack

runsc starts with `--network=sandbox`, and sentry uses gVisor netstack internally:

- eth0's address, routes, ARP neighbour table, TCP state, retransmission and
  segmentation all live in sentry's userspace code;
- what crosses the boundary is **complete Ethernet frames**: netstack opens `AF_PACKET`
  (`PACKET_VNET_HDR`) on the netns's `eth0` through `FDBasedLink`, writing frames into
  the veth and reading frames out of it;
- the host kernel stack takes no part: no socket, no conntrack entry, no neighbour entry
  belongs to a sandbox.

This is also why an XDP design is not possible: the release binary of
`runsc release-20261116.0` is not built with XDP support (it needs
`--define=gotags=xdp` and a custom build).

## 4. Address and MAC plan

| Item | Value | Scope |
|---|---|---|
| Sandbox eth0 address | `169.254.0.21/32` | identical for all sandboxes |
| Sandbox eth0 MAC | `02:53:42:58:00:21` | identical for all sandboxes; `02` = locally administered + unicast, `53 42 58` = ASCII "SBX", last byte mirrors `.21` |
| Default gateway | `169.254.0.1` | hard-coded; ARP answered by eBPF |
| Host-side address | allocated from `10.88.0.0/24`, starting at `.2` (`--network` can change it) | unique per sandbox; `.1` is reserved for the gateway device |
| Host veth `<addr>` | name is the host-side address, random kernel MAC, no IP on the device | unique per sandbox |
| Gateway device `sbx0` | `02:53:42:58:00:01`, `10.88.0.1/24` | globally unique |
| MTU | 1500 | inherited kernel default |

Address sharing is deliberate: sandboxes never need to talk to each other, and the host
has no need to tell sandboxes apart by IP. **The cost** is that any host-side session
table, rate limiter or audit must key on the ifindex of `<addr>` (or on the port), never
on the source IP.

## 5. Data path

### 5.1 Outbound: sandbox → wire

```
sandbox process write()
  → sentry netstack: TCP/UDP, IP, route to 169.254.0.1
  → neighbour resolution: ARP for 169.254.0.1 (answered by eBPF's sbxd_arp)
  → netstack assembles the Ethernet frame (src 02:53:42:58:00:21 / 169.254.0.21)
  → FDBasedLink writes it to the netns eth0 AF_PACKET
  → kernel veth forwarding: netns eth0 → host <addr>
  → [eBPF attach point: TC ingress of <addr>]
```

By the time it reaches the host it is already a **complete Ethernet frame**; no host
socket is involved and no conntrack entry exists.

### 5.2 Inbound: wire → sandbox

```
host <addr> receives a frame (eBPF redirect, or the peer wrote it)
  → kernel veth: <addr> → netns eth0
  → sentry reads it from the AF_PACKET socket on netns eth0
  → netstack validates, looks up the connection, delivers to the sandbox socket
```

### 5.3 Address migration: why the netns shows no IP

At startup runsc runs `createInterfacesAndRoutesFromNS`: it reads eth0's addresses,
routes and MAC out of the netns, installs them into netstack, then calls
`removeLinkAddresses` to delete the IPv4 address from the device. Hence:

```text
# host's view (inside the netns)
2: eth0@if79: <BROADCAST,MULTICAST,UP,LOWER_UP> mtu 1500
    link/ether 02:53:42:58:00:21          ← MAC stays on the device, also copied into netstack
    (no inet)

# sandbox's view (inside netstack)
2: eth0: <MULTICAST,UP,LOWER_UP> mtu 1500 state UP
    link/ether 02:53:42:58:00:21
    inet 169.254.0.21/32 scope global dynamic eth0
    default via 169.254.0.1 dev eth0 scope link
```

So the sandbox address cannot be read out of the netns. The ADDRESS column of `sbx ls`
shows something else: the **host-side address** recorded by the daemon (§6.3).

### 5.4 Current connectivity

| Direction | State |
|---|---|
| sandbox → LAN/Internet | works. TCP, UDP and ICMP echo, SNATed out the egress interface by eBPF |
| host → sandbox | works. TCP and ICMP, using the sandbox's host-side address: `curl http://10.88.0.3:8080/` |
| sandbox → host | blocked (deliberately). Only replies to connections the host opened are let through |
| sandbox ↔ sandbox | blocked |
| other machines → sandbox | blocked, there is no port mapping |

There is **not a single** iptables / ipvs rule installed by sbxd on the host; all
forwarding happens in eBPF, see [ebpf-datapath.md](ebpf-datapath.md).

## 6. Lifecycle

### 6.1 Create (`Request::New`)

1. Validate the id (lowercase letters/digits/hyphens, ≤ 31 bytes) and require a
   `rootfs/` inside the bundle;
2. take the lifecycle lock and check that no sandbox of that name already exists in
   netns or in runsc;
3. allocate a host-side address from the pool (§6.3);
4. `ip netns add sbx-<id>`, then the veth/address/route sequence from §3.2, with the
   host end named after the address just allocated;
5. write `address ↔ veth ifindex` into the datapath's two registries, then attach the
   classifiers to the veth;
6. prepare the private bundle: copy `bundles/sbx-<id>/` from the base (hard links
   preferred), write the `.base-bundle` marker, rewrite `config.json`'s network
   namespace path and init process;
7. `runsc --platform=systrap --network=sandbox run -detach -bundle <private> <id>`;
8. record a `SandboxRecord` into state and persist it atomically.

If any step fails, `Rollback`'s `Drop` kills the runsc sandbox, deletes the netns and
clears the registry and state entries.

### 6.2 Delete (`Request::Rm`)

`runsc kill KILL` → wait 1 second → `runsc delete` → `ip netns del` → drop the registry
entries → remove from state and persist. Apart from the existence check everything is
best-effort: a half-broken sandbox must still be deletable.

### 6.3 The host-side address pool

Every sandbox uses the same internal address, so for the host to name one of them there
has to be another, locally unique address. The daemon allocates it at creation time:

- **Range**: `--network`, default `10.88.0.0/24`, accepting `/16` through `/30`. The
  network address, the first host address (reserved for the gateway device) and the
  broadcast address are never allocated, so the first sandbox is `.2`.
- **Choice**: `net::allocate_address()` takes the lowest free address; a deleted
  sandbox's address is reused by the next one.
- **The occupied set** is the union of two things: the addresses recorded in
  `state.json`, and the host interfaces whose name is an address in the range. Either
  one alone is enough; together, a lost state file or a veth that outlives its record
  still cannot cause a double allocation.

Because the veth is named after the address, "which addresses are in use" is recorded
directly in the kernel's interface list, independent of daemon memory: after a restart
the datapath registries are empty, and `attach_existing()` refills them from the
interface names.

The address is meaningful on this machine only. No IP is configured on the veth device;
what makes it reachable is the range route on `sbx0` plus the datapath's two registries
(see [ebpf-datapath.md](ebpf-datapath.md) §4, §10).

### 6.4 state.json

```json
{
  "entries": [
    {
      "id": "demo1",
      "bundle": "/opt/gvisor/bundles/sbx-demo1",
      "netns": "sbx-demo1",
      "veth": "10.88.0.2",
      "ident": "169.254.0.21",
      "address": "10.88.0.2"
    }
  ]
}
```

Serialised by `state::State` / `state::SandboxRecord`; writes go through
`files::atomic_write` (temporary file in the same directory + `rename`).

## 7. The eBPF datapath

The datapath is implemented: SNAT / reverse NAT, the session tables, TCP/UDP/ICMP state
and expiry, gateway ARP replies, and host → sandbox access.
Full design: [ebpf-datapath.md](ebpf-datapath.md).

## 8. Code map

| Module | Networking responsibility |
|---|---|
| `sbxd/src/net.rs` | creation of `sbx0`, its MAC and address; netns create/delete; veth/address/route; the host-side address pool |
| `sbxd/src/sandbox.rs` | creation orchestration, `runsc run` arguments (`--platform=systrap`, `--network=sandbox`), `Rollback` |
| `sbxd/src/daemon.rs` | `ensure_gateway_link()` called from `main` at startup; request dispatch |
| `sbxd/src/config.rs` | `ident` (default `169.254.0.21`), `network` (default `10.88.0.0/24`) and friends |
| `sbxd/src/state.rs` | `SandboxRecord`: netns, veth, ident, address |
| `sbxd/src/bundle.rs` | points `config.json`'s network namespace at `/var/run/netns/sbx-<id>` |

Constants are collected in `net.rs`: `SANDBOX_MAC`, `GATEWAY_LINK`, `GATEWAY_MAC`,
`GATEWAY_ADDR`, `DEFAULT_NETWORK`.

## 9. Verification

```bash
sbx new d1
ip -n sbx-d1 -o link show eth0         # MAC 02:53:42:58:00:21, no inet
sbx run d1 -- ip -4 addr show eth0      # 169.254.0.21/32 (inside netstack)
sbx run d1 -- ip route                  # default via 169.254.0.1 ... onlink
sbx ls                                  # ADDRESS column: host-side address, e.g. 10.88.0.2
ip -o link show dev 10.88.0.2           # host veth, name is the address, random MAC, no IP
ip -4 addr show dev sbx0                # 10.88.0.1/24
ip route get 10.88.0.2                  # dev sbx0 src 10.88.0.1
ping -c 1 10.88.0.2                     # host → sandbox
sbx run d1 -- nc -w 2 169.254.0.1 80    # should fail: a sandbox cannot dial the host
iptables -S | grep -c sbx               # 0: the daemon installs no rules
sbx rm d1
```

## 10. Known limitations

| Limitation | Notes |
|---|---|
| Address and MAC shared by all sandboxes | The host cannot tell sandboxes apart by IP, only by veth ifindex; it also means there is no natural anti-spoofing (same MAC and IP, spoofing is meaningless but address-based admission is impossible) |
| Stack in userspace | The host's `ss`, `conntrack`, `tcpdump -i any` cannot see sandbox sockets; on `<addr>` you only see Ethernet frames |
| No IPv6 | Not configured in the netns, explicitly disabled on `sbx0` |
| No DNS service | Resolvers inside a sandbox point at external DNS and leave through SNAT |
| host ↔ sandbox is one-way | The host can dial a sandbox (TCP, ICMP); a sandbox cannot dial the host, UDP does not work |
| Other machines cannot reach a sandbox | Host-side addresses are local to this machine; reaching across machines needs port mapping, not implemented |
| No XDP-dependent path | The released runsc is not built with XDP; the netstack mode does not need it |
