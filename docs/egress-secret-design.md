# Egress Secrets by Design: How the Traffic Flows, How the Value Is Swapped

[English](egress-secret-design.md) | [中文](egress-secret-design.zh-CN.md)

A program inside a sandbox that calls an external API needs a key. Putting the real key
into the sandbox hands it to every process in the sandbox: one log line, one error
message, one `cat /proc/<pid>/environ` and it is gone.

This design keeps only a placeholder, `<proxy-secret-<name>>`, inside the sandbox; the
request is swapped to the real value by a proxy on the host once it leaves the sandbox.
The real value never enters the sandbox's disk, environment or process memory — it exists
only in `/var/lib/sbxd/secrets.json` (`0600`) on the host.

This document covers two things: **where a connection goes, from leaving the sandbox to
receiving the response**, and **at which step the substitution happens, and why it can
only happen where it should**. Usage and operations are in
[egress-secret-proxy.md](egress-secret-proxy.md).

## 1. Overview

```
┌────────────── sandbox (gVisor, netns sbx-demo1) ───────────┐
│  curl https://api.openai.com      169.254.0.21:xxxxx      │
└──────────────────────────┬─────────────────────────────────┘
                           │ veth (host side 10.88.0.3)
                    ┌──────▼───────┐
                    │ TC ingress   │  sbxd_from_sandbox
                    │ rewrite src/port │  set mark, redirect back to host stack
                    └──────┬───────┘
                           │ still "addressed to 104.18.x.x:8443"
                    ┌──────▼───────┐
                    │  host stack  │  ip rule → table 100 → local dev lo
                    └──────┬───────┘
                    ┌──────▼───────────────────────────┐
                    │ transparent listener 0.0.0.0:8443 │
                    │  peek SNI ── no rule ──► splice ──┼──► original destination :443
                    │      │ rule exists                │
                    │  TLS terminate → Host==SNI → inject → TLS forward
                    └──────┬───────────────────────────┘
                           │ reply: source address unchanged, source port 8443
                    ┌──────▼───────┐
                    │ TC egress    │  sbxd_from_host
                    │ port 8443→443 │  redirect into the veth
                    └──────┬───────┘
┌──────────────────────────▼─────────────────────────────────┐
│ sandbox receives a reply from 104.18.x.x:443 — the peer it │
│ connected to. Nothing else.                                │
└────────────────────────────────────────────────────────────┘
```

Two invariants carry the whole path:

- **The destination IP never changes.** Whichever address the sandbox dialled, the proxy
  forwards to that address and replies from that address. No conntrack, no
  `SO_ORIGINAL_DST`.
- **The port is a constant mapping.** Only 443 is intercepted, so the conversion between
  proxy port 8443 and 443 is fixed, not per-session state.

## 2. Outbound: sandbox to proxy

### 2.1 Steering: one decision only — intercept or not

The TC program sees individual IP packets, not TCP streams. Peeking at the SNI of a
ClientHello inside eBPF would mean handling segmentation, reordering and retransmission —
a TLS 1.3 ClientHello carrying an MLKEM key share often exceeds one MSS, and the SNI is
not necessarily in the first segment. That amounts to reimplementing TCP reassembly in
the data plane, plus domain matching.

So the data plane answers one question only: **should this sandbox's 443 go to the
proxy?** The answer lives in the `INTERCEPT` map, keyed by the veth ifindex. A sandbox
with a secret has its veth in the map; deleting the last secret removes the entry.

All domain matching is left to userspace — before the handshake the proxy can obtain the
complete, contiguous ClientHello.

### 2.2 Rewriting

For TCP 443 packets that hit `INTERCEPT`, three things happen on the veth's TC ingress:

| Action | Why |
|---|---|
| source address `169.254.0.21` → the sandbox's host-side address (e.g. `10.88.0.3`) | every sandbox shares `169.254.0.21` internally; without the rewrite the proxy cannot tell them apart |
| destination port `443` → `8443` | so the host stack delivers it to the proxy's listening port; the TCP checksum is updated too |
| `skb->mark = 0x53005801` | a selector for the routing rules below |

Then `bpf_redirect(gateway interface, BPF_F_INGRESS)` hands the packet back to the host
stack.

The middle byte of the mark **must be zero**: on a host running Docker or Tailscale,
netfilter contains `CONNMARK --restore-mark --nfmask 0xff0000`, which overwrites bits
16–23 from conntrack. The previously used `0x53425801` landed exactly there; the result
was that from the **second packet of every flow** onward the mark changed, the route
lookup missed the table, and the first packet succeeded while everything after it broke —
a painful symptom to track down.

### 2.3 Host routing

```bash
# reverse-path validation needs this: the sandbox's source address must resolve through ordinary unicast routing
ip rule add fwmark 0x53005801/0xffffffff to 10.88.0.0/24 lookup main priority 5200
# all other marked packets go to the local-delivery table
ip rule add fwmark 0x53005801/0xffffffff lookup 100 priority 5210
ip route add local 0.0.0.0/0 dev lo table 100
sysctl -w net.ipv4.conf.{all,lo,sbx0}.rp_filter=0
```

Both rules are required. With only `lookup 100`, the kernel performs reverse-path
validation using the **source** address; the `local default` in table 100 makes it believe
that source address is local, `RTN_LOCAL` is judged martian, and the packet is dropped —
the symptom is a SYN vanishing silently after `ip_rcv`. The 5200 rule makes the reverse
lookup hit the sandbox range and use the main table, and the problem disappears.

`rp_filter` must be off: packets arrive on `lo` while their source address routes to
`sbx0`, and strict validation drops them. All of this is installed idempotently by
`net::ensure_local_delivery` at daemon startup.

### 2.4 The transparent listener

It listens on `0.0.0.0:8443` with `IP_TRANSPARENT`. After accept:

- `getpeername()` = `10.88.0.3:52344` — which sandbox, which connection;
- `getsockname()` = `104.18.x.x:8443` — the address the sandbox meant to reach.

`getpeername()` resolves the sandbox id through the registry, and `getsockname()` is the
forwarding target. Replies are sent from `104.18.x.x` (`IP_TRANSPARENT` permits binding a
non-local address), which is why the reply tuple is correct without any state.

The listening port is reachable by anyone who can route to the host, so right after
accept it calls `sandbox_for_address(peer)`: a peer that is not a sandbox of this daemon
is disconnected immediately.

## 3. The proxy's decision: intercept, and substitute?

### 3.1 Read the name first, then decide whether to terminate TLS

```
peek ClientHello (peek only, no consumption; at most 16KB, wait 5 seconds)
   │
   ├─ no SNI, or no rule for (sandbox, SNI)
   │     → splice: connect to the original destination :443, copy bytes both ways
   │        not a single byte is decrypted, TLS stays end to end
   │
   └─ a rule exists
         → only now terminate TLS
```

The pass-through branch is mandatory: once a sandbox has a single secret, **all of its
443** is delivered to the proxy; without per-domain relief, a sandbox configured for
`api.openai.com` would fail to reach `example.com`. A name peeked out of the ClientHello
with no rule is relayed unchanged, behaving exactly as if no secret were configured.

### 3.2 After termination: three gates

1. **`Host` must equal the SNI** (case-insensitive, port stripped), otherwise 400 and no
   injection. Otherwise a sandbox could "use A's certificate and route to B", which is
   precisely the path by which a key reaches the wrong place.
2. **A rule for `(sandbox, domain)` must exist**, otherwise 403. Rules bind to the triple:
   sandbox A's key can never be used by sandbox B.
3. **The upstream certificate is verified against the SNI.** A sandbox may deliberately
   connect to its own server and present a configured SNI, but the server cannot produce
   a certificate for that domain, the handshake fails, and the key stays in the proxy.

Only when all three pass does substitution happen.

### 3.3 The substitution itself

Only placeholders inside **header values** are replaced:

```http
Authorization: Bearer <proxy-secret-openai>
            ↓
Authorization: Bearer sk-xxxxxxxx
```

- each rule and each header is scanned and substituted, so multiple placeholders, and
  multiple occurrences within one header, all work;
- the substituted value must still be a valid header value, otherwise the whole request
  is rejected, so a half-substituted value is never sent;
- **body and query string are untouched**: rewriting the body would mean buffering the
  whole request and recomputing `Content-Length`, and no current client needs its key in
  the body to authenticate.

After substitution the proxy connects to the original destination IP on 443 using the SNI
as the server name, and returns the response unchanged over HTTP/1.1.

## 4. Reply path: as if it never left the sandbox

The proxy's reply has source address `104.18.x.x` and source port `8443`, and destination
the sandbox's host-side address. The host routes it via `sbx0`, and on `sbx0`'s TC egress:

- the destination address matches a sandbox → rewritten back to `169.254.0.21`, MAC
  rewritten too;
- the source address is **not** `HOST_IP` → it is a proxy reply: keep the source address
  and only rewrite the source port `8443` back to `443`;
- the source address **is** `HOST_IP` → a connection the host itself opened, behaviour
  unchanged (source rewritten to the gateway address).

The sandbox receives a reply from `104.18.x.x:443`, identical to the peer in its socket,
and has no idea what happened in between.

## 5. Why the sandbox trusts the proxy

The proxy must present a certificate for `api.openai.com`, and it cannot possibly hold the
private keys for those domains. The approach is a CA plus on-demand signing:

- the daemon generates a CA on first start and stores it under `--ca-dir` (default
  `/var/lib/sbxd/ca`), with `ca.key` at `0600`; it is reused from then on — for as long as
  a sandbox lives, the trust anchor must not change;
- when a sandbox is created, one copy of its bundle has the CA installed (**three
  places**):
  - `/etc/sbxd-ca.crt`
  - `/etc/ssl/certs/ca-certificates.crt` (appended, not replaced)
  - `/usr/local/share/ca-certificates/sbxd-ca.crt`
- `config.json`'s `process.env` gains `SSL_CERT_FILE`, `REQUESTS_CA_BUNDLE`,
  `CURL_CA_BUNDLE` and `NODE_EXTRA_CA_CERTS`;
- every TLS handshake mints a fresh ECDSA P-256 leaf for the SNI, cached per name.

The third location exists for `update-ca-certificates`. When a package is installed inside
a sandbox or that script is run by hand, the trust store is **regenerated from
`/usr/local/share/ca-certificates/`**, and the copy that was only appended to the bundle
is lost — the observed failure is exactly the one behind this document: `curl` inside the
sandbox reports `unable to get local issuer certificate`, while
`--cacert /etc/sbxd-ca.crt` works. With the CA in that directory it survives the rebuild.

The image's own root certificates are not replaced, only appended to, so domains the proxy
does not take over still connect normally.

## 6. The life of one connection

```mermaid
sequenceDiagram
    participant SB as sandbox curl
    participant TC as veth TC ingress
    participant KS as host stack
    participant PX as transparent proxy :8443
    participant UP as api.openai.com:443

    SB->>TC: SYN → api.openai.com:443
    TC->>KS: src → 10.88.0.3, port → 8443, mark, redirect
    KS->>PX: look up table 100 by mark, deliver locally
    PX->>SB: SYN-ACK (src = original destination IP:8443 → rewrites to 443 on the way back)
    SB->>PX: ClientHello (SNI=api.openai.com)
    PX->>PX: peek SNI, (sandbox, api.openai.com) has a rule
    PX->>SB: ServerHello + freshly signed certificate (signed by the sbxd CA)
    SB->>PX: HTTP request, Authorization: Bearer <proxy-secret-openai>
    PX->>PX: Host==SNI ✓ → substitute → real value
    PX->>UP: new TLS (verify by SNI) + the injected request
    UP-->>PX: 200 response
    PX-->>SB: returned unchanged
```

## 7. Data model and lifecycle

```bash
sbx secret set <sandbox> <domain> <name> <value>
sbx secret rm  <sandbox> <domain> <name>
sbx secret ls  [--id <sandbox>]
```

- one secret = the triple **(sandbox, domain, name)**; the domain is lowercased and allows
  only `[a-z0-9-]` labels, with no wildcards;
- the placeholder is always `<proxy-secret-<name>>`;
- stored in `/var/lib/sbxd/secrets.json`, `0600`, written atomically.

When the interception is armed and disarmed:

| Event | Action |
|---|---|
| first secret set for a sandbox | add its veth to `INTERCEPT`; from then on its 443 goes to the proxy |
| last secret deleted | remove it from `INTERCEPT`, 443 returns to plain NAT |
| secret set before the sandbox exists | allowed; armed at creation time from the existing rules |
| daemon restart | `attach_existing` re-arms from the secrets that exist |
| sandbox deleted | registry, `INTERCEPT` and that sandbox's secrets are all cleared |

A policy change does not affect connections already established: their TLS handshake is
done, and the new steering happens at the next `connect()`.

## 8. Security boundary and known limits

**What the design rests on:**

- the CA private key lives only on the host, `0600`. Whoever can read it can impersonate
  any site — it is the trust root of this machine.
- `Host`/SNI agreement plus upstream verification by SNI guarantee a key is only sent to
  the domain it is bound to, and that the peer really is that domain.
- a sandbox can only obtain rules of its own; rules are isolated by sandbox id.

**What it does not cover (failures are 401/403, not leaks):**

- **Only TCP 443 is intercepted.** QUIC (UDP 443) goes through NAT and bypasses the proxy;
  a client using HTTP/3 sends the literal placeholder and gets a 401.
- **Only headers are rewritten.** Placeholders in the body and query string are sent
  unchanged.
- **HTTP/1.1 only.** ALPN offers `http/1.1` both towards the sandbox and towards the
  upstream.
- **Non-HTTP TLS fails.** An intercepted sandbox connecting to a non-HTTP protocol on 443
  (SSH over 443, DoT) errors out at the forwarding stage.
- **Clients hard-coding an IP bypass injection** (no SNI/rule to match means pass-through),
  and get a 401.
- **Depends on the daemon process.** While the daemon is stopped, intercepted sandboxes
  cannot reach 443.

## 9. Configuration

| Flag | Default | Notes |
|---|---|---|
| `--secret-proxy-listen` | `0.0.0.0:8443` | proxy listen address; changing the port only changes the constant mapping |
| `--ca-dir` | `/var/lib/sbxd/ca` | directory of the CA certificate and key |
| `--secrets` | `/var/lib/sbxd/secrets.json` | secret store, `0600` |

## 10. Verification highlights

```bash
# injection: only the placeholder inside the sandbox, the upstream sees the real value
sbx run s1 -- curl -s -H 'Authorization: Bearer <proxy-secret-openai>' https://httpbin.org/headers
#   → "Authorization": "Bearer sk-live-123"

# pass-through: a domain with no rule never goes through TLS termination
sbx run s1 -- curl -sI https://example.com | head -1

# rejection: Host disagreeing with the SNI
sbx run s1 -- curl -s -H 'Host: evil.example' -H 'Authorization: Bearer <proxy-secret-openai>' https://httpbin.org/headers
#   → HTTP/1.1 400

# trust: the handshake certificate is signed by our CA
sbx run s1 -- sh -c 'echo | openssl s_client -connect httpbin.org:443 -servername httpbin.org 2>/dev/null | grep issuer='
#   → issuer=CN = sbxd sandbox CA
```

Inspectable on the host at any time: `ip rule show | grep 0x53005801`,
`ip route show table 100`, `sysctl net.ipv4.conf.lo.rp_filter`.

## 11. Source index

| File | Contents |
|---|---|
| `sbxd-ebpf/src/from_sandbox.rs` | `to_proxy`: TCP 443 steering, source address and port rewrite, mark |
| `sbxd-ebpf/src/from_host.rs` | reply path: proxy replies keep their source address, port 8443→443 |
| `sbxd-ebpf/src/sandbox.rs` | the `INTERCEPT` map (keyed by veth ifindex) |
| `sbxd/src/net.rs` | `ensure_local_delivery`: ip rule / table 100 / rp_filter |
| `sbxd/src/secretproxy.rs` | transparent listener, SNI peek, pass-through, TLS termination, injection, forwarding |
| `sbxd/src/secret.rs` | secret store, scoping, validation |
| `sbxd/src/ca.rs` | CA generation and reuse, per-SNI signing |
| `sbxd/src/bundle.rs` | trust anchors in three places and `process.env` |
| `sbxd/src/daemon.rs` | `set-secret`/`rm-secret`/`ls-secrets` and arming `INTERCEPT` |
