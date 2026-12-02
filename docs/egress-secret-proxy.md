# Egress Key Injection: Replacing Real Keys with Placeholders

[English](egress-secret-proxy.md) | [中文](egress-secret-proxy.zh-CN.md)

Code inside a sandbox often needs to call external APIs, and that requires keys. Putting a
real key into a sandbox is handing it away: any process in the sandbox can read it, and one
log line, one error message, one `/proc/<pid>/environ` is one leak.

The approach described here: only a placeholder such as `<proxy-secret-<name>>` appears
inside the sandbox, and a proxy on the host replaces it with the real value as the request
leaves the sandbox. The key never enters the sandbox's disk, environment variables or
memory.

The proxy → sandbox segment takes a separate branch from the host's own access to a
sandbox, see §3; the reverse proxy (reaching a sandbox by domain name) is in
[reverseproxy.md](reverseproxy.md).

## 1. Usage

```bash
sbx new demo1
sbx secret set demo1 api.openai.com openai sk-xxxxxxxx
sbx secret ls
```

Inside the sandbox, write:

```bash
curl -H 'Authorization: Bearer <proxy-secret-openai>' https://api.openai.com/v1/models
```

What goes out is the real key; from start to finish the sandbox holds only the placeholder.

| Command | Effect |
|---|---|
| `sbx secret set <id> <domain> <name> <value>` | when `<id>` reaches `<domain>`, replace `<proxy-secret-<name>>` with `<value>` |
| `sbx secret rm <id> <domain> <name>` | delete one |
| `sbx secret ls [--id <id>]` | list (without values) |

A secret binds the triple **(sandbox, domain, name)**. Sandbox A's key is never used for
sandbox B's requests, and a key is only ever sent to the domain it is bound to.

## 2. Why intercept by port, not by SNI

The intuitive approach is to peek at the SNI in the TLS ClientHello in the data plane and
only intercept the configured domains. That road does not work:

- A TC program sees individual IP packets, not TCP streams. A ClientHello often exceeds
  one MSS (1.5–2 KB is common for TLS 1.3 with an `X25519MLKEM768` key share), so it is
  necessarily segmented, and the SNI may not be in the first segment.
- Handling it would mean keeping per-flow seq state in a map, plus reordering and
  retransmission — reimplementing TCP reassembly.
- On top of that, domain suffix matching would have to happen in eBPF.

So steering answers one question only: **should this sandbox's 443 go to the proxy**,
looked up in an `INTERCEPT` map keyed by veth ifindex. All domain matching is left to
userspace — the proxy gets the complete ClientHello.

Only 443 is intercepted. Other ports leave through NAT as usual, and key injection does
not apply to them.

## 3. Data path

### 3.1 Outbound

```
sandbox connect(api.openai.com:443)
  src 169.254.0.21:52344  dst 104.18.x.x:443
        │
        ▼  veth TC ingress: sbxd_from_sandbox
   is this veth in INTERCEPT?
        │ yes
        ├─ source address → 10.88.0.3 (the sandbox's host-side address)
        ├─ destination port → 8443 (the proxy port; TCP checksum updated too)
        ├─ skb->mark = 0x53425801
        └─ bpf_redirect(lo, BPF_F_INGRESS)
        ▼
   host stack consults ip rules, table 100
        └─ local 0.0.0.0/0 dev lo  → treat it as local delivery
        ▼
   transparent socket accepts
        getsockname() = 104.18.x.x:8443   ← the original destination
        getpeername() = 10.88.0.3:52344   ← which sandbox
```

**Not one byte of the destination IP changes**, so the proxy needs no conntrack and no
`SO_ORIGINAL_DST`, and the reply tuple is correct by construction.

**The port is a constant mapping.** The sandbox is waiting for a reply from
`104.18.x.x:443`, while the proxy sends from 8443. Only 443 is intercepted, so `8443 → 443`
is a constant, not session state.

**The source rewrite is required.** Every sandbox uses `169.254.0.21` internally, so the
proxy cannot tell them apart from the packet; rewriting to each sandbox's unique host-side
address makes `getpeername()` the sandbox identity. This is the same thing the `to_host`
branch does when the host reaches into a sandbox.

### 3.2 Reply path

```
proxy replies after accept
  src 104.18.x.x:8443  dst 10.88.0.3:52344
        │
        ▼  route: 10.88.0.0/24 dev sbx0
   sbx0 TC egress: sbxd_from_host
        ├─ source address is not HOST_IP (a proxy transparent reply) → keep it
        ├─ destination address → 169.254.0.21
        ├─ source port → 443
        └─ bpf_redirect(veth, 0)
        ▼
sandbox receives src 104.18.x.x:443 — exactly the peer in its socket
```

`from_host` used to require `src == HOST_IP` and unconditionally rewrite it to the gateway
address. Now it splits two ways:

- connections the host itself opened (`src == HOST_IP`): unchanged, source rewritten to
  `169.254.0.1`;
- proxy replies (`src` any address other than `HOST_IP`): keep the source address, only
  rewrite the source port `8443` back to `443`.

### 3.3 Host-side cooperation

```bash
sysctl -w net.ipv4.conf.all.rp_filter=0
sysctl -w net.ipv4.conf.lo.rp_filter=0
ip rule add fwmark 0x53425801/0xffffffff lookup 100
ip route add local 0.0.0.0/0 dev lo table 100
```

`rp_filter` is off because packets arrive on `lo` while their source address routes to
`sbx0`, and reverse-path validation would drop them. The `local` route exists because the
destination is not a local address and the kernel has to be told to deliver it locally.
All of this is installed idempotently by `net::ensure_local_delivery` at daemon startup.

## 4. The proxy side

### 4.1 Certificates

When a sandbox starts a TLS handshake, the proxy must present a certificate matching the
name. The approach is a CA plus on-demand signing:

- the CA certificate (public half only) is written into the sandbox's copy of the bundle
  at creation time: appended to `/etc/ssl/certs/ca-certificates.crt`, plus a copy at
  `/etc/sbxd-ca.crt` and at `/usr/local/share/ca-certificates/sbxd-ca.crt`;
- the CA private key lives only in the proxy, `ca.key` at `0600` under `--ca-dir`;
- every handshake mints a fresh ECDSA P-256 leaf for the SNI, cached per name.

The third copy exists for `update-ca-certificates`: when a package is installed in a
sandbox and that script rebuilds the trust store, it only carries anchors from
`/usr/local/share/ca-certificates`, and what was appended to the bundle is lost. In images
without that script the file is harmless.

The CA is generated on first start and reused afterwards. Sandboxes outlive the daemon, and
a new CA on every restart would invalidate the trust stores of existing sandboxes.

`config.json`'s `process.env` also gains:

| Variable | Value | Why |
|---|---|---|
| `NODE_EXTRA_CA_CERTS` | `/etc/sbxd-ca.crt` | Node does not read the system bundle |
| `SSL_CERT_FILE` | `/etc/ssl/certs/ca-certificates.crt` | Python's `ssl` |
| `REQUESTS_CA_BUNDLE` | same | `requests` ships its own certifi and does not read the system bundle |
| `CURL_CA_BUNDLE` | same | curl |

The image's own root certificates are **not replaced**, only appended to — domains the
proxy does not take over still connect normally.

### 4.2 Request handling

1. `peer_addr()` → the sandbox address → look up the sandbox id in `state.json`;
2. peek the ClientHello first (peek only, no consumption) to get the SNI;
3. **a domain with no secret is not taken over**: connect straight to the original
   destination and copy bytes both ways, touching TLS not at all. So after a sandbox is
   given one secret, reaching other sites behaves exactly as before;
4. only a domain with a secret terminates TLS: `local_addr()` → the original destination
   IP, mint a certificate for the SNI;
5. **`Host` must equal the SNI**, otherwise return 400 and do not inject. Otherwise a
   sandbox could "use A's certificate and route to B", which is exactly the path by which
   a key reaches the wrong place;
6. look up the rule for `(sandbox, domain)`;
7. replace `<proxy-secret-NAME>` in every header value with the real value;
8. connect to the `original destination IP:443`, using the SNI as the TLS server name,
   **verifying the certificate against the SNI**;
9. return the response unchanged.

Step 8's verification is the security boundary: a sandbox may deliberately connect to its
own server and present a configured SNI, but the server cannot produce a certificate for
that domain, the handshake fails, and the key is never sent.

Only headers are rewritten, never the body: rewriting the body would mean buffering the
whole request and recomputing `Content-Length`, and no current client needs its key in the
body to authenticate.

## 5. Configuration

| Flag | Default | Notes |
|---|---|---|
| `--secret-proxy-listen` | `0.0.0.0:8443` | proxy port; changing it does not affect correctness, only the constant mapping |
| `--ca-dir` | `/var/lib/sbxd/ca` | directory of the CA certificate and key |
| `--secrets` | `/var/lib/sbxd/secrets.json` | secret file, `0600` |

## 6. Lifecycle

- **First secret set**: write the file, add the sandbox's veth to `INTERCEPT`.
- **Last secret deleted**: remove it from `INTERCEPT`, and later 443 returns to plain NAT.
- **Sandbox deleted**: `forget` clears the registry entry and the `INTERCEPT` entry; the
  secrets are deleted with it.
- **Secret set before the sandbox exists**: allowed; armed at creation from the rules that
  already exist.
- **Policy changes do not affect established connections**: an ongoing TLS connection is
  already set up, and new steering happens at the next `connect()`.

## 7. Known limitations

- **Only TCP 443 is intercepted.** QUIC (UDP 443) goes through NAT and bypasses the proxy;
  if a client uses HTTP/3 the request goes out with the literal placeholder and gets a 401
  rather than leaking the key.
- **Only headers are rewritten.** Placeholders in the request body and query string are
  sent unchanged.
- **HTTP/1.1 only.** ALPN offers only `http/1.1` between proxy and sandbox, and between
  proxy and upstream.
- **Non-HTTP TLS fails.** An intercepted sandbox connecting to a non-HTTP protocol on 443
  (SSH over 443, DoT) errors out at the forwarding stage.
- **Clients hard-coding an IP bypass injection**, getting a 401, not a leak.
- **The CA is a trust anchor**: whoever can read the CA private key can impersonate any
  site. `ca.key` should be readable by root only.
- **`rp_filter` is disabled globally** (`all` and `lo`); that is a precondition of this
  path.
- **Depends on the daemon process**: while the daemon is stopped, intercepted sandboxes
  cannot reach 443.

## 8. Verification

```bash
# 1. data plane: with no secret configured, confirm ordinary 443 still goes direct
sbx new d1
sbx run d1 -- wget -qO- https://example.com | head -1

# 2. configure a secret and confirm the handshake certificate comes from our CA
sbx secret set d1 api.openai.com openai sk-test
sbx run d1 -- sh -c 'echo | openssl s_client -connect api.openai.com:443 -servername api.openai.com 2>/dev/null | grep "issuer="'
# expect issuer to be CN = sbxd sandbox CA

# 3. confirm the placeholder is substituted: the sandbox never sees the real value, the upstream does
sbx run d1 -- curl -s -H "Authorization: Bearer <proxy-secret-openai>" https://api.openai.com/v1/models

# 4. confirm a Host that disagrees with the SNI is rejected
sbx run d1 -- curl -s -H "Host: evil.example" -H "Authorization: Bearer <proxy-secret-openai>" https://api.openai.com/v1/models
# expect 400, and the upstream never received the key

# 5. confirm an unconfigured domain still goes direct and is not proxied
sbx run d1 -- curl -sI https://example.com | head -1

# 6. confirm that deleting the secret restores direct connections
sbx secret rm d1 api.openai.com openai
```

The host side can be inspected at any time:

```bash
ip rule show | grep 0x53425801
ip route show table 100          # local default dev lo
sysctl net.ipv4.conf.lo.rp_filter
```

## 9. Source index

| File | Contents |
|---|---|
| `sbxd-ebpf/src/from_sandbox.rs` | `to_proxy`: steering by port, source address and port rewrite, mark |
| `sbxd-ebpf/src/from_host.rs` | reply path: keep the proxy's source address, rewrite the port back to 443 |
| `sbxd-ebpf/src/sandbox.rs` | the `INTERCEPT` map |
| `sbxd/src/net.rs` | `ensure_local_delivery`: `ip rule`, the `local` route, `rp_filter` |
| `sbxd/src/ca.rs` | CA generation and reuse, per-SNI signing |
| `sbxd/src/secret.rs` | secret store, scoping, validation |
| `sbxd/src/secretproxy.rs` | transparent listener, SNI peek, TLS termination, injection, forwarding |
| `sbxd/src/bundle.rs` | trust store and `process.env` injection |
| `sbxd/src/daemon.rs` | `set-secret` / `rm-secret` / `ls-secrets` and `INTERCEPT` arming |
