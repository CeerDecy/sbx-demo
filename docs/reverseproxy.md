# Reverse Proxy: Reaching a Sandbox by Domain Name

[English](reverseproxy.md) | [中文](reverseproxy.zh-CN.md)

This document describes the HTTP reverse proxy built into `sbxd`: it listens on one
port, finds the target sandbox and port from the domain name in the request, and
forwards the request in.

The proxy → sandbox segment uses the host ingress data path; address allocation, eBPF
rewriting and the isolation boundary are described in
[host-ingress.md](host-ingress.md). This document covers the proxy itself.

## 1. Purpose

A sandbox's host-side address (e.g. `10.88.0.3`) is valid only on its own host and
cannot be used from other machines ([host-ingress.md](host-ingress.md) §10). The proxy
gives every port of every sandbox a domain-name-shaped name, and any machine that can
reach the proxy port can use that name to reach the sandbox.

```bash
# reach the service listening on 8080 inside sandbox demo1
curl -H 'Host: 8080-demo1.sbx.test' http://<host address>:5017/
```

In practice, point `*.<domain>` at the host (or at the gateway in front of it), and a
browser can go straight to `http://8080-demo1.<domain>:5017/`.

## 2. Naming

```text
<port>-<sandbox>.<domain>
```

| Part | Meaning | Rule |
|---|---|---|
| `<port>` | the port the service inside the sandbox listens on | digits only, 1 to 65535 |
| `<sandbox>` | the sandbox id, i.e. the name given to `sbx new` | lowercase letters, digits, `-`, at most 31 bytes |
| `<domain>` | any domain | required, but its content is not validated |

Parsing looks only at the first label (everything before the first `.`), split at the
first `-` into port and sandbox id. The sandbox id may itself contain `-`, so the port
ends at the first `-`. A `:port` suffix on the name is the proxy's own port and is
ignored.

| Name | Result |
|---|---|
| `8080-demo1.sbx.example.com` | port 8080 of demo1 |
| `8080-demo1.sbx.example.com:5017` | port 8080 of demo1 |
| `3000-my-app-2.localhost` | port 3000 of my-app-2 |
| `demo1.example.com` | invalid: no port |
| `8080-demo1` | invalid: no domain part |
| `0-demo1.example.com`, `65536-demo1.example.com` | invalid: port out of range |
| `8080-Demo1.example.com` | invalid: uppercase in the id |

The first label is at most 5 + 1 + 31 = 37 bytes, inside DNS's 63-byte label limit.

## 3. Which request header carries the name

- The request carries `X-Forwarded-Host`: only that header is used.
- Otherwise: `Host` is read.

Behind a gateway, the gateway often replaces `Host` with its own upstream address (e.g.
`127.0.0.1:5017`) when forwarding, and puts the domain the client actually requested
into `X-Forwarded-Host`, so that header wins. Without a gateway the header is absent and
`Host` is read.

Two details:

- If `X-Forwarded-Host` is present but malformed, the proxy returns 400 rather than
  falling back to `Host`. A request has exactly one source, and the result must not
  depend on which of two headers happens to parse.
- Multiple gateways each append to this header, turning it into a comma-separated list.
  The first entry — the origin domain the client requested — is used.

## 4. How a request travels

```text
client ──HTTP──▶ [gateway] ──HTTP──▶ sbxd reverse proxy (0.0.0.0:5017)
                                      │ ① parse demo1 and 8080 out of the request headers
                                      │ ② look up demo1's host-side address in the daemon's sandbox records: 10.88.0.3
                                      │ ③ connect to 10.88.0.3:8080
                                      ▼
                                  host stack ──▶ sbx0 ──eBPF──▶ veth ──▶ sandbox demo1
                                  (this segment is described in host-ingress.md §5)
```

1. Parse the request headers to get the sandbox id and port (§2, §3).
2. Look up the sandbox's host-side address by id in the daemon's sandbox records. Those
   records are the contents of `state.json`, written when a sandbox is created and
   cleared when it is deleted.
3. Connect to `<host-side address>:<port>`, send the request, and return the response
   unchanged.

The proxy itself never touches veths or eBPF maps. It is just an ordinary TCP client on
the host: the kernel routes the connection to `sbx0`, `sbxd_from_host` finds the veth by
destination address and rewrites the addresses, and `sbxd_from_sandbox` rewrites the
replies back. From inside the sandbox the connection appears to come from its gateway,
`169.254.0.1`.

**Every request is routed on its own, with its own connection to the sandbox.** A client
or an upstream gateway may send requests for different sandboxes over the same connection
(gateways usually pool connections per upstream rather than per domain). Routing per
connection would send the second request into the first request's sandbox. The cost is
one extra TCP handshake per request; connections to sandboxes are not reused.

## 5. Implementation

The code is in `sbxd/src/reverseproxy.rs` and `sbxd/src/reverseproxy/service.rs`.

- **Startup**: `main` calls `reverseproxy::start` once the daemon is ready. The port is
  bound before that function returns, so a port conflict fails daemon startup outright —
  there is never a running daemon with a dead proxy.
- **Threading**: the rest of the daemon is synchronous code plus threads. The proxy runs a
  single-threaded tokio runtime on its own thread and handles HTTP/1.1 with hyper. It
  shares exactly one thing with the rest of the daemon — the lock over the sandbox
  records — taken once per request, only to read one address.
- **New dependencies**: `tokio`, `hyper`, `hyper-util`, `http-body-util`.

## 6. Error responses

Responses generated by the proxy itself are a single line of plain text.

| Status | Situation | Example body |
|---|---|---|
| 400 | the name in the request headers is malformed, or neither header is present | `X-Forwarded-Host or Host must be <port>-<sandbox>.<domain>` |
| 404 | no sandbox with that id | `no such sandbox 'nope'` |
| 502 | cannot connect to the port inside the sandbox, or the forward failed midway | `sandbox 'demo1' at 10.88.0.3:9999: Connection refused (os error 111)` |

The connection timeout is 5 seconds. If nothing listens on the port inside the sandbox
the connection is refused immediately; if the sandbox is gone but the record remains, the
frame is dropped by the dummy device with no answer at all, and the timeout is what turns
that into a 502.

All other status codes come from the service inside the sandbox; the proxy does not
touch them.

## 7. Configuration

| Flag | Default | Notes |
|---|---|---|
| `--proxy-listen <addr:port>` | `0.0.0.0:5017` | the proxy's listen address |

To let only a gateway on this machine use it, pass `--proxy-listen 127.0.0.1:5017`.

## 8. Security boundary

**The proxy has no authentication.** Any machine that can reach the listening port can
reach any port of any sandbox. It listens on `0.0.0.0` by default, i.e. on every network
this host is attached to. When authentication is needed, put a gateway in front and
change the proxy to listen on `127.0.0.1` only.

**`X-Forwarded-Host` can be set by the client itself.** Without authentication that is no
different from the client editing `Host` directly. But if the gateway in front does
domain-based authentication, it must overwrite or strip this header from the client;
otherwise a client can authenticate with an allowed domain while using this header to
point the request at a different sandbox.

**A sandbox cannot reach the proxy.** A sandbox cannot open a TCP connection to the host
([host-ingress.md](host-ingress.md) §7), so one sandbox cannot use the proxy to reach
another. Measured (2026-12-01, inside sandbox `demo1`):

| Run inside the sandbox | Result |
|---|---|
| `nc -w 3 169.254.0.1 5017` | cannot connect |
| `nc -w 3 10.88.0.1 5017` | cannot connect |
| `nc -w 3 <egress interface address> 5017` | cannot connect |
| `nc -w 3 <Tailscale address> 5017` | cannot connect |

The last three fail because the path does not exist, with no rule guaranteeing it; see §7
of that document for the reason.

## 9. Known limitations

- **No WebSocket support.** Upgrade requests are forwarded, but data after the upgrade is
  not bridged between the two ends.
- **Plaintext HTTP/1.1 only.** No TLS, no HTTP/2; those belong in the gateway in front.
- **Request and response headers are forwarded as-is.** Including `Host` (the service in
  the sandbox sees whatever value the client or gateway sent) and hop-by-hop headers such
  as `Connection`. The proxy adds no `X-Forwarded-For` or similar.
- **Only sandboxes this daemon recorded.** A sandbox created by some other daemon has no
  record, and the proxy cannot find it.
- **Connections to sandboxes are not reused.** One handshake per request.
- **Single-threaded.** Every connection is handled on one thread.
- **Depends on the daemon process.** While the daemon is stopped both the proxy and the
  data path behind it are unavailable.
- **The domain part is not validated.** Any name whose first label parses is accepted.

## 10. Verification

```bash
sbx new d1                                   # then start an HTTP service listening on 8080 inside d1
P=http://127.0.0.1:5017

curl -H 'Host: 8080-d1.sbx.test' $P/                       # 200, d1's response
curl -H 'Host: gw.internal' \
     -H 'X-Forwarded-Host: 8080-d1.sbx.test' $P/           # 200, routed by X-Forwarded-Host
curl -i -H 'Host: plain.example.com' $P/                   # 400
curl -i -H 'Host: 8080-nope.sbx.test' $P/                  # 404
curl -i -H 'Host: 9999-d1.sbx.test' $P/                    # 502, nothing listening on the port
sbx rm d1
curl -i -H 'Host: 8080-d1.sbx.test' $P/                    # 404
```

Measured on 2026-12-01, with two sandboxes demo1 and demo2 each returning its own name on
8080:

| Test | Result |
|---|---|
| reaching demo1 and demo2 by `Host` | each returns its own content |
| two requests with different `Host` on one client connection | the connection is reused, and they reach demo1 and demo2 respectively |
| only `X-Forwarded-Host` | routed by it |
| `X-Forwarded-Host` names demo2, `Host` names demo1 | reaches demo2 |
| `X-Forwarded-Host: 8080-demo2.sbx.test, gw.internal` | reaches demo2 |
| `X-Forwarded-Host: app.example.com`, `Host` names demo1 | 400 |
| malformed name / no such sandbox / nothing listening | 400 / 404 / 502, all within 1 ms |
| download 2 MB through the proxy | md5 matches on both ends |
| upload 2 MB through the proxy | md5 matches on both ends |
| reach again after deleting demo2 | 404 |
| reach from another machine over Tailscale | 200 |

The 5-second connection-timeout branch was not measured.

## 11. Source index

| File | Contents |
|---|---|
| `sbxd/src/reverseproxy.rs` | `Target`: parse sandbox id and port out of the request headers, and its unit tests |
| `sbxd/src/reverseproxy/service.rs` | `start` (bind the port, spawn the thread), `serve` (accept connections), `respond` (error responses), `forward` (look up the address, connect to the sandbox, forward) |
| `sbxd/src/config.rs` | `--proxy-listen` |
| `sbxd/src/main.rs` | calls `reverseproxy::start` at startup |
| `sbxd/src/state.rs` | `SandboxRecord`: the source of `id` and the host-side `address` |
