# 出网密钥注入：用占位符代替真密钥

[English](egress-secret-proxy.md) | [中文](egress-secret-proxy.zh-CN.md)

沙箱里的代码经常要调用外部 API，而那需要密钥。把真密钥放进沙箱等于把它交出去：沙箱里的任何进程都能读到，一次日志、一次报错、一次 `/proc/<pid>/environ` 就是一次泄露。

本文描述的做法是：沙箱里只出现 `<proxy-secret-<name>>` 这样的占位符，请求离开沙箱时由宿主机上的代理替换成真值。密钥不进沙箱的磁盘、环境变量和内存。

代理到沙箱这一段走的是宿主机访问沙箱的路径之外的独立一分支，见 §3；反向代理（按域名访问沙箱）见 `reverseproxy.zh-CN.md`。

## 1. 用法

```bash
sbx new demo1
sbx secret set demo1 api.openai.com openai sk-xxxxxxxx
sbx secret ls
```

沙箱里这样写：

```bash
curl -H 'Authorization: Bearer <proxy-secret-openai>' https://api.openai.com/v1/models
```

出去的是真密钥，沙箱里从头到尾只有占位符。

| 命令 | 作用 |
|---|---|
| `sbx secret set <id> <domain> <name> <value>` | 让 `<id>` 访问 `<domain>` 时，把 `<proxy-secret-<name>>` 换成 `<value>` |
| `sbx secret rm <id> <domain> <name>` | 删除一条 |
| `sbx secret ls [--id <id>]` | 列出（不含值） |

一条 secret 绑定 **(沙箱, 域名, 名字)** 三元组。沙箱 A 的密钥不会被沙箱 B 的请求用到，一个密钥也只会发往它绑定的那个域名。

## 2. 为什么是"按端口拦截"，不是"按 SNI 拦截"

最直觉的做法是在数据面窥探 TLS ClientHello 里的 SNI，只有命中配置的域名才拦截。这条路走不通：

- TC 程序看到的是单个 IP 包，不是 TCP 流。ClientHello 常常超过一个 MSS（TLS 1.3 带 `X25519MLKEM768` 的 key share 时 1.5–2 KB 很常见），必然被分段，SNI 可能不在第一段。
- 要处理就得在 map 里维护每流的 seq 状态、乱序、重传，等于重写一遍 TCP 重组。
- 还要在 eBPF 里做域名后缀匹配。

所以分流只回答一个问题：**这个沙箱的 443 要不要交给代理**，按 veth 的 ifindex 查一张 `INTERCEPT` map。域名匹配全部留给用户态——代理拿得到完整的 ClientHello。

只有 443 被拦截。其他端口照常走 NAT 出网，密钥注入对它们不生效。

## 3. 数据路径

### 3.1 去程

```
沙箱 connect(api.openai.com:443)
  src 169.254.0.21:52344  dst 104.18.x.x:443
        │
        ▼  veth 的 TC ingress：sbxd_from_sandbox
   INTERCEPT 里有这个 veth？
        │ 是
        ├─ 源地址 → 10.88.0.3（该沙箱的宿主侧地址）
        ├─ 目的端口 → 8443（代理端口，TCP 校验和一起改）
        ├─ skb->mark = 0x53425801
        └─ bpf_redirect(lo, BPF_F_INGRESS)
        ▼
   宿主协议栈按 ip rule 查表 100
        └─ local 0.0.0.0/0 dev lo  → 当作发给本机
        ▼
   透明套接字 accept
        getsockname() = 104.18.x.x:8443   ← 原始目的地址
        getpeername() = 10.88.0.3:52344   ← 哪个沙箱
```

**目的 IP 一个字节都没改**，所以代理不需要 conntrack、不需要 `SO_ORIGINAL_DST`，回程 5 元组天然正确。

**端口是常量映射。** 沙箱等的是 `104.18.x.x:443` 的回复，而代理从 8443 发出。只拦截 443，所以 `8443 → 443` 是个常量，不是会话状态。

**源地址改写是必需的。** 所有沙箱内部都用 `169.254.0.21`，代理无法从包里区分它们；改写成各自唯一的宿主侧地址后，`getpeername()` 就是沙箱身份。这一步和宿主机访问沙箱时 `to_host` 分支做的事一样。

### 3.2 回程

```
代理 accept 后回 SYN-ACK
  src 104.18.x.x:8443  dst 10.88.0.3:52344
        │
        ▼  路由：10.88.0.0/24 dev sbx0
   sbx0 的 TC egress：sbxd_from_host
        ├─ 源地址不是 HOST_IP（是代理的透明回包）→ 保留源地址
        ├─ 目的地址 → 169.254.0.21
        ├─ 源端口 → 443
        └─ bpf_redirect(veth, 0)
        ▼
沙箱收到 src 104.18.x.x:443 —— 正是它 socket 里的对端
```

`from_host` 原来要求 `src == HOST_IP` 并把它无条件改写成网关地址。现在分两种：

- 宿主自己发起的连接（`src == HOST_IP`）：行为不变，源地址改成 `169.254.0.1`；
- 代理的回包（`src` 是任意非 `HOST_IP` 地址）：保留源地址，只把源端口 `8443` 改回 `443`。

### 3.3 主机侧的配合

```bash
sysctl -w net.ipv4.conf.all.rp_filter=0
sysctl -w net.ipv4.conf.lo.rp_filter=0
ip rule add fwmark 0x53425801/0xffffffff lookup 100
ip route add local 0.0.0.0/0 dev lo table 100
```

`rp_filter` 是因为包从 lo 进来、源地址却路由到 `sbx0`，反向路径检查会丢。`local` 路由是因为目的地址不是本机地址，得让内核把它当本机投递。这些由 `net::ensure_local_delivery` 在 daemon 启动时幂等安装。

## 4. 代理侧

### 4.1 证书

沙箱要发起了 TLS 握手，代理必须拿得出名字对得上的证书。做法是 CA + 现签：

- CA 证书（只有公钥）在创建沙箱时写进它对 bundle 的副本：追加到 `/etc/ssl/certs/ca-certificates.crt`，同时单独放一份 `/etc/sbxd-ca.crt`；
- CA 私钥只在代理里，`ca.key` 以 `0600` 存在 `--ca-dir`；
- 每次握手按 SNI 现签一张 ECDSA P-256 叶子证书，按名字缓存。

CA 在首次启动时生成、之后一直复用。沙箱存活时间比 daemon 长，每次重启换 CA 会让老沙箱的信任库失效。

`config.json` 的 `process.env` 同时补上：

| 变量 | 值 | 原因 |
|---|---|---|
| `NODE_EXTRA_CA_CERTS` | `/etc/sbxd-ca.crt` | Node 不读系统 bundle |
| `SSL_CERT_FILE` | `/etc/ssl/certs/ca-certificates.crt` | Python 的 `ssl` |
| `REQUESTS_CA_BUNDLE` | 同上 | `requests` 自带 certifi，默认不读系统 bundle |
| `CURL_CA_BUNDLE` | 同上 | curl |

镜像自己的根证书**没有被替换**，只是在后面追加了一张——代理不接管的域名照常直连。

### 4.2 请求处理

1. `peer_addr()` → 沙箱地址 → `state.json` 里查出沙箱 id；
2. 先窥探 ClientHello（只 peek，不消费），拿 SNI；
3. **没配 secret 的域名不接管**：直接和原始目的地址建立连接，双向复制字节，TLS 一点都不碰。所以一个沙箱配了一条 secret 之后，访问其他站点仍然和以前一样；
4. 配了 secret 的域名才终止 TLS：`local_addr()` → 原始目的 IP，按 SNI 现签证书；
5. **`Host` 必须等于 SNI**，否则返回 400，不注入。否则沙箱可以"用 A 的证书、按 B 路由"，这正是密钥被送到错的地方的路径；
6. 查 `(沙箱, 域名)` 的规则；
7. 把每个 header 值里的 `<proxy-secret-NAME>` 换成真值；
8. 连接 `原始目的 IP:443`，TLS 的 server name 用 SNI，**证书按 SNI 校验**；
9. 原样返回响应。

第 8 步的校验是安全边界：沙箱可以故意连自己的服务器、报一个配置过的 SNI，但服务器拿不出该域名的证书，握手失败，密钥不会发出去。

只改 header，不改 body：改 body 要缓冲整个请求体并重算 `Content-Length`，而现有的客户端没有哪个非要把密钥放在 body 里才能认证。

## 5. 配置

| 参数 | 默认值 | 说明 |
|---|---|---|
| `--secret-proxy-listen` | `0.0.0.0:8443` | 代理端口；改端口不影响正确性，只改常量 |
| `--ca-dir` | `/var/lib/sbxd/ca` | CA 证书和私钥的目录 |
| `--secrets` | `/var/lib/sbxd/secrets.json` | 密钥文件，`0600` |

## 6. 生命周期

- **设置第一条 secret**：写文件，把沙箱的 veth 加入 `INTERCEPT`。
- **删掉最后一条**：移出 `INTERCEPT`，之后的 443 恢复成普通 NAT。
- **删除沙箱**：`forget` 同时清掉注册表和 `INTERCEPT` 里的表项；secret 一并删除。
- **先设 secret 后建沙箱**：允许，创建时按已存在的规则补挂。
- **策略变更不影响已建立的连接**：正在进行的 TLS 连接已经建好，新的分发生在下一次 `connect()`。

## 7. 已知限制

- **只拦截 TCP 443。** QUIC（UDP 443）走 NAT 绕过代理；客户端如果用了 HTTP/3，请求会带着字面占位符发出，得到 401 而不是泄露密钥。
- **只改 header。** 请求体和 query string 里的占位符原样发送。
- **只支持 HTTP/1.1。** 代理与沙箱之间只提供 `http/1.1` ALPN，和上游之间也是。
- **非 HTTP 的 TLS 会失败。** 被拦截的沙箱连 443 上的非 HTTP 协议（SSH over 443、DoT）会在转发阶段报错。
- **硬编码 IP 的客户端绕过注入**，结果是 401，不是泄露。
- **CA 是信任锚**：能读到 CA 私钥的人可以伪造任意站点。`ca.key` 只应 root 可读。
- **`rp_filter` 被全局关闭**（`all` 和 `lo`），这是这条路径的前提。
- **依赖 daemon 进程**：daemon 停止期间被拦截的沙箱连不上 443。

## 8. 验证

```bash
# 1. 数据面：先不配 secret，确认普通 443 仍然直连
sbx new d1
sbx run d1 -- wget -qO- https://example.com | head -1

# 2. 配上 secret，确认握手用的证书来自我方 CA
sbx secret set d1 api.openai.com openai sk-test
sbx run d1 -- sh -c 'echo | openssl s_client -connect api.openai.com:443 -servername api.openai.com 2>/dev/null | grep "issuer="'
# 期望 issuer 是 CN = sbxd sandbox CA

# 3. 确认占位符被替换：sandbox 里看不到真值，上游看到真值
sbx run d1 -- curl -s -H "Authorization: Bearer <proxy-secret-openai>" https://api.openai.com/v1/models

# 4. 确认 Host 与 SNI 不一致时拒绝
sbx run d1 -- curl -s -H "Host: evil.example" -H "Authorization: Bearer <proxy-secret-openai>" https://api.openai.com/v1/models
# 期望 400，且上游没有收到密钥

# 5. 确认没配的域名仍然直连、没有被代理
sbx run d1 -- curl -sI https://example.com | head -1

# 6. 确认删掉 secret 后恢复直连
sbx secret rm d1 api.openai.com openai
```

主机侧可以随时确认规则：

```bash
ip rule show | grep 0x53425801
ip route show table 100          # local default dev lo
sysctl net.ipv4.conf.lo.rp_filter
```

## 9. 源码索引

| 文件 | 内容 |
|---|---|
| `sbxd-ebpf/src/from_sandbox.rs` | `to_proxy`：按端口拦截、改源地址和端口、打 mark |
| `sbxd-ebpf/src/from_host.rs` | 回程：保留代理的源地址，把端口改回 443 |
| `sbxd-ebpf/src/sandbox.rs` | `INTERCEPT` map |
| `sbxd/src/net.rs` | `ensure_local_delivery`：`ip rule`、`local` 路由、`rp_filter` |
| `sbxd/src/ca.rs` | CA 的生成与复用、按 SNI 现签 |
| `sbxd/src/secret.rs` | 密钥存储、作用域、校验 |
| `sbxd/src/secretproxy.rs` | 透明监听、TLS 终止、注入、转发 |
| `sbxd/src/bundle.rs` | 信任库与 `process.env` 的注入 |
| `sbxd/src/daemon.rs` | `set-secret` / `rm-secret` / `ls-secrets` 与 `INTERCEPT` 的挂取 |
