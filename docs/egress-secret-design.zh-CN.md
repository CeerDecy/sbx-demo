# 出网 Secret 设计：流量怎么走，值怎么换

[English](egress-secret-design.md) | [中文](egress-secret-design.zh-CN.md)

沙箱里的程序要调用外部 API，就得拿密钥。把真密钥放进沙箱，等于交给沙箱里的每一个进程：一份日志、一次报错、一次 `cat /proc/<pid>/environ` 都能拿走它。

这套设计让沙箱里只出现占位符 `<proxy-secret-<name>>`，请求离开沙箱后由宿主机上的代理换成正本。真值不进沙箱的磁盘、环境变量和进程内存，只存在于宿主机的 `/var/lib/sbxd/secrets.json`（`0600`）。

本文只讲两件事：**一个连接从沙箱发出到收到回复，沿途经过哪里**；以及**替换发生在哪一步、凭什么只发生在该发生的地方**。用法与运维见 `egress-secret-proxy.zh-CN.md`。

## 1. 全景

```
┌────────────── 沙箱（gVisor，netns sbx-demo1）──────────────┐
│  curl https://api.openai.com      169.254.0.21:xxxxx      │
└──────────────────────────┬─────────────────────────────────┘
                           │ veth（宿主侧 10.88.0.3）
                    ┌──────▼───────┐
                    │ TC ingress   │  sbxd_from_sandbox
                    │ 改源地址/端口 │  打 mark，redirect 回宿主栈
                    └──────┬───────┘
                           │ 仍是「发往 104.18.x.x:8443」
                    ┌──────▼───────┐
                    │  宿主协议栈   │  ip rule → 表 100 → local dev lo
                    └──────┬───────┘
                    ┌──────▼───────────────────────────┐
                    │ 透明监听 0.0.0.0:8443             │
                    │  peek SNI ── 无规则 ──► splice ──┼──► 原始目的 :443
                    │      │有规则                      │
                    │  TLS 终止 → Host==SNI → 注入 → TLS 转发
                    └──────┬───────────────────────────┘
                           │ 回包：源地址不变，源端口 8443
                    ┌──────▼───────┐
                    │ TC egress    │  sbxd_from_host
                    │ 端口 8443→443 │  redirect 进 veth
                    └──────┬───────┘
┌──────────────────────────▼─────────────────────────────────┐
│ 沙箱收到 104.18.x.x:443 的回复 —— 正是它 connect 的那个对端  │
└────────────────────────────────────────────────────────────┘
```

两个不变量撑起整条路径：

- **目的 IP 从来不改。** 沙箱要连谁，代理就按那个地址转发、按那个地址回包。不需要 conntrack，不需要 `SO_ORIGINAL_DST`。
- **端口是常量映射。** 只拦截 443，所以代理端口 8443 和 443 之间的换算是固定的，不是会话状态。

## 2. 去程：从沙箱到代理

### 2.1 分流：只有「要不要拦」这一个决定

TC 程序看到的是单个 IP 包，不是 TCP 流。想在 eBPF 里窥探 ClientHello 的 SNI，就得处理分段、乱序、重传——TLS 1.3 带 MLKEM key share 的 ClientHello 常常超过一个 MSS，SNI 未必在第一段。这等于在数据面重写一遍 TCP 重组，还要做域名匹配。

所以数据面只回答一个问题：**这个沙箱的 443 要不要交给代理。** 答案存在 `INTERCEPT` map 里，键是 veth 的 ifindex：沙箱有一条 Secret，它的 veth 就在表里；删掉最后一条，表项移除。

域名匹配全部留给用户态——代理在握手前能拿到完整、连续的 ClientHello。

### 2.2 改写

命中 `INTERCEPT` 的 TCP 443 包，在 veth 的 TC ingress 上做三件事：

| 动作 | 原因 |
|---|---|
| 源地址 `169.254.0.21` → 该沙箱的宿主侧地址（如 `10.88.0.3`） | 所有沙箱内部共享同一个 `169.254.0.21`，不改写代理就无法区分是谁发起的 |
| 目的端口 `443` → `8443` | 让宿主协议栈把它投递给代理的监听端口；TCP 校验和一起改 |
| `skb->mark = 0x53005801` | 给下面的路由规则一个选择器 |

然后 `bpf_redirect(网关网卡, BPF_F_INGRESS)`，把包送回宿主协议栈。

mark 中间那个字节**必须是 0**：装了 Docker 或 Tailscale 的宿主，netfilter 里有 `CONNMARK --restore-mark --nfmask 0xff0000`，会用 conntrack 里的旧值覆盖 bit 16–23。之前用的 `0x53425801` 正好踩中，后果是每条流的**第二个包开始** mark 就变了，路由查不到表——第一包成功、后续全断，很难查。

### 2.3 宿主路由

```bash
# 反向路径校验要用：沙箱的源地址反查必须走普通单播路由
ip rule add fwmark 0x53005801/0xffffffff to 10.88.0.0/24 lookup main priority 5200
# 其余带 mark 的包，查本机投递表
ip rule add fwmark 0x53005801/0xffffffff lookup 100 priority 5210
ip route add local 0.0.0.0/0 dev lo table 100
sysctl -w net.ipv4.conf.{all,lo,sbx0}.rp_filter=0
```

两条规则缺一不可。只有 `lookup 100` 时，内核做反向路径校验，用「源地址」查路由，表 100 里的 `local default` 让它以为这个源地址是本机地址，`RTN_LOCAL` 被当成 martian 丢包——现象是 SYN 在 `ip_rcv` 之后无声消失。5200 这条让反查命中沙箱网段、走 main 表，问题消失。

`rp_filter` 要关：包从 lo 进来、源地址却路由到 `sbx0`，严格校验会丢。这些由 `net::ensure_local_delivery` 在 daemon 启动时幂等安装。

### 2.4 透明监听

监听 `0.0.0.0:8443`，`IP_TRANSPARENT`。accept 之后：

- `getpeername()` = `10.88.0.3:52344` —— 哪个沙箱、哪个连接；
- `getsockname()` = `104.18.x.x:8443` —— 沙箱原本要连的地址。

`getpeername()` 能在注册表里查到沙箱 id，`getsockname()` 就是转发目标。回包从 `104.18.x.x` 发出（`IP_TRANSPARENT` 允许绑定非本机地址），这是回程五元组天然正确的原因。

监听端口对任何能路由到宿主的人可达，所以 accept 之后先查 `sandbox_for_address(peer)`：不是本 daemon 管的沙箱，直接断开。

## 3. 代理的判定：拦不拦，换不换

### 3.1 先看名字，再决定要不要终止 TLS

```
peek ClientHello（只窥探，不消费；上限 16KB，等 5 秒）
   │
   ├─ 没有 SNI，或 (沙箱, SNI) 没有规则
   │     → splice：连原始目的 :443，双向复制字节
   │        一个字节都不解密，TLS 端到端
   │
   └─ 有规则
         → 才做 TLS 终止
```

透传这一支是必需的：沙箱一旦有了一条 Secret，它的**全部 443** 都会被送进代理；如果不分域名放行，配了 `api.openai.com` 的沙箱连 `example.com` 都会失败。窥探到的名字没有规则就原样中继，行为和不配 Secret 时完全一致。

### 3.2 终止之后：三道闸

1. **`Host` 必须等于 SNI**（忽略大小写、去掉端口），否则 400，不注入。否则沙箱可以"用 A 的证书、按 B 路由"，这正是密钥被送到错误地方的那条路。
2. **`(沙箱, 域名)` 必须查得到规则**，否则 403。规则按三元组绑定：沙箱 A 的密钥不会被沙箱 B 用到。
3. **上游证书按 SNI 校验。** 沙箱可以故意连自己的服务器、报一个配置过的 SNI，但服务器拿不出该域名的证书，握手失败，密钥留在代理里。

三条都过，才进入替换。

### 3.3 替换本身

只替换 **header 值**里的 `<proxy-secret-<name>>`：

```http
Authorization: Bearer <proxy-secret-openai>
            ↓
Authorization: Bearer sk-xxxxxxxx
```

- 逐条规则、逐个头做字符串替换，多个占位符、一个头里出现多次都可以；
- 替换后的值必须仍是合法 header 值，否则整条请求拒绝，避免半替换把残缺值发出去；
- **body 和 query string 不动**：要改 body 得缓冲整个请求并重算 `Content-Length`，而现有客户端没有哪个非把密钥放 body 里才能认证。

替换完，代理用 SNI 作为 server name 去连原始目的 IP 的 443，拿回响应按 HTTP/1.1 原样返回。

## 4. 回程：看起来从没离开沙箱

代理的回包源地址是 `104.18.x.x`、源端口 `8443`，目的地址是沙箱的宿主侧地址。宿主按 `sbx0` 路由它，在 `sbx0` 的 TC egress 上：

- 目的地址命中沙箱 → 改回 `169.254.0.21`，改 MAC；
- 源地址**不是** `HOST_IP` → 判定为代理的回包，保留源地址，只把源端口 `8443` 改回 `443`；
- 源地址是 `HOST_IP` → 宿主自己发起的连接，行为不变（源地址改成网关地址）。

沙箱收到 `104.18.x.x:443` 的回复，和它 socket 里的对端完全一致，它不知道中间发生过什么。

## 5. 沙箱凭什么信任代理

代理必须出示 `api.openai.com` 的证书，而它不可能持有这些域名的私钥。做法是 CA + 现签：

- daemon 首次启动生成一张 CA，存 `--ca-dir`（默认 `/var/lib/sbxd/ca`），`ca.key` 权限 `0600`；之后一直复用——沙箱活多久，信任锚就不能换；
- 每个沙箱创建时，把它的一份 bundle 副本里装上 CA（**三处**）：
  - `/etc/sbxd-ca.crt`
  - `/etc/ssl/certs/ca-certificates.crt`（追加，不替换）
  - `/usr/local/share/ca-certificates/sbxd-ca.crt`
- `config.json` 的 `process.env` 补上 `SSL_CERT_FILE`、`REQUESTS_CA_BUNDLE`、`CURL_CA_BUNDLE`、`NODE_EXTRA_CA_CERTS`；
- 每次 TLS 握手按 SNI 现签一张 ECDSA P-256 叶子，按名字缓存。

第三处是给 `update-ca-certificates` 看的。沙箱里装包或手工跑这个脚本时，信任库会**按 `/usr/local/share/ca-certificates/` 重新生成**，只追加进 bundle 的那份会被丢掉——现象就是本文对应的那个故障：同一沙箱里 curl 报 `unable to get local issuer certificate`，但 `--cacert /etc/sbxd-ca.crt` 又能通。把 CA 放进这个目录后，重建也带着它。

镜像自己的根证书没有被替换，只是在后面追加了一张，所以代理不接管的域名照常直连。

## 6. 一条连接的完整时序

```mermaid
sequenceDiagram
    participant SB as 沙箱 curl
    participant TC as veth TC ingress
    participant KS as 宿主协议栈
    participant PX as 透明代理 :8443
    participant UP as api.openai.com:443

    SB->>TC: SYN → api.openai.com:443
    TC->>KS: 源改 10.88.0.3，端口改 8443，mark，redirect
    KS->>PX: 按 mark 查表 100，投递本机
    PX->>SB: SYN-ACK（源 = 原始目的 IP:8443 →回程改回 443）
    SB->>PX: ClientHello（SNI=api.openai.com）
    PX->>PX: peek SNI，(sandbox, api.openai.com) 有规则
    PX->>SB: ServerHello + 现签证书（由 sbxd CA 签发）
    SB->>PX: HTTP 请求，Authorization: Bearer <proxy-secret-openai>
    PX->>PX: Host==SNI ✓ → 替换占位符 → 得到真值
    PX->>UP: 新 TLS（按 SNI 校验证书）+ 注入后的请求
    UP-->>PX: 200 响应
    PX-->>SB: 原样返回
```

## 7. 数据模型与生命周期

```bash
sbx secret set <sandbox> <domain> <name> <value>
sbx secret rm  <sandbox> <domain> <name>
sbx secret ls  [--id <sandbox>]
```

- 一条 Secret = **(沙箱, 域名, 名字)** 三元组；域名小写化，只允许 `[a-z0-9-]` 标签，不支持通配；
- 占位符固定为 `<proxy-secret-<name>>`；
- 存 `/var/lib/sbxd/secrets.json`，`0600`，原子写。

挂取时机：

| 事件 | 动作 |
|---|---|
| 设置沙箱第一条 Secret | 把 veth 加入 `INTERCEPT`，此后它的 443 进入代理 |
| 删除最后一条 | 移出 `INTERCEPT`，443 恢复普通 NAT |
| 先设 Secret 后建沙箱 | 允许，创建时按已有规则补挂 |
| daemon 重启 | `attach_existing` 按已存在的 Secret 重新武装 |
| 删除沙箱 | 注册表、`INTERCEPT`、该沙箱的 Secret 一并清除 |

策略变更不影响已建立的连接：正在进行的 TLS 已经握手完成，新的分流发生在下一次 `connect()`。

## 8. 安全边界与已知限制

**成立的前提：**

- CA 私钥只在宿主，`0600`。能读到它的人可以伪造任意站点——它是这台机器上的信任根。
- `Host`/SNI 一致 + 上游按 SNI 校验，保证密钥只发往它绑定的域名，且对端确实是那个域名。
- 沙箱只能拿到自己名下的规则，规则按沙箱 id 隔离。

**不覆盖的情况（失败是 401/403，不是泄露）：**

- **只拦 TCP 443。** QUIC（UDP 443）走 NAT 绕过代理；客户端若用 HTTP/3，请求带着字面占位符发出，得到 401。
- **只改 header。** body 和 query string 里的占位符原样发送。
- **只支持 HTTP/1.1。** 与沙箱、与上游的 ALPN 都只提供 `http/1.1`。
- **非 HTTP 的 TLS 会失败。** 被拦截的沙箱连 443 上的非 HTTP 协议（SSH over 443、DoT）会在转发阶段报错。
- **硬编码 IP 的客户端绕过注入**（没有 SNI/规则可匹配时走透传），结果是 401。
- **依赖 daemon 进程。** daemon 停止期间，被拦截的沙箱连不上 443。

## 9. 配置

| 参数 | 默认值 | 说明 |
|---|---|---|
| `--secret-proxy-listen` | `0.0.0.0:8443` | 代理监听地址；改端口只改常量映射 |
| `--ca-dir` | `/var/lib/sbxd/ca` | CA 证书与私钥目录 |
| `--secrets` | `/var/lib/sbxd/secrets.json` | Secret 存储，`0600` |

## 10. 验证要点

```bash
# 注入：沙箱里只有占位符，上游收到真值
sbx run s1 -- curl -s -H 'Authorization: Bearer <proxy-secret-openai>' https://httpbin.org/headers
#   → "Authorization": "Bearer sk-live-123"

# 透传：没配规则的域名不经过 TLS 终止
sbx run s1 -- curl -sI https://example.com | head -1

# 拒绝：Host 与 SNI 不一致
sbx run s1 -- curl -s -H 'Host: evil.example' -H 'Authorization: Bearer <proxy-secret-openai>' https://httpbin.org/headers
#   → HTTP/1.1 400

# 信任：握手证书由我方 CA 签发
sbx run s1 -- sh -c 'echo | openssl s_client -connect httpbin.org:443 -servername httpbin.org 2>/dev/null | grep issuer='
#   → issuer=CN = sbxd sandbox CA
```

主机侧随时可查：`ip rule show | grep 0x53005801`、`ip route show table 100`、`sysctl net.ipv4.conf.lo.rp_filter`。

## 11. 源码索引

| 文件 | 内容 |
|---|---|
| `sbxd-ebpf/src/from_sandbox.rs` | `to_proxy`：TCP 443 分流、改源地址与端口、打 mark |
| `sbxd-ebpf/src/from_host.rs` | 回程：代理回包保留源地址，端口 8443→443 |
| `sbxd-ebpf/src/sandbox.rs` | `INTERCEPT` map（按 veth ifindex） |
| `sbxd/src/net.rs` | `ensure_local_delivery`：ip rule / 表 100 / rp_filter |
| `sbxd/src/secretproxy.rs` | 透明监听、peek SNI、透传、TLS 终止、注入、转发 |
| `sbxd/src/secret.rs` | Secret 存储、作用域、校验 |
| `sbxd/src/ca.rs` | CA 生成与复用、按 SNI 现签 |
| `sbxd/src/bundle.rs` | 信任锚三处注入与 `process.env` |
| `sbxd/src/daemon.rs` | `set-secret`/`rm-secret`/`ls-secrets` 与 `INTERCEPT` 挂取 |
