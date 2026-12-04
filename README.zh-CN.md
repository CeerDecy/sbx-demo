# sbx-demo

[English](README.md) | [中文](README.zh-CN.md)

用 Rust 写的 gVisor 沙箱管理器：一个常驻 daemon (`sbxd`) 管理 `runsc` 沙箱的生命周期，
一个 CLI (`sbx`) 与之通信，网络转发由自研的 TC eBPF 程序完成。

```
sbx (CLI) ──unix socket──▶ sbxd ──▶ runsc (gVisor, --network=sandbox)
                             │
                             └──▶ sbxd-ebpf: TC 分类器，SNAT / DNAT / 会话表 / ARP 应答
```

> 网络面的设计主要参考了 **CubeSandbox** 的 eBPF 网络实现：veth/TAP 承载、按 ifindex
> 而不是按 IP 区分沙箱、宿主侧地址写在网卡名里、地址改写与重定向全部在 TC 分类器里完成、
> 宿主上不落 iptables 规则。**Secret 透明代理与反向代理是本项目在这条数据面上叠加的。**

## 组成

| Crate | 说明 |
| --- | --- |
| `sbxd` | daemon：沙箱创建/删除、netns 与 veth 配置、bundle 生成、eBPF 加载、会话过期、Secret 透明代理、反向代理 |
| `sbx-cli` | `sbx` 命令行客户端 |
| `sbx-proto` | CLI 与 daemon 之间的请求/响应类型 |
| `sbxd-ebpf` | eBPF 数据面（独立 workspace，只编译到 `bpfel-unknown-none`） |

## 三条流量

整个网络面只有三条路径，其余功能都是在它们之上叠加的。

| # | 流量 | 场景 | 关键路径 | 文档 |
| --- | --- | --- | --- | --- |
| 1 | 出网 + 回包 | 沙箱访问公网服务 | veth ingress SNAT → 出口网卡；`from_world` 查会话还原 | [ebpf-datapath.zh-CN.md](docs/ebpf-datapath.zh-CN.md) · [network-architecture.zh-CN.md](docs/network-architecture.zh-CN.md) |
| 2 | 出网 + 透明代理 | 沙箱调用外部 API，把占位符换成 Secret | veth ingress 改源地址/端口 + mark → `:8443` 透明监听 → peek SNI → 注入 → 回程改端口 | [egress-secret-flow.zh-CN.html](docs/egress-secret-flow.zh-CN.html) · [egress-secret-design.zh-CN.md](docs/egress-secret-design.zh-CN.md) · [egress-secret-proxy.zh-CN.md](docs/egress-secret-proxy.zh-CN.md) |
| 3 | 入网 + 回包 | 沙箱对外提供 HTTP 端口 | `sbx0` egress 查 `IP_TO_IFINDEX` → veth；回程 `to_host` 查 `IFINDEX_TO_META` | [host-ingress.zh-CN.md](docs/host-ingress.zh-CN.md) · [reverseproxy.zh-CN.md](docs/reverseproxy.zh-CN.md) |

### 1. 沙箱出网及回包：访问公网服务

沙箱以为自己直连公网，源地址被 SNAT 成宿主出口地址，回包按会话表还原。

```text
沙箱 eth0 169.254.0.21 ──veth──▶ TC ingress: sbxd_from_sandbox
                                  SNAT → 宿主出口地址 + 一个端口
                                  记 EGRESS_SESSION
                                  bpf_redirect(出口网卡)
                                        │
                                        ▼
                                  公网服务 (1.1.1.1:443 …)

宿主出口网卡 ◀── from_world 回包：查 INGRESS_SESSION
                 还原目的地址/端口 → bpf_redirect(veth)
```

- 所有沙箱共用 `169.254.0.21/32` 与同一个 MAC，靠 veth 索引区分；
- 会话带 TCP/UDP/ICMP 状态，用户态每 5 秒按状态期限清理两侧；
- 这条路径上没有任何 iptables/nftables。

设计细节：[docs/ebpf-datapath.zh-CN.md](docs/ebpf-datapath.zh-CN.md)（英文版
[docs/ebpf-datapath.md](docs/ebpf-datapath.zh-CN.md)），载体与地址规划：
[docs/network-architecture.zh-CN.md](docs/network-architecture.zh-CN.md)。

### 2. 沙箱出网 + 透明代理：替换 Secret

沙箱里只写占位符 `<proxy-secret-<name>>`，真值留在宿主机，请求离开宿主机前被换掉。

```text
沙箱 curl https://api.openai.com
   │  169.254.0.21:52344 → 104.18.34.5:443
   ▼
TC ingress: 源 → 10.88.0.3（哪个沙箱），目的端口 443 → 8443
            skb->mark = 0x53005801，redirect 回宿主栈
   ▼
ip rule ─ fwmark → table 100 ─ local 0.0.0.0/0 dev lo
   ▼
透明监听 0.0.0.0:8443（IP_TRANSPARENT）
   ├─ peek ClientHello 拿 SNI
   ├─ 无规则 ──▶ splice 透传，TLS 端到端不碰
   └─ 有规则 ──▶ TLS 终止（sbxd CA 现签叶子）
                 Host == SNI → 替换 header 值 → 按 SNI 连上游
   ▼
回程：sbxd_from_host 保留源 IP，源端口 8443 → 443，destination → 169.254.0.21
```

- 目的 IP 全程不改，所以不需要 conntrack，也不需要 `SO_ORIGINAL_DST`；
- 三道闸：`Host == SNI`、`(沙箱, 域名)` 有规则、上游证书按 SNI 校验；
- 只替换 header 值；body 与 query 不动，QUIC 不拦（失败是 401，不是泄露）。

全链路流转图：[docs/egress-secret-flow.zh-CN.html](docs/egress-secret-flow.zh-CN.html)，
设计与判定顺序：[docs/egress-secret-design.zh-CN.md](docs/egress-secret-design.zh-CN.md)，
用法与运维：[docs/egress-secret-proxy.zh-CN.md](docs/egress-secret-proxy.zh-CN.md)。

### 3. 沙箱入网及回包：把沙箱里的 HTTP 端口暴露出去

宿主主动连沙箱时走的是另一条无状态路径：目的地址决定进哪个沙箱，回程由帧到达的 veth 决定是谁。

```text
宿主 curl http://10.88.0.3:8080/
   ▼  内核路由：10.88.0.0/24 dev sbx0
sbx0 TC egress: sbxd_from_host
   查 IP_TO_IFINDEX → 目的 169.254.0.21，源 169.254.0.1
   bpf_redirect(veth)
   ▼
沙箱服务应答 → 网关 169.254.0.1
   ▼
veth TC ingress: to_host 分支
   查 IFINDEX_TO_META → 源 10.88.0.3，目的 10.88.0.1
   bpf_redirect(sbx0, BPF_F_INGRESS) → 宿主 socket
```

- 宿主侧地址只存在于 veth 名字和两张 eBPF map 里，不配在网卡上；
- 没有会话表、端口不改，去程查目的地址、回程查 veth，两次查找都是无状态的；
- 想从其他机器访问，用内置反向代理：`--proxy-listen` 默认 `0.0.0.0:5017`，
  按 `Host: 8080-demo1.<domain>` 找到沙箱和端口，再走上面这条路径。

数据路径与隔离边界：[docs/host-ingress.zh-CN.md](docs/host-ingress.zh-CN.md)，
按域名访问：[docs/reverseproxy.zh-CN.md](docs/reverseproxy.zh-CN.md)。

## 网络设计要点

每个沙箱一个 netns + 一对 veth，协议栈在 gVisor sentry 里。所有沙箱**刻意共用**
同一个地址 `169.254.0.21/32` 和同一个 MAC `02:53:42:58:00:21`，靠 veth 索引而不是
IP 区分会话。宿主上不装任何 iptables/nftables 规则：

- 宿主另给每个沙箱一个本机唯一的地址（默认 `10.88.0.0/24`），宿主端 veth 以它命名，
  并登记在 `IP_TO_IFINDEX` / `IFINDEX_TO_META` 两张表里；
- 出向 `from_sandbox`：SNAT，建会话，`bpf_redirect` 直接发出出口网卡；
- 入向 `from_world`：查会话反查沙箱，还原地址与端口，redirect 回对应 veth；
- `arp`：应答网关 `169.254.0.1` 的 ARP；
- `from_host`：挂在 `sbx0` 的 egress，宿主机可以直接用沙箱的宿主侧地址访问它
  （`curl http://10.88.0.3:8080/`），反方向只放行应答；
- 会话带 TCP/UDP/ICMP 状态，用户态线程每 5 秒按状态期限（ESTABLISHED 3h → CLOSE 10s）
  两侧同时清理。

## 构建

需要 Rust nightly 之外的常规工具链、`bpf-linker` 与 `llvm`（eBPF 目标）：

```bash
cargo install bpf-linker
cargo build --release
```

eBPF 目标单独构建：

```bash
cd sbxd-ebpf
RUSTFLAGS="-C debuginfo=2 -C link-arg=--btf" \
  cargo build --release --target bpfel-unknown-none -Z build-std=core
```

这两个 flag 让编译产物带上 BTF，内核才能看到 map value 里的 `bpf_spin_lock`。`sbxd/build.rs` 在把对象编进 daemon 的那次构建里已经传了它们。

## 运行

需要 root（加载 eBPF、创建 netns、运行 `runsc`）：

```bash
sudo ./target/release/sbxd --no-gpu &
sudo ./target/release/sbx new demo1 --bundle /opt/gvisor/bundles/base
sudo ./target/release/sbx run demo1 -- ping -c 2 1.1.1.1
sudo ./target/release/sbx ls                      # ADDRESS 列是沙箱的宿主侧地址
curl http://10.88.0.2:8080/                       # 从宿主机访问沙箱里监听的服务
sudo ./target/release/sbx rm demo1
```

Secret 与反向代理：

```bash
sbx secret set demo1 api.openai.com openai sk-xxxxxxxx
sbx run demo1 -- curl -H 'Authorization: Bearer <proxy-secret-openai>' https://api.openai.com/v1/models

curl -H 'Host: 8080-demo1.sbx.test' http://127.0.0.1:5017/
```

调试数据面：

```bash
bpftool map dump name EGRESS_SESSION
bpftool map dump name INGRESS_SESSION
```

## 性能测试

这里在我自己的 PC 上做了几次非严谨的 eBPF 和 iptables 的对比 Benchmark 测试，考虑到机器上只启动了一个 Sandbox，可能并不能反应实际生产场景下的性能，但可以作为一个简单的对比参考。测试方法与完整结果见 [docs/benchmark-report.zh-CN.md](docs/benchmark-report.zh-CN.md)。

### 连接速率与并发

| 指标 | eBPF | iptables |
| --- | --- | --- |
| 串行连接 / 秒 | 696 | 435 |
| 100 / 500 / 1000 并发 | 全部建立，0 失败 | 全部建立，0 失败 |

### 分位数与长尾稳定性

试了几次 iptables 的 p99.9 都会出现 200+ ms 的延迟，暂不清楚原因，eBPF 偶尔也会有几次，但整体比 iptables 要稳定很多。

| 分位 | eBPF | iptables |
| --- | --- | --- |
| p50 | 1.57 ms | 1.66 ms |
| p90 | 1.90 ms | 2.06 ms |
| p99 | 2.16 ms | 2.87 ms |
| p99.9 | 3.66 ms | 209.9 ms |
| 请求 / 秒 | 621（602–662） | 408（327–519） |

## 已知边界

ICMP 只翻译 echo request/reply（差错报文未处理）；不递减 TTL；不支持 IPv6、IP 选项与
分片；SNAT 端口计数器非原子；单个出口网卡。Secret 只拦 TCP 443、只改 header、只支持
HTTP/1.1。详见文档 §12 与各文档的「已知限制」。
