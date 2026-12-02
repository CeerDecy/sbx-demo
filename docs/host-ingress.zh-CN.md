# 宿主机入网流量：从宿主机访问沙箱的设计

[English](host-ingress.md) | [中文](host-ingress.zh-CN.md)

本文描述宿主机如何主动访问沙箱里的服务：地址怎么分配、内核和 eBPF 各负责哪一段、一个包在去程和回程上怎么被改写，以及这条路径给沙箱留了多大的口子。

沙箱出网（SNAT 到出口网卡）是另一条路径，见 [ebpf-datapath.zh-CN.md](ebpf-datapath.zh-CN.md)。设备和命名空间的搭建见 [network-architecture.md](network-architecture.zh-CN.md)。

## 1. 用法

```bash
sbx ls                           # ADDRESS 列是沙箱的宿主侧地址
curl http://10.88.0.3:8080/      # 用这个地址加沙箱里服务监听的端口
ping 10.88.0.3
```

沙箱里的服务要监听 `0.0.0.0` 或 `169.254.0.21`；只监听 `127.0.0.1` 收不到。

## 2. 地址模型

所有沙箱内部用同一个地址和同一个 MAC，所以包头里的地址说不出一个包属于哪个沙箱。宿主机给每个沙箱另配一个只在本机有效的地址，用来区分它们。

| 名称 | 默认值 | 谁持有 | 作用 |
|---|---|---|---|
| 沙箱内部地址 | `169.254.0.21/32` | 每个沙箱的 eth0，全部相同 | 沙箱自己看到的地址 |
| 沙箱网关 | `169.254.0.1` | 不在任何网卡上 | 沙箱默认路由的下一跳；在沙箱眼里它就是宿主机 |
| 宿主侧网段 | `10.88.0.0/24` | daemon 的 `--network` | 宿主侧地址的地址池 |
| 宿主机地址 | `10.88.0.1` | `sbx0` | 宿主机访问沙箱时用的源地址，网段的第一个地址 |
| 沙箱的宿主侧地址 | `10.88.0.2` 起 | 不在任何网卡上 | 宿主机用它指名一个沙箱 |
| 沙箱 MAC | `02:53:42:58:00:21` | 每个沙箱的 eth0，全部相同 | |
| 网关 MAC | `02:53:42:58:00:01` | `sbx0` | 沙箱 ARP 网关时得到的答案 |

沙箱的宿主侧地址只存在于三个地方：veth 的名字、两张 eBPF map、`state.json`。宿主机的 veth 上没有配它，沙箱里也看不到它。

## 3. 地址分配

由 `sbxd` 在创建沙箱时分配，代码在 `sbxd/src/net.rs`。

- **地址池**：`--network` 指定的网段，默认 `10.88.0.0/24`，接受 /16 到 /30。去掉网络地址、第一个地址（留给 `sbx0`）和广播地址，其余可分配。/24 能放 253 个沙箱。
- **规则**：取最小的空闲地址。
- **什么算已占用**：宿主机上名字是该网段内地址的网卡，加上 `state.json` 里记录的地址，两者取并集。只要其中一份还在，同一个地址就不会发出去两次。
- **记录方式**：veth 的宿主端直接用地址命名，例如 `10.88.0.3`。点分 IPv4 最长 15 字节，正好是内核允许的网卡名长度。网卡列表因此就是占用记录，daemon 退出后依然存在。
- **回收**：删除沙箱时命名空间连同 veth 一起消失，地址随之空闲。内核拆 veth 需要一点时间，所以刚删掉的地址可能不会被紧接着的下一次创建拿到。

`state.json` 里的一条记录：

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

因为网卡名是地址，所有 `ip` 命令都要显式写 `name` 或 `dev`，否则 `ip` 会把它当成地址参数。

## 4. 沙箱注册表

两张 eBPF map 把宿主侧地址和 veth 绑在一起，每个方向一张。定义在 `sbxd-ebpf/src/sandbox.rs`，用户态镜像在 `sbxd/src/ebpf.rs`。

| Map | 类型 | Key | Value | 谁查 |
|---|---|---|---|---|
| `IP_TO_IFINDEX` | HASH，65536 项，`BPF_F_NO_PREALLOC` | `[u8; 4]`：宿主侧地址，按 IP 头里的字节序 | `u32`：veth 的 ifindex，主机字节序 | 去程 |
| `IFINDEX_TO_META` | HASH，65536 项，`BPF_F_NO_PREALLOC` | `u32`：veth 的 ifindex | `SandboxMeta` | 回程 |

```rust
#[repr(C)]
pub struct SandboxMeta {
    pub ip: [u8; 4],   // 宿主侧地址，按 IP 头里的字节序
}
```

两侧都断言 `SandboxMeta` 的大小是 4 字节。地址为 `10.88.0.3`、ifindex 为 97 的沙箱在表里是这样的：

```text
$ bpftool map dump name IP_TO_IFINDEX
key: 0a 58 00 03  value: 61 00 00 00
$ bpftool map dump name IFINDEX_TO_META
key: 61 00 00 00  value: 0a 58 00 03
```

表由 daemon 写，数据面只读。写入发生在给 veth 挂 classifier **之前**，所以程序看到的第一个帧就能查到表项。

程序还用到三个加载时填入的常量（`Global`）：

| 常量 | 值 | 来源 |
|---|---|---|
| `HOST_IP` | `10.88.0.1` | 网段的第一个地址 |
| `SANDBOX_IP` | `169.254.0.21` | daemon 的 `--ident` |
| `GATEWAY_IFINDEX` | `sbx0` 的 ifindex | 启动时解析 |

## 5. 数据路径

```text
                     宿主机
  ┌──────────────────────────────────────────────────────────┐
  │  curl / socket                                           │
  │    │ ① 内核路由：10.88.0.0/24 dev sbx0 src 10.88.0.1      │
  │    ▼                                         ▲           │
  │  sbx0 (dummy, 10.88.0.1/24)                  │ ⑥ 当作从   │
  │    │ tc egress: sbxd_from_host               │   sbx0 收到│
  │    │ ② 查 IP_TO_IFINDEX，改写地址和 MAC        │           │
  │    │ ③ bpf_redirect(veth, 0)                 │           │
  │    ▼                                         │           │
  │  veth "10.88.0.3"  ── tc ingress: sbxd_from_sandbox      │
  │    │                  ⑤ 查 IFINDEX_TO_META，改回地址      │
  └────┼─────────────────────────────────────────▲───────────┘
       ▼                                         │
     eth0 @ 沙箱 (169.254.0.21)   ④ 服务应答，发给网关 169.254.0.1
```

### 5.1 内核负责的部分

`sbx0` 是 dummy 设备，带着宿主机在沙箱网段里的地址。给它配上 `10.88.0.1/24`，内核就自动生成整个网段的直连路由：

```text
$ ip route get 10.88.0.3
10.88.0.3 dev sbx0 src 10.88.0.1
```

路由表只做一件事：把帧引到 `sbx0`，并让内核选 `10.88.0.1` 作源地址。这是内核自己的路由表，不是 eBPF map。

`sbx0` 是 NOARP 设备，内核不会为它发 ARP，帧的源 MAC 和目的 MAC 填的都是 `sbx0` 自己的地址。dummy 驱动会丢掉所有交给它的帧；TC egress 钩子在驱动之前运行，eBPF 程序在那里把帧截走。从 `sbx0` 到某个 veth 这一跳完全在 eBPF 里。

veth 上没有地址，也不需要：内核从不路由到它。

### 5.2 去程：`sbxd_from_host`

挂在 `sbx0` 的 TC egress，代码在 `sbxd-ebpf/src/from_host.rs`。

1. 只处理无选项的 IPv4，且源地址必须是 `HOST_IP`。回程只会把目的地址还原成这一个地址，用别的源地址发出的帧永远收不到应答。
2. 用目的地址查 `IP_TO_IFINDEX`。查不到就返回 `TC_ACT_UNSPEC`，帧照原样交给 dummy 驱动丢弃。
3. 链路头：目的写成沙箱 MAC，源写成网关 MAC。两个都是编译期常量。
4. 目的地址改成 `SANDBOX_IP`，源地址改成 `169.254.0.1`。沙箱看到的是它的网关发来的连接。
5. `bpf_redirect(veth, 0)`：从那块 veth 发出，从另一端的 eth0 进入沙箱。

### 5.3 回程：`sbxd_from_sandbox` 开头的分支

挂在每块 veth 的 TC ingress，回程分支是 `sbxd-ebpf/src/from_sandbox.rs` 里的 `to_host`。目的地址是 `169.254.0.1` 的帧走这里。

1. 过滤：ICMP 放行；TCP 只在不是「带 SYN 且不带 ACK」时放行；其余协议丢弃。
2. 用帧到达的 veth 的 ifindex 查 `IFINDEX_TO_META`，得到这个沙箱的宿主侧地址。查不到就丢弃。ifindex 由内核填在 `skb->ifindex` 里，沙箱改不了。
3. 源地址改成宿主侧地址，目的地址改成 `HOST_IP`。MAC 不动：目的 MAC 本来就是 `sbx0` 的地址。
4. `bpf_redirect(sbx0, BPF_F_INGRESS)`：帧被当作从 `sbx0` 收到，目的是本机地址，由宿主协议栈上送给 socket。

这个分支排在出网 SNAT 逻辑之前，顺序是必须的。沙箱回的 SYN-ACK 带 SYN 位，落到 SNAT 逻辑里会被当成新的出向连接，分到端口后从出口网卡发走。

### 5.4 一个包头的变化

`curl http://10.88.0.3:8080/` 的握手前两个包，源端口以 52344 为例：

| 位置 | 源 MAC | 目的 MAC | 源地址 | 目的地址 |
|---|---|---|---|---|
| SYN 离开宿主协议栈 | `…:00:01` | `…:00:01` | `10.88.0.1:52344` | `10.88.0.3:8080` |
| SYN 经 `sbxd_from_host` 之后 | `…:00:01` | **`…:00:21`** | **`169.254.0.1`**`:52344` | **`169.254.0.21`**`:8080` |
| SYN-ACK 离开沙箱 | `…:00:21` | `…:00:01` | `169.254.0.21:8080` | `169.254.0.1:52344` |
| SYN-ACK 经 `sbxd_from_sandbox` 之后 | `…:00:21` | `…:00:01` | **`10.88.0.3`**`:8080` | **`10.88.0.1`**`:52344` |

端口全程不变。发往两个不同沙箱的 SYN 在改写之后除源端口外完全相同，决定它进哪个沙箱的只有 `bpf_redirect` 的目标；两个沙箱的应答在改写之前也只差目的端口，能区分它们的只有帧到达的那块 veth。

## 6. 设计取舍

**路由锚点用 dummy 设备加一条直连路由。** 宿主机发出的包必须先被内核路由到某个设备，eBPF 才有机会接手。给 `sbx0` 配地址能同时得到路由和源地址，不需要 daemon 另外维护路由表项。

**宿主侧地址写在网卡名里，不配在网卡上。** veth 和 TAP 都支持配地址，但给网卡配一个地址是在告诉内核「这个地址是本机的」。宿主机访问它时，内核会直接交给本机，包不会从 veth 出去。这个地址表示的是 veth 对面的沙箱，不是宿主机这一端。

在临时网络命名空间里的实测（2026-12-01；`gw0` 是带 `10.88.0.1/24` 的 dummy，`v0` 是一块 veth）：

| 做法 | `ip route get 10.88.0.3` | 含义 |
|---|---|---|
| veth 上不配地址（现状） | `dev gw0 src 10.88.0.1` | 走网关设备，由 eBPF 接手 |
| `ip addr add 10.88.0.3/32 dev v0` | `local 10.88.0.3 dev lo` | 成了本机地址，ping 由宿主机自己应答 |
| `ip addr add 10.88.0.1 peer 10.88.0.3/32 dev v0` | `dev v0 src 10.88.0.1` | 能路由到这块 veth |
| `ip route add 10.88.0.3/32 dev v0` | `dev v0 src 10.88.0.1` | 能路由到这块 veth |

后两种做法能让内核自己路由到 veth，去程可以不要 `sbx0` 和 `IP_TO_IFINDEX`，但没有采用：

- 沙箱内部地址是 `169.254.0.21`，目的地址仍要改写，得在每块 veth 的 egress 上再挂一个程序。
- 内核会在 veth 上为宿主侧地址发 ARP，沙箱里没人持有这个地址，不会应答，所以每个沙箱要加一条邻居表项。
- TC 程序没有按 ifindex 读取网卡地址的 helper，回程仍然要靠 `IFINDEX_TO_META`。
- 每个沙箱多一条路由和一条邻居表项，创建和删除时都要维护。现在的做法是整个网段一条路由，加一次 map 查找。

网卡名只是给用户态看的记录，eBPF 程序不读它。用名字记录有两个好处：名字跟着设备存在内核里，daemon 重启后能从它恢复出地址，设备删除时记录一起消失；内核不允许网卡重名，同一个地址分配两次时第二次建网卡会直接失败。CubeSandbox 的 TAP 也是这个用途，重启后由 `parseCubeTapIP` 和 `listCubeTaps` 从名字反推出地址。它的代码和文档里没有写不把地址配在 TAP 上的原因，以上原因是从机制推断并实测得出的。

**目的 MAC 写常量，不用邻居表。** 所有沙箱的 MAC 相同，在 eBPF 里直接写即可。另一种做法是给每个沙箱加一条永久邻居表项，那样每次创建和删除沙箱都要多维护一份内核状态。

**没有会话表。** 两个方向各有一个现成的身份：去程是目的地址，回程是帧到达的 veth。两张注册表就是这两次查找，改写是无状态的，端口从不改，所以不存在端口分配、会话过期和表满的问题。

**校验和交给内核 helper。** 这条路径用 `bpf_l3_csum_replace` 和 `bpf_l4_csum_replace`（带 `BPF_F_PSEUDO_HDR`），而不是出网路径上自己做的增量算术。原因是宿主协议栈自己发出的帧，TCP/UDP 校验和是没算完的（`CHECKSUM_PARTIAL`）：字段里只有伪首部的和，等设备补全。内核 helper 知道一帧处于哪种状态并分别处理；只对字段做算术会把没算完的那种改错。UDP 另带 `BPF_F_MARK_MANGLED_0`。

**经过宿主协议栈。** 去程的包由宿主协议栈发出，回程的包由宿主协议栈接收，两个方向都经过 netfilter。回程帧的源地址属于 `sbx0` 的直连网段，又是从 `sbx0` 进来的，所以反向路径检查不会拦它。

## 7. 隔离边界：沙箱能碰到宿主机的什么

宿主机把连接开进沙箱之后，沙箱手里就有了一条通向宿主协议栈的路：它发给 `169.254.0.1` 的帧会被改写并上送。这一节记录这条路挡住什么、放行什么。

### 挡住的：沙箱访问宿主机上监听的服务

- 新建 TCP 连接的第一个段必须带 SYN 且不带 ACK，回程第 1 步丢的正是这种段（`flags & (SYN|ACK) == SYN`）。判断只看这两位，SYN 搭配 ECE/CWR、FIN、PSH 等其他标志位同样被丢。
- 伪造带 ACK 的段能通过过滤，但宿主机上没有对应的连接，内核按 TCP 规则回 RST，连接建立不了。
- UDP 整体丢弃。没有会话就分不出请求和应答。
- 源地址不由沙箱决定：回程第 3 步把它写成 `IFINDEX_TO_META` 里登记的地址，键是帧到达的 veth。沙箱能触及的只有宿主机与它自己之间的连接，冒充不了别的沙箱。

### 放行的

- 属于已有连接的 TCP 段。这是这条路径存在的目的。
- ICMP，不看类型也不看方向。沙箱能 ping 通 `169.254.0.1`，也能向宿主机发任意类型的 ICMP，包括伪造的差错报文。这条规则照的是 CubeSandbox `from_cube` 的网关分支。

### 不属于这条路径、但相关的两点

- 宿主机的其他地址（`sbx0` 的地址、出口网卡的地址、其他网卡的地址）不等于 `169.254.0.1`，发往它们的帧走出网 SNAT，从出口网卡发给下一跳。实测都连不上，但没有任何一条规则保证这一点，换一种网络环境不一定成立。
- 出网 SNAT 不按目的地址做限制，沙箱能访问宿主机所在局域网里的其他设备。

### 实测

2026-12-01，沙箱 `demo1`，宿主机在 `0.0.0.0:22` 和 `0.0.0.0:8000` 上有监听。

| 在沙箱里执行 | 结果 |
|---|---|
| `nc -w 3 169.254.0.1 22` | 连不上 |
| `nc -w 3 169.254.0.1 8000` | 连不上 |
| `nc -w 3 10.88.0.1 22`（`sbx0` 的地址） | 连不上 |
| `nc -w 3 <出口网卡地址> 22` | 连不上 |
| `nc -w 3 <Tailscale 地址> 22` | 连不上 |
| `ping -c 2 169.254.0.1` | 通，0% 丢包 |
| `nc -w 3 <局域网网关> 80` | 连上 |
| `nc -w 3 example.com 80`（对照） | 连上 |

「带 ACK 的段得到 RST」是内核的行为，没有单独实测。

## 8. 生命周期

**daemon 启动**

1. `net::ensure_gateway_link`：`sbx0` 不存在就创建，固定 MAC，关掉 IPv6，拉起，清空旧的 IPv4 地址后配上 `<网段第一个地址>/<前缀>`。每次启动都执行，所以重启机器或手动删掉 `sbx0` 之后能自愈。
2. `ebpf::Datapath::load`：填入 `HOST_IP`、`SANDBOX_IP`、`GATEWAY_IFINDEX`，加载程序，把 `sbxd_from_host` 挂到 `sbx0` 的 TC egress。
3. `Daemon::attach_existing`：扫描名字是网段内地址的网卡，逐个重新写注册表并挂 classifier。注册表在 daemon 重启后是空的，靠 veth 的名字重建，不依赖 `state.json`。

**创建沙箱**

分配地址 → 建命名空间 → 建以地址命名的 veth → 写两张注册表 → 挂 classifier → 启动 runsc → 写 `state.json`。中途任何一步失败，回滚会删掉命名空间并清掉注册表里的表项。

**删除沙箱**

停掉 runsc → 删命名空间（veth 随之消失）→ 用地址在 `IP_TO_IFINDEX` 里查出 ifindex，把两张表里的表项都删掉。ifindex 取自注册表本身，所以 veth 已经不在了也能清干净。删除之后再访问那个地址，去程查表不中，帧被 dummy 驱动丢弃。

数据面随 daemon 进程存在：daemon 不在运行时，这条路径不通。

## 9. 与 CubeSandbox 的对应

这套设计参考了 CubeSandbox 的 CubeNet。

| CubeSandbox | sbxd | 差别 |
|---|---|---|
| `cube-dev`（dummy）加网段路由 | `sbx0`（dummy）加网段路由 | 相同 |
| `from_envoy`，挂在 `cube-dev` 的 TC egress | `sbxd_from_host`，挂在 `sbx0` 的 TC egress | 相同 |
| `mvmip_to_ifindex` | `IP_TO_IFINDEX` | 相同 |
| `ifindex_to_mvmmeta` | `IFINDEX_TO_META` | sbxd 的 value 只有地址一个字段 |
| `from_cube` 的网关分支：只放行 ICMP 和非纯 SYN 的 TCP | `to_host`：同样的规则 | 相同 |
| TAP 以点分 IPv4 命名 | veth 以点分 IPv4 命名 | 相同 |
| 每个沙箱一条永久邻居表项 | 目的 MAC 在 eBPF 里写常量 | sbxd 不维护邻居表 |
| Cubelet 里的位图分配器 | `sbxd` 取最小空闲地址 | sbxd 不单独存分配状态，以网卡名和 `state.json` 为准 |
| 端口映射，供其他机器访问 | 没有 | 见 §10 |

## 10. 已知限制

- **只有本机能访问。** 宿主侧地址只在这台宿主机上有效。其他机器要访问沙箱需要端口映射（宿主端口 → veth + 沙箱端口），尚未实现。
- **UDP 不通。** 回程整体丢弃 UDP。
- **只支持无选项的 IPv4。** 带 IP 选项的包和 IPv6 不处理。
- **宿主机必须用 `10.88.0.1` 作源地址。** 内核按路由自动选它；显式绑定到别的地址的 socket 发出的包不会被转发。
- **回程 ICMP 没有按类型过滤。** 见 §7。
- **出网没有目的地址策略。** 见 §7。
- **受宿主机 netfilter 影响。** 宿主机上匹配沙箱网段的 iptables 规则会作用在这条路径上。
- **依赖 daemon 进程。** daemon 停止期间不通。

尚未实现的收紧方向：回程的 ICMP 只放行 echo reply；出网 SNAT 拒绝私有网段和宿主机自身的地址。

## 11. 验证

```bash
sbx new d1
sbx ls                                    # 记下 ADDRESS，下面以 10.88.0.2 为例
ip -4 addr show dev sbx0                  # 10.88.0.1/24
ip route get 10.88.0.2                    # dev sbx0 src 10.88.0.1
ip -o link show dev 10.88.0.2             # 宿主端 veth，名字即地址，网卡上无 IP
bpftool net show | grep sbx               # sbx0 上有 tcx/egress sbxd_from_host
bpftool map dump name IP_TO_IFINDEX       # 0a 58 00 02 → veth 的 ifindex
bpftool map dump name IFINDEX_TO_META     # veth 的 ifindex → 0a 58 00 02
ping -c 1 10.88.0.2                       # 宿主机 → 沙箱，通
ping -c 1 -W 1 10.88.0.99                 # 没登记的地址，不通
sbx run d1 -- nc -w 2 169.254.0.1 22      # 沙箱 → 宿主机，应失败
sbx rm d1
bpftool map dump name IP_TO_IFINDEX       # d1 的表项已清掉
```

## 12. 源码索引

| 文件 | 内容 |
|---|---|
| `sbxd-ebpf/src/sandbox.rs` | 两张注册表和 `SandboxMeta` |
| `sbxd-ebpf/src/from_host.rs` | 去程程序 `sbxd_from_host` |
| `sbxd-ebpf/src/from_sandbox.rs` | 回程分支 `to_host`，以及 `Verdict::ToHost` 的 redirect |
| `sbxd-ebpf/src/flow.rs` | `ipv4_addresses`、`replace_address`、`set_macs` |
| `sbxd-ebpf/src/egress.rs` | `HOST_IP`、`GATEWAY_IFINDEX`、`SANDBOX_IP` |
| `sbxd-ebpf/src/consts.rs` | `GATEWAY_IP` 和两个 MAC |
| `sbxd/src/net.rs` | `Network`、`allocate_address`、`veth_name`、`sandbox_veths`、`ensure_gateway_link` |
| `sbxd/src/ebpf.rs` | `Datapath::load`、`attach`、`forget` |
| `sbxd/src/daemon.rs` | `attach_existing` |
| `sbxd/src/sandbox.rs` | 创建、删除和失败回滚 |
