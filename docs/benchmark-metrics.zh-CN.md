# Benchmark：指标矩阵

[English](benchmark-metrics.md) | [中文](benchmark-metrics.zh-CN.md)

`benchmark/network-benchmark.sh` 只回答一个问题——普通沙箱流量下，TC eBPF 数据面是否比 iptables SNAT 快——并且是端到端地回答：时延、吞吐、连接速率、宿主 softirq。本文对应 `benchmark/metrics-matrix.sh`，补齐那个脚本够不到的指标行，并如实说明每一行**没有**测到什么。

两个脚本测的是同两条路径：

- `ebpf` —— `sbxd` 在跑、TC 分类器已挂载；
- `iptables` —— `sbxd` 停止、由宿主转发并用 netfilter 做 SNAT。

端点始终在宿主机上的一个网络命名空间里（`bench-ep`，`192.168.100.2`），物理网卡不在路径上。

## 流量怎么产生

客户端是一个很小的静态 C 程序（`benchmark/clients/bench_client.c`）：在宿主上编译，拷进沙箱 bundle 的 rootfs，在**沙箱内部**运行。每个请求都是真实的 gVisor 往返——和 `network-benchmark.sh` 测的是同一种流量——但约 40 ms 的 `sbx run` 启动开销每批只付一次，而不是每请求一次。逐请求分位数能成立，全靠这一点。

另一个显而易见的做法——用 `nsenter` 把客户端放进沙箱的**网络命名空间**——在这个数据面上走不通，原因值得记下来：gVisor 在那个命名空间的 `eth0` 上持有 `AF_PACKET` 套接字，并拥有那里的地址，于是同一帧会同时投递给 sentry 的 netstack 和内核协议栈。内核栈发出的连接会在完成前被 gVisor 用 RST 掐掉。给内核栈配上 `169.254.0.21` 只会更糟：内核从此认为该地址是本机的，对回给它的报文直接回 RST，从 gVisor 手里抢走。

## 各行怎么测

| 行 | 指标 | 方法 | 它不告诉你什么 |
| --- | --- | --- | --- |
| `micro` | 每个 eBPF 程序的 ns/包 | 内核 BPF 统计（`run_cnt`、`run_time_ns`），取一段固定突发前后的差值 | 内核自己的计时外壳会放大短程序；个位数微秒的数只是上界，不是周期数 |
| `percost` | 宿主 cycles / instructions / cache-misses 每字节 | 固定 64 MiB 传输前后 `perf stat -a` | 系统级：包含沙箱、端点和测试脚手架。混合核上 `cpu_core` 与 `cpu_atom` 分开计数，脚本求和 |
| `pps` | 64 / 512 / 1400 字节下的零丢包转发速率 | 沙箱向端点命名空间打 UDP，逐档升压到接收端开始丢包 | 生成器是 gVisor 加单线程；脚本先单独测它的上限，并与各档结果并列 |
| `flows` | 串行连接/秒、并发连接数 | 每连接一次往返；再用 N 个线程同时保持连接 | 串行速率含 connect + close；SNAT 端口空间是 30000..60000 |
| `latency` | TCP 往返的 p50 / p90 / p99 / p99.9 | 客户端内部逐请求计时 | 数值含 gVisor；纯数据面会更快 |
| `scale` | 插入速率、每 flow 内存、表满后的影响 | 通过 `bpf(2)` 把会话表预填到 `--flows` 条，再跑同一段突发 | 预填后的突发是**未命中**大表；1M flow 的命中路径需要 1M 条活流，未复现 |
| `resource` | 逐 CPU softirq、softnet 丢弃/squeeze、PSI | `/proc/stat`、`/proc/net/softnet_stat`（十六进制列）、`/proc/pressure/cpu`，围绕一段突发采样 | softirq 计数是 jiffy 粒度 |
| `soak` | RSS、逐 map 内存、conntrack 计数随时间 | 每 10 秒采样，持续 `--soak-minutes` | 负载形态偏空闲，能发现泄漏，发现不了争用 |

### 为什么默认不用 `bpftool prog profile`

矩阵里微基准写的是 `bpftool prog profile`。它用合成的 skb 反复执行程序，而这两个分类器只接受格式正确的 IPv4/TCP/UDP/ICMP 帧——所以 profile 测到的是解析失败分支，不是数据面在线时的行为。脚本默认改用真实流量加内核 BPF 统计，`--with-prog-profile` 保留给想要那个合成数字（当下界看）的人。

### 为什么压到 1400 而不是 1514

1500 字节 MTU 装得下最大的 IP 报文是 1500 字节，而沙箱协议栈对超过约 1460 字节的 IP 报文做分片。数据面只翻译一条流的首片、丢掉其余（已记录的边界），所以 1514 字节的帧不是慢，而是整条丢光。测试机上的实测边界：IP 1450 能到，IP 1470 到不了。因此升压档位用 64 / 512 / 1400，1514 那一列要等支持分片之后才填得上。

### 为什么不用 pktgen / TRex

它们需要真实网卡和专门的内核模块；这台机器的端点在 veth 对的命名空间里。它们能提供的是"不是被测协议栈发出的流量"，这一点部分由"先测生成器自身上限、并与各档并列"来弥补。

## 怎么跑

```bash
sudo ./benchmark/metrics-matrix.sh --sections all --mode both
sudo ./benchmark/metrics-matrix.sh --sections pps,latency --mode ebpf
```

脚本会临时把一条默认路由指向 `bench0` 后重启 `sbxd`，让数据面绑定到测试 veth，退出时恢复普通出口；它还会把客户端拷进沙箱 bundle 的 rootfs，退出时删除——这个文件只在压测期间存在。

## 结果

测试机：16 vCPU、内核 6.8.0-149，端点在 veth 对的本地命名空间里，沙箱 `demo1`。原始 JSON 在 `benchmark/result-matrix.json`、`result-fix2.json`、`result-fix3.json`、`result-fix5.json`。

| 行 | eBPF | iptables |
| --- | --- | --- |
| TCP 往返 p50 / p99 / p99.9 | 1.58 / 2.16 / 5.63 ms | 1.68 / 2.56 / **209** ms |
| 串行请求/秒 | 547 | 396 |
| 串行连接/秒 | 696 | 435 |
| 并发连接 | 1000 全部建立 | 1000 全部建立 |
| 宿主 cycles / 字节（系统级） | 3.96 | 3.67 |
| instructions / 字节 | 3.45 | 3.25 |
| cache miss / KiB | 17 | 14 |
| `sbxd_from_sandbox` ns/包 | 3.6 µs | — |
| `sbxd_from_world` ns/包 | 1.9 µs | — |
| 1000 次往返的宿主 softirq | 22 jiffies | 37 jiffies |
| softnet 丢弃 | 0 | 0 |
| 零丢包 pps，64 / 512 / 1400 B | 150k / 150k / 150k | 200k / 200k / 150k |
| 生成器上限（gVisor 单线程） | 163k pps | 182k pps |
| 会话插入速率 | 403k 条/秒 | — |
| 每 flow 内存 | 226 B | — |
| 1000 次往返，空表 vs 100 万条 | 697 → 641 请求/秒（−8%） | — |

这些数的含义：

- **数据面不是 pps 的瓶颈。** 两条路径在三个尺寸下都能零丢包跑到 150k pps；再往上生成器（gVisor 加单线程）在 160–180k pps 封顶，升压停在 `generator_limited` 而不是开始丢包。要填满这一行，需要被测协议栈之外的发送端——真实网卡上的 pktgen，或并行多个沙箱。
- **iptables 的长尾是真的，但它是两条路径共有的 ~208 ms 停顿。** 连跑 5 轮、每轮 2000 次往返，iptables 的 p99.9 每轮都是 208–210 ms，每轮有几次请求落在这个档位；eBPF 在 5 轮里有 2 轮也出现了同样的 ~208 ms，但每轮只有 1 次，所以 p99.9 仍在 2.8–4.2 ms。两边量级完全一致，说明这个停顿不是 SNAT 路径自身的开销；不同的是**出现频率**，差约一个数量级。归因（conntrack GC、sentry GC、宿主调度）需要逐请求直方图，这几轮没有保留。
- **每字节成本持平。** 这个负载下 eBPF 的宿主 cycles/字节、instructions/字节与 iptables 在噪声内——gVisor、端点和 `perf` 自身开销占主导。真正区分两条路径的不是吞吐，而是宿主 softirq 账单（1000 次往返 22 vs 37 jiffies）和长尾时延。
- **满会话表代价很小。** 两张表各预填 100 万条（每 flow 226 B）后，1000 次往返的速率变化 8%，插入速率 40 万条/秒。如前所述这是"大表未命中"路径——它说明表的**规模**不构成税，而不是百万级命中的成本。
- **`micro` 的数只是上界。** 内核 BPF 统计给每个程序套了计时外壳；1.9–3.6 µs 是这个外壳报出来的，程序本身的工作只占其中一小部分。可信的是程序之间的比例（出向比入向重）以及它随负载的变化，而不是绝对值。
