# 反向代理：用域名访问沙箱里的服务

[English](reverseproxy.md) | [中文](reverseproxy.zh-CN.md)

本文描述 `sbxd` 内置的 HTTP 反向代理：它监听一个端口，按请求里的域名找出目标沙箱和端口，把请求转发进去。

代理到沙箱这一段走的是宿主机访问沙箱的数据路径，地址分配、eBPF 改写和隔离边界见 [host-ingress.zh-CN.md](host-ingress.zh-CN.md)。本文只讲代理本身。

## 1. 用途

沙箱的宿主侧地址（如 `10.88.0.3`）只在这台宿主机上有效，其他机器用不了（[host-ingress.zh-CN.md](host-ingress.zh-CN.md) §10）。代理给每个沙箱的每个端口一个域名形式的名字，能连到代理端口的机器都可以用这个名字访问沙箱。

```bash
# 访问沙箱 demo1 里监听 8080 的服务
curl -H 'Host: 8080-demo1.sbx.test' http://<宿主机地址>:5017/
```

实际使用时把 `*.<domain>` 解析到宿主机（或它前面的网关），浏览器直接访问 `http://8080-demo1.<domain>:5017/` 即可。

## 2. 命名规则

```text
<port>-<sandbox>.<domain>
```

| 部分 | 含义 | 规则 |
|---|---|---|
| `<port>` | 沙箱里服务监听的端口 | 纯数字，1 到 65535 |
| `<sandbox>` | 沙箱 id，即 `sbx new` 时给的名字 | 小写字母、数字、`-`，最长 31 字节 |
| `<domain>` | 任意域名 | 必须有，但内容不校验 |

解析只看第一个标签（第一个 `.` 之前的部分），按第一个 `-` 切成端口和沙箱 id。沙箱 id 自己可以带 `-`，所以端口在第一个 `-` 处结束。名字后面带的 `:端口` 是代理自己的端口，会被忽略。

| 名字 | 结果 |
|---|---|
| `8080-demo1.sbx.example.com` | demo1 的 8080 |
| `8080-demo1.sbx.example.com:5017` | demo1 的 8080 |
| `3000-my-app-2.localhost` | my-app-2 的 3000 |
| `demo1.example.com` | 不合格：没有端口 |
| `8080-demo1` | 不合格：没有域名部分 |
| `0-demo1.example.com`、`65536-demo1.example.com` | 不合格：端口越界 |
| `8080-Demo1.example.com` | 不合格：id 不允许大写 |

第一个标签最长是 5 + 1 + 31 = 37 字节，在 DNS 标签 63 字节的上限之内。

## 3. 从哪个请求头读名字

- 请求带 `X-Forwarded-Host`：只用它。
- 不带：读 `Host`。

前面有网关时，网关转发给上游常会把 `Host` 换成上游自己的地址（如 `127.0.0.1:5017`），客户端原本访问的域名放在 `X-Forwarded-Host` 里，所以它优先。不经网关直接访问时没有这个头，读 `Host`。

两条细则：

- `X-Forwarded-Host` 存在但内容不合格式时返回 400，不会退回去读 `Host`。一个请求只有一个来源，结果不取决于两个头碰巧哪个能解析。
- 多级网关各自往这个头里追加，它会变成逗号分隔的列表。取第一个，也就是客户端原始访问的域名。

## 4. 一个请求怎么走

```text
客户端 ──HTTP──▶ [网关] ──HTTP──▶ sbxd 反向代理 (0.0.0.0:5017)
                                      │ ① 从请求头解析出 demo1 和 8080
                                      │ ② 在 daemon 的沙箱记录里查 demo1 的宿主侧地址：10.88.0.3
                                      │ ③ 连接 10.88.0.3:8080
                                      ▼
                                  宿主机协议栈 ──▶ sbx0 ──eBPF──▶ veth ──▶ 沙箱 demo1
                                  （这一段见 host-ingress.zh-CN.md §5）
```

1. 解析请求头，得到沙箱 id 和端口（§2、§3）。
2. 在 daemon 的沙箱记录里按 id 查宿主侧地址。这份记录就是 `state.json` 的内容，创建沙箱时写入，删除时清掉。
3. 连接 `<宿主侧地址>:<端口>`，把请求发过去，把响应原样返回。

代理本身不接触 veth 和 eBPF map。它只是宿主机上一个普通的 TCP 客户端：内核把连接路由到 `sbx0`，`sbxd_from_host` 按目的地址找到 veth 并改写地址，应答由 `sbxd_from_sandbox` 改回来。从沙箱里看，连接来自它的网关 `169.254.0.1`。

**每个请求单独路由，单独连一次沙箱。** 客户端或前面的网关可能在同一条连接上发往不同沙箱的请求（网关通常按上游复用连接，而不是按域名）。如果按连接路由，第二个请求会被送进第一个请求的沙箱。代价是每个请求多一次 TCP 握手；到沙箱的连接不做复用。

## 5. 实现

代码在 `sbxd/src/reverseproxy.rs` 和 `sbxd/src/reverseproxy/service.rs`。

- **启动**：`main` 在 daemon 就绪后调用 `reverseproxy::start`。端口在这个函数返回前绑定，端口被占用时 daemon 直接启动失败，不会出现 daemon 在跑而代理没起来的情况。
- **线程模型**：daemon 的其余部分是同步代码加线程。代理在自己的线程里跑一个单线程的 tokio 运行时，用 hyper 处理 HTTP/1.1。它与 daemon 的其余部分只共享沙箱记录那把锁，每个请求持有一次，只为读出一个地址。
- **新增依赖**：`tokio`、`hyper`、`hyper-util`、`http-body-util`。

## 6. 错误响应

代理自己产生的响应是一行纯文本。

| 状态码 | 情况 | 响应体示例 |
|---|---|---|
| 400 | 请求头里的名字不合格式，或者两个头都没有 | `X-Forwarded-Host or Host must be <port>-<sandbox>.<domain>` |
| 404 | 没有这个 id 的沙箱 | `no such sandbox 'nope'` |
| 502 | 连不上沙箱里的端口，或转发途中出错 | `sandbox 'demo1' at 10.88.0.3:9999: Connection refused (os error 111)` |

连接超时是 5 秒。沙箱里端口没人监听时会立刻被拒绝；沙箱已经不在但记录还在时，包会被 dummy 设备丢弃，没有任何应答，靠这个超时返回 502。

其余状态码都是沙箱里的服务自己返回的，代理不改。

## 7. 配置

| 参数 | 默认值 | 说明 |
|---|---|---|
| `--proxy-listen <地址:端口>` | `0.0.0.0:5017` | 代理的监听地址 |

只想让本机的网关使用时，用 `--proxy-listen 127.0.0.1:5017`。

## 8. 安全边界

**代理没有鉴权。** 能连到监听端口的机器，都能访问任意沙箱的任意端口。默认监听 `0.0.0.0`，也就是这台宿主机所在的每个网络。需要鉴权时放一个网关在前面，并把代理改成只监听 `127.0.0.1`。

**`X-Forwarded-Host` 可以由客户端自己填。** 现在没有鉴权，这和客户端直接改 `Host` 没有区别。但如果前面的网关按域名做鉴权，网关必须覆盖或删掉客户端带来的这个头；否则客户端可以用被允许的域名通过鉴权，同时用这个头把请求指到别的沙箱。

**沙箱里连不到代理。** 沙箱不能主动向宿主机发起 TCP 连接（[host-ingress.zh-CN.md](host-ingress.zh-CN.md) §7），所以一个沙箱不能借代理访问另一个沙箱。实测（2026-12-01，在沙箱 `demo1` 里）：

| 在沙箱里执行 | 结果 |
|---|---|
| `nc -w 3 169.254.0.1 5017` | 连不上 |
| `nc -w 3 10.88.0.1 5017` | 连不上 |
| `nc -w 3 <出口网卡地址> 5017` | 连不上 |
| `nc -w 3 <Tailscale 地址> 5017` | 连不上 |

后三条不通是因为路径走不通，没有规则保证，原因同见该文档 §7。

## 9. 已知限制

- **不支持 WebSocket。** 协议升级的请求会被转发，但升级之后的数据不会在两端之间桥接。
- **只支持 HTTP/1.1 明文。** 没有 TLS，没有 HTTP/2；这两样应由前面的网关处理。
- **请求头和响应头原样转发。** 包括 `Host`（沙箱里的服务看到的是客户端或网关发来的那个值）和 `Connection` 这类逐跳头。代理不添加 `X-Forwarded-For` 等头。
- **只认 daemon 自己记录的沙箱。** 不是这个 daemon 创建的沙箱没有记录，代理找不到。
- **到沙箱的连接不复用。** 每个请求一次握手。
- **单线程。** 所有连接在一个线程里处理。
- **依赖 daemon 进程。** daemon 停止期间代理和它身后的数据路径都不可用。
- **域名部分不校验。** 第一个标签合格的任何名字都会被接受。

## 10. 验证

```bash
sbx new d1                                   # 然后在 d1 里起一个监听 8080 的 HTTP 服务
P=http://127.0.0.1:5017

curl -H 'Host: 8080-d1.sbx.test' $P/                       # 200，d1 的响应
curl -H 'Host: gw.internal' \
     -H 'X-Forwarded-Host: 8080-d1.sbx.test' $P/           # 200，按 X-Forwarded-Host 路由
curl -i -H 'Host: plain.example.com' $P/                   # 400
curl -i -H 'Host: 8080-nope.sbx.test' $P/                  # 404
curl -i -H 'Host: 9999-d1.sbx.test' $P/                    # 502，端口没人监听
sbx rm d1
curl -i -H 'Host: 8080-d1.sbx.test' $P/                    # 404
```

2026-12-01 的实测结果，两个沙箱 demo1、demo2 各自在 8080 上返回自己的名字：

| 测试 | 结果 |
|---|---|
| 按 `Host` 分别访问 demo1、demo2 | 各自返回自己的内容 |
| 同一条客户端连接上先后发两个不同 `Host` 的请求 | 连接被复用，分别到达 demo1 和 demo2 |
| 只带 `X-Forwarded-Host` | 按它路由 |
| `X-Forwarded-Host` 指 demo2，`Host` 指 demo1 | 到 demo2 |
| `X-Forwarded-Host: 8080-demo2.sbx.test, gw.internal` | 到 demo2 |
| `X-Forwarded-Host: app.example.com`，`Host` 指 demo1 | 400 |
| 名字不合格 / 沙箱不存在 / 端口没人监听 | 400 / 404 / 502，都在 1 毫秒内返回 |
| 经代理下载 2 MB | 两端 md5 一致 |
| 经代理上传 2 MB | 两端 md5 一致 |
| 删除 demo2 后再访问 | 404 |
| 从另一台机器经 Tailscale 访问 | 200 |

5 秒连接超时那条分支没有实测。

## 11. 源码索引

| 文件 | 内容 |
|---|---|
| `sbxd/src/reverseproxy.rs` | `Target`：从请求头解析出沙箱 id 和端口，以及它的单元测试 |
| `sbxd/src/reverseproxy/service.rs` | `start`（绑定端口、起线程）、`serve`（接受连接）、`respond`（错误响应）、`forward`（查地址、连沙箱、转发） |
| `sbxd/src/config.rs` | `--proxy-listen` |
| `sbxd/src/main.rs` | 启动时调用 `reverseproxy::start` |
| `sbxd/src/state.rs` | `SandboxRecord`：`id` 和宿主侧地址 `address` 的来源 |
