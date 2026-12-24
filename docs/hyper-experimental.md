# Hyper HTTP 数据面 { #实验性-hyper-http-数据面 }

rgnix 使用 Hyper 数据面和 Tokio 运行时。源码默认构建包含 Hyper，官方 Linux 发行包和容器还启用了 HTTP/3、jemalloc 与 Linux `io_uring`（`--features http3,jemalloc,io-uring`）。

```sh
cargo build --locked --release
./target/release/rgnix check -c examples/nginx.conf
./target/release/rgnix serve -c examples/nginx.conf
```

Linux GNU 上可同时启用 `--features jemalloc`。jemalloc 静态链接为 Rust 全局分配器，不需要 `LD_PRELOAD`；本地 C 库仍使用各自的分配接口。其他目标继续使用系统分配器。

Hyper 是唯一运行引擎，保留 `--engine hyper` / `RGNIX_ENGINE=hyper` 作为兼容参数。`check` 和 `serve` 使用同一配置校验；`check` 不绑定监听器，也不验证上游可达性。

业务及管理/准入 HTTP 均由 Hyper 处理，后台服务、信号及有界退出由 Tokio 原生宿主管理。管理端口和准入端口不占业务连接预算，各自最多接受 128 个在途连接；首部与 TLS 握手限制 5 秒，完整控制连接限制 30 秒，JSON 正文继续限制为 1 MiB 和 5 秒总期限。控制接口使用 HTTP/1 并在响应后关闭连接。TLS 准入证书按新连接读取当前已接受版本，非法轮换保留上一有效身份。

准入 TLS 共享基础上下文但禁用会话恢复，每次新 SSL 连接仍安装当前证书；异步 TLS I/O 复用业务端的线程局部错误队列隔离。

## 已接入的产品能力

- 配置解析、不可变请求快照、虚拟主机、精确/前缀路由和 `proxy_pass` URI 语义。
- 直接响应、请求/响应头、变量、可信代理地址解析、IP 访问控制、加权轮询/最少连接/hash 后端选择。
- 进程、路由和后端并发预算、本地限速、请求体大小限制；支持流式或完整请求缓冲，并按[请求策略](proxy-request.md)限制上游重试。
- 上游连接及读写空闲超时、下游 keepalive、请求取消和有界优雅退出。
- RGL/Wasm 请求和响应钩子、前缀/完整 body 检查，认证、租户隔离、灰度和有界镜像。
- TLS/SNI、HTTP/2/h2c、gRPC/trailers、WebSocket、静态文件和压缩。
- 原有请求/路由/上游错误指标、访问日志及轮转、OTLP 日志与 span、W3C 上下文传播。
- SIGHUP 与管理发布复用原有控制面。候选快照在发布前检查传输兼容性；不支持的更新或回退被拒绝，保留上一有效快照。已开始的请求保持原版本。

独立服务、Ingress 和 Gateway 共用同一套请求完成逻辑。并发许可与上游租约覆盖响应流生命周期，不能在收到上游响应头时提前释放。HTTP/1 完成记录随 socket flush；HTTP/2 还受协议库流控队列影响。字节指标表示交给传输编码器的数据，不是远端应用消费确认，传输失败时可能包含未送达数据。

## 支持边界与差异

可用于独立文件配置、Ingress 和 Gateway 模式。已接入 HTTPS/SNI 热更新、客户端 HTTP/2、h2c、HTTP/HTTPS 上游、gRPC 双向流及 trailers、WebSocket、PROXY protocol、RGL 请求/响应钩子与 body 检查、JWT/外部认证/mTLS、静态文件、gzip/Brotli、sticky cookie、本地租户配额与限流和发布策略，三种模式复用同一数据面。

```sh
rgnix ingress --ingress-class rgnix --publish-service namespace/service
rgnix gateway --gateway namespace/name --publish-service namespace/service
# 使用已发布的 Ingress Chart：
helm upgrade --install rgnix oci://ghcr.io/samuelsupe/rgnix/charts/rgnix --version 2.0.0
```

CONNECT 通过 `rgnix_connect on;` 显式启用，目的地址必须匹配选中的配置后端或端点，不允许任意目标。路由、认证、RGL 和并发预算覆盖隧道生命周期；隧道空闲读写使用路由超时。HTTP/2 和可选 HTTP/3 支持 Extended CONNECT WebSocket，转发到 H1/H2 上游；自动协商上游的 WebSocket 使用独立 H1 池，显式 H2 上游要求支持 Extended CONNECT。明文 HTTP/2 支持 prior knowledge 和 h2c Upgrade；升级前完整接收初始 HTTP/1 body，最多 1 MiB（也受路由大小/空闲限制），然后执行原请求一次并保留 trailers。HTTPS 上的 h2c Upgrade 被拒绝。WebSocket 握手必须没有请求体；有体握手先执行大小限制，再拒绝升级。配置不能覆盖连接 framing 头，也不能把 1xx 配置为最终响应。上游 102/103 可转发到 HTTP/1、HTTP/2 或 HTTP/3 客户端，不执行最终响应钩子；提示队列最多四条、每条首部最多 64 KiB，过量提示丢弃。

- `--hyper-max-connections` 默认 16384，限制所有监听地址合计的已接收 TCP/QUIC 连接，包含 TLS 握手、keepalive 和 WebSocket。超限关闭新连接，管理端口保持独立；请求和租户并发预算继续单独执行。另按来源 IP、监听地址及等待初始请求/握手的连接分层准入，参数见下表。
- 临时 accept 错误（包括描述符、内存和 socket 缓冲耗尽）采用 25 ms 至 1 s 的退避重试，资源恢复后继续接收连接；不可恢复的监听错误仍触发宿主退出。管理端口也需要系统描述符，进程耗尽时不能保证它仍可连接。
- 每个原生服务 reactor 每 250 ms 更新心跳。任一服务未启动或超过 `--hyper-worker-stall-timeout-seconds`（默认 5 秒）未更新，`/healthz` 和 `/readyz` 返回 503；线程恢复后自动恢复。该检查检测调度停顿，不保证所有路由和上游正常。
- 空闲上游预算 `upstream_keepalive_pool_size × threads` 现在在监听器、路由客户端、端点和配置版本间共享。预算满时优先淘汰当前客户端最旧的空闲连接，否则不缓存新连接。HTTP/2 的共享连接占一个池名额，不按 stream 重复计算。
- TLS 上下文随快照发布一并准备，握手从所捕获的证书版本选择并校验证书。仅路由或插件变化时保留相同监听器的上下文、票据和缓存；证书/私钥、CA、客户端认证、SNI 归属或监听配置变化时创建新安全代次，旧票据失效。单域名且不使用 mTLS 的监听器允许 TLS 1.2/1.3 会话恢复；多 SNI 和 mTLS 监听器仍关闭恢复。已有连接上的请求仍执行当前快照的认证规则。
- 超时不同的路由使用不同客户端连接池。传输设置、TLS 上下文、固定请求/响应头和端点 authority 在发布前准备；池在所属 worker 首次使用时创建。发布仅复用后端配置/端点、监听器、连接/读写/keepalive 超时、协议、SNI、CA 及客户端身份全部相同的池；其他变化使用新池。旧请求继续使用原快照。历史记录不持有空闲池，回退可从当前快照复用安全等价的池。DNS 刷新后的新地址按实际选中的端点解析。
- `client_header_timeout`、`client_body_timeout`、`send_timeout` 默认各为 60 秒。HTTP/1 首部使用连接建立时默认虚拟主机的总期限；HTTP/2 的连接前言、分片 frame header 和 HEADERS/CONTINUATION 首部块也受同一总期限约束，适用于 TLS、prior knowledge 和 h2c Upgrade。零星字节及其他活跃 stream 不延长期限。未完成首部块超时关闭整条 H2 连接，因为 CONTINUATION 不能与其他流的 frame 交错；普通 body 读和响应写仍按 stream/路由配置执行。完成响应后使用 `keepalive_timeout`，活跃 H2 stream 不受连接空闲计时器干扰。上游使用独立 connect/read/write 超时；HTTP/1 空闲上游不运行响应读取期限，新请求 flush 后登记新的响应期限。
- HTTP/2 响应头和 DATA 流控分别使用每个 stream 的读写期限；其他 stream 的活动不能延长它们。当前 stream 的上传进展可以延长自己的响应头期限。
- Hyper 请求 future 同时覆盖上传和等待响应头。无法可靠区分的上游 I/O 超时使用 `upstream_timeout` 错误标签；响应 body 读超时仍使用 `read_timeout`，来源标签为 `upstream`。没有伪造分阶段时间。
- `rgnix_upstream_connect_seconds{backend,reused}` 记录连接获取时间和是否复用。新增 `rgnix_hyper_connections`、`rgnix_hyper_connection_rejections_total`、`rgnix_hyper_tls_handshake_errors_total`。标签不包含请求路径或任意域名。
- Hyper 每个 worker 使用独立的单线程 Tokio reactor，连接及其显式 HTTP/1 上游池在该 worker 内推进。Linux 多 worker 使用 SO_REUSEPORT 分配新连接；其他平台共用接受 socket，但本轮只在 Linux 验证。HTTP/2 和 ALPN 自动协商继续共享客户端池以保留跨 worker 多路复用；各 stream 的超时仍独立。进程连接、请求、租户和后端预算，以及空闲上游总预算继续共享。历史对照包含 worker 和池归属调整，不能归因为单一 parser 优化。
- 无策略普通 HTTP/1 代理使用 worker 归属的池，由当前请求和响应 body 共同驱动 Hyper Connection future；不为每个上游连接和流式归还额外调度任务。池内部短 mutex 只保护快照跨线程释放所需的 Send/Sync 所有权，普通数据 worker 不共享此池。取消、未完成 body、EOF 或异常连接不归还；复用前检查关闭/到期，后台按原有最小清理间隔淘汰闲置连接。HTTP/2、Auto、升级、隧道及完整策略路径继续使用 legacy client。全局闲置上限与最旧连接淘汰语义保持一致。
- 请求并发准入使用非等待的进程级原子预算，不按 worker 平分额度。热指标以有界 producer 分片写入，scrape 同步汇总；指标名称、标签、全部耗时直方图和观察次数不变。时间仍使用精确时钟，未用粗时钟改变超时或亚毫秒时长。
- 普通 H1 的连接目标 URI 仅在池未命中时构造；转发保持 origin-form 路径/查询串和配置 Host，绝对 URI 也只做必要的 origin-form 转换。TCP 目标和 TLS 校验名称仍由所选后端确定。无百分号路径直接借用，编码路径保留严格转义、UTF-8 和归一化检查。
- 单线程原生服务 reactor 每 32 次任务轮询检查外部 I/O 和定时器事件。这不能抢占单次 poll 内的同步阻塞或消除宿主暂停，默认心跳仍为 250 ms。
- 静态文件复用安全打开、条件请求和 Range 选择逻辑。Linux 明文 H1.1 且不启用压缩时使用已安全打开的文件描述符进行 sendfile；每次最多 64 KiB，256 KiB 后让出调度。TLS/H2/H3/压缩继续流式发送。文件截断会关闭不完整响应；指标和许可在传输完成或失败时结算。
- Hyper 顺序处理 HTTP/1 流水线请求。

### 连接隔离参数

以下参数只作用于 Hyper 业务监听器。四个分层限额的 `0` 表示自动选择；进程总限额必须为 1～1000000。分层显式限额不得超过 1000000，实际值受进程总预算及适用的 IP/待建预算限制；非零自动值至少为 1。

| CLI 参数 | 自动值/默认值 | Helm `hyper` 字段 |
|---|---|---|
| `--hyper-max-connections` | 16384 | `maxConnections` |
| `--hyper-max-connections-per-ip` | `min(总连接数 / 4, 1024)` | `maxConnectionsPerIp` |
| `--hyper-max-connections-per-listener` | `总连接数 / 监听地址数` | `maxConnectionsPerListener` |
| `--hyper-max-handshakes` | `min(总连接数 / 4, 256)` | `maxHandshakes` |
| `--hyper-max-handshakes-per-ip` | `min(IP 连接上限 / 2, 16, 待建连接上限)` | `maxHandshakesPerIp` |
| `--hyper-worker-stall-timeout-seconds` | 5 秒，允许 1～3600 秒 | `workerStallTimeoutSeconds` |

TCP 待建预算覆盖 PROXY 解析、TLS 握手和第一份完整请求首部，到达请求处理器时释放；keepalive/隧道继续占连接预算。QUIC 在 TLS 握手完成时释放待建预算，等待 HTTP/3 首部的 stream 继续使用请求预算。同地址的 TCP/QUIC 共用监听限额。来源使用 socket 对端 IP，IPv4-mapped IPv6 归一化，不采用转发头或 PROXY 声明；QUIC 按建立连接时的地址计数。

可信前置代理、NAT 或压测客户端共享 IP 时，应按预期并发提高两个 IP 限额。监听器上限保留地址间容量，未用额度不会自动借给其他地址；原有租户请求预算继续执行，这不是租户级进程/内存隔离。来源计数仅保留仍有连接的 IP，表大小受总连接预算约束。

发行测试及构建选项见[发行流程](releases.md)。

## 代理缓存与缓冲

文件模式同时支持[请求体缓冲与安全重试](proxy-request.md)。默认启用有界响应缓冲；可选 NGINX 风格磁盘缓存共享请求策略、保持 Vary 版本隔离，完整配置与资源/取消边界见[缓存与缓冲](proxy-cache.md)。HTTP/1、HTTP/2 和 HTTP/3 复用同一实现。新增缓冲默认行为后的容量/P99 需要重新测量，历史性能记录不能直接用于这一版。

## Linux `io_uring` 异步 I/O { #linux-io-uring }

官方 Linux 发行包和容器已内置 `--features io-uring`。数据面每个单线程 worker 在 Linux 上维护私有的 `io_uring` 环（配合 `SINGLE_ISSUER` / `COOP_TASKRUN` / `DEFER_TASKRUN` 自动探测），避免跨线程锁争用与提交路径阻塞。

- **阶段 1（异步文件 I/O，默认 `--io-uring auto`）**：覆盖静态文件读取、代理磁盘缓存读写、`fsync`、临时文件写入与清理。启动时自动探测内核与 seccomp 策略；若环境限制 `io_uring_setup`（例如容器默认 seccomp 禁止 `io_uring` 系统调用），`auto` 模式会无缝回退到 Tokio 文件 I/O 并通过 `rgnix_io_uring_enabled{reason=...}` 上报原因。需要强制要求 `io_uring` 可用时，可设为 `--io-uring on`（失败即拒绝启动）。
- **阶段 2（实验性网络 I/O，默认 `--io-uring-net off`）**：设为 `--io-uring-net auto` 或 `on` 时，为纯 TCP/TLS 监听器启用 multishot `accept`、multishot `recv`（配合注册的 provided buffer ring，每槽 16 KiB）、异步 `send` 以及可选零拷贝 `IORING_OP_SEND_ZC`（仅对 `>= 16 KiB` 写缓冲启用）。明文 HTTP/1.1 静态文件在 `io_uring` 网络套接字上仍支持 Linux `sendfile` 零拷贝传输。

| CLI 参数 | 环境变量 | 默认值 | 说明 |
|---|---|---|---|
| `--io-uring <auto\|on\|off>` | `RGNIX_IO_URING` | `auto` | Linux `io_uring` 异步文件 I/O 模式；`auto` 探测失败自动回退，`on` 快速失败，`off` 禁用 |
| `--io-uring-entries <N>` | `RGNIX_IO_URING_ENTRIES` | `1024` | 每个 worker 的 SQ 队列深度，必须为 2 的幂且在 64..=16384 范围内 |
| `--io-uring-net <off\|auto\|on>` | `RGNIX_IO_URING_NET` | `off` | 实验性 `io_uring` 网络数据面模式；`on` 要求 `--io-uring` 未关闭 |
| `--io-uring-buf-ring-entries <N>` | `RGNIX_IO_URING_BUF_RING_ENTRIES` | `256` | 每个 worker 的 provided buffer ring 槽位数（每槽 16 KiB），必须为 2 的幂且在 64..=4096 范围内 |
| `--io-uring-send-zc` | `RGNIX_IO_URING_SEND_ZC` | `false` | 网络 `io_uring` 激活时，对 `>= 16 KiB` 写入启用 `IORING_OP_SEND_ZC` 零拷贝发送 |

完整指标见[运维指标 — Linux `io_uring` 指标](metrics.md#linux-io-uring-metrics)。

## 可选 HTTP/3

```sh
cargo build --locked --release --features http3,jemalloc,io-uring
rgnix serve -c nginx.conf
# nginx.conf 的 TLS server/http 上下文中加入 http3 on;
# Ingress/Gateway 的监听由资源生成，用此选项为 TLS 监听开启 UDP：
rgnix ingress --hyper-http3 --ingress-class rgnix --publish-service namespace/service
helm upgrade --install rgnix charts/rgnix --set image.repository=YOUR_REPOSITORY --set image.tag=YOUR_TESTED_TAG --set hyper.http3=true
```

需要包含 `http3` 特性的镜像。UDP 与 TLS TCP 使用相同本地端口，必须是固定非零端口，不能使用 PROXY protocol；改变 UDP 监听集合需要重启。Helm 为 HTTPS 的公开端口同时暴露 UDP。TLS 响应自动提供 `Alt-Svc: h3=":公开端口"; ma=60`，公开端口从合法请求 authority/Host 推导，省略时为 443；已配置的 Alt-Svc 保留，可用于端口映射不同的部署。前置负载均衡必须转发 UDP。

HTTP/3 使用 TLS 1.3、流式上传/响应、头与 trailers、RGL/body 检查、认证、快照和预算。首部限制 64 KiB，最多 128 双向流，QUIC 接收窗口每流 1 MiB/每连接 8 MiB；新连接占用全局连接预算，等待首部的流另受请求预算限制。QUIC 空闲期限为 75 秒；首部解析和 body/send 使用配置期限。为共享监听的 mTLS 主机请求可选客户端证书，握手使用 CA 联集，每个请求再按匹配主机当前 CA 和 required/optional 策略验证。

Gateway 的绝对 request/backendRequest 期限覆盖 HTTP/3 的 102/103 提示、最终响应首部、DATA、trailers 和结束操作，等待 QUIC 发送容量时也持续计时；超时重置对应流并释放额度，同连接其他流可继续使用。已完成提示首部后仍可发送最终 504；未发完的提示首部超时则取消该流。HTTP/2 的逐流流控超时仍只重置该流；若完整响应已进入共享 TCP/TLS 输出队列而最终 flush 阻塞，绝对期限到达后会中止整个连接并丢弃尚未发送的 socket 数据，防止过期响应随后交付。期限关闭时保留原有 I/O 限制。

HTTP/3 在最终响应之前按顺序发送已排队的 102/103 提示。即使上游一次送达提示和最终响应，也遵守这个顺序。提示发送受阻时仍受 `send_timeout` 和已配置的绝对期限约束。

操作期限耗尽后生成的错误响应另有一次、不可续期的 `send_timeout` 交付预算，覆盖响应体与最终 flush。它允许正常读取的客户端收到完整 504，不重启上游请求，也不因上游超时误断 HTTP/2 兄弟流；错误响应发送受阻仍会到期取消并释放额度。

HTTP/3 宣告 Extended CONNECT，支持 [RFC 9220 WebSocket](https://www.rfc-editor.org/rfc/rfc9220.html) 和受限 TCP CONNECT。隧道通过 64 KiB 有界桥接缓冲流式转发，保留双向半关闭。上游结束发送后，代理交付剩余数据并等待桥接写端确认正常关闭，再发送 QUIC FIN。取消、超时和失败重置对应 QUIC stream，不影响其他请求。CONNECT 不允许 Content-Length。未知扩展协议返回 501。RGL、认证及并发许可继续覆盖整个隧道生命周期。原始 TCP CONNECT 不自动添加 Alt-Svc，避免把目标上游端口误宣告为入口 QUIC 端口。

隧道守卫的取消会通知 QUIC 桥接任务，包括等待接受响应首部、DATA 发送及结束操作的阶段。到期后中断正在等待的发送并丢弃桥接缓冲，客户端恢复流控额度也不会使这些过期数据继续发送。

QUIC TLS 1.3 会话恢复使用每个监听器、每个安全代次独立的 512 条内存会话缓存。路由/插件变化可保留票据；证书、CA、SNI 归属或客户端认证策略变化使旧票据失效。恢复握手仍检查证书有效期和撤销状态；mTLS 恢复保留原客户端身份，每个请求按当前主机策略重新验证。0-RTT 保持关闭，避免重复执行有副作用的请求。

仍不宣告 WebTransport，也没有 HTTP/3 上游或主动迁移策略配置。TCP 多 SNI/mTLS 会话恢复仍受上面的安全限制。跨物理主机、原生 amd64、浏览器 HTTP/3 和长时间压力资格尚未完成；这些边界不能用协议冒烟测试替代。

## 验证与比较

行为脚本覆盖各运行模式的共同契约，包括坏插件发布保留上一有效快照：

```sh
python3 scripts/hyper_integration.py /path/to/rgnix
python3 scripts/integration.py /path/to/rgnix
```

使用 `scripts/benchmark_compare.py --plain-proxy --cases proxy-1k` 对两个 Hyper 产物或 NGINX 进行 A/A 或 A/B 对比；保持相同配置、CPU 亲和性、并发、窗口长度和共同上游，通过校准后再解读差异。

与 NGINX 1.28.0 的实测基准结果、Cachegrind 指令数基线及完整复现剖析命令见[性能记录与复现](performance.md)以及 [v1.0.0 与 NGINX 1.28.0 基准报告](validation-rgnix-1.0-nginx-2026-12-08.md)。
