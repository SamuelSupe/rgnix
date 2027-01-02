# RGL XDP 报文策略

支持 Linux amd64 和 arm64。**v2.5.0 使用 XDP ABI 3。** 请重新编译旧目标文件并使用配套 XDP 镜像。持久化部署需要先停掉旧代理，用旧二进制解除挂接，再启动新代理。切换期间策略会暂停执行，请安排节点维护窗口。与内建[高速 WAF 与主动蜜罐](waf-honeypot.md)通过 `--ebpf-ban-socket`（支持通过 `/proc/<pid>/status` 校验主组与附加组）联动时，`Gateway` 作用域封禁与 `DELETE /v1/bans` 应急解禁可直接同步到 XDP 封禁表。`--interface` 支持单网卡、`auto`（默认路由自动探测）及逗号分隔多网卡。

`on_xdp()` 是管理员管理的报文钩子，编译链路为 RGL → C/Clang → eBPF → Linux 校验器/JIT。报文始终在内核中处理。单独的节点代理负责一个网络接口，HTTP 服务及租户插件仍以非特权身份运行。XDP 匹配报文的 IP 地址和端口。启用隧道解析后，也可匹配支持的内层报文。

## 从观察模式开始

### 零 `clang` 内置 CO-RE 声明式模式（推荐用于精简/distroless 节点）

官方 Linux 发行构建在编译期预编译并内嵌了 8 种变体的 CO-RE eBPF 目标矩阵（`KEYED_RATES × PER_CPU_RATES × SYNCOOKIE_ENABLED`）。只需在 JSON 配置中声明 `rules`、`default_action`（及可选 `map_capacities`），无需在节点安装 `clang` 或 `iproute2` 即可直接加载运行：

```sh
sudo rgnix xdp doctor --interface eth0   # 使用原生 Linux RTNETLINK + sysfs（无需 `ip` 命令）
sudo rgnix xdp check --builtin --config examples/xdp-policy.json --kernel
sudo rgnix xdp run --builtin --interface eth0 --mode native \
  --config examples/xdp-policy.json --history-dir /var/lib/rgnix-xdp
```

### 自定义 RGL 脚本模式

```sh
cargo build --release --locked
rgnix xdp compile examples/edge-managed.rgl -o edge.o
sudo rgnix xdp doctor --interface eth0
sudo rgnix xdp check edge.o --config examples/xdp-policy.json --kernel
sudo rgnix xdp run edge.o --interface eth0 --mode native \
  --config examples/xdp-policy.json --history-dir /var/lib/rgnix-xdp
# 在另一终端执行
rgnix xdp status --ready
```

示例初始设置为 `observe: true`、TCP 端口 80/443，动态阻止列表为空。将观察模式设为 false 前，检查 `would_drop` 计数和事件。使用实际的 **NAT 前线路端口及目标地址**，可能是 NodePort 或负载均衡器地址。每秒按内容检查挂载的 ConfigMap、JSON 配置、源码或目标文件的变化。`--watch-interval 0` 停用轮询，SIGHUP 始终重新尝试加载。

使用小端 Linux 6.1 或更高版本，需支持 BPF 链接、原子操作和 XDP SYN cookie 辅助函数，提供可写的 **bpffs** 共享状态，并具有 `CAP_BPF`、`CAP_NET_ADMIN`、`CAP_PERFMON` 权限。运行 `doctor`（通过原生 Linux `NETLINK_ROUTE` + `/sys/class/net` 实现，零 `iproute2` 外部子进程依赖）检查接口与权限，用 `check --kernel` 在不挂接的情况下验证目标文件。逐一确认目标网卡的原生驱动支持，显式选择 `native` 或 `generic`。内置 `--builtin` 模式通过嵌入式 CO-RE `.o` 产物与 `.rodata` 规则注入实现**运行时零 `clang`**；仅在节点上直接编译自定义 `.rgl` 源码时才需要 `clang`（也可离线编译 `.o` 后分发）。

若节点尚未挂载 bpffs，请由管理员挂载。代理不挂载文件系统，也无需 `SYS_ADMIN`。共享目录 `/run/rgnix-xdp` 保存接口独占锁。容器中，bpffs 和锁目录都必须指向宿主机，详见 Helm 模板。这样可防止其他 Pod 接管正在管理的持久化链接。

## 报文策略语言

```lua
function on_xdp()
    if pkt.src_in_set("blocked") then
        return xdp.drop("blocklist")
    end
    if pkt.tcp_syn() and not xdp.allow("client-syn", "src_ip", 100, 200) then
        return xdp.drop("syn-rate")
    end
    return xdp.pass("accepted")
end
```

| API | 语义 |
| --- | --- |
| `pkt.src_in("CIDR")`、`pkt.dst_in("CIDR")` | 检查是否属于指定的 IPv4/IPv6 字面量网段。地址族不同时返回 false |
| `pkt.src_in_set("name")`、`pkt.dst_in_set("name")` | 检查是否属于管理员配置的有容量限制的动态地址集合 |
| `pkt.ip_version()` | 返回 0、4 或 6 |
| `pkt.protocol()`、`pkt.is_tcp()`、`pkt.is_udp()` | 读取所选外层或内层报文的 IP 协议或解析后的 IPv6 下一头部 |
| `pkt.src_port()`、`pkt.dst_port()`、`pkt.has_ports()` | 完整且未分片的 TCP/UDP 头返回主机字节序端口，否则端口为零 |
| `pkt.tcp_syn()` | 已解析端口，且 TCP SYN 置位、ACK 未置位 |
| `pkt.fragmented()` | IPv4 MF 置位或偏移非零，或存在 IPv6 分片头，包括原子分片 |
| `pkt.len()` | 可见的以太网帧字节数，含头部，与 HTTP 请求体大小不同 |
| `xdp.allow("id", "key", rate, burst)` | 消耗一个令牌，返回是否准入 |
| `xdp.allow_bytes("id", "key", rate, burst)` | 按报文长度消耗字节配额 |
| `xdp.pass("rule")`、`xdp.drop("rule")` | 最终判定，可指定稳定规则名。隐式结束时放行 |
| `xdp.allow_rate(PPS)` | 兼容接口，每个调用点共享一秒固定窗口。新策略建议用命名令牌桶 |

可用键为 `global`、`src_ip`、`src_subnet`（默认 IPv4 /24、IPv6 /64，支持任意前缀 `src_subnet/<v4>/<v6>` 如 `src_subnet/20/56`）、`dst_port`、`src_ip_dst_port`。报文或字节速率及突发容量均为 1 至 1,000,000,000 的整数字面量，按接口计量。默认 `rate_mode: exact` 使用原子时间戳在所有 CPU 间共享预算。可选的 `per_cpu` 使用各 CPU 独立状态，受接收队列和 CPU 分布影响。需要严格执行接口总配额时用 `exact`。检查返回 false 不直接丢包，由 RGL 决定最终动作。布尔短路决定哪些预算被消耗，后续检查失败不退回先前的消耗。

命名桶按保守的 GCRA 算法计量，突发流量立即扣除令牌，随后随时间补充至突发上限。纳秒取整可能使高限速下的准入量略低。连续 8 次 CAS 失败时保守拒绝，单独统计竞争指标。单包长度超过字节桶突发容量时拒绝。

全局命名桶使用最多 256 项的哈希表，带键桶使用 **65,536 项 LRU 映射**。不常用的条目会被回收，新桶或空闲桶从满额开始。LRU 替换可能重置单一来源的欠额，因此带键策略在执行 RGL 前还会通过 `ceiling_pps` 和 `ceiling_burst`（默认 1,000,000 和 10,000）应用**独立且不使用 LRU 的全局上限**。无论哪个分支使用带键限制，范围内所有已解析的报文都计入上限。映射创建失败时拒绝准入。指标包括占用、容量、插入、预算拒绝和竞争。插入数包含替换，不能用作精确淘汰数。

命名预算由名称、键、速率、突发容量及字节或报文单位标识。修改无关代码、规则顺序、地址列表或观察模式会保留预算，改变预算参数则创建新预算。系统未重启时，固定的映射可跨代理重启保留命名预算。策略变更会重置旧兼容接口 `allow_rate` 的窗口。

支持 `local`、赋值、`if/elseif/else`、比较及布尔短路。不支持循环、辅助函数、递归、任意内存访问、网络重定向、报文改写或 HTTP API。上限为源码 64 KiB、1,024 个 AST 节点、深度 32、64 个局部变量、64 个命名预算、128 个命名判定及 32 个地址集。规则名是唯一的 1–64 字符 ASCII 标识符（`A-Z a-z 0-9 _ . -`）。未命名的判定按源代码行号标识，显式名称不随行号变化。类型错误报告 RGL 行列，Clang 生成指向 `policy.rgl` 的 BTF 行信息供内核诊断。最终以内核校验器为准。

## 配置与解析规则

JSON 版本 1 拒绝未知字段。参见[示例配置](../examples/xdp-policy.json)。

| 字段 | 含义 |
| --- | --- |
| `policy` | 可选，目标文件或源码路径，相对于本 JSON 文件。省略时使用命令行指定的源 |
| `policy_sha256` | 可选，加载前要求编译产物的 SHA-256 匹配。仅校验完整性，不提供签名或授权 |
| `revision` | 运维标签，最多 128 个字符。状态另报内容摘要 |
| `observe` | 完整评估策略和预算，将丢包改为放行并记录 `would_drop` |
| `scope.destinations`、`scope.ports`、`scope.protocols` | 同列表内取或，不同列表间取且。空列表表示不限。最多 32 个 CIDR、32 个端口、16 个 IP 协议号（TCP 为 6，UDP 为 17） |
| `scope.encap`、`scope.vxlan_port`、`scope.geneve_port` | 可选 `none`（默认）、`ipip`、`gre`、`vxlan` 或 `geneve`（RFC 8926 TEB+选项）。识别指定隧道头后匹配内层 IP 报文。默认端口：VXLAN `4789`，Geneve `6081` |
| `malformed`、`unsupported` | `pass` 或 `drop`，默认 `drop` |
| `fragments` | `pass`、`drop` 或 `policy`（默认）。`fragments: drop` 不能与非空 `scope.ports` 同用 |
| `rate_mode` | `exact`（默认）或 `per_cpu` |
| `ceiling_pps`、`ceiling_burst` | 使用带键桶的策略必须设置正数全局上限 |
| `event_sample_every`、`event_max_per_second` | 对丢包判定按 1/N 采样，再以全局令牌预算限流。N=0 关闭。默认每秒 100 条，最多 1,000 条 |
| `sets` | 集合名到 `{ "cidr": "...", "expires_at": UNIX_SECONDS }` 条目的映射。过期时间为 0 或省略表示永久 |
| `rules`、`default_action` | 供 `--builtin`（或 `policy: "builtin"`）使用的内置 CO-RE 声明式规则列表（最多 32 条，支持地址集、IP 版本、协议、端口/区间、TCP 标志、分片、包长与令牌/字节桶限速）及兜底动作 `pass`/`drop` |
| `map_capacities` | 可选的加载期 Map 容量覆写（`rate_entries`、`ban_v4_entries`、`ban_v6_entries`、`set_entries`），对非 pinned Map 通过 `EbpfLoader::map_max_entries` 动态生效 |

**先判断适用范围，再处理畸形、不支持和分片动作，最后执行 RGL。** 范围外的帧一律放行。若截断头部或分片缺少适用范围要求的字段（如 TCP 端口），则不匹配并放行。显式过滤分片时，使用不限制端口的 IP 或协议范围。解析器不推断缺失字节。ARP 和其他非 IP 流量可按 IP 版本 0 进入不限制范围的策略。

支持以太网、两层 VLAN 标签、IPv4 选项及最多 8 个 IPv6 扩展头。超出嵌套上限或 IPv6 超大报文归为不支持，截断或长度不一致归为畸形。校验和交给常规网络栈处理。源 IP 可能来自 NAT 或负载均衡器，不能作为可信的客户端或租户身份。

地址集共享最多 16,384 项的最长前缀匹配树，适用范围最多额外占用 32 项。同一集合内规范化后重复的 CIDR 会被拒绝。加载时将绝对到期时间转换为单调时间，重载不会延长限制，之后调整系统时钟也不影响已加载的时限。过期的更具体前缀不会遮蔽仍有效的上层前缀。新列表写入新映射，并与程序通过一次原子链接更新发布，读者不会见到不完整的列表。仅修改 JSON 时复用编译产物。条目过期后立即在内核停止匹配，无需等待监听器。下次快照替换前缀树时回收空间。

## 发布、回滚与持久化

原子执行 `BPF_LINK_UPDATE` 之前，必须完成编译、完整性校验、映射填充及内核验证。任一步骤失败都会保留上次有效的过滤器。`/status` 报告预期和已应用的输入摘要、策略语义版本、目标文件摘要、运维版本、代次、最近错误、历史记录错误及规则计数。预期配置无效或尚未应用时，`/readyz` 返回 503。只要上次有效的过滤器仍在运行，`/healthz` 就保持健康。`rgnix xdp status --ready` 和 `--health` 可用作 exec 探针。

只读管理监听器默认地址为 `127.0.0.1:9191`。因其包含网络策略诊断信息，更改地址时请限制网络访问范围。无匿名远程写接口。更新及回滚依赖文件系统权限或 Kubernetes ConfigMap RBAC。

`--history-dir DIR` 按内容寻址保存目标文件和 JSON，使用 fsync 和原子文件替换。专用目录保留 20 份已发布配置及目标文件。历史记录错误可在状态和指标中查看。回滚时使用 `/status` 中的策略版本。

```sh
rgnix xdp rollback --history-dir /var/lib/rgnix-xdp \
  --revision POLICY_REVISION_SHA256 --config /etc/rgnix-xdp/policy.json
rgnix xdp status --ready
```

进程重启后历史记录仍然保留。回滚命令发布已保存的配置，运行中的监听器仍会先验证再应用。Kubernetes 投射卷为只读，请将回滚 JSON 生成到可写暂存文件，再按常规管理员或 GitOps 流程更新 ConfigMap。

默认不固定链接，退出或崩溃时自动移除，重启期间有空档。可用 **`--persist`** 固定链接、当前程序、标识及预算映射，收到 SIGTERM 或 SIGKILL 后仍执行策略。启动时校验接口、网络命名空间、模式、ABI、映射归属及已固定程序，再以比较并替换方式接管，不抢占其他运行实例的接口锁。程序在替换前预先固定，避免中断导致链接与程序无法恢复匹配。此机制覆盖进程和容器重启，不覆盖主机重启或接口消失。

需要紧急移除时，先停止服务或 DaemonSet 自动重启，再在相同宿主机网络命名空间中使用同样的 bpffs 和锁目录挂载执行以下命令。

```sh
sudo rgnix xdp detach --interface eth0 --mode native
```

`detach` 检查归属，有代理运行时会拒绝操作，只移除本代理的固定项和链接。卸载持久化代理**不会自动解除策略**，节点维护流程必须包含显式解除挂接步骤。其他接口上的程序不受影响。

## 指标与 OTLP 报文事件 { #metrics-and-otlp-packet-events }

`/metrics` 提供低基数的全局和命名规则指标。

- `rgnix_xdp_packets_total{action="pass|drop"}` 记录实际判定。
- `rgnix_xdp_rule_packets_total` 和 `rule_bytes_total` 使用取值受限的 `rule`、`action="pass|drop|would_drop"` 标签。
- `malformed_total`、`would_drop_total`、`scope_bypass_total`。
- `rate_denied_total`、`rate_contention_total`、`rate_state_errors_total`、`rate_insertions_total`、`rate_entries`（每 30 秒采样）和 `rate_capacity`。
- `config_generation`、`reload_failures_total`、`config_converged`、`last_apply_timestamp_seconds`、`observe`、`history_errors`。
- `events_lost_total` 以及已有的 `rgnix_otlp_logs_*` 导出、队列及重试指标。

全局计数和未删除的命名规则计数在重载间累加。代理重启时计数归零，预算映射可保留。切换时采样值为近似数。已删除的规则标签会清理，源 IP 不会成为指标标签。

启用 `event_sample_every` 并设置 OTLP/HTTP protobuf 端点。

```sh
rgnix xdp run edge.o --interface eth0 --config policy.json \
  --otlp-logs-endpoint https://collector.example/v1/logs
```

可沿用现有 OTEL 头、CA、资源属性、批处理及有限重试和队列配置。记录使用检测范围 `rgnix.xdp` 和事件名 `rgnix.xdp.drop`，包含规则、原因、策略摘要、源和目的 IP、端口、协议、字节及观察或实际动作。256 KiB 内核环形缓冲区、每秒采样上限和有界导出器可避免采集器不可用时影响报文处理。事件含网络标识，如不应离开节点，请关闭采样。**仅导出报文事件**，不导出 HTTP 访问日志、合成追踪跨度或报文载荷。

## CNI 和 libxdp 互操作

`rgnix xdp run` 独占 BPF 链接，若已有 CNI/XDP 程序会拒绝挂接。不会迁移 Cilium，也不假定所有 CNI 都使用兼容的分发器。

对于明确**兼容 libxdp** 的接口，管理员也可编译不可变的 BTF 组件。

```sh
rgnix xdp compile examples/edge.rgl --dispatcher -o edge-dispatcher.o
sudo xdp-loader load --mode native --prio 50 --actions XDP_PASS eth0 edge-dispatcher.o
sudo xdp-loader status eth0
# 仅移除 rgnix_xdp 对应的组件，保留分发器
sudo xdp-loader unload eth0 --id <rgnix-component-id>
```

`--config policy.json` 可在编译时嵌入范围、观察模式及限流配置。分发器产物支持字面量 CIDR 和命名限流桶，不支持动态集合、采样事件及 `rate_mode: per_cpu`（因编译期无法预知运行节点 CPU 分摊数，仅支持 `rate_mode: exact`）。这些产物不能由 `rgnix xdp run` 加载，外部加载器更新也不保证托管代理的状态保留或原子发布。请按 CNI/libxdp 管理方的流程部署。使用独立产物可避免静默替换 CNI，不提供在线修改 CNI 的承诺。默认 `XDP_PASS` 链式动作使已放行的报文继续经过其他组件。丢包必须作为最终判定时，不要为 `XDP_DROP` 启用链式动作。

## Kubernetes 发布

在 Helm 中设置 `xdp.enabled: true` 可部署独立 DaemonSet。它只请求必要权限，不挂载 API 令牌，默认按 Release 隔离宿主机 bpffs `--pin-dir` 与锁目录，支持可选节点本地历史、`xdp.otlpCaConfigMap`、`xdp.serviceMonitor`、`banSocketGid` 默认继承 `podSecurityContext.runAsGroup` 以及检查配置收敛的探针。请设置 `xdp.image.tag: "2.5.0"`、`xdp.policyConfigMap`、接口及节点选择器。该功能默认关闭，不改变 HTTP Deployment 的权限。ConfigMap 必须同时包含编译产物及 JSON，并按整个卷挂载，以便接收投射更新。

使用互斥的节点标签（如 `rgnix.io/xdp-ring=canary|stable`），分别使用独立的 Helm 发布和 ConfigMap。先在灰度节点以观察模式运行，检查规则计数和节点 `/status`，再在灰度节点执行策略，最后推广相同摘要的不可变产物。配置 `maxUnavailable: 1`、`minReadySeconds: 10` 并用 `/readyz` 检查收敛，更新被拒绝时可停止推进。持久化链接能覆盖二进制重启间隙。移除节点、接口或 CNI 前请安排解除挂接。节点本地历史不跨节点复制。

参见[独立 DaemonSet 示例](../examples/xdp-daemonset.yaml)。Seccomp 必须允许 BPF 操作。常见默认配置会拒绝这些操作，因此示例使用 unconfined，可按目标运行时收紧。JSON 中的策略 SHA 可防止投射的目标文件与配置暂时不匹配时发布。在两者匹配前，旧过滤器继续生效。

## 回放与验证

在目标节点启用策略前，使用 ABI 3 目标文件（或 `--builtin`）及 v2.5.0 可执行文件完成以下检查。

```sh
sudo rgnix xdp test edge.o --config policy.json --packet ethernet.bin --repeat 1000
sudo rgnix xdp replay edge.o --config policy.json --pcap capture.pcap
sudo python3 scripts/xdp_integration.py target/debug/rgnix --libxdp --output xdp-validation.json
cargo build --release --locked
sudo python3 scripts/xdp_benchmark.py target/release/rgnix --client wrk \
  --server-cpus 0,1 --client-cpus 2,3 --flood-cpus 4 --output xdp-benchmark.json
sudo python3 scripts/xdp_kernel_benchmark.py ./rgnix-before --compare target/release/rgnix \
  --cpu 0 --rounds 7 --output xdp-kernel-comparison.json
```

回放接受经典以太网 PCAP，支持微秒和纳秒时间戳及两种字节序，最大 64 MiB、10,000 个完整帧。逐帧报告内核实际判定、规则和执行时间，帧间共享预算。按当前单调时钟立即回放，不使用抓包时间戳，因此仅适合模拟策略，不能离线模拟原始速率和时间。拒绝因 snaplen 截断的帧和 pcapng。

集成测试仅使用专用 veth 和网络命名空间。基准比较无 XDP、仅放行和执行过滤三种配置，分别测量有无 UDP 高负载时 rgnix 的实际 HTTP 吞吐量、P99、进程 CPU/RSS、系统软中断时间、发送 PPS 及 XDP 计数。虚拟接口结果仅作为可复现的本地基线，不能代表物理网卡容量或保证性能提升。物理网卡、amd64 内核、生产 CNI 和多节点发布均需单独验收。

使用测试虚拟机可用的 CPU 列表，选择原生客户端前安装 `wrk`。内核对比交替运行两个二进制，每轮校验判定、规则包数及字节数。纳秒数据测量每轮创建新映射后重复处理同一预热帧的耗时，不代表线路延迟。

参考 [Linux BPF 映射](https://docs.kernel.org/bpf/map_hash.html)、[Aya 0.14](https://docs.rs/aya/0.14.0/aya/) 和 [libxdp 分发器契约](https://github.com/xdp-project/xdp-tools/blob/main/lib/libxdp/README.org)。
