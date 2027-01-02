# 部署与运行

可选的 [RGL XDP 入口过滤](xdp.md)由独立管理员进程/DaemonSet 加载，不改变 HTTP Deployment 的非 root 和租户隔离边界；支持预编译产物、ConfigMap 内容自动更新、规则指标、可选持久挂载及节点历史回退。Helm 的 `xdp.enabled` 默认关闭，启用时必须指定包含此功能的镜像、策略 ConfigMap 和节点范围。

## 独立服务

```sh
rgnix check -c /etc/rgnix/nginx.conf
rgnix serve -c /etc/rgnix/nginx.conf --admin 127.0.0.1:9090 --threads 2
# 更新文件后向上述进程发信号
kill -HUP PID
kill -TERM PID
```

SIGHUP 在控制线程重读 include、证书和脚本，全部完成后发布快照。坏配置增加失败计数并保留原版本；保持监听地址、TLS 开关、HTTP/2、HTTP/3 和 PROXY protocol 监听设置不变时，可以热更新 TLS 密钥交换策略。变更监听设置需要重启。混合后量子密钥交换策略见 [TLS 配置](tls-pqc.md)。线程数来自 CLI，需要重启。SIGTERM 触发优雅退出，默认 5 秒宽限期之后在最长 25 秒预算内等待活跃请求结束，再关闭运行时。Pod 终止期间，持久连接负载与 gRPC 流会在停机预算内完成排空；超过预算的连接会关闭；Pod 终止后的重连与幂等仍由客户端负责；文件模式 Hyper 可按[请求策略](proxy-request.md)切换未尝试的上游。

相对 root、include、证书、脚本和日志路径均基于主配置文件目录。挂载示例目录只读时无需其他数据卷；日志默认写 stdout/stderr。使用文件日志时预先创建可写目录；显式错误日志在加载配置时检查可打开，访问日志按需打开，两者通过有界后台队列写入。`rgnix_log_rotation` 提供大小/UTC 时间轮转、保留份数及 gzip；SIGUSR1 重开文件，可配合外部 logrotate。独立模式成功的 SIGHUP 也应用轮转策略并重开文件，失败保留旧配置。见[本地日志与轮转](log-rotation.md)。

v0.5.0 将连接任务固定在分配的 worker 上，HTTP/2 流仍分配到不同 worker；上游连接池按 worker 和 TLS 策略隔离。`--threads` 是每个数据面监听服务的 worker 数，不能当作进程总线程数。阻塞池每个 worker 最多两个线程，并在 worker 增多时继续分摊原有 16 线程预算（每个 worker 至少一个）；池按需创建线程，管理和后台服务另有运行时。进程及租户的请求/插件并发预算仍共享执行。固定 worker 减少了任务迁移，但少量长连接的负载可能不均；较小的阻塞池保护 socket 调度，冷文件存储的排队性能仍需针对部署环境验证。增加监听地址也会增加线程与连接池资源，部署时应结合 CPU、线程数、内存和请求预算调整。

独立模式可用 `--shutdown-grace-seconds`（0..3600）、`--shutdown-timeout-seconds`（1..86400）调整停机预算。配置 `--drain-file /path/to/marker` 后，管理员创建该文件即可先让 `/readyz` 返回 503；`/healthz` 仍保持存活，`rgnix_draining` 变为 1。HTTP/1.1 后续响应带 `Connection: close`，已建立的 WebSocket 不因 marker 被直接中断。排空不可通过删除 marker 撤销，启动前需移除旧 marker。HTTP/2 在 SIGTERM 时沿 Hyper 的 GOAWAY/流排空流程退出；超过总停机预算的流仍会关闭。

Helm 默认关闭 `shutdown.enabled`。开启后，`preStop` 通过无 Shell 依赖的 `rgnix drain-wait --file <path> --sleep <seconds>` 子命令在专用 `emptyDir` 中写入排空标记（支持通过 `shutdown.drainFile` 或 `GatewayProxyConfig.spec.shutdown.drainFile` 自定义路径，兼容不含 `/bin/sh` 的 distroless 镜像），等待 `shutdown.preStopSeconds`（默认 10 秒），随后由 Kubernetes 发送 SIGTERM。默认进程宽限期为 5 秒，请求排空预算为 25 秒，Pod 终止宽限期为 60 秒。调整参数时，给 OTLP 和本地日志队列保留刷新时间。长期连接超过排空预算时会关闭。

## 镜像

`Dockerfile` 使用 Rust 1.100.1 / Debian 13（Trixie）多阶段构建，内置纯 `rustls + aws-lc-rs` TLS/密码学单栈（运行镜像零 `libssl3` 依赖）与编译期预编译 CO-RE XDP 目标矩阵（`RGNIX_XDP_REQUIRE_BUILTIN=1`），运行阶段非 root 用户 UID/GID 10101。Rust 依赖使用 `--locked`。如需按角色构建更小镜像，可使用细粒度 Cargo features 单独编译 `rgnix-proxy`、`rgnix-operator` 或 `rgnixctl`。有企业 TLS 根证书的构建环境可使用 BuildKit secret，不关闭证书校验：

```sh
docker build --secret id=build_ca,src=/path/to/ca-bundle.pem -t rgnix:2.4.0 .
```

双架构 OCI 镜像构建（需要 buildx 以及本机或远端相应架构 builder）：

```sh
docker buildx build --platform linux/amd64,linux/arm64 \
  -t YOUR_REGISTRY/rgnix:2.4.0 \
  --output type=oci,dest=rgnix-2.4.0.oci.tar .
```

本地单架构加载使用 `docker build` 或 buildx `--load`。普通 CI 在原生 amd64/arm64 runner 分别构建镜像但不推送；Release 工作流在双架构测试和 Gateway Kubernetes 验证通过后，发布 `ghcr.io/samuelsupe/rgnix:2.4.0` 签名镜像与 OCI Chart，见[发行流程](releases.md)。构建缓存分架构；显式重新构建项目 crate，防止源文件 mtime 导致旧二进制被误复用。

开启 `reportReplicas: true` 后，可以用 [副本发布状态与 CLI 等待门禁](publication.md)确认各副本已经采用目标配置。

生产集群可设置 `requireMultipleNodes: true`（Kubernetes 1.30+，至少两个副本）。Chart 使用按 Deployment 修订分组的拓扑硬约束：在至少两个可调度节点间将偏斜限制为 1；节点不足时 Pod 保持 Pending，滚动更新仍允许新旧修订暂时共存。默认关闭，便于单节点开发；此时两个副本不构成跨节点高可用保证。业务 Service、PDB、准入及副本发现只匹配 HTTP 控制器，不包含同 release 的 XDP 节点代理。参见 [Kubernetes 拓扑约束](https://kubernetes.io/docs/concepts/scheduling-eviction/topology-spread-constraints/)。

Gateway API 同时支持单预置 Gateway 模式（`rgnix gateway` / Helm `mode=gateway`）与多 Gateway 自动置备 Operator 模式（`rgnix operator` / Helm `mode=operator`，支持 Lease 多副本选主与真实就绪探针、在模板阶段快速校验并拒绝不支持的 `admin.tlsSecret`/`admission.enabled` 选项、为 Operator `<release>` 与数据面 Pod `<release>-dataplane` 拆分最小权限 `ServiceAccount`/RBAC，并在配置 `watchNamespaces` 时默认按命名空间隔离数据面 RBAC），CRD、Operator 编排、L4 `TLSRoute`/`TCPRoute`、前端 mTLS 与部署步骤见 [Gateway API](gateway-api.md)。管理端监听器同时内置零 CDN 嵌入式 Web 控制台 `/ui`（`/v1/topology`），配套 4 套 Grafana 看板位于 [`charts/rgnix/dashboards/`](../charts/rgnix/dashboards/)。

## Kubernetes Ingress

```sh
helm upgrade --install rgnix oci://ghcr.io/samuelsupe/rgnix/charts/rgnix \
  --version 2.4.0 --namespace rgnix-system --create-namespace \
  --set shutdown.enabled=true
kubectl -n rgnix-system rollout status deployment/rgnix
```

Chart 与镜像应使用同一版本。连接限额、HTTP/3 以及可选 Linux `io_uring` 设置统一配置在 `hyper.*` 下（参见 [Hyper 数据面](hyper-experimental.md)与[升级至 2.0 指南](upgrade-2.0.md)）。

Chart 默认：2 个副本、LoadBalancer Service 的 80→8080 / 443→8443、管理端口 9090 不由业务 Service 暴露；只读 rootfs、drop ALL capabilities、seccomp RuntimeDefault；请求 100m CPU/128Mi、限制 2 CPU/512Mi。滚动更新 maxUnavailable=0、maxSurge=1、minReadySeconds=2。PDB 要求至少保留 1 个可用副本。Ingress 使用 Kubernetes 内置 API 和 Ingress 注解。Chart 附带的 `RoutePolicy` CRD 用于 Gateway 路由策略。

Chart 按节点提供软拓扑分散约束，多节点时优先分散副本；单节点仍可运行，但不具备节点故障容错能力。

`--ingress-class rgnix` 只接受同名 IngressClass，且其 controller 必须为 `rgnix.io/ingress-controller`。仅当此 Class 标记为默认时才接收无 ingressClassName 的资源。默认不读取旧式 `kubernetes.io/ingress.class` 注解，不兼容 ingress-nginx 的其他注解。

准备应用 Service 和 TLS Secret，再应用 [Ingress 示例](../examples/ingress.yaml)。示例需要同命名空间 `app:http`、`canary:http` 两个 Service 及 `app-tls` Secret；这些应用资源不会由 controller 自动创建。

```sh
kubectl -n YOUR_APP_NAMESPACE create secret tls app-tls \
  --cert=fullchain.pem --key=key.pem
kubectl -n YOUR_APP_NAMESPACE apply -f examples/ingress.yaml
```

TLS Secret 不会自动创建，也不自动签发证书或把 HTTP 跳转到 HTTPS。可以由 cert-manager 等外部系统更新。新完整 TLS 握手读取当前 SNI 证书，已有 TLS 连接继续完成；删除或无效证书不会退回其他租户证书。

同一 TLS 域名按 Ingress 的创建时间、命名空间和名称确定归属，后续声明产生 `TLSConflict` Event。所属 Secret 缺失、损坏或未指定时保留该域名归属，新完整握手失败，也不回退到其他 Ingress 的同名或通配证书。移除拥有者的 TLS 域名声明、删除该 Ingress 或改变其 Class 后释放归属，后续声明才可接管；其他域名仍可使用自己的证书。

### 路由和后端

- 支持明确域名、空 host、单标签通配域名、defaultBackend、Exact、Prefix；ImplementationSpecific 定义为 Prefix。
- Prefix 按路径段匹配，`/api` 匹配 `/api/v1`，不匹配 `/apix`。同 host 中最长路径优先，同长度 Exact 优先。
- defaultBackend 是独立的兜底项；同一或其他 Ingress 的显式规则均先于它匹配，包括无 host 的 `Prefix /`。删除显式规则后重新使用兜底；多个 defaultBackend 之间仍按创建时间、namespace、name 决定优先级并报告冲突。
- 仅 Service 后端，支持命名/数字 Service 端口。EndpointSlice 的端口按 Service 端口名对应，ready 不为 false 且 terminating 不为 true 才可选。解析 IPv4/IPv6，忽略 FQDN 地址类型。
- EndpointSlice 若带有 `apiVersion: v1`、`kind: Service` 的 ownerReference，其名称和 UID 必须与当前 Service 一致，避免同名 Service 重建时重新使用旧切片。只修改 ownerReference 也触发快照更新。没有 Service ownerReference 的手工切片继续按同命名空间及 service-name 标签关联；这是本产品增加的归属约束，不能替代对 EndpointSlice 写权限的控制。
- 不支持 ExternalName、resource backend、UDP/SCTP。无端点返回 503；后端默认 HTTP，`rgnix.io/backend-protocol` 可选 HTTPS/GRPC/GRPCS，私有 CA 来自同命名空间 Secret。
- 冲突的 host/path/pathType 按创建时间、namespace、name 升序，较早者获胜；发布 RouteConflict Event。通配域名仅匹配一层 DNS 标签。
- Ingress 转发 Host 为客户端主机，X-Forwarded-For/X-Real-IP 为可信代理策略解析的客户端 IP，X-Forwarded-Proto 为有效协议；默认不信任传入地址头。外部 LB 信任链和 PROXY v1/v2 由控制器 `forwarding.*` 配置，租户不能扩大可信 CIDR。

每个 Ingress 可独立配置请求大小、连接/读写超时、keepalive、访问日志、限流/并发、认证、客户端证书、压缩和后端调度，详见[策略注解表](product-features.md#ingress-应用注解)及[策略示例](../examples/ingress-policies.yaml)。

### 插件及更新失败

```yaml
metadata:
  annotations:
    rgnix.io/script: routes/main.rgl
    # 可选；默认关闭请求体读取
    rgnix.io/request-body: "prefix 4k"
    rgnix.io/request-body-timeout: "2s"
```

ConfigMap 必须与 Ingress 同命名空间。将 RGL 源码放在 `data`，将编译后的 Wasm 放在 `binaryData`，并在注解中引用对应键。插件只能选择该 Ingress 已声明的 Service。

请求体读取策略与脚本一起写入检查点并原子更新；无效读取策略也保留上一有效组合。`full SIZE` 用于完整 JSON 判断，`prefix SIZE` 只截断插件视图，仍转发完整 Body。详见[按请求体路由](request-body.md)。

六类 watcher 分别维护 Ingress、IngressClass、Service、EndpointSlice、TLS Secret、ConfigMap 缓存；首次同步后才 ready。事件短暂合并后在控制面编译和构建快照。文件配置是整份原子替换；Ingress 插件失败按资源隔离，保留上一有效模块及路由定义，其中插件可选后端仍限于该有效定义。端点、Service、Class 选择、TLS 及 Ingress 删除独立按当前资源构建，避免脚本错误冻结资源撤销。删除插件 ConfigMap 禁用对应路由；没有历史模块的坏插件路由返回 503。恢复有效插件后再发布新的路由定义。

API Server 暂时断开时 watcher 重连并保留最后观察到的状态，不能承诺在断网期间获知删除。控制服务初始化失败或异常终止会使 healthz/readyz 返回 503；短时 watch 重试保持进程存活。

每个使用插件或应用策略的 Ingress 对应一个 `rgnix-state-*` ConfigMap，位于 publish-service 的命名空间。检查点包含版本化源码、策略和路由定义，绑定 Ingress UID、插件 ConfigMap UID（如存在）和 IngressClass；不保存 Secret 内容或 Wasmtime 原生机器码。无自定义插件时使用内置 pass 源码记录策略，数据面不额外挂载插件。写入使用 resourceVersion 并核对当前源资源，Ingress 删除或插件撤销后清理。内容必须能够编码在 900 KiB 检查点内。持久化异步执行，但插件、策略和路由只有在 watch 确认该检查点后才能发布；写入失败继续使用上一有效版本，增加指标并重试。首次发布等待期间保持 NotReady。部署更新前应确认 `rgnix_checkpoint_healthy=1` 且没有 PendingCheckpoint 诊断。

检查点写入和清理各自最多并发 8 项，每项限时 5 秒；超大检查点、单项 API 拒绝或卡住只使该项失败，其他项继续完成。待持久化内容变化时切换到最新批次，不等待旧批次超时；纯端点或状态变化不会反复重启相同的持久化工作。检查点列表读取本身失败时整轮无法继续，控制器记录失败并重试，已发布数据面保持运行。

新副本遇到坏脚本时重新编译上一有效检查点；没有可恢复版本的路由返回 503。首次同步若仅有无法发布的插件路由，`/readyz` 保持 503；存在其他已接受路由时仍可就绪，避免一个租户的错误撤下整个入口。已启动的副本保留有效版本，新出现的坏路由仅使该路由退化。插件 ConfigMap 删除或 UID 改变不会恢复已撤销的插件。不要手动编辑检查点；控制器命名空间的写权限属于集群管理边界。

只对选定 Ingress 及其当前/上一有效路由依赖计算输入摘要；无关资源、status/resourceVersion 变化不触发发布。相同后端每轮只解析一次，相同坏插件缓存失败结果。域名和路径匹配使用索引。相关资源变化仍会重建所选路由快照；超大集群的增量构建和容量上限尚未认证。Event、Lease/status 和检查点写入与数据快照更新分开执行，并设置超时，API 写阻塞不阻塞端点撤销。

Event 仅在 API 确认创建成功后去重，按 Ingress UID、原因和诊断内容区分。失败增加 `rgnix_report_errors_total`，约 10 秒后的周期报告会重试，无需编辑资源；成功记录在本进程内保留，诊断消失后移除。进程重启或请求超时但服务端实际已写入时，可能产生重复 Event。状态回写的非冲突失败同样计数并重试，404/409 按资源删除或并发变更处理。

每轮报告中，Event 创建与 Lease/状态回写并发执行，Event 分支最多 5 秒。状态分支先完成选主和 publish-service 读取，两步各限时 5 秒；随后最多并发更新 8 个 Ingress，每项 GET 与 PATCH 合计限时 5 秒。某一项被拒绝或超时不会取消其他项，失败分别计数并在后续报告重试。

状态批次运行期间每 10 秒续租，避免大量慢资源导致租约过期；失去领导权、续租失败或进程停止会取消剩余请求。已经由 API Server 接受的写入不能撤销。长批次可能推迟下一轮读取新的地址目标，但不阻塞数据面快照更新。回写前重新核对 Ingress UID 和 Class，并使用当前 resourceVersion，避免覆盖已删除、重建或转交其他控制器的资源。

### Lease 与地址回写

两个副本都维护数据面，Lease 用于状态回写与灰度阶段推进。Lease 位于 publish-service 的命名空间，名为 `CLASS-leader`，租期 30 秒，身份默认 POD_NAME。领导者把 `--publish-service namespace/name` 的负载均衡地址、主机名和端口状态写入所选 Ingress，撤销地址时清空旧值。控制器仅比较 Ingress 支持的字段。地址列表已一致时跳过写入，包括仅变更 Service 特有字段 `ipMode` 的情况。状态更新使用 resourceVersion，资源删除和冲突不覆盖新版本。灰度回退在触发副本立即生效，不等待选主。

在本地 kubeconfig 下也可运行：

```sh
rgnix ingress --ingress-class rgnix \
  --publish-service rgnix-system/rgnix \
  --identity dev-controller \
  --http-listen 127.0.0.1:8080 --https-listen 127.0.0.1:8443 \
  --admin 127.0.0.1:9090
```

默认 RBAC 包含全命名空间资源 watch、Secret 读取、Ingress/status patch、Event create，以及 publish namespace 内 Lease 操作。设置 Helm `watchNamespaces` 可同时限定 watch 范围和 namespaced Role/RoleBinding；IngressClass 仍需集群读取权限。仅设置 IngressClass 不会缩小 RBAC。保护 ServiceAccount、管理员策略文件及插件 ConfigMap，详见[治理操作指南](governance.md)。

更新 Chart 时同时更新 RBAC：publish namespace 的 Role 还需要 ConfigMap get/list/watch/create/update/delete 和 Service get/list/watch 权限，用于检查点恢复及发布地址读取。

## 资源与上游故障保护

`serve`、`ingress` 和 `gateway` 均支持以下参数；修改需要重启：

| CLI / Helm 值 | 默认值 | 行为 |
|---|---|---|
| `--upstream-keepalive-pool-size` / `upstreamKeepalivePoolSize` | 128 | 每 worker 的上游空闲连接预算，范围 1–65,536；每个业务监听服务及 HTTP/1、HTTP/2 空闲池分别计数 |
| `--max-upload-temp-bytes` / `storage.uploadTemp.maxBytes` | 0（不限） | 实例内所有在途上传临时文件的总字节上限，超额返回 503；见[上传时限和配额](proxy-request.md) |
| `--max-inflight` / `maxInflight` | 1,024 | 请求头读取后限制并发请求数，含流式请求；超额返回 503，管理接口独立 |
| `--max-plugin-instances` / `maxPluginInstances` | 32 | 限制同时存活的请求插件实例；不排队，超额返回 503 |
| `--upstream-max-fails` / `upstreamMaxFails` | 3 | 同一端点连续传输错误达到阈值后暂时摘除；0 关闭 |
| `--upstream-fail-timeout-secs` / `upstreamFailTimeoutSeconds` | 10 | 摘除时长，之后重新参与加权轮询 |

健康状态按端点统计；正常完成的响应清除连续失败计数，客户端取消本身不计为上游失败；默认 HTTP 5xx 不触发摘除，显式重试条件中的 500/502/503/504/429 则计失败，403/404 不计失败。相同后端配置在快照更新间保留健康状态。所有端点不可选时返回 503，当前请求是否切换取决于[重试策略](proxy-request.md)及能否安全重放。以上为默认被动故障隔离；可另外启用主动 HTTP 健康检查。Ingress 始终检查 EndpointSlice 就绪状态。默认被动策略与 NGINX max_fails 参数不同。

v0.5.0 提供可调的上游空闲池预算，默认保持每 worker 128。每个监听服务、每种 HTTP 协议的池容量为 `--threads × --upstream-keepalive-pool-size`，各后端和传输策略共享该容量；连接按实际流量建立，不预先创建。它限制空闲连接，不限制在途连接。多个监听服务和较大的池会增加可保留的文件描述符、TLS 状态及内存；可通过 `--upstream-keepalive-pool-size 1024` 增加复用容量，但多后端轮询实测同时出现吞吐增长和 P99 回升，应按实际延迟目标评估；默认 128 保留旧预算。修改需要重启，路由热更新不会调整池容量。Helm 的 `upstreamKeepalivePoolSize` 默认留空；仅在使用 v0.5.0 或更新镜像时设置；回退到 v0.4.0 时必须清空该值，旧镜像不接受该参数。

端点多时，过小的池会频繁淘汰仍有流量的连接。可通过 `rgnix_upstream_connect_seconds_count{reused="false"}` 与 `reused="true"` 的增量观察建连与复用比例，并结合文件描述符和内存监控调节。

并发上限应与容器内存、请求体和插件复杂度一起调整；它不限制尚未完成请求头的空闲 TCP 连接总数，也不是生产容量保证。

### 运行时环境变量调优（v2.3.3+）

大部分数据面限额已按运行配置自动缩放（例如 jemalloc 按 `--threads` 为每个数据面 worker 动态创建并绑定独立 arena，不再硬编码固定数量；上游 HTTP/1 与 HTTP/2 头部缓冲在配置更大 `proxy_buffers` 时自动跟随放宽）。如需针对特定部署环境精细覆盖，可在启动前设置以下环境变量：

| 环境变量 | 默认值 | 范围与作用 |
|---|---|---|
| `RGNIX_JEMALLOC_ARENAS` / `RGNIX_JEMALLOC_DECAY_MS` | `auto`（`--threads`） / `1000` ms | 数据面 worker 专用 jemalloc arena 数量（`0` 表示自动，`1..256`；显式设置 `_RJEM_MALLOC_CONF`/`MALLOC_CONF` 时尊重外部配置）与 dirty/muzzy decay 时间（`-1..600000` ms） |
| `RGNIX_MAX_HEADER_BUFFER_BYTES` / `RGNIX_UPSTREAM_MAX_HEADER_BUFFER_BYTES` | `65536`（64 KiB） | 下游与上游 HTTP/1、HTTP/2、HTTP/3 头部缓冲上限（`8192..4194304`）；上游侧自动取 `max(env, proxy_buffers)` |
| `RGNIX_UPSTREAM_IDLE_SHRINK_BYTES` / `RGNIX_UPSTREAM_SWEEP_SHRINK_BYTES` | `32768` / `16384` | 内联上游保活连接归还与周期巡检时的缓冲区收缩阈值（`8192..4194304`） |
| `RGNIX_PLAIN_STATIC_CACHE_MAX_BYTES` / `RGNIX_PLAIN_WORKER_CACHE_LIMIT` / `RGNIX_PLAIN_CACHE_TOUCH_INTERVAL_MS` | `131072` / `4096` / `5000` ms | 快路径静态文件内存缓存单条上限（`0..16777216`，`0` 关闭）、每 worker 缓存条目上限（`64..1048576`）及 LRU 访问时间刷新节流间隔（`100..60000` ms） |
| `RGNIX_WAF_DURATION_SAMPLE_RATE` / `RGNIX_WORKER_EVENT_INTERVAL` | `64` / `64` | WAF 快路径耗时采样分母（`1..1024`）与 Tokio worker 事件轮询间隔（`1..1024`） |
| `RGNIX_COARSE_CLOCK_TICK_MS` / `RGNIX_COARSE_CLOCK_SYNC_MS` | `2` ms / `32` ms | 粗粒度单调/UTC 时钟步进（`1..100` ms）与系统墙钟校时间隔（`tick..1000` ms） |
| `RGNIX_PROXY_PROTOCOL_TIMEOUT_MS` / `RGNIX_AUTH_REQUEST_TIMEOUT_SECS` | `2000` ms / `30` s | PROXY protocol 头读取超时（`100..30000` ms）与外部 `auth_request` HTTP 请求超时（`1..300` s） |
| `RGNIX_H2_KEEPALIVE_INTERVAL_SECS` / `RGNIX_H2_KEEPALIVE_TIMEOUT_SECS` | `30` s / `15` s | 下游 HTTP/2（含 h2c）PING 保活间隔（`0..600` s，`0` 关闭）与超时（`1..300` s）；上游 HTTP/2 可选 `RGNIX_UPSTREAM_H2_KEEPALIVE_INTERVAL_SECS` / `TIMEOUT_SECS` / `WHILE_IDLE` |
| `RGNIX_H2_MAX_CONCURRENT_STREAMS` / `RGNIX_H3_MAX_BIDI_STREAMS` / `RGNIX_H3_UDP_BUF_BYTES` | `200` / `128` / `0`（OS 默认） | 下游 HTTP/2 并发流数、HTTP/3 双向并发流数与 QUIC UDP 收发缓冲区大小；另支持 `RGNIX_H2_INITIAL_STREAM_WINDOW`、`RGNIX_H2_MAX_FRAME_SIZE`、`RGNIX_H3_STREAM_WINDOW_BYTES` 等流控调优 |
| `RGNIX_MAX_URI_BYTES` / `RGNIX_MAX_BODY_INSPECT_BYTES` / `RGNIX_LISTEN_BACKLOG` | `8192` / `262144` / `1024` | 请求 URI 与缓存键最大长度（`1024..4194304`）、脚本请求体检查上限（`4096..16777216`）与 TCP/L4 监听队列长度（`128..65535`） |
| `RGNIX_MIRROR_MAX_BODY_BYTES` / `RGNIX_MIRROR_DEFAULT_BODY_BYTES` / `RGNIX_MIRROR_DEFAULT_TIMEOUT_MS` | `1048576` / `65536` / `500` ms | 流量镜像请求体硬上限（默认放宽至 1 MiB，消除原 256 KiB 静默截断，可调 `64 KiB..16 MiB`）、Gateway API `RequestMirror` 默认体限与超时；TLS 镜像客户端缓存上限由 `RGNIX_TLS_MIRROR_CLIENT_CACHE_CAP`（默认 64）控制 |
| `RGNIX_L4_IDLE_TIMEOUT_SECS` / `RGNIX_L4_CONNECT_TIMEOUT_SECS` / `RGNIX_L4_SNI_TIMEOUT_SECS` / `RGNIX_L4_RELAY_BUF_BYTES` | `300` s / `10` s / `5` s / `16384` | L4 `TCPRoute`/`TLSRoute` 按 `--threads` 多 worker `SO_REUSEPORT` 分片并尊重 `--shutdown-timeout-seconds` 排空；支持转发空闲、上游建连、SNI 探测超时与中继缓冲区配置 |
| `RGNIX_MAX_CONCURRENT_HEALTH_PROBES` / `RGNIX_MAX_CONCURRENT_DNS_LOOKUPS` | `32` / `16` | 后台主动健康检查（`1..512`，单后端并发上限 `RGNIX_MAX_CONCURRENT_HEALTH_PROBES_PER_BACKEND`）与 DNS 刷新（`1..256`）并发上限 |
| `RGNIX_WASM_MEMORY_LIMIT_BYTES` / `RGNIX_WASM_EPOCH_DEADLINE_MS` / `RGNIX_WASM_MAX_FUEL` | `8 MiB` / `50` ms / `1000000` | Wasm 插件线性内存、Epoch 超时、燃料上限与产物上限（`RGNIX_ARTIFACT_MAX_BYTES`，默认 2 MiB） |
| `RGNIX_JWT_CACHE_CAPACITY` / `RGNIX_JWKS_REFRESH_SECS` / `RGNIX_JWKS_MAX_KEYS` | `4096` / `30` s / `64` | JWT 支持 `RS256/384/512`、`PS256/384/512`、`ES256/384`、`EdDSA` 与 `ca_file=` 私有 CA；按需调整验签缓存与 JWKS 刷新参数 |
| `RGNIX_DEFENSE_TAINT_IPV6_PREFIX` / `RGNIX_WAF_MAX_EXTRACTED_FIELDS` / `RGNIX_WAF_MAX_CUSTOM_RULES` | `64` / `128` / `64` | IPv6 污点掩码前缀（`48..128`，支持 `/128` 逐主机隔离）、WAF 提取字段上限与自定义规则数；配合 `--forensic-ring-capacity`、`--rate-limit-table-capacity` 等 CLI/Helm 参数 |
| `RGNIX_K8S_CLUSTER_DOMAIN` / `RGNIX_RLS_ALLOW_CIDRS` / `RGNIX_K8S_API_TIMEOUT_SECS` | `cluster.local` / 空 / `5` s | 自定义集群 DNS 后缀、RLS CGNAT 网段显式放行与 K8s API/Lease/Status/Operator 调谐超时及并发参数（`RGNIX_LEASE_DURATION_SECS`、`RGNIX_STATUS_CONCURRENCY`、`RGNIX_OPERATOR_*`） |
| `RGNIX_TELEMETRY_RUNTIME_MAX_OBJECTS` / `RGNIX_EXPERIMENT_METRICS_SHARDS` / `RGNIX_HISTORY_MAX_REVISIONS` | 跟随标签限额 / 自动（`1..64`） / `9` | 运行时指标对象采集上限（含 `rgnix_metrics_omitted{kind="certificates"}`）、实验指标分片与配置历史保留版本数 |

Helm Chart 同时支持私有镜像拉取凭据（`imagePullSecrets`）、自定义 `ServiceAccount` 注解与创建开关（`serviceAccount.{create,name,annotations}`，适配 IRSA / GKE Workload Identity）、OpenShift `restricted-v2` SCC（`podSecurityContext: null` 完整省略 Pod `securityContext` 不再回退 UID `10101`）、`probes.*`、`strategy`、`topologySpreadConstraints`、`pdb.maxUnavailable`、`maxMirrors`、`rateLimitTableCapacity`、`defense.*` 以及 XDP `verify-policy` initContainer 资源配额（`xdp.initResources`）。

TLS 后端、会话复用、缓冲释放与 kTLS 环境变量见[混合后量子 TLS](tls-pqc.md)；实验细粒度指标开关与基数上限见[Prometheus 指标](metrics.md#experiment-metrics)。

## 管理与指标

访问日志可选通过 OTLP/HTTP protobuf 输出到第三方平台或 Collector，独立服务与 Ingress 共用 exporter；认证、Helm Secret、自定义 CA、缓冲与指标见 [OTLP 访问日志](otlp.md)。

独立模式默认只在 `127.0.0.1:9090` 开放管理接口；Ingress Pod 内监听 `0.0.0.0:9090`，业务 Service 不暴露。健康和指标接口保持无认证，使用网络策略/端口隔离。配置 `--admin-token-file` 或 Helm `admin.tokenSecret` 后可访问受 Bearer token 保护的 `/v1/config`、routes/backends/history/explain；独立模式还可回退保留版本。见[诊断与回退](product-features.md#诊断与回退)。

| 接口/指标 | 含义 |
|---|---|
| `/healthz` | 200 正常；控制器失败 503 |
| `/readyz` | 200 已有可用快照；启动同步和退出时 503 |
| `rgnix_requests_total{status}` | 完成请求计数，只有有限状态码标签 |
| `rgnix_request_seconds` | 请求时延直方图 |
| `rgnix_route_requests_total` / `rgnix_route_request_seconds` | 按配置路由统计请求和时延；历史标签容量有限 |
| `rgnix_backend_requests_total` | 按配置后端统计结果 |
| `rgnix_plugin_calls_total` / `rgnix_plugin_seconds` | 插件求值次数/耗时；请求阶段包含实例化，响应阶段包含缺省空钩子调用 |
| `rgnix_plugin_errors_total` | 插件 trap、非法决策或后端越权 |
| `rgnix_upstream_errors_total` | 上游错误 |
| `rgnix_config_version` | 本进程当前快照版本，不是跨副本全局编号 |
| `rgnix_reloads_total` / `rgnix_reload_errors_total` | 发布数、更新失败数；每次重建的插件失败会计数 |
| `rgnix_access_logs_dropped_total` / `rgnix_error_logs_dropped_total` | 本地访问/显式错误日志队列溢出或文件打开/写入失败 |
| `rgnix_log_rotations_total` / `rgnix_log_reopens_total` | 文件轮转/重开次数 |
| `rgnix_log_io_errors_total{operation}` | 日志文件 I/O 失败；完整队列和退出指标见[轮转文档](log-rotation.md) |
| `rgnix_config_info{sha256}` | 当前数据面配置内容摘要，每个进程仅暴露当前一条；用于副本一致性比较 |
| `rgnix_config_diagnostics` | 当前 Ingress 配置诊断数量 |
| `rgnix_checkpoint_healthy` / `rgnix_checkpoint_errors_total` | 最近检查点持久化是否成功、累计失败次数 |
| `rgnix_report_errors_total` | Kubernetes Event/status 写入失败或超时 |
| `rgnix_rejected_requests_total{budget}` | 请求、插件、路由速率/并发或上传临时文件额度耗尽 |
| `rgnix_upstream_ejections_total` | 因连续传输失败暂时摘除的端点次数 |

当前源码还提供上游分阶段耗时、body 字节/预读、后端健康、进程及命名空间预算、watch/Lease、发布门禁和 Linux CPU/RSS/FD 指标。Helm 提供独立 metrics Service 与可选 ServiceMonitor；完整目录、计量边界、基数限制、PromQL 和告警见[运维指标](metrics.md)。`otlpTraces.*` 可独立启用 W3C 上下文传播、server/client spans 和访问日志关联，详见[可观测性](product-features.md#可观测性)。

### Hyper 唤醒延迟诊断

需要定位 10–50 ms 尾延迟时，可临时为 Hyper 启动命令增加 `--hyper-wakeup-probe`。它将各原生服务的心跳采样周期从 250 ms 缩短为 1 ms，并启动一个独立参考线程；`rgnix_runtime_wakeup_lag_seconds{service}` 记录计划唤醒时间之后的延迟，`service="reference"` 是参考线程，其余名称与原有 reactor 心跳一致。退出时参考线程随服务停止。

默认关闭，未启用时不启动参考线程，保留原有 250 ms 心跳周期。高频采样会增加计时、调度和指标开销，不要在正式性能 A/B 中启用。应比较同一时间范围内的 reactor 与 reference 分布；业务 reactor 单独升高可支持局部阻塞的排查，两者一起升高也可能来自操作系统或宿主调度。两种定时机制和粒度不同，不能直接相减，也不能仅凭它们认定虚拟机暂停或证明具体阻塞来源。

## OrbStack 验收

Linux 构建/验证在 OrbStack 中执行，避免用 macOS 编译结果代表 Linux 服务：

`scripts/check.sh` 还需要系统安装 `logrotate`、`python3-grpcio`、`python3-brotli`，用于外部轮转、gRPC 双向流及 Brotli 解码验收。

```sh
orb -m ubuntu bash -lc 'cd /PATH/TO/rgnix && CARGO_TARGET_DIR=/tmp/rgnix-target bash scripts/check.sh'
docker build -t rgnix:hyper-dev .
RGNIX_IMAGE_REPOSITORY=rgnix RGNIX_IMAGE_TAG=hyper-dev bash scripts/ingress-e2e.sh rgnix-qa-example orbstack
RGNIX_IMAGE_REPOSITORY=rgnix RGNIX_IMAGE_TAG=hyper-dev python3 scripts/product_kubernetes.py rgnix-qa-example orbstack
```

脚本只接受专用命名空间，并要求现有 namespace 带 `rgnix-qa=true`；使用专属 IngressClass，不修改其他 controller 或工作负载。它会创建两个 NGINX 后端、插件、临时证书，执行删除/恢复和滚动升级。结束后保留环境便于检查。QA 的 LoadBalancerClass 为 `rgnix.io/acceptance`、禁用 NodePort，通过 port-forward 和集群内 Service 验证；地址 `192.0.2.10` 仅是 status 回写测试数据，不是真实公网 LB。

滚动升级完成时，已退出的 Pod 可能仍持有最长 30 秒的 Lease。验收脚本先等待在运行且未进入终止流程的副本持有 Lease，再分别验证地址发布、撤销和主动删除主副本后的选主。读取 Ingress 失败时，脚本会报错，避免把读取失败当成地址已清空。

随后运行 product_kubernetes.py 会在同一 QA 命名空间创建 HTTP/TLS 业务 fixture、认证资源和真实 OpenTelemetry Collector，并升级测试控制器以验证 Helm 参数、策略恢复、Secret/Service 撤销和 traces。它不适用于业务命名空间。运行镜像需要集群预先可用；应用 fixture 使用 python:3.13-alpine，Collector 使用 0.123.0。

手动清理时先卸载 Helm 以清理 ClusterRole/IngressClass，再删除测试 namespace：

```sh
helm uninstall rgnix-qa -n rgnix-qa-example --kube-context orbstack
kubectl --context orbstack delete namespace rgnix-qa-example
```

## 请求速率配额与副本数

路由和命名空间的本地速率、并发及 CPU/内存保护均按进程执行，各副本独立计数。根据副本数量分配每副本速率与 burst；扩缩容会改变部署总额度。旧 Redis 配置的迁移要求见[限流范围与升级](shared-rate-limits.md)。

## 静态文件 I/O

Linux 上未配置压缩的明文 HTTP/1 静态响应使用 sendfile，保留写超时、Range 偏移和响应字节统计。路径已在内核缓存中时，通过 openat2 的 RESOLVE_CACHED 固定并检查 inode，避免进入阻塞工作线程。缓存未命中、不支持的内核或文件系统、目录索引、alias 和 try_files 继续使用原来的 capability 文件访问路径。

没有增加文件内容缓存或路径结果 TTL，每次请求都会检查替换和删除。发布静态资源应使用原子替换；已打开的文件保持原 inode，原地修改文件内容不提供快照语义。TLS、HTTP/2 和压缩继续使用缓冲传输。冷文件页在 sendfile 中仍可能等待内核文件 I/O，需要严格尾延迟时应选择适合的本地存储。
