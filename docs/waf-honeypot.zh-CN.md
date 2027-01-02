# 内建高速 WAF 与主动蜜罐防御

**rgnix v2.1.0** 在 Hyper 数据面中原生内置了**零外部依赖的高速 OWASP WAF 与主动蜜罐诱捕引擎**。正常业务请求在 NEON/SIMD 预过滤热路径上仅耗时 **~60 ns/op 且零堆内存分配**；针对扫描器、探测与漏洞利用流量，则按风险分值渐进升级为 **取证镜像（L1）→ 主动蜜罐 / 合成诱饵 / 异步粘滞陷阱（L2）→ 拦截 + 可选 L7→XDP 内核态封禁（L3）**。

---

## 核心架构与防御闭环

1. **零分配 SIMD 清洁流量预过滤：** 在 aarch64（NEON）与 x86-64 上，不含可疑字符、双字节组合或扫描器 UA 的正常请求直接跳过归一化、词法器与正则集（清洁 API `GET` ~59–61 ns/op，512 B JSON `POST` ~131 ns/op）。任何超过 `8 KiB` 的字段自动进入 8 KiB / 512 B 重叠滑窗检测（受 768 KiB 总预算保护），非 `identity` `Content-Encoding`（`gzip`/`deflate`/`br`/`zstd`）执行有界解压与 32× 抗解压炸弹比率检查（`WAF-PROTO-001`），杜绝超长填充或压缩请求体绕过。
2. **线性时间抗绕过归一化与 OWASP Top 10 检测引擎：** 执行有界 2 轮百分号解码、HTML 实体解码（命名/排版/数字/补零）、空字节清理、SQL 内联注释折叠（含任意非空 `/*...*/` 拆分还原）、栈分配 SQLi 词法指纹（分号堆叠检测收紧至真实 SQL 语句起始词）、零分配 XSS 扫描器（含反引号/垂直制表符分隔与 `data:text/javascript`）及 8 套线性时间 OWASP 规则集（`sqli`、`xss`、`path-traversal`、`rce`、`ssrf` 含 IPv6 AWS IMDS `fd00:ec2::254`、`java-rce`、`xxe-ssti`、`scanner`），支持自定义规则目标（`path`、`query`、`header`、`header:<name>`、`cookie:<name>`、`form:<name>`、`body`）、JSON 键名/深度超限（`PL2`）、`multipart/form-data` 文本表单字段与危险上传文件名（`WAF-UPLOAD-001`）、表单键名扫描及 `application/grpc` 二进制体自动跳过。
3. **主动诱捕、AI Agent 欺骗与缓存/隧道硬隔离：** 内置 7 套开箱即用无破绽诱饵包（`cloud-creds`、`k8s-secrets`、`git-devops`、`cms-admin`、`api-swagger`、`ai-mcp`、`graphql-introspect`），支持可定制的确定性零状态 **Persona 渲染**（`deception.persona`，支持云中立/`aws`/`gcp`/`azure` 风格、公共后缀域名提取、`customVars`、自定义 MCP/GraphQL Schema 与策略级 `watermarkPrefix`）及正文内嵌无状态 HMAC-SHA256 **水印凭据**（`{{canary_token}}` 逐处独立签发），在跨 IP 且不携带 Cookie 的 `Authorization`（含 `Basic` Base64 解码）、百分号编码 Query 及 Body 重放场景下即时追踪并同步 Gossip；同时保留中性金丝雀 Cookie 绊线（`sid_ctx=cnry_<ts>_<nonce>_<mac>`）、有界入场时延对齐（`deception.timing`）、无状态签名 **分页迷宫**（`deception.labyrinth`，支持 `tarpitStartPage` 逐页降速及自定义 `itemTemplate`/`itemsField`）、`422` 逼近门禁（`near_miss_gate`）、网关内置有界内存 **Shadow Writes**（`deception.shadowWrites`，吸收嵌套 JSON 写入并支持同会话 `GET` 读回与自定义 `responseTemplate`）、按路径精确门控的浏览器无感 **`Link` 响应头面包屑**（`deception.responseBreadcrumbs`，未命中路径保持零拷贝快路径）、独立预算异步 **Tarpit** 以及透明 **蜜罐后端牵引**。被牵引或吸收的欺骗流量**绝不**读取、写入或失效生产 HTTP 缓存，**绝不**建立 `CONNECT`/`WebSocket` 原始隧道，也**绝不**污染灰度发布错误率预算（`ctx.defense_exempt`）。
4. **双作用域 TTL 污点表、行为升级与多副本 UDP Gossip：** 有界 64 分片 TTL 污点表配套无锁原子过滤器（默认 `gateway` 全局共享，可选单 `route` 隔离并支持继承 Gateway 污点）；支持共享 NAT 友好的复合污点键（`ip`、`ip_ua`、`ip_header`、`cookie`）、缺失头专用哨兵隔离（`DISC_MISSING_HEADER`）、单 Actor 精准 discriminator 解封与 `noXdpBanCidrs`；支持跨规则集多类攻击加速升级（`taint.multiClassTrapThreshold`）与响应阶段污点反馈（404 路径扫描、401/403 鉴权爆破及 400/422 参数探索 `validationErrorThreshold`）；支持绑定 `Host` 受众的 **KYA (`X-KYA-*`)** HMAC 加密放行（支持 K8s `secretRef` + `ReferenceGrant`、`allowedHosts`、多 scope 令牌及请求体完整性 fail-closed 校验）与 `scannerAllowlist`；支持基于域分离 HMAC-SHA256 签名的多副本无损 IPv6 前缀 UDP Gossip（`RGT2`/`RGT3`）毫秒级同步（内置按源 IP 与全局防洪泛限流）。
5. **独立 `SecurityPolicy` CRD 与 SecOps 护栏：** 独立于研发维护的 `HTTPRoute`/`RoutePolicy`（`rgnix.io/v1beta1`，kind `SecurityPolicy`），由安全团队单独治理；Gateway 级策略开启 `locked: true` 后，严格禁止子路由在模式、规则集、阈值、豁免、污点 TTL/键模式、取证开关或蜜罐目标上发生任何安全降级。当锁定基线同时启用 `taint.xdpBan.enabled: true` 时，禁止子路由切换为 `taint.scope: route`；在允许路由级污点隔离的 Gateway 基线下，会自动强制 `inheritGatewayTaint: true`。

---

## 独立 `SecurityPolicy` CRD（`rgnix.io/v1beta1`）

与 Gateway API v1.6.1 及 `RoutePolicy` 一起安装 `SecurityPolicy` CRD：

```sh
kubectl apply --server-side -f charts/rgnix/crds/rgnix.io_securitypolicies.yaml
```

Gateway 在启动期间遇到临时发现错误或超时会重试，直到确认结果后再就绪。HTTP 403 或 404 表示本次运行跳过可选的 SecurityPolicy 监听。预检和发布共用蜜罐与镜像后端的 Service 和端口解析结果。引用无法解析时，策略会被拒绝，受影响的路由会拒绝流量，修复引用后恢复。

同一快照中，有效策略相同的规则共享编译后的匹配器和响应模板。各条规则仍有独立的后端绑定和取证事件限流。

以下示例声明了一条带 `locked: true` 的 Gateway 安全基线，启用了内置诱饵包、NAT 友好复合污点键、响应阶段反馈、灰度虚拟补丁以及跨命名空间蜜罐 Service（通过 `ReferenceGrant` 授权）：

```yaml
apiVersion: rgnix.io/v1beta1
kind: SecurityPolicy
metadata:
  name: gateway-defense-baseline
  namespace: edge
spec:
  targetRefs:
    - group: gateway.networking.k8s.io
      kind: Gateway
      name: edge-gw
  mode: enforce
  locked: true
  allowRouteExclusions: true
  allowRouteTaintIsolation: false # 锁定基线启用 xdpBan.enabled: true 时禁止子路由切换 taint.scope: route
  taint:
    enabled: true
    scope: gateway
    keyMode: ip_ua
    ttl: 30m
    trapScore: 10
    banScore: 25
    noXdpBanCidrs: ["100.64.0.0/10"]
    responseFeedback:
      enabled: true
      windowSecs: 60
      notFoundThreshold: 20
      authFailThreshold: 10
      taintPoints: 10
    xdpBan:
      enabled: true
      ttl: 1h
  waf:
    paranoiaLevel: 1
    rulesets: [sqli, xss, path-traversal, rce, ssrf, java-rce, xxe-ssti, scanner]
    rulesetModes:
      scanner: observe
    thresholds:
      forensicMirror: 5
      honeypot: 10
      block: 20
    bodyInspect:
      mode: prefix
      maxBytes: 65536
      skipContentTypes: [image/, video/, audio/, application/octet-stream, application/grpc]
    customRules:
      - id: cve-2026-virtual-patch
        targets: [path, query, body]
        pattern: "evil_zero_day_gadget"
        score: 25
        severity: critical
        action: block
        mode: observe
        samplePercent: 25
        expiresAt: "2027-01-15T00:00:00Z"
  deception:
    honeypotBackendRef:
      name: web-honeypot
      namespace: sec-honeypot
      port: 8080
    onHoneypotUnavailable: block
    decoyPacks: [cloud-creds, k8s-secrets, git-devops, cms-admin, api-swagger]
    tarpit:
      enabled: true
      delayMs: 1500
      jitterMs: 1000
      dripIntervalMs: 250
      maxDurationMs: 12000
      maxPerIp: 4
  forensic:
    otlpEnabled: true
    maxEventsPerSecond: 100
    maxBodyPreviewBytes: 2048 # 按需显式开启（默认 0）；非 captureCredentials: true 时自动脱敏
    captureHeaders: true
```

包含 Gateway 基线、Route 覆盖、`ReferenceGrant` 与最小权限 SecOps RBAC 的完整可运行清单见 [`examples/security-policy-waf-honeypot.yaml`](../examples/security-policy-waf-honeypot.yaml)。

### 不可降级的平台认证、上游 TLS 与镜像基线（`v2.3.0+`）

绑定到 `Gateway` 的 `SecurityPolicy` 还可在所有挂接的 `HTTPRoute` / `GRPCRoute` 上强制执行两项平台级不可降级基线（路由级 `SecurityPolicy` 若尝试声明这两项字段会被直接拒绝为 `Invalid`）：

- **`spec.accessBaseline`**：
  - `requireAuth`（`none` | `jwt` | `externalAuth` | `any`）：缺少所需认证层的租户路由直接以 `PolicyLocked` 拒绝（fail-closed）。
  - `defaultJwt` / `defaultExternalAuth`：未显式声明认证的路由自动继承平台默认 JWT 或外部认证（跨命名空间 Secret/Service 须配合 `ReferenceGrant`）。
  - `trustedJwtIssuers`：拦截租户路由私自替换为未受信任的 JWT 签发者（`PolicyLocked`）。
  - `requireUpstreamTls`、`requireUpstreamMtls`、`requireUpstreamPqc`：在全部已解析后端上强制要求加密上游 TLS（`BackendTLSPolicy`/`RoutePolicy`/注解）、上游 mTLS 客户端证书或混合后量子 TLS（`sslPqc=required`），违规即返回 `PolicyLocked`。
  - `approvedExceptions`：可审计的逐路由例外清单（`namespace`、`routeKind`、`routeName`、必填 `reason` 及可选 RFC3339 `expiresAt`）；过期例外自动失效并 fail-closed。状态字段上报 `accessBaselineEnforced`、`activeExceptions` 与 `expiredExceptions`。
  - **基线误删保护**：在 `Gateway` 上添加注解 `rgnix.io/require-security-policy: "true"`，即使 Gateway 级 `SecurityPolicy` 被误删或失效，所有路由也会 fail-closed 返回 `PolicyLocked`，避免静默失去安全底线。
- **`spec.mirrorBaseline`**：
  - 对**全部**影子流量路径（默认包含标准 Gateway API `RequestMirror`，`enforceOnGatewayApiMirrors: true`）强制执行目标白名单（`allowedTargetNamespaces`、`allowedTargetServices`）、不可绕过的敏感头剥离（`mandatoryStripHeaders`）、查询参数与 JSON 指针 fail-closed 脱敏（`redactQueryKeys`/`redactJsonPointers`）、`omitBody`、`requireHeaderAllowlist`、`requireReplacementIdentity` 以及 `X-Rgnix-Mirror-Classification`。状态字段上报 `mirrorBaselineEnforced`。

### 多副本 UDP 污点 Gossip 同步

启用带鉴权的 UDP Gossip 后，任一 Gateway 副本产生的污点升级、诱饵触发或应急解封可在毫秒内同步至全部兄弟副本：

```sh
rgnix gateway --gateway edge/edge-gw \
  --publish-service edge/edge-gw \
  --defense-gossip-bind 0.0.0.0:9443 \
  --defense-gossip-secret-file /etc/rgnix/gossip.key \
  --ebpf-ban-socket /run/rgnix-xdp-bans/ban.sock
```

- 从 32–4096 B 共享密钥派生域分离的 HMAC-SHA256 子密钥（UDP Gossip 与无状态金丝雀 Cookie 严格密钥隔离），并校验 ±60 s 防重放时间窗。
- 自动经 Kubernetes `EndpointSlice`/`Endpoints` 发现同组兄弟 Pod 并过滤自身 `POD_IP`；独立部署模式支持通过 `--defense-gossip-peers` 指定静态对端。
- 内置按源 IP（200 invalid/s）与全局（2,000 invalid/s，已知合法副本豁免）洪泛限流器，防止伪造 UDP 包耗尽 CPU。

---

## 独立 NGINX 风格配置

支持在 `http`、`server` 与 `location` 层级通过 `rgnix_defense_policy` 与 `rgnix_defense_mode` 挂载 JSON/YAML 策略文件；所有父/子级策略文件均纳入热加载监听：

```nginx
http {
    upstream app { server 127.0.0.1:8081; }
    upstream hp  { server 127.0.0.1:8082; }

    server {
        listen 8080;
        rgnix_defense_policy defense-gateway.json;

        location / {
            rgnix_defense_policy defense-route.json;
            proxy_pass http://app;
        }

        location /healthz {
            rgnix_defense_mode observe;
            return 200 "ok\n";
        }
    }
}
```

相对路径以主配置文件所在目录为基准。每次成功发布都会把策略文件内容纳入配置摘要。启用 `--history-dir` 后，重启和回滚使用归档的策略，原文件被修改或删除也不影响恢复。恢复后再次编辑原文件会触发热加载，发送 SIGHUP 可立即重新读取当前文件。升级前未归档策略内容的旧版本仍依赖原文件。

---

## RGL `sec.*` 内置函数（WAF 感知脚本联动）

RGL 脚本（`route.rgl`）可直接读取 L1 防御结果并编排定制化欺骗响应：

- `sec.score()` — 当前请求分 + 污点加成后的综合风险分（`i64`）
- `sec.trapped()` — 来源是否已进入陷阱状态（`bool`）
- `sec.has_tag("sqli")` — 判断是否命中指定规则或绕过标签（`sqli`、`xss`、`rce`、`decoy`、`canary`、`canary_replay`、`labyrinth`、`shadow_write`、`mcp_trap`、`graphql_trap`、`near_miss`、`kya_verified`、`multi_class`、`upload`、`trapped` 等）
- `sec.action()` — 生效动作字符串（`allow`、`observe`、`forensic_mirror`、`decoy`、`tarpit`、`honeypot`、`block`）
- `route.reply_with(status, content_type, body)` — 直接在 RGL 内返回定制合成响应

---

## CLI、MCP Server 与 SecOps AI Agent 插件

rgnix 提供统一的 `rgnix defense` CLI 与零依赖 stdio `rgnix mcp` Server，支持人机协同与 AI SecOps 自动化闭环：

### CLI 常用命令

```sh
# 离线 / 多文档 YAML 校验门禁（Schema、线性时间正则、锁定合并、ReferenceGrant、白名单零误报 + 攻击检出 + 可选写截断验证）
rgnix defense verify -f examples/security-policy-waf-honeypot.yaml \
  --corpus benign.json --attacks attacks.json --verify-cutoff

# 基于真实 HTTPRoute/GRPCRoute 或 OpenAPI 地形生成 0% 路径冲突的 AI 欺骗策略
rgnix defense scaffold --manifest gateway.yaml --target-kind Gateway --target-name edge-gw --namespace edge -o policy.yaml

# 审计 AI Agent 循环 6 类陷阱覆盖度、诱饵正文破绽词与真实路由冲突
rgnix defense audit-coverage -f policy.yaml --manifest gateway.yaml --min-percent 80

# 导出高置信度攻击者情报（支持 json|txt|stix|cloudflare|aws-waf|crowdsec|xdp-cidr）
rgnix defense export-intel --admin-url http://127.0.0.1:9090 --token-file token --format stix --min-level trapped

# 为内部合法 AI Agent / CI 签发绑定 Host 的 X-KYA-* 请求头
rgnix defense kya-sign --key-id ci-bot --secret-file kya.key --principal deploy-agent --scope read:api --method GET --host api.example.com --path /api/v1/items

# 查看本地策略或集群线上 SecurityPolicy
rgnix defense inspect --k8s-namespace edge --policy gateway-defense-baseline

# 原子写入或增量补丁（dry-run + CAS 并发校验 + 防降级守卫 + 审计原因）
rgnix defense apply --k8s-namespace edge --policy api-defense \
  -f candidate.yaml --expected-sha256 "$PREV_SHA" --reason "deploy-cve-canary" --dry-run
rgnix defense patch --k8s-namespace edge --policy api-defense \
  --ops patch.json --expected-sha256 "$PREV_SHA" --reason "add-minimal-exclusion"

# 等待多副本经 SecurityPolicy.status 收敛
rgnix defense wait --k8s-namespace edge --policy api-defense \
  --expected-sha256 "$NEW_SHA" --replicas 2

# 实时查看内存取证事件、高危污点源并执行应急解封 + XDP 解禁
rgnix defense events --admin-url http://127.0.0.1:9090 --token-file token --limit 50
rgnix defense taint list --admin-url http://127.0.0.1:9090 --token-file token --limit 50
rgnix defense taint clear --admin-url http://127.0.0.1:9090 --token-file token --ip 198.51.100.42
```

`status.observedDeclaredDigest` 标识 CLI 提交的防护配置。`status.observedDefenseDigest` 标识控制器补齐命名空间、加载 ConfigMap 正文并合并 Gateway 基线后的有效配置。两个命令都会检查当前代次。`defense apply --wait` 校验声明摘要，`defense wait` 可接受任一摘要。旧版 CRD 未保留声明摘要时，CLI 会在控制器确认当前代次后从线上 spec 计算声明摘要。

未启用 `--report-replicas` 时，Gateway 只能确认本机已发布。等待两个或更多副本时，请在各 Gateway 副本上启用 `--report-replicas`。控制器仅统计近期上报且配置摘要一致的就绪副本，并按 Pod UID 去重。

### MCP 工具与 `rgnix-waf-defense` Agent 插件

`rgnix mcp` 默认仅暴露 8 个只读安全工具；仅在显式开启 `--enable-defense-write`（并配合命名空间/文件白名单与固定历史目录）后才开放 4 个写入工具。自 `v2.2.1` 起，访问管理端 API 的工具必须由服务端通过 `--admin-url`（`RGNIX_MCP_ADMIN_URL`）、`--admin-token-file`（`RGNIX_MCP_ADMIN_TOKEN_FILE`）与可选 `--admin-ca-file`（`RGNIX_MCP_ADMIN_CA_FILE`）固定（未固定或失配则 fail-closed），读取本地文件路径必须落在 `--read-root`（`RGNIX_MCP_READ_ROOT`）符号链接安全根目录内或精确匹配 `--allowed-defense-files`（内联 YAML/JSON 载荷始终可用）。此外，`rgnix_defense_rollback` 使用 `emergency_observe: true` 需要显式开启 `--allow-downgrade`，K8s 写入工具会在读取集群对象前先行校验命名空间白名单：

| 工具名 | 权限 | 用途 |
| :--- | :--- | :--- |
| `rgnix_defense_inspect` | 只读 | 查看 K8s `SecurityPolicy` 或独立策略文件及合并后摘要 |
| `rgnix_defense_verify` | 只读 | Schema、线性正则、锁定合并、零误报、可选 `verify_cutoff` 验证并生成最小 `suggested_exclusions` |
| `rgnix_defense_wait` | 只读 | 基于 `SecurityPolicy.status` 等待多副本收敛 |
| `rgnix_defense_taint_list` | 只读 | 查询线上实时污点榜与 Gossip 节点数 |
| `rgnix_defense_events` | 只读 | 从内存 `ForensicRing` 查询最近脱敏取证事件 |
| `rgnix_defense_scaffold` | 只读 | 基于 `HTTPRoute`/OpenAPI 地形生成零冲突 AI 欺骗策略 |
| `rgnix_defense_audit_coverage` | 只读 | 审计 AI Agent 陷阱覆盖度、隐蔽性破绽词与路由冲突 |
| `rgnix_defense_export_intel` | 只读 | 从固定管理端导出确认攻击者情报（STIX/Cloudflare/AWS WAF/CrowdSec/XDP CIDR） |
| `rgnix_defense_apply` | 写入（`--enable-defense-write`） | K8s Server-Side Apply / 原子文件写入（含 CAS、dry-run 与防降级守卫） |
| `rgnix_defense_patch` | 写入（`--enable-defense-write`） | 类型化增量补丁（`upsert_rule`、`add_exclusion`、`set_ruleset_mode` 等） |
| `rgnix_defense_rollback` | 写入（`--enable-defense-write`） | 回滚至上一校验快照（内容寻址完整性校验 + 固定 `history_dir`）或紧急切换 `observe` |
| `rgnix_defense_taint_clear` | 写入（`--enable-defense-write`） | 应急解封误杀 IP（同步广播 Gossip 清理、XDP `DELETE /v1/bans` 并重置响应反馈桶） |

可移植 AI Agent 插件位于 [`rgnix-waf-defense`](../.agents/plugins/rgnix-waf-defense/README.md)（发行包 `rgnix-waf-defense-plugin.tar.gz`），兼容 Antigravity、Claude Code、Cursor 与 Codex CLI。

---

## 可观测性、告警与 Grafana 看板

- **Prometheus 指标：** 新增 10 项低基数 `rgnix_defense_*` 指标，详见[运维指标](metrics.md)（评估计数、规则命中、评估耗时直方图、污点条目数与驱逐数、Tarpit 并发与溢出、蜜罐降级、XDP 封禁、取证丢弃、Gossip 收发包及响应反馈触发）。
- **Helm `PrometheusRule`：** 通过 `--set metrics.defensePrometheusRule.enabled=true` 一键启用内建 WAF/蜜罐、新鲜度与 Gossip 告警规则（`RgnixDefenseBlockSpike`、`RgnixDefenseHoneypotFallbackActive`、`RgnixDefenseXdpBanStorm`、`RgnixDefenseGossipInvalidPackets`、`RgnixRateLimitGossipDegraded`、`RgnixFleetNotConverged`、`RgnixSecurityPolicyWatchStale`）。
- **按需启用配置新鲜度 Fail-Closed（`spec.freshness`）：** 在 `SecurityPolicy` 中配置 `freshness: { maxStaleSeconds: 60, onStale: failClosed }`（Gateway 锁定基线强制单调继承），当 `SecurityPolicy` watch 连续失联超过 `maxStaleSeconds` 时对命中路由返回 HTTP `503`（递增 `rgnix_stale_policy_rejections_total`），详见[多副本配置发布状态](publication.md)。
- **Grafana 看板：** 直接导入仓库内置看板 [`charts/rgnix/dashboards/defense-waf-honeypot.json`](../charts/rgnix/dashboards/defense-waf-honeypot.json)。
- **取证 OTLP 日志与内存环形缓冲区：** `forensic.maxBodyPreviewBytes` 默认为 **`0`（按需显式开启）**，避免请求体凭据意外落盘或上送。在非显式开启 `captureCredentials: true` 时，自动脱敏敏感请求头（`authorization`、`cookie`、`token`、`secret`、`api-key`、`password` 等）、经两轮百分号解码校验的敏感查询参数键（`access_token`、`api_key`、`password`、`secret`、`jwt`）、JSON/Form/Multipart/Raw 请求体预览以及命中规则的敏感样本。
- **XDP 内核态联动封禁与解禁：** 配合 [XDP 报文策略](xdp.md) 与 `--ebpf-ban-socket`（`RGNIX_EBPF_BAN_SOCKET`），将 `Gateway` 作用域 L3 封禁下推至 eBPF XDP 内核层，并在 `rgnix defense taint clear` 时同步解禁。
- **可配置容量与 IPv6 污点粒度：** 支持通过 `--forensic-ring-capacity`（`RGNIX_FORENSIC_RING_CAPACITY`）调整内存取证环容量、通过 `RGNIX_DEFENSE_TAINT_IPV6_PREFIX`（`48..=128`，默认 `64`，设为 `128` 可按单个 IPv6 主机独立追踪）调整 IPv6 污点前缀，以及通过 `RGNIX_WAF_MAX_*`、`RGNIX_DEFENSE_CANARY_PREFIX` / `RGNIX_DEFENSE_CANARY_COOKIE` 定制 WAF 上限与金丝雀标识。
