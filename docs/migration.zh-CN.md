# 迁移工具

所有命令均用于离线准备，不会应用 Kubernetes 资源或替换运行中的服务，也无法证明流量行为与现有 NGINX 部署一致。仅在没有阻断问题时写入候选文件，不覆盖已有输出。JSON 报告写至标准输出，失败时退出码非零。

## 评估 NGINX 并生成候选配置

```sh
rgnix migrate nginx -c /etc/nginx/nginx.conf > report.json
rgnix migrate nginx -c /etc/nginx/nginx.conf \
  --accept-process-differences -o /tmp/rgnix.conf > report.json
rgnix check -c /tmp/rgnix.conf
```

扫描器展开 include，列出指令和源码位置，一次报告所有不支持的指令。最后由 rgnix 实际使用的解析器和编译器验证候选配置，此时仍可能发现不支持的参数形式。

`--accept-process-differences` 显式允许省略 user、worker_processes 和 worker_connections 等 NGINX 进程及事件指令。请单独配置 rgnix 线程数、容器限制和操作系统文件描述符上限。报告逐一列出省略的指令。此选项不会丢弃不支持的路由、安全或缓存指令。

候选配置会展开 include，将文件路径改写为基于原主配置目录的路径，并显式指定原有默认 `html` 根目录。部署时仍需保留这些依赖文件。支持的缓存和响应缓冲指令会保留，目录路径仍相对于原配置。请结合 Hyper 的[缓存与缓冲边界](proxy-cache.md)和[兼容矩阵](compatibility.md)，检查 proxy_pass URI 替换、头字段继承及文件处理行为。

## 从标准 Ingress 迁移到 Gateway API

```sh
kubectl -n app get ingress,service -o yaml > ingress-and-services.yaml
rgnix migrate ingress -f ingress-and-services.yaml \
  --gateway-class edge --gateway-name edge --namespace app \
  --emit-policy-crd -o gateway-candidate.yaml > migration-report.json
```

接受多文档 YAML、JSON 对象及 Kubernetes List。使用命名端口时输入必须包含对应 Service 清单。数字端口无需访问集群。输出包含一个 GatewayClass、每个输入命名空间一个 Gateway 和相应 HTTPRoute。设置 `--emit-policy-crd` 后，还会按需输出类型化的 [`RoutePolicy`](route-policy.md) 对象。应用这些对象前先安装 RoutePolicy CRD。引用的 Service、Secret 和插件 ConfigMap 仍需单独提供。

可转换的 `ingress-nginx` 高频注解包括：
- **重写、正则与跳转**：`rewrite-target`（无捕获组）、`use-regex`、`ssl-redirect` / `force-ssl-redirect`、`permanent-redirect` / `temporal-redirect`
- **认证与访问控制**：`auth-url` + `auth-response-headers`（转换为 `externalAuth`）、`whitelist-source-range`
- **限流、并发与超时**：`limit-rps` / `limit-rpm` / `limit-burst-multiplier`、`limit-connections`、`proxy-body-size`、`proxy-connect/read/send-timeout`
- **声明式 CORS**：`enable-cors`、`cors-allow-origin/methods/headers/credentials`、`cors-expose-headers`、`cors-max-age`（转换为原生 `RoutePolicy.spec.cors` 或 Gateway `CORS` 过滤器）
- **灰度与会话保持**：`canary` + `canary-weight` / `canary-by-header` / `canary-by-cookie`（同清单内自动合并到主 `HTTPRoute` 的权重与 Header 匹配规则）、`affinity: cookie` + `session-cookie-name`、`load-balance`、`upstream-hash-by`
- **上游协议、重试与自定义头**：`backend-protocol`（HTTP/HTTPS/GRPC/GRPCS）、`proxy-ssl-name` / `proxy-ssl-secret`、`proxy-next-upstream*`、`proxy-request-buffering`、`custom-headers` / `proxy-set-headers`（解析同清单 ConfigMap）
- **WAF / ModSecurity**：`enable-modsecurity`、`enable-owasp-core-rules`、`modsecurity-snippet`（自动生成配套 `rgnix.io/v1beta1` `SecurityPolicy` CRD）

## 从 ModSecurity / Coraza 规则迁移至 `SecurityPolicy`

```sh
rgnix migrate modsec -f crs-custom.conf \
  --name api-waf --namespace prod \
  --target-kind HTTPRoute --target-name api-route \
  --enable-owasp-defaults -o security-policy.yaml > modsec-report.json
rgnix defense verify -f security-policy.yaml --corpus benign.json --attacks attacks.json
```

支持解析 `SecRuleEngine`、`SecAction`（`paranoia_level` / `inbound_anomaly_score_threshold`）、`SecRule`（`@rx`/`@pm`/`@contains`/`@streq`/`@beginsWith`/`@endsWith`/`@detectSQLi`/`@detectXSS`/`@ipMatch`）、`SecRuleRemoveById` 与 `SecRuleUpdateTargetById`，自动校验线性时间 Rust 正则并通过 `DefensePolicy` Schema 自检，对未解析的 `Include`、未闭合引号（`blocker`）、不支持的 PCRE 回溯语法或响应阶段（phase 3/4）规则在 JSON 报告中逐行标出；传入 `--allow-partial` 可在存在阻塞项时仍写出已转换策略供渐进评审。

切流前请对照源部署复核候选清单。转换器处理上述注解，并按兼容性规则报告其余注解。存在冲突的源路由，或默认与无主机名的回退规则重叠时，无法在新资源中可靠复现创建顺序及回退优先级，因此会阻止转换。生成的路由名称含源标识摘要，避免截断后重名。

每个生成的 Gateway 都需部署与其绑定的数据面。请等应用 Service、TLS 和授权依赖就绪后再引流，详见 [Gateway 部署](gateway-api.md)。

## 对比请求样本

```json
[
  {"host":"app.example.test","path":"/api/items?q=1"},
  {"method":"POST","host":"app.example.test","path":"/api/items","headers":{"content-type":"application/json"},"body":"{\"tenant\":\"canary\"}"}
]
```

```sh
rgnix migrate compare --before old-rgnix.conf --after candidate.conf \
  --requests requests.json > comparison.json
```

两份文件都必须是有效的 rgnix 配置。对比复用现有的认证、限流准入和 RGL 模拟器，支持认证测试数据。结果会先规范化，再排除自动生成的路由标识。出站敏感头字段仍会脱敏，因此不能用于证明这些值相等。上游响应行为、时序、真实外部认证及 NGINX 实际语义需通过运行时差异测试验证。请求样本文件最大 4 MiB，最多 1,000 个用例，单次模拟限制仍然适用。

Hyper 文件模式支持请求缓冲和重试指令。迁移配置目录时会保留原 `client_body_temp_path`，包括配置包中的表示，详见[请求策略](proxy-request.md)。
