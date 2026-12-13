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

可转换的 `ingress-nginx` 注解包括不含捕获变量的 `rewrite-target`、`proxy-body-size`、`proxy-connect/read/send-timeout`、`whitelist-source-range` 和 `ssl-redirect`。转换时会明确提示复核。未知或未映射的安全及认证注解（如 `nginx.ingress.kubernetes.io/auth-url`）会阻止转换，避免无提示地丢失保护。Ingress 通配主机名也会阻止转换，因为 Gateway 通配符可以授权更深层的子域。ImplementationSpecific 将采用 rgnix 的路径段前缀语义，并提示复核。目标 Gateway 绑定已替代类选择，因此移除旧 ingress.class 注解。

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
