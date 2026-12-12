# 请求体缓冲与安全重试

独立文件模式默认启用请求体缓冲，并在符合条件的传输错误和超时后尝试其他上游地址。Kubernetes Ingress 和 Gateway 路由默认流式转发，请求不自动重试。Ingress 可使用 `rgnix.io/proxy-request-buffering`、`rgnix.io/proxy-next-upstream` 等注解。Gateway 路由同样支持注解或 [RoutePolicy](route-policy.md) 的 `spec.request`，安装的 HTTPRoute CRD 如包含 `rules[].retry`，即可使用原生重试。Gateway API v1.6.1 标准 CRD 不包含该字段。启用磁盘缓冲时，为控制器提供可写目录（`--upload-temp-dir` 或 Helm `storage.uploadTemp.enabled=true`）。

```nginx
http {
    client_max_body_size 32m;
    client_body_buffer_size 16k;
    client_body_temp_path /var/cache/rgnix/uploads;
    upstream app {
        server 127.0.0.1:9001;
        server 127.0.0.1:9002;
    }
    server {
        listen 8080;
        location /uploads/ {
            proxy_pass http://app;
            proxy_request_buffering on;
            client_body_timeout 10s;
            rgnix_client_body_total_timeout 30s;
            proxy_next_upstream error timeout http_502 http_503 http_504;
            proxy_next_upstream_tries 2;
            proxy_next_upstream_timeout 3s;
        }
        location /stream/ {
            proxy_pass http://app;
            proxy_request_buffering off;
            proxy_next_upstream off;
        }
    }
}
```

可运行配置见 [request-buffering.conf](../examples/request-buffering.conf)。请求体目录和响应缓冲的 `proxy_temp_path` 独立；容器须提供可写路径。

## 指令与继承

均支持 http/server/location；内层未声明时继承。重试条件整组覆盖，不与外层合并。

| 指令 | 默认值与边界 |
|---|---|
| `proxy_request_buffering on\|off` | 文件模式默认 on，完整接收后才选择/连接上游；off 立即流式转发 |
| `client_body_buffer_size SIZE` | 默认 16 KiB，0..64 MiB；超过逻辑内存阈值时将完整正文写入临时文件。当前帧、文件 I/O 和重放读块另占内存，不是 RSS 上限 |
| `rgnix_client_body_total_timeout TIME` | 每条路由接收完整请求体的绝对时限，默认 0（关闭），允许 0 到 24h。内层可设 0 关闭继承的时限 |
| `client_body_temp_path PATH` | 默认系统临时目录；固定目录，相对主配置目录，按需创建。暂不支持变量或 NGINX 目录分层参数 |
| `proxy_next_upstream CONDITIONS...` | 默认 error timeout；支持 invalid_header、http_500/502/503/504/403/404/429、non_idempotent、off。off 必须单独使用 |
| `proxy_next_upstream_tries N` | 默认 0，表示不额外限制；包含首次尝试。范围 0..1024，同一请求不重复尝试同一地址，总数还受初始端点数量和 1024 上限约束 |
| `proxy_next_upstream_timeout TIME` | 默认 0，不额外限制；使用 ms/s/m 或无单位秒。限制开始后续尝试的时间窗，从第一次选择端点计时，不按尝试重置 |

`proxy_next_upstream_timeout` 与 NGINX 一样不代替正在进行的 connect/read/write 超时：在窗口内开始的一次尝试仍可按其自身超时结束。Gateway request/backendRequest 的绝对期限覆盖所有尝试及响应交付，不会因重试续期。该额外时间窗只限制尝试阶段，不成为成功响应正文的新交付期限。

## 缓冲与协议

- 认证、路由预算和请求插件先运行；随后完整接收代理请求体，避免慢速上传提前占用业务上游。RGL prefix/full 检查的预读帧合并回同一正文，客户端字节配额及指标只计算一次。
- `client_max_body_size` 继续约束完整解码后的正文，默认 1 MiB，0 表示不设大小上限。按实例设置的 `--max-upload-temp-bytes` 另行约束所有在途请求临时文件的总正文长度。
- chunked 请求在缓冲后按完整正文转发；实际请求 trailers 保留，有 trailers 时使用允许携带它们的上游 framing。100 Continue 在读客户端正文时由下游协议处理，原始 Expect 不再传给业务上游。
- 文件通过匿名临时文件保存，Unix 上不会留下命名文件；取消、客户端 reset、超时和结束时释放。创建/写入/重放失败不切换上游继续重试。文件读写放在阻塞工作线程，重放使用独立逻辑偏移，避免旧尝试与新尝试混读。
- HTTP/1、HTTP/2 和可选 HTTP/3 共用此实现，支持 HTTP/1、HTTPS、HTTP/2/h2c 上游。gRPC 媒体类型识别不区分大小写，例如 `Application/GRPC+proto` 也会保持流式，避免阻塞双向流。WebSocket 与 CONNECT 不进入完整请求体缓冲和 HTTP 重试循环。
- 单请求的上游首部、路径、认证和插件决策准备一次；不会因尝试次数重复执行插件。响应钩子只处理最终选中的响应。镜像仍是尽力而为，与首次发送关联，不因主请求重试再次发送。

## 上传时限与临时文件总量

在 `/uploads/` 示例中，连续 10 秒未读到正文或接收正文累计达到 30 秒都会返回 **408**。总时限从认证、准入完成后进入正文处理时起算，覆盖 RGL 预读和后续接收；收到新数据不会续期。请求体收齐后停止计时，文件重放、上游处理和响应交付使用各自的期限。h2c Upgrade 的初始正文在协议切换前使用匹配路由的时限。流式上传也遵守总时限，上游可能已经收到部分正文；已提交响应后发生的超时会中止尚在传输的正文。CONNECT 隧道使用独立的读写超时。

例如用 `rgnix serve -c examples/request-buffering.conf --max-upload-temp-bytes 256m` 给一个进程设置 256 MiB 配额。参数接受字节数或 k/m/g 后缀，默认 0（不限）。所有 worker、路由、临时目录及热重载前后仍在处理的请求共享此额度。内存中的小请求不消耗额度；首次落盘时计入整个正文前缀，每次追加前预留新增字节。额度不足立即返回 **503**（`Retry-After: 1`），该缓冲请求不会接触业务上游，也不计为后端或灰度失败；可从 `rgnix_rejected_requests_total{budget="upload_temp_bytes"}` 查看拒绝次数。取消、超时、写失败和正常结束均在最后一个持有者关闭文件时归还额度；同一文件的重试重放只计一次。该额度按匿名文件的逻辑长度计量，响应缓冲、文件系统元数据和其他进程的用量另计。

Ingress/Gateway 可用注解 `rgnix.io/client-body-total-timeout: "30s"`；Gateway RoutePolicy 也可设置 `spec.timeouts.clientBodyTotal: 30s`。控制器使用同一 `--max-upload-temp-bytes` 参数，Helm 对应 `storage.uploadTemp.maxBytes`。

## 重试安全边界

1. 只在最终响应尚未接受并交付时切换；接受成功响应后发生的正文截断或超时不重试。已转发 102/103 提示时也保守地停止切换。
2. 默认允许 GET/HEAD/OPTIONS/PUT/DELETE/TRACE 重放。POST/PATCH/LOCK 及未知扩展方法在请求可能已发送后不重试；连接建立失败且尚未发送请求时仍可切换。显式 `non_idempotent` 才允许重放非幂等请求，业务需能承担重复执行；不自动推断 Idempotency-Key 的业务含义。
3. 关闭缓冲时，只有未消费正文或 trailers 的请求才能切换。选定下一端点时即移交读取权，退避期间到达的正文留给下一次尝试。流一旦开始消费，`non_idempotent` 也不能使其重放。
4. 在同一后端组内转移并发许可，优先选择未尝试的健康地址，并发上限为 1 时也能切换。只有原生 `HTTPRoute.rules[].retry` 针对响应状态码的重试可在没有其他可选地址时复用已尝试的健康地址。文件指令、注解、RoutePolicy 和传输错误重试均要求未尝试的地址。重试不会跨灰度版本或 Gateway backendRef。
5. 传输错误、超时、无效上游首部按端点计失败。文件指令、注解和 RoutePolicy 显式配置的 HTTP 500/502/503/504/429 也计失败，403/404 不作为端点故障。原生 `HTTPRoute` 的重试状态码本身不会触发端点摘除。逻辑请求和灰度统计只结算一次，上游耗时和传输错误保留各失败尝试的记录，trace 保留一个逻辑上游 span。
6. 客户端断流、大小超限、客户端读超时及本地请求文件错误不重试。Gateway 总期限耗尽时返回受限交付预算内的 504，缓存 STALE 不能绕过它。

保留的配置差异包括便携的 16 KiB 默认内存阈值、1024 次上限、未知方法的保守分类，以及 `client_body_temp_path` 暂不支持层级参数。重试在同一请求的生命周期内完成。进程重启后不会继续该请求，重复请求也不会自动去重。

## 验证

初次实现的 OrbStack 构建、回归结果和测试范围见[历史验证报告](archive/validations/validation-request-buffering-retry-2026-10-26.md)。

```sh
cargo test --locked --features http3 --lib
cargo build --locked --features http3 --example gateway_deadlines
python3 scripts/request_buffering.py target/debug/rgnix --http3 \
  --fixture target/debug/examples/gateway_deadlines --output results.json
python3 scripts/request_buffering.py /usr/sbin/nginx --nginx --output nginx-results.json
```

HTTP/2/3 依赖沿用 `scripts/requirements-protocols.txt`。NGINX 对照只检查共同契约：NGINX 1.28.0 的请求体空闲超时可能直接关闭连接，rgnix 返回 408；请求 trailers、未知方法、资源预算与 Gateway 期限另作 rgnix 检查。默认缓冲和失败切换会改变磁盘、内存、吞吐与尾延迟，旧容量测试不能作为这一版的资格证明。

参考：[NGINX proxy](https://nginx.org/en/docs/http/ngx_http_proxy_module.html#proxy_next_upstream)、[请求体缓冲](https://nginx.org/en/docs/http/ngx_http_core_module.html#client_body_buffer_size)。
