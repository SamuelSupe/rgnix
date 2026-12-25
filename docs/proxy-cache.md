# 代理响应缓存与缓冲

代理缓存和缓冲适用于下游 HTTP/1.1、HTTP/2 和可选的 HTTP/3。缓存默认关闭。独立文件模式默认开启响应缓冲，Ingress 和 Gateway 默认使用流式转发。

```nginx
http {
    proxy_cache_path /var/cache/rgnix/api levels=1:2 keys_zone=api:10m
                     max_size=1g inactive=10m use_temp_path=off;
    proxy_temp_path /var/cache/rgnix/temp;
    proxy_buffers 8 4k;
    proxy_max_temp_file_size 64m;

    server {
        listen 8080;
        location /api/ {
            proxy_pass http://127.0.0.1:9001;
            proxy_cache api;
            proxy_cache_key "$scheme$host$request_uri";
            proxy_cache_valid 200 302 30s;
            proxy_cache_valid 404 5s;
            proxy_cache_lock on;
            proxy_cache_lock_timeout 5s;
            proxy_cache_bypass $http_x_refresh;
            proxy_no_cache $upstream_http_x_private;
            proxy_cache_use_stale error timeout http_502 http_503 http_504;
            add_header X-Cache $upstream_cache_status always;
        }
        location /events/ {
            proxy_pass http://127.0.0.1:9001;
            proxy_buffering off;
        }
    }
}
```

目录须可由运行用户写入。容器应挂载专用可写卷。缓存目录由一个 rgnix 进程独占，进程内各 worker 共用索引、回源锁和磁盘预算；不同 Pod 应使用各自的目录，不能共用一个缓存目录。缓存不是分布式配额或集群共享状态。

## 配置与继承

除 `proxy_cache_path` 只能在 `http` 使用外，下表指令均支持 http/server/location，并继承未覆盖的外层值。不支持的参数直接报错。

| 指令 | 支持范围及默认值 |
|---|---|
| `proxy_buffering on\|off` | 默认 on；上游 `X-Accel-Buffering: yes/no` 可覆盖。不会等待完整响应才发送首部 |
| `proxy_buffers NUMBER SIZE` | 默认 8 4k；数量 2..1024，每块 1k..1m，总内存预算最多 64m |
| `proxy_max_temp_file_size SIZE` | 默认 1g，0 禁止响应临时文件；范围 0..1g。达到上限后恢复背压，仍可传送更大的响应 |
| `proxy_temp_path PATH` | 固定目录，默认系统临时目录；暂不支持目录层级参数 |
| `proxy_cache_path PATH keys_zone=NAME:SIZE ...` | 支持 `levels`、`max_size`、`inactive` 和 `use_temp_path=off`；zone 名唯一、路径唯一。默认 max_size=1g、inactive=10m；keys_zone 为 8k..256m，max_size 至少 128k |
| `proxy_cache NAME\|off` | 默认 off；固定 zone 名 |
| `proxy_cache_key TEMPLATE` | 默认模板为 `$scheme$proxy_host$request_uri`，按下述规则处理上游 Host 与 URI。自定义模板支持请求变量，展开后最多 8 KiB |
| `proxy_cache_valid [STATUS ...\|any] TIME` | 无默认有效期。省略状态时应用于 200、301、302；支持 ms/s/m/h/d。内层有声明时替换继承的整组，当前层多条合并 |
| `proxy_cache_bypass VALUE...` | 任意值非空且不等于 `0` 则跳过读取；响应仍可写入缓存 |
| `proxy_no_cache VALUE...` | 同样的真假规则，只禁止写入，不阻止读取已有缓存；另支持 `$upstream_http_NAME` 响应变量。条件整组覆盖继承，同层多条合并 |
| `proxy_cache_lock on\|off` | 默认 off；开启后同一主键一次只有一个填充者，其他请求等待后重新查找对应 Vary 版本 |
| `proxy_cache_lock_timeout TIME` | 默认 5s，范围 0..60s；超时请求直接回源且不发布缓存 |
| `proxy_cache_use_stale ...\|off` | 默认 off；支持 error、timeout、http_500/502/503/504/403/404/429；仅在未发出响应首部时回退 |

`keys_zone` 在这里限制按序列化元数据及固定开销计费的进程内索引，不是 NGINX 的跨进程共享内存格式。`max_size` 同时约束已提交文件与并发填充预留空间；每个填充先预留 64 KiB 元数据和 8 字节尾标，接近单区上限的对象会放弃缓存。活跃读取会固定其文件并计入磁盘预算，该版本仍有读者时暂缓替换；压力下按最近访问时间淘汰无读者文件；过期条目只在 inactive 期限内可用于显式 stale 回退；物理删除在容量压力和重启扫描时执行。索引操作会扫描有界条目，尚未做大规模缓存区吞吐资格验证。

缓存文件采用 SHA-256 文件名和 rgnix 自身格式，不能直接复用 NGINX 的缓存文件。`levels` 仅决定目录布局；缓存填充始终在所属缓存目录完成，因此不接受 `use_temp_path=on`。SIGHUP 重载会复用同一路径的缓存区。只有发布成功后，新的 `max_size`、`keys_zone` 容量和 `inactive` 才生效，缩容可能触发淘汰。被拒绝的配置不会调整旧区容量或淘汰其条目。更改 `levels` 仍需重启。重启会扫描缓存文件、验证元数据及完整长度、清理遗留填充文件，并重新应用容量限制。重启后的 inactive 判定以文件最后修改时间为基准，运行期间的访问时间不持续写回磁盘。

## 主机名与缓存键

使用默认模板时，rgnix 按协议、代理目标和改写后的请求 URI 查找缓存。从 v1.0.4 起，Gateway 保留的主机名、`URLRewrite` 指定的主机名或 `proxy_set_header Host $host;` 传给上游的主机名与代理目标不同时，默认键还包含转为小写的上游 Host。例如，`a.example.com` 和 `b.example.com` 访问同一 Service 的 `/catalog` 时，保留各自主机名的请求会分别回源并缓存。升级后这些请求可能首次未命中。

使用其他自定义模板时，rgnix 只展开模板中的变量。若按入口域名区分内容，可像上方示例一样加入 `$host`。多个后端共用缓存区时，还应保留 `$proxy_host` 以区分代理目标。

读写路由可以使用不同的入口域名或路径。例如，GET `/read-item` 和 POST `/write-item` 都转发到同一后端的 `catalog.test/item` 时，即使写路由设置了 `proxy_cache off;`，成功写入仍会使对应的 GET 缓存失效。下一次读取会重新回源。写入返回 4xx 或 5xx 时保留已有缓存。

普通反向代理未显式设置 Host 时，失效索引使用实际发送的 `$proxy_host`。如果 `proxy_set_header Host` 的值展开为空，传输层会用最终选中的上游端点地址补齐 Host，失效索引也使用该地址。旧版本可能按入口域名为这类条目建立索引，磁盘元数据只保留摘要，升级时无法可靠区分。若使用自定义缓存键并通过不同入口域名写入同一资源，升级时可为受影响的缓存区切换到空目录，避免继续命中旧条目。

## 可观察行为与安全边界

缓存文件按不可变代次发布，避免并发更新把旧首部与新正文拼接。即使较新的填充结果已被淘汰，仍在回源的旧请求也不能重新发布被取代的内容。运行期间，各 worker 的内存命中和文件命中共享每个变体的最近访问时间，`inactive` 从最近一次访问起算。

缓存只存储完整的 GET 响应。HEAD 可以读取已缓存的 GET，HEAD 未命中时直接回源且不填充。POST、带请求体的 GET、升级和隧道不缓存。原始请求或改写后的上游请求含有 Range、条件请求首部、Authorization、Cookie、请求 no-cache/no-store 时均跳过缓存读写。启用 JWT、外部认证或客户端证书的路由也会跳过缓存，无需额外声明 bypass/no_cache。

响应 `Set-Cookie`、`Cache-Control: private/no-store/no-cache`、`Vary: *`、206/204/304、SSE、gRPC、显式或实际 trailers 均不发布。其他 Vary 字段按移除逐跳首部并应用请求头改写后的值保存独立版本。完整新响应改变或移除 Vary 字段时，同一主键下不兼容的旧规则立即停止匹配。若旧文件仍在传输，会先移除其磁盘元数据以阻止重启恢复，保留在途读取所需的正文并暂缓新版本发布。旧文件在最后一个读者释放前仍计入磁盘预算。

源站 Cache-Control 的 s-maxage 优先于 max-age，其次是 Expires。计算剩余有效期时取 Age 与 Date 推算出的响应年龄中的较大值。即使没有 Date，Expires 也会扣除 Age。X-Accel-Expires 可直接指定有效期，`X-Accel-Expires: 0` 禁止缓存。未声明有效期的响应不会因开启 proxy_cache 而永久缓存。

认证、访问控制、租户与请求预算、请求插件在读取缓存之前运行；响应插件、add_header、压缩在缓存命中后仍按当前请求执行。缓存保存上游的原始响应，gzip/Brotli 不会污染另一种编码的命中。HIT 不计为上游请求或灰度成功样本；STALE 保留上游失败统计及传输故障隔离。命中不需要选择可用端点，也不向业务上游或镜像后端发送请求。

`$upstream_cache_status` 支持 MISS、HIT、BYPASS、EXPIRED、STALE，可放在 add_header 中。HIT/STALE 携带计算后的 Age。缓存响应头在填充或恢复时完成解析，各请求克隆后再修改，避免压缩等处理污染共享响应头。X-Accel-Buffering 和 X-Accel-Expires 控制首部不向客户端透传。示例采用 NGINX 默认 key 的显式变体；业务应确保同一 key 的响应允许共享，且源站正确声明 Vary。

Linux 明文 HTTP/1.1 的 GET 缓存命中与 STALE 交付在未配置压缩时复用 sendfile，只发送正文长度，缓存元数据尾部不会进入网络；读者保护延续至传输完成或取消。TLS、HTTP/2、HTTP/3 和压缩路由继续流式发送。

缓冲以有界内存队列提前读取上游；内存不足时写入受限临时文件，之后恢复背压。磁盘写入与读出块最多 64 KiB，最后一块按剩余临时文件额度截断；它们独立于 proxy_buffers 的内存块大小。队列描述符、当前上游帧与正在交付的读出块还会占用额外内存，因此 proxy_buffers 不代表进程 RSS 上限。关闭缓冲或收到 X-Accel-Buffering: no 时保持流式转发，也不填充新缓存；已有缓存仍可读取。WebSocket/CONNECT 保持独立隧道路径。

缓存填充使用至多 64 KiB 写缓冲合并较小的上游帧，完整正文、元数据和尾标全部写出后才发布；该缓冲额外占用每个填充最多 64 KiB 内存。等待回源锁和回源期间不固定过期文件，避免等待者阻止刷新；仅在实际需要 stale 回退时重新查找和固定仍可用的表示，期间已被淘汰的文件无法再用于回退。

Unix 响应临时文件在创建独立读写句柄后立即 unlink，进程被强制终止也不会留下此类文件。取消或超时会停止读取任务并释放临时文件、填充预留空间与回源锁；不完整响应不会成为命中。缓存写入失败会放弃填充并继续响应转发。响应缓冲临时文件 I/O 失败会终止该响应。上游空闲超时和 Gateway 绝对期限继续生效，缓存/队列等待不会重置绝对期限。stale 不会绕过 Gateway 的总期限。

## Kubernetes 配置与验证 { #本轮范围 }

请求体磁盘缓冲及安全重试见[请求策略](proxy-request.md)。控制器配置 `--cache-dir`（Helm 对应 `storage.cache.enabled=true`）后，Ingress 可用 `rgnix.io/proxy-cache-*` 注解开启磁盘缓存，Gateway 路由可用这些注解或 [RoutePolicy](route-policy.md) 的 `spec.cache`。显式启用缓冲时，有缓存卷的路由可使用卷内的临时文件；无缓存卷时使用有界内存与背压。响应侧尚不支持 proxy_buffer_size 首部尺寸语义、proxy_busy_buffers_size、proxy_temp_file_write_size、后台刷新、304 重新验证、purge、min_uses、缓存 POST、自动 HEAD→GET、切片缓存、stale-if-error/stale-while-revalidate 首部，以及 NGINX 缓存文件兼容。

验证脚本：

```sh
cargo test --locked --features http3 --lib
python3 scripts/cache_buffering.py target/debug/rgnix --http3 --output results.json
# 本机 NGINX 对照；同样使用测试创建的独立配置与上游。
python3 scripts/cache_buffering.py /usr/sbin/nginx --nginx --output nginx-results.json
```

HTTP/3 脚本依赖见 `scripts/requirements-protocols.txt`。NGINX 对照覆盖两者共同的 HTTP/1/2 子集；rgnix 的额外保守旁路、配置检查与 HTTP/3 检查单独记录。该验证不构成性能对等、24 小时长测或多 Pod 缓存资格证明。

参考：[NGINX proxy 模块](https://nginx.org/en/docs/http/ngx_http_proxy_module.html)。
