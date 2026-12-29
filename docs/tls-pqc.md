# 混合后量子 TLS

rgnix 1.0 的官方 Linux 二进制和容器使用 Debian 13 与动态链接的 OpenSSL 3.5 LTS。HTTP/1.1 和 HTTP/2 的 TLS 使用 OpenSSL，HTTP/3 使用 rustls 与 AWS-LC。这里的 PQC 指 TLS 密钥交换，现有 RSA 或 ECDSA 证书仍可使用。

| 模式 | 行为 |
| --- | --- |
| `on`（缺省） | 优先使用 `X25519MLKEM768` 和 `SecP256r1MLKEM768`，兼容仅支持经典 ECDHE 的对端。 |
| `required` | 只允许含 PQC 的密钥交换组，要求 TLS 1.3。底层缺少所需组时拒绝配置，对端无共同组时握手失败。 |
| `off` | 只启用经典密钥交换组。 |

## 配置

- 独立模式在 `http` 或 `server` 设置 `ssl_pqc` 和 `ssl_ecdh_curve`。同一 TLS 监听地址上的站点必须使用一致的策略。HTTPS 回源在 `http`、`server` 或 `location` 设置 `proxy_ssl_pqc` 与 `proxy_ssl_groups`。
- Ingress 使用 `rgnix.io/ssl-pqc`、`rgnix.io/ssl-groups` 配置 TLS 监听器，使用 `rgnix.io/proxy-ssl-pqc`、`rgnix.io/proxy-ssl-groups` 配置 HTTPS 回源。Gateway API 可在 `Gateway` 注解设置监听器策略，并在 `RoutePolicy.spec.upstream.sslPqc` / `sslGroups`（或路由注解）配置 HTTPS 回源策略，与 `BackendTLSPolicy` 组合时保持生效。同一监听器上的冲突策略报告 `TLSPolicyConflict`。删除最后一条监听器策略注解后，下一次成功发布会恢复启动默认值。
- 组列表使用冒号分隔。`auto` 采用当前模式的默认组。例如，`ssl_ecdh_curve X25519MLKEM768:X25519;` 为混合组保留经典 X25519 回退。
- 使用 `rgnix check --require-pqc -c FILE` 验证本机能力。`serve`、`ingress` 和 `gateway` 也支持 `--require-pqc`（Helm 可设置 `tls.requirePqc=true`），可通过 `RGNIX_REQUIRE_PQC` 设置。要限制实际连接，为相应监听器或回源设置 `required`。

从 v1.0.4 起，在监听设置不变时，可以单独热更新 `ssl_pqc` 和 `ssl_ecdh_curve`。独立部署先用 `rgnix check -c FILE` 检查，再发送 SIGHUP。用新连接确认协商结果，已有连接不会重新握手。切换监听地址或 TLS 开关仍需重启。

用 `rgnix_tls_pqc_capable` 确认 OpenSSL 和 rustls 的运行时能力。用 `rgnix_tls_handshakes_total` 的 `kx_group` 标签或访问日志变量 `$ssl_curve` 核对实际协商结果。升级裸机安装前核对 [Linux 运行依赖](install-binary.md)。

## TCP TLS 后端、会话复用与 ACME 叶子密钥（v2.3.2+）

- **自动选择 `rustls`（`aws-lc-rs`）数据面：** `RGNIX_TLS_BACKEND` 默认为 `auto`，对未启用 mTLS、ACME 或 `SecP384r1MLKEM1024` 的 TCP HTTP/1.1 与 HTTP/2 监听器自动启用 `rustls`，其余场景自动回退 OpenSSL；可通过 `RGNIX_TLS_BACKEND=rustls|openssl` 显式指定（显式指定 `rustls` 且监听器不满足条件时快速报错，不再静默回退）。
- **多 SNI 隔离的 TLS 1.2 / 1.3 会话复用（v2.3.3+）：** OpenSSL、`rustls`（含多 SNI 监听器）与 HTTP/3 QUIC 监听器均启用按主机/证书代次严格隔离的会话复用，证书轮转后自动失效旧会话。`RGNIX_TLS_SESSION_CACHE_SIZE`（默认 `4096`，范围 `0..1048576`，设为 `0` 关闭服务端会话缓存）与 `RGNIX_TLS_SESSION_TICKETS`（默认 `2`，范围 `0..8`，设为 `0` 关闭 ticket）同时对 OpenSSL、`rustls` 与 HTTP/3 生效。
- **OpenSSL 缓冲释放与可选 kTLS（v2.3.3+）：** `RGNIX_TLS_RELEASE_BUFFERS`（`auto` | `on` | `off`，默认 `auto`）在 `hyper-max-connections` 达到 `RGNIX_TLS_RELEASE_BUFFERS_THRESHOLD`（默认 `512`）时启用 `SSL_MODE_RELEASE_BUFFERS`。内核 kTLS 默认关闭以避免小包加密额外开销，大文件/流式传输场景可在支持 `tls` 模块的 Linux 内核上通过 `RGNIX_TLS_KTLS=on` 按需开启。
- **独立模式 ACME 叶子证书与私有 CA / 续期调优（v2.3.3+）：** 内置 RFC 8555 ACME v2 默认签发 `ecdsa-p256`，支持 `rgnix_acme_key_type ecdsa-p256 | ecdsa-p384 | rsa-2048 | rsa-4096;`；同时提供 `rgnix_acme_ca_certificate <pem>`（支持 Pebble/Smallstep/企业私有 ACME CA）、`rgnix_acme_check_interval`、`rgnix_acme_renew_before`、`rgnix_acme_poll_timeout`、`rgnix_acme_dns_propagation_delay` 与 `rgnix_acme_dns_command_timeout` 指令，遵循系统代理设置（可用 `RGNIX_ACME_NO_PROXY=true` 禁用）并自动遵守 ACME 服务端 429/503 `Retry-After` 退避。
