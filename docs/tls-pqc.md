# 混合后量子 TLS

rgnix 统一采用静态链接的纯 **`rustls` + `aws-lc-rs`** TLS 与密码学单栈，**彻底消除 OpenSSL（`libssl.so` / `libcrypto.so`）运行时依赖**。HTTP/1.1、HTTP/2、HTTP/3（QUIC）、HTTPS 回源、mTLS 及内置 ACME 共用同一套密码学引擎，并在全协议上原生支持 `X25519MLKEM768`、`SecP256r1MLKEM768` 与 `SecP384r1MLKEM1024`。这里的 PQC 指 TLS 密钥交换，现有 RSA、ECDSA 或 Ed25519 证书均可直接沿用。

| 模式 | 行为 |
| --- | --- |
| `on`（缺省） | 优先使用 `X25519MLKEM768` 和 `SecP256r1MLKEM768`，兼容仅支持经典 ECDHE 的对端。 |
| `required` | 只允许含 PQC 的密钥交换组（`X25519MLKEM768`、`SecP256r1MLKEM768`、`SecP384r1MLKEM1024`），要求 TLS 1.3。配置不含 PQC 组时直接拒绝，对端无共同组时握手失败。 |
| `off` | 只启用经典密钥交换组。 |

## 配置

- 独立模式在 `http` 或 `server` 设置 `ssl_pqc` 和 `ssl_ecdh_curve`。同一 TLS 监听地址上的站点必须使用一致的策略。HTTPS 回源在 `http`、`server` 或 `location` 设置 `proxy_ssl_pqc` 与 `proxy_ssl_groups`。
- Ingress 使用 `rgnix.io/ssl-pqc`、`rgnix.io/ssl-groups` 配置 TLS 监听器，使用 `rgnix.io/proxy-ssl-pqc`、`rgnix.io/proxy-ssl-groups` 配置 HTTPS 回源。Gateway API 可在 `Gateway` 注解设置监听器策略，并在 `RoutePolicy.spec.upstream.sslPqc` / `sslGroups`（或路由注解）配置 HTTPS 回源策略，与 `BackendTLSPolicy` 组合时保持生效。同一监听器上的冲突策略报告 `TLSPolicyConflict`。删除最后一条监听器策略注解后，下一次成功发布会恢复启动默认值。
- 组列表使用冒号分隔。`auto` 采用当前模式的默认组。例如，`ssl_ecdh_curve X25519MLKEM768:X25519;` 为混合组保留经典 X25519 回退，`ssl_ecdh_curve SecP384r1MLKEM1024:X25519;` 在 HTTP/1.1、HTTP/2 与 HTTP/3 上均可统一生效。
- 使用 `rgnix check --require-pqc -c FILE` 验证本机能力。`serve`、`ingress` 和 `gateway` 也支持 `--require-pqc`（Helm 可设置 `tls.requirePqc=true`），可通过 `RGNIX_REQUIRE_PQC` 设置。要限制实际连接，为相应监听器或回源设置 `required`。

从 v1.0.4 起，在监听设置不变时，可以单独热更新 `ssl_pqc` 和 `ssl_ecdh_curve`。独立部署先用 `rgnix check -c FILE` 检查，再发送 SIGHUP。用新连接确认协商结果，已有连接不会重新握手。切换监听地址或 TLS 开关仍需重启。

用 `rgnix_tls_pqc_capable{engine="rustls"}` 确认运行时后量子能力。用 `rgnix_tls_handshakes_total` 的 `kx_group` 标签或访问日志变量 `$ssl_curve` 核对实际协商结果。升级裸机安装前核对 [Linux 运行依赖](install-binary.md)。

## 统一 `rustls` 数据面、会话复用与 ACME 叶子密钥

- **全监听器统一 `rustls`（`aws-lc-rs`）引擎：** TCP HTTP/1.1、HTTP/2、HTTP/3（QUIC）、mTLS、ACME `tls-alpn-01` 以及 `SecP384r1MLKEM1024` 全部直接运行在 `rustls` 之上，不再需要 OpenSSL 回退路径或动态库依赖。通过 `ssl_ciphers` 配置的 IANA 与传统 OpenSSL 密码套件名均严格映射为强 AEAD 套件（弱算法或未知套件 fail-closed 拒绝）。
- **多 SNI 隔离的 TLS 1.2 / 1.3 会话复用：** 单站点、多 SNI 与 HTTP/3 QUIC 监听器均启用按主机/证书代次严格隔离的会话复用，在证书重载、ACME 实时切换与 CA 轮转后自动失效旧会话（mTLS 监听器禁用 ticket/会话复用以确保每次握手均按最新 CA 校验）。`RGNIX_TLS_SESSION_CACHE_SIZE`（默认 `4096`，范围 `0..1048576`，设为 `0` 关闭服务端会话缓存）与 `RGNIX_TLS_SESSION_TICKETS`（默认 `2`，范围 `0..8`，设为 `0` 关闭 ticket）同时对 TCP TLS 与 HTTP/3 生效。
- **独立模式 ACME 叶子证书与私有 CA / 续期调优：** 内置 RFC 8555 ACME v2 默认签发 `ecdsa-p256`，支持 `rgnix_acme_key_type ecdsa-p256 | ecdsa-p384 | rsa-2048 | rsa-4096;`；同时提供 `rgnix_acme_ca_certificate <pem>`（支持 Pebble/Smallstep/企业私有 ACME CA）、`rgnix_acme_check_interval`、`rgnix_acme_renew_before`、`rgnix_acme_poll_timeout`、`rgnix_acme_dns_propagation_delay` 与 `rgnix_acme_dns_command_timeout` 指令，遵循系统代理设置（可用 `RGNIX_ACME_NO_PROXY=true` 禁用）并自动遵守 ACME 服务端 429/503 `Retry-After` 退避。
