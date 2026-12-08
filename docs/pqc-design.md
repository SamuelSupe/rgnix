---
search:
  exclude: true
---

# 后量子 TLS 初始设计（归档） { #rgnix-全栈后量子密码学pqc稳定支持设计方案 }

> 本文是初始设计归档，其中的方案、路径和测试步骤依据撰写时的源码。部署 v0.7.0 请使用 [TLS 配置指南](tls-pqc.md)。
>
> 适用范围：`rgnix` 数据面（HTTP/1.1、HTTP/2、HTTP/3、上游回源）、控制面/管理面（Admission HTTPS、Kubernetes Client）及所有辅助外联客户端（`auth_request`、JWKS、主动健康检查、OTLP 遥测导出、Wasm Artifact 拉取、Fleet/XDP 诊断客户端）
>
> 已确认决策：
> 1. **发行与运行依赖**：仅要求宿主机/容器提供 **OpenSSL ≥ 3.5 LTS**（统一动态链接系统 `libssl3`，不引入静态自编译/vendored OpenSSL）。
> 2. **实施切入点**：首批合并落地 **M1（Rust 侧统一 `aws-lc-rs`）+ M2（`TlsPolicy`、OpenSSL 显式组与配置/启动校验）**。

---

## 1. 背景与目标

### 1.1 问题背景

当前 `rgnix` 已全路径默认支持 TLS 1.3，但在后量子密码学（Post-Quantum Cryptography, PQC）支持上存在明显断层：

1. **HTTP/3 / QUIC 路径完全不支持 PQC**：`Cargo.toml` 与 `src/proxy/hyper/h3_tls.rs` 硬编码使用 `rustls` 的 `ring` provider（仅包含 `X25519`、`SECP256R1`、`SECP384R1`），无法协商任何 ML-KEM 混合密钥交换组。
2. **HTTP/1.1 & HTTP/2 及管理面“被动漂移”**：`openssl = "0.10"` 动态链接系统 `libssl3`，未显式配置 TLS groups，行为完全取决于宿主机/容器的 OpenSSL 版本。尽管开发机（macOS OpenSSL 3.6.x、Ubuntu 25.x OpenSSL 3.5.x）可默认协商 `X25519MLKEM768`，但**官方 `Dockerfile`、`Dockerfile.release` 与 CI/Release 均基于 `debian:bookworm`（OpenSSL 3.0.x）**，导致实际发布的容器与二进制产物默认**无 PQC 能力**。
3. **辅助 HTTPS 客户端跨平台不一致**：`auth_request`、JWKS、主动健康检查、OTLP 导出均通过 `reqwest` (`native-tls`) 发起 HTTPS 请求（Linux 走系统 OpenSSL，macOS 走 Security.framework），`kube` 通过 `openssl-tls` 连接 API Server，无法保证一致的 PQC 协商策略。
4. **缺少配置、校验与可观测性**：无法按 listener / upstream 控制 PQC 开关或严格模式，启动期不校验底层加密库是否真的支持 PQC，也没有指标或访问日志变量反映实际协商的密钥交换组。

### 1.2 设计目标

| 维度 | 目标 |
|---|---|
| **全栈一致性** | 覆盖全部 8 类 TLS 边界（下游 H1/H2/H3、上游回源、Admission、k8s API、外联辅助客户端），跨 macOS / Linux / 容器镜像默认行为完全一致。 |
| **防 HNDL（Phase 1）** | 默认优先协商 IANA 标准混合后量子密钥交换 **`X25519MLKEM768`**（`0x11ec`，NIST FIPS 203 ML-KEM-768 + X25519），次选 **`SecP256r1MLKEM768`**（`0x11eb`），无缝兼容回退经典 ECDHE（`X25519` / `P-256` / `P-384`）。 |
| **性能无回退** | 完整保留 H1/H2 路径自研 `SocketSslStream`（`SSL_set_fd`）、Linux **kTLS (`SSL_OP_ENABLE_KTLS`)**、缓冲区复用与 16 KiB vectored write 合并优化；上游握手通过双 `key_share` 避免对经典上游触发 HelloRetryRequest（HRR）。 |
| **确定性与防静默降级** | 启动期与热重载期主动探测加密库 PQC 能力；严格模式（`required`）不满足时 Fail-Fast，绝不静默退回经典算法。 |
| **可配置与可回滚** | 提供 nginx 兼容指令（`ssl_ecdh_curve`、`ssl_pqc`、`proxy_ssl_groups`、`proxy_ssl_pqc`）及 Gateway/Ingress 策略扩展，支持按 listener/upstream 粒度应急回滚并支持热重载。 |
| **可观测性** | 暴露低基数 Prometheus 握手指标、启动能力 Gauge、诊断端点摘要与 `$ssl_curve` 访问日志变量。 |
| **演进预留（Phase 2）** | 为 NIST FIPS 204 后量子证书签名（**ML-DSA-44/65/87**）与经典/后量子双证书部署预留清晰的模型与代码接口。 |

### 1.3 非目标（Phase 1 暂不做）

- 不在 Phase 1 强制要求公网/内网使用 ML-DSA 证书（WebPKI 生态仍在演进中，Phase 1 聚焦混合密钥交换以立即抵御“先窃取、后解密”威胁，证书仍支持 ECDSA/RSA，并在 Phase 2 推进 ML-DSA）。
- 不在 Phase 1 将整个 H1/H2 数据面从 OpenSSL 重写为 `rustls`（避免短期引入 kTLS 回归与 ~1200 行证书/mTLS 核心路径改造风险）。

---

## 2. 全栈 TLS 边界清点与现状矩阵

| # | TLS 边界 | 方向 | 代码位置 | 当前加密栈 | 当前 PQC 状态 | 目标状态（本方案） |
|---|---|---|---|---|---|---|
| 1 | 下游代理 HTTPS (H1/H2) | Server | `src/proxy/hyper/tls.rs` (`acceptor`) | `openssl 0.10` + 系统 `libssl3` | 依赖宿主版本；官方 Bookworm 镜像 **无** | 宿主/容器 OpenSSL ≥ 3.5（动态链接）+ 显式策略 |
| 2 | 下游代理 HTTP/3 (QUIC) | Server | `src/proxy/hyper/h3_tls.rs` (`config`) | `quinn 0.11` + `rustls 0.23` (`ring`) | **不支持** | `rustls 0.23` + `aws-lc-rs` + 统一策略 |
| 3 | 上游回源 HTTPS (H1/H2) | Client | `src/proxy/hyper/tls.rs` (`connector`) | `openssl 0.10` + 系统 `libssl3` | 依赖宿主版本；官方镜像 **无** | 宿主/容器 OpenSSL ≥ 3.5 + 双 `key_share` 零 HRR |
| 4 | Admission / 管理面 HTTPS | Server | `src/runtime/http.rs`, `src/admission/tls.rs` | `openssl 0.10` + 系统 `libssl3` | 依赖宿主版本；官方镜像 **无** | 宿主/容器 OpenSSL ≥ 3.5 + 统一策略 |
| 5 | 外部认证 (`auth_request`) | Client | `src/runtime.rs` (`auth_client`) | `reqwest 0.12` (`native-tls`) | 跨平台不统一；Bookworm **无** | `reqwest` (`rustls` + `aws-lc-rs`) |
| 6 | JWKS / Wasm Artifact / Fleet & XDP 客户端 | Client | `src/security/jwt.rs`, `src/script/artifact.rs`, `src/fleet.rs`, `src/xdp/diagnostics.rs` | `reqwest 0.12` (`native-tls`) | 跨平台不统一；Bookworm **无** | `reqwest` (`rustls` + `aws-lc-rs`) |
| 7 | 主动健康检查 & OTLP 导出 | Client | `src/upstream.rs`, `src/backend.rs`, `src/otlp/config.rs` | `reqwest 0.12` (`native-tls`) | 跨平台不统一；Bookworm **无** | `reqwest` (`rustls` + `aws-lc-rs`) |
| 8 | Kubernetes API 客户端 | Client | `Cargo.toml`, `src/ingress/mod.rs`, `src/ingress/release.rs`, `src/gateway/controller.rs` | `kube 2.0` (`openssl-tls`) | 依赖宿主版本；官方镜像 **无** | `kube` (`rustls-tls` + `aws-lc-rs`) |

---

## 3. 底层加密栈架构选型

### 3.1 候选方案对比

| 评估维度 | 方案 A（推荐）：OpenSSL ≥ 3.5 (H1/H2) + `rustls`/`aws-lc-rs` (H3 & 辅助客户端) | 方案 B：全栈迁移至 `rustls` + `aws-lc-rs`（移除 OpenSSL） | 方案 C：`openssl-sys/aws-lc` + `rustls`/`aws-lc-rs` |
|---|---|---|---|
| **全栈 PQC 能力** | 全 8 类边界统一支持 `X25519MLKEM768` / `SecP256r1MLKEM768` | 同左 | 理论支持，但受限于 `openssl` crate 对 `aws-lc` 绑定完整度 |
| **Linux kTLS 与吞吐** | **完整保留** `SocketSslStream` + `SSL_OP_ENABLE_KTLS`，大包/高并发性能零回退 | 丢失 Linux kTLS（`tokio-rustls` 不支持），需重新做性能基准对齐 nginx | **不支持 Linux kTLS**（AWS-LC 未提供 OpenSSL 风格 kTLS） |
| **代码改造成本** | **低**（聚焦策略抽象、Cargo features、配置与可观测性，不动核心 X.509/mTLS 语义） | **高**（重写 `tls.rs`、`certificates.rs`、`security/mtls.rs` 动态逐路由 X.509 复核等 ~1200 行） | **中-高**（需适配 `mozilla_intermediate_v5`、部分 OpenSSL 3.x API 差异） |
| **依赖收敛** | 移除 `ring` 与 `native-tls`，Rust 侧统一为 `aws-lc-rs` | 仅剩 `aws-lc-rs` 一套库 | 仅剩 `aws-lc-sys`，但处于 `rust-openssl` 实验特性 |
| **跨环境一致性** | 容器镜像升级至 Debian Trixie（OpenSSL 3.5 LTS），裸机/二进制部署明确要求宿主机提供 OpenSSL ≥ 3.5 LTS，并配合 `--require-pqc` 启动硬校验防静默降级 | 天然无外部 `libssl3` 依赖 | 无外部 `libssl3` 依赖 |
| **FIPS 140-3 演进** | OpenSSL 3.5 FIPS provider + `aws-lc-rs/fips` 双轨可选 | `aws-lc-rs/fips` 单轨 | `aws-lc-fips-sys`（实验性） |
| **Phase 2 ML-DSA** | OpenSSL 3.5+ 与 `rustls 0.23.45` (`aws-lc-rs`) 均已原生支持 `ML-DSA-44/65/87` | `rustls 0.23.45` 已支持验签，但需额外处理 X.509 诊断解析 | 依赖 `aws-lc` 上游进度 |

### 3.2 架构决策结论

采用 **方案 A**：
1. **高性能数据面（H1/H2 下游、上游回源、Admission HTTPS）及 X.509/mTLS 模型**继续使用 OpenSSL，并将构建/发布基线锁定至 **OpenSSL ≥ 3.5 LTS**。
2. **HTTP/3 (QUIC) 与所有 Rust 辅助客户端（`reqwest`、`kube`）**统一使用 **`rustls 0.23` + `aws-lc-rs`**，彻底移除 `ring` 与 `native-tls` 依赖。
3. 在两套引擎之上建立**统一的 `TlsPolicy` 策略抽象层**，使得配置语法、默认值、校验语义与监控指标完全解耦于底层加密实现；未来若需要演进到方案 B（全栈 `rustls`），用户配置与监控面板可实现零破坏平滑迁移。

### 3.3 总体架构图

```mermaid
flowchart TB
    subgraph Config["配置与策略输入层"]
        NginxCfg["nginx 配置<br/>ssl_pqc / ssl_ecdh_curve<br/>proxy_ssl_pqc / proxy_ssl_groups"]
        K8sCfg["Gateway API / Ingress<br/>Listener / BackendTLSPolicy / Annotations"]
        CliCfg["CLI / 启动参数<br/>--require-pqc"]
    end

    subgraph Policy["统一策略与能力校验层 (src/tls_policy.rs)"]
        TlsPolicy["TlsPolicy / PqcMode / KxGroup<br/>公共交集校验 + 引擎翻译"]
        Probe["启动期 PQC 能力自检<br/>OpenSSL 探针 + Rustls Provider 校验"]
    end

    subgraph OpenSSLEngine["OpenSSL >= 3.5 LTS 引擎 (保留 kTLS + SocketSslStream)"]
        H12Down["下游 H1/H2 SslAcceptor<br/>set_groups_list(...)"]
        H12Up["上游回源 SslConnector<br/>双 key_share (*X25519MLKEM768:*X25519)"]
        AdminTLS["Admission / 管理面 HTTPS<br/>ReloadingCertificate"]
    end

    subgraph RustlsEngine["rustls 0.23 + aws-lc-rs 引擎 (全局 CryptoProvider)"]
        H3Down["下游 HTTP/3 (quinn)<br/>kx_groups 按策略装配"]
        AuxClients["reqwest 客户端<br/>auth_request / JWKS / health / OTLP"]
        KubeClient["kube API Client<br/>rustls-tls + aws-lc-rs"]
    end

    subgraph Obs["可观测性与验收层"]
        Metrics["Prometheus 指标<br/>rgnix_tls_handshakes_total<br/>rgnix_tls_pqc_capable"]
        Logs["访问日志 & 诊断端点<br/>$ssl_curve / /diagnostics"]
    end

    NginxCfg --> TlsPolicy
    K8sCfg --> TlsPolicy
    CliCfg --> Probe
    TlsPolicy --> Probe
    TlsPolicy --> H12Down
    TlsPolicy --> H12Up
    TlsPolicy --> AdminTLS
    TlsPolicy --> H3Down
    TlsPolicy --> AuxClients
    TlsPolicy --> KubeClient

    H12Down -->|"SSL_get0_group_name"| Metrics
    H12Up -->|"SSL_get0_group_name"| Metrics
    H3Down -->|"HandshakeData.negotiated_key_exchange_group"| Metrics
    Probe --> Metrics
    H12Down --> Logs
    H3Down --> Logs
```

---

## 4. 核心模块详细设计

### 4.1 统一 TLS 策略模型（新增 `src/tls_policy.rs`）

为了消除 OpenSSL 与 `rustls` 的组命名和能力差异，在模型层引入统一的规范化抽象：

```rust
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash, serde::Serialize, serde::Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum PqcMode {
    /// 默认：优先混合后量子组，兼容回退经典椭圆曲线
    #[default]
    Preferred,
    /// 严格模式：仅允许后量子/混合组；不支持 PQC 的对端握手失败，启动期不支持 PQC 则拒绝启动
    Required,
    /// 仅经典模式：禁用后量子组（用于老旧中间盒兼容或紧急回滚）
    Disabled,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, serde::Serialize, serde::Deserialize)]
pub enum KxGroup {
    // --- 双引擎公共支持（OpenSSL >= 3.5 & rustls 0.23 aws-lc-rs）---
    X25519MLKEM768,      // IANA 0x11ec（默认首选）
    SecP256r1MLKEM768,   // IANA 0x11eb（NIST/FIPS 曲线混合组）
    X25519,              // 0x001d
    SecP256r1,           // 0x0017 (P-256 / prime256v1)
    SecP384r1,           // 0x0018 (P-384)
    // --- 纯后量子组（双引擎均支持，仅显式配置开启）---
    MLKEM768,            // 0x0201
    MLKEM1024,           // 0x0202
    // --- 仅 OpenSSL 3.5+ 当前内置（rustls 0.23.45 暂未内置）---
    SecP384r1MLKEM1024,  // 0x11ed
}

#[derive(Clone, Debug, Default, PartialEq, Eq, Hash, serde::Serialize)]
pub struct TlsPolicy {
    pub pqc: PqcMode,
    /// 显式指定的有序密钥交换组列表；为 None 时由 `pqc` 模式展开为默认预设
    pub groups: Option<Vec<KxGroup>>,
}
```

#### 默认预设展开规则

取 OpenSSL 3.5+ 与 `rustls 0.23.45` (`aws-lc-rs`) 的**公共能力交集**作为默认组，确保 H1/H2 与 H3 行为完全一致：

| `PqcMode` | 展开后的有序 `KxGroup` 列表 | OpenSSL Server `set_groups_list` | OpenSSL Upstream Client `set_groups_list` | `rustls` `kx_groups` |
|---|---|---|---|---|
| `Preferred`（默认） | `X25519MLKEM768`, `SecP256r1MLKEM768`, `X25519`, `SecP256r1`, `SecP384r1` | `X25519MLKEM768:SecP256r1MLKEM768:X25519:P-256:P-384` | `*X25519MLKEM768:SecP256r1MLKEM768:*X25519:P-256:P-384` | `[X25519MLKEM768, SECP256R1MLKEM768, X25519, SECP256R1, SECP384R1]` |
| `Required` | `X25519MLKEM768`, `SecP256r1MLKEM768` | `X25519MLKEM768:SecP256r1MLKEM768` | `*X25519MLKEM768:SecP256r1MLKEM768` | `[X25519MLKEM768, SECP256R1MLKEM768]` |
| `Disabled` | `X25519`, `SecP256r1`, `SecP384r1` | `X25519:P-256:P-384` | `*X25519:P-256:P-384` | `[X25519, SECP256R1, SECP384R1]` |

#### 关键校验不变量

1. **名称别名归一化**：解析配置时兼容 nginx/OpenSSL 常见别名（大小写不敏感）：`prime256v1` / `P-256` / `secp256r1` -> `SecP256r1`；`P-384` / `secp384r1` -> `SecP384r1`；`X25519MLKEM768` 等精确匹配。
2. **模式与自定义组冲突检测**：
   - 若 `pqc == Required`，则 `groups` 中**不得包含**经典组（必须全部 `is_pqc() == true`），否则配置校验直接失败。
   - 若 `pqc == Disabled`，则 `groups` 中**不得包含**任何 PQC 组，否则配置校验直接失败。
   - **TLS 1.2 DHE 降级封堵（关键安全不变量）**：`mozilla_intermediate_v5` 默认在 TLS 1.2 套件列表中包含有限域 `DHE-RSA-AES128/256-GCM-SHA256/384`（FFDHE_2048），仅靠 `set_groups_list` 无法阻止客户端降级至 TLS 1.2 DHE 绕过严格 PQC 限制。因此，当 `pqc == Required`（或所有配置组均为 PQC 组）时，**必须同时将 OpenSSL `min_proto_version` 提升至 `SslVersion::TLS1_3`**，并将 `rustls` 限定为 `&[&rustls::version::TLS13]`。
3. **跨引擎能力校验**：
   - 若某 listener 开启了 `http3 on` 且显式指定了 `SecP384r1MLKEM1024`（`rustls 0.23.45` 暂未内置），则在配置构建阶段给出明确错误（或当列表含其他兼容组时拒绝静默丢弃），避免 H2 与 H3 策略暗中分叉。
4. **热重载缓存键同步（`src/proxy/hyper/prepared.rs`）**：
   - `Listener`（下游 `tls_policy`）与 `Transport`（上游 `tls_policy`）均实现 `Serialize` / `Hash`：
     - `prepared.rs::tls_key` 已对 `listener` 序列化哈希，因此将 `tls_policy: TlsPolicy` 放入 `model::Listener` 会自动触发热重载重建 `SslAcceptor` 和 `QuicServerConfig`。
     - `upstream::Transport::pool_key` 需将 `self.tls_policy.hash(&mut hash)` 纳入计算，保证修改 `proxy_ssl_pqc` / `proxy_ssl_groups` 后隔离连接池、立即生效。

---

### 4.2 Cargo 依赖与 Feature 改造（`Cargo.toml`）

经核对当前锁定版本（`rustls 0.23.45`、`quinn 0.11.12`、`reqwest 0.12.28`、`kube 2.0.1`、`openssl 0.10.81`），各 crate 均原生支持目标特性，改造如下：

```toml
[features]
default = []
http3 = ["dep:h3", "dep:h3-quinn", "dep:quinn"]
jemalloc = ["dep:tikv-jemallocator"]

[dependencies]
# 1. Rustls 成为必选基础依赖（服务于 reqwest / kube 以及可选的 http3）
#    显式启用 aws-lc-rs 与 prefer-post-quantum，彻底解除 TLS 与 ring 的耦合
rustls = { version = "0.23", default-features = false, features = ["std", "aws-lc-rs", "prefer-post-quantum", "tls12"] }
#    复用 reqwest 已引入的同版本 crate，供自定义 proxy_ssl_pqc/groups 场景组装 rustls::ClientConfig
rustls-native-certs = "0.8"

# 2. HTTP/3 / QUIC 从 rustls-ring 切换至 rustls-aws-lc-rs
quinn = { version = "0.11", default-features = false, features = ["runtime-tokio", "rustls-aws-lc-rs"], optional = true }

# 3. reqwest 从 native-tls 切换至 rustls-tls-native-roots-no-provider
#    使用进程级默认 aws-lc-rs CryptoProvider，跨 Linux/macOS 统一优先 X25519MLKEM768
reqwest = { version = "0.12", default-features = false, features = ["rustls-tls-native-roots-no-provider", "blocking", "http2"] }

# 4. kube 从 openssl-tls 切换至 rustls-tls + aws-lc-rs
kube = { version = "2", default-features = false, features = ["client", "runtime", "rustls-tls", "aws-lc-rs"] }

# 5. 高性能 H1/H2 数据面继续保留动态链接 openssl（要求宿主机/容器提供 OpenSSL >= 3.5 LTS）
openssl = "0.10"
tokio-openssl = { version = "0.6" }
```

#### 全局 `CryptoProvider` 初始化

由于 `reqwest` 使用 `rustls-tls-native-roots-no-provider`、`kube` 使用 `rustls-tls` + `aws-lc-rs`，进程必须安装全局 `rustls::crypto::CryptoProvider`（否则在单测或未经过 `main()` 的库调用路径中直接构建客户端会 panic）。在 `src/tls_policy.rs` 提供幂等初始化函数，并在 `src/main.rs` 入口以及所有 `reqwest` / `kube` / `h3_tls` 客户端构建点调用：

```rust
pub fn init_crypto_provider() {
    static INIT: std::sync::Once = std::sync::Once::new();
    INIT.call_once(|| {
        if rustls::crypto::CryptoProvider::get_default().is_none() {
            let provider = TlsPolicy::default()
                .rustls_provider()
                .expect("default rustls aws-lc-rs provider must be valid");
            let owned = Arc::try_unwrap(provider).unwrap_or_else(|arc| (*arc).clone());
            let _ = owned.install_default();
        }
    });
}
```

> **实测依赖树收敛效果**：
> - `native-tls`、`hyper-tls`、`tokio-native-tls`、`hyper-openssl` 全部从 `Cargo.lock` 移除。
> - `rustls` / `quinn` / `reqwest` / `kube` 全链条统一收敛至单一 `aws-lc-rs`（`ring` 仅残留在非 TLS 的 `jsonwebtoken 9.3` 内部，与全部 TLS 路径彻底解耦）。
> - `reqwest` 使用 `rustls-tls-native-roots-no-provider` 后，仍自动加载系统信任根证书（`/etc/ssl/certs` / macOS Keychain），与现有部署完全兼容。

---

### 4.3 数据面 HTTP/1.1 & HTTP/2（OpenSSL ≥ 3.5）

#### 1) 下游监听（`src/proxy/hyper/tls.rs::acceptor`）与管理面（`src/runtime/http.rs::Listener::bind`）

在 `mozilla_intermediate_v5` + `set_min_proto_version(Some(SslVersion::TLS1_2))` 之后显式应用组列表：

```rust
let groups = listener.tls_policy.openssl_server_groups(openssl_caps)?;
builder.set_groups_list(&groups)?;
```

- **kTLS 兼容性说明**：`tls.rs` 中已启用 `SSL_OP_ENABLE_KTLS`（`1 << 3`）和 `SocketSslStream`（`SSL_set_fd`）。kTLS 仅在握手完成后接管对称密钥的记录层加密（AES-GCM / ChaCha20-Poly1305），而 ML-KEM 混合密钥交换完全发生在握手阶段，两者**完全正交、互不冲突**。
- **Session Resumption 与 PQC**：
  - 单证书无 mTLS 场景继续保留 `SslSessionCacheMode::SERVER` 与 TLS 1.3 Session Tickets；恢复会话时走 PSK（对称密钥，量子安全强度等价于 AES-256 / SHA-384），避免重复执行 ML-KEM 封装/解封装。
  - 若使用 `AES-256-GCM-SHA384`（当前 OpenSSL TLS 1.3 默认首选套件），对称加密具备 128-bit 抗 Grover 量子安全边界。

#### 2) 上游回源（`src/proxy/hyper/tls.rs::connector`）— 双 `key_share` 零 HRR 优化

上游回源时，`rgnix` 作为 TLS Client 面对异构后端（既有 OpenSSL 3.5+ / Envoy / Go 1.24+ 等支持 PQC 的后端，也有大量仅支持经典 X25519 的存量服务）：

- **若只发送单个 `X25519MLKEM768` key share**：连接非 PQC 后端时，后端必须回复 **HelloRetryRequest (HRR)** 要求重发 `X25519` key share，导致**每次新建上游 TLS 连接平白增加 1 个完整 RTT**！
- **优化方案**：利用 OpenSSL 3.5+ 的 `*` 语法在 `connector` 上保持用户组顺序的同时，为**首个 PQC 组**与**首个经典组**同时标记 `*`：
  ```text
  *X25519MLKEM768:SecP256r1MLKEM768:*X25519:P-256:P-384
  ```
  - 经在 OpenSSL 3.5.3 (Linux) 与 OpenSSL 3.6.3 (macOS) 实测验证，该格式在首个 ClientHello 中同时发送 `X25519MLKEM768`（1216 B）与 `X25519`（32 B）两个 `key_share`，且保留 `SecP256r1MLKEM768` 排在经典曲线之前的优先级。
  - **实测效果**：对 PQC 后端 1-RTT 直接协商 `X25519MLKEM768`（`HRR=False`）；对经典后端 1-RTT 直接协商 `X25519`（`HRR=False`），**零 HRR 额外延迟**。
- **降级保护**：若运行环境（非官方镜像的外部自编译场景）降级链接了 OpenSSL < 3.5，`openssl_caps` 探测结果已知不支持 `*` 语法与 `X25519MLKEM768`，不会向旧 OpenSSL 传入无法识别的组名导致崩溃（详见 4.6 启动期能力自检）。

---

### 4.4 数据面 HTTP/3 / QUIC（`src/proxy/hyper/h3_tls.rs` & `h3.rs`）

1. **Provider 替换**：
   将 `src/proxy/hyper/h3_tls.rs:34` 从：
   ```rust
   let provider = Arc::new(rustls::crypto::ring::default_provider());
   ```
   替换为按 listener `TlsPolicy` 构造的 `aws-lc-rs` provider：
   ```rust
   let mut provider = rustls::crypto::aws_lc_rs::default_provider();
   provider.kx_groups = listener.tls_policy.rustls_kx_groups()?;
   let provider = Arc::new(provider);
   ```
   > `h3_tls.rs` 的 `config` 签名由 `(snapshot, address)` 扩展为 `(snapshot, listener)`，以直接读取 `listener.tls_policy`。

2. **QUIC 抗放大（Anti-Amplification）与首包大小工程考量**：
   - `X25519MLKEM768` 服务端 `ServerHello` 携带的密文与公钥合计 1120 字节（1088 B ML-KEM-768 密文 + 32 B X25519 公钥），相比纯 X25519（32 B）增加约 **1088 字节**。
   - RFC 9000 §8.1 规定在客户端源地址验证完成前，服务端发送总量不得超过已收到客户端字节数的 3 倍：
     - 当客户端发起 `X25519MLKEM768` 握手时，其 ClientHello 必然跨越 2 个 QUIC Initial 数据报（≥ 2400 字节），服务端首轮放大额度 ≥ **7200 字节**，足以一次性容纳 `ServerHello`（~1.2 KB）+ 标准 ECDSA 证书链（~1.5–2.5 KB）+ `CertificateVerify` + `Finished`，**保持 1-RTT 握手**。
     - **最佳实践建议**：在文档与诊断检查中建议 HTTP/3 站点优先使用 **ECDSA P-256 证书**且控制证书链深度 ≤ 2（避免 RSA-4096 + 3 级冗长链超过 7200 字节额度从而触发额外 RTT）。
   - 同时保留 `h3_tls.rs:92-95` 的 `ServerSessionMemoryCache` 与 `send_tls13_tickets = 2` 以保障 1-RTT 会话恢复效率。

---

### 4.5 辅助外联客户端统一 PQC

| 模块 | 文件位置 | 改造要点 |
|---|---|---|
| 外部认证 (`auth_request`) | `src/runtime.rs:248,671` | 构造前调用 `init_crypto_provider()`，`reqwest::Client::builder()` 自动使用全局 `aws-lc-rs` `CryptoProvider`。 |
| JWKS / Wasm Artifact / Fleet & XDP | `src/security/jwt.rs:55,142`, `src/script/artifact.rs:172`, `src/fleet.rs:484`, `src/xdp/diagnostics.rs:42` | 构造前调用 `init_crypto_provider()`，同步/异步 `reqwest` client 均统一走 `rustls` + `aws-lc-rs`。 |
| 主动健康检查 | `src/upstream.rs:60-77`, `src/backend.rs:457` | `Transport::client_builder()` 默认走全局 `aws-lc-rs` provider；当 upstream 覆盖非默认 `tls_policy`（如 `proxy_ssl_pqc off / required` 或自定义 `proxy_ssl_groups`）时，通过 `rustls::ClientConfig` + `reqwest::ClientBuilder::use_preconfigured_tls` 与数据面 `tls::connector` 保持严格一致。 |
| OTLP 遥测导出 | `src/otlp/config.rs:125-148` | 构造前调用 `init_crypto_provider()`，保留 `from_pem_bundle` 自定义 CA 逻辑。 |
| Kubernetes API Client | `Cargo.toml:44`, `src/ingress/mod.rs`, `src/ingress/release.rs`, `src/gateway/controller.rs` | `Client::try_default()` 前调用 `init_crypto_provider()`，`kube` (`rustls-tls` + `aws-lc-rs`) 自动通过默认 `CryptoProvider` 连接 apiserver。 |

> **关键细节检查**：`reqwest 0.12` 中 `ClientBuilder::use_preconfigured_tls(rustls::ClientConfig)` 与 `reqwest::Identity::from_pkcs8_pem` 在 `rustls` feature 下需通过单测验证 mTLS 健康检查与 OTLP 自定义 CA 均工作正常（注意 `use_preconfigured_tls` 会接管 root certs 与 client auth，因此仅在 upstream 覆盖非默认 `tls_policy` 时组装完整 `rustls::ClientConfig`，或统一由 `src/tls_policy.rs` 构造 `rustls::ClientConfig`）。

---

### 4.6 启动期 PQC 能力自检与降级矩阵

绝不允许“配置写了支持 PQC，但因动态库版本过旧而静默退回纯经典算法且无人知晓”。

#### 探测机制（`src/tls_policy.rs::CryptoCapabilities::detect()`）

进程启动时执行一次只读探针：
1. **OpenSSL 侧**：
   - 创建临时 `SslContextBuilder::new(SslMethod::tls())`，依次探测 `set_groups_list("X25519MLKEM768")`、`set_groups_list("SecP256r1MLKEM768")`、`set_groups_list("*X25519MLKEM768:*X25519")` 是否成功；同时记录 `openssl::version::version()`。
2. **Rustls 侧**：
   - 检查已安装的默认 `CryptoProvider` 中是否包含 `NamedGroup::X25519MLKEM768` / `NamedGroup::SECP256R1MLKEM768`。

#### 行为决策矩阵

| 场景 | 启动 CLI `--require-pqc` | 配置中任一策略为 `Required` | OpenSSL 支持 PQC | 行为 |
|---|---|---|---|---|
| 官方镜像 / OpenSSL ≥ 3.5 | 任意 | 任意 | **是** | 正常启动，`rgnix_tls_pqc_capable{engine="openssl"} = 1`，全栈默认启用 `X25519MLKEM768`。 |
| 外部旧宿主机（OpenSSL < 3.5） | **开启** | 任意 | **否** | **启动直接报错退出**（明确提示当前宿主机 OpenSSL 版本不支持 ML-KEM，需升级至 ≥ 3.5 或使用基于 Debian Trixie 的官方镜像）。 |
| 外部旧宿主机（OpenSSL < 3.5） | 关闭 | **是** | **否** | **配置加载/热重载直接拒绝**（Fail-Closed，保留上一份有效快照）。 |
| 外部旧宿主机（OpenSSL < 3.5） | 关闭 | 否（全为 `Preferred`） | **否** | 允许启动，H3/辅助客户端仍启用 PQC；H1/H2 自动剔除不支持的组并打印显著 **`WARN`** 日志，同时上报 `rgnix_tls_pqc_capable{engine="openssl"} = 0` 触发监控告警。 |

---

## 5. 配置面设计

### 5.1 Nginx 风格配置指令（`src/config/`）

在 `src/config/mod.rs`（`http` / `server` / `location` 作用域）新增以下指令，严格遵循 nginx 习惯与 `rgnix` 现有配置校验风格：

| 指令 | 作用域 | 参数 | 默认值 | 说明 |
|---|---|---|---|---|
| `ssl_pqc` | `http`, `server` | `on` \| `off` \| `required` | `on`（对应 `Preferred`） | 控制下游 listener（含 H1/H2/H3）及 Admission 的后量子策略。 |
| `ssl_ecdh_curve` | `http`, `server` | `auto` \| 冒号分隔组列表 | `auto`（按 `ssl_pqc` 展开） | 兼容 nginx 语法，显式指定下游密钥交换组顺序，例如 `X25519MLKEM768:SecP256r1MLKEM768:X25519:prime256v1`。 |
| `proxy_ssl_pqc` | `http`, `server`, `location` | `on` \| `off` \| `required` | `on`（对应 `Preferred`） | 控制上游回源与主动 HTTPS 健康检查的 PQC 策略；可用于针对存在大 ClientHello 兼容问题的老旧后端精准降级 `off`。 |
| `proxy_ssl_groups` | `http`, `server`, `location` | `auto` \| 冒号分隔组列表 | `auto`（按 `proxy_ssl_pqc` 展开） | 显式指定上游回源的 TLS 密钥交换组。 |

**同端口多 `server` 块一致性校验**：
与现有 `listener` 合并逻辑一致，若共享同一 `listen <addr> ssl` 的多个 `server` 块声明了不一致的 `ssl_pqc` / `ssl_ecdh_curve`，在配置编译期直接报错（因为 TLS `supported_groups` 属于 Listener 级上下文，且 QUIC 在解码 SNI 前即需确定配置）。

#### 示例配置

```nginx
http {
    # 默认已等价于 ssl_pqc on; proxy_ssl_pqc on;
    ssl_pqc on;

    server {
        listen 443 ssl;
        http3 on;
        server_name api.example.com;
        ssl_certificate /etc/rgnix/tls.crt;
        ssl_certificate_key /etc/rgnix/tls.key;

        # 严格内网合规接口：强制上游回源使用后量子密钥交换
        location /secure/ {
            proxy_pass https://internal_core;
            proxy_ssl_pqc required;
        }

        # 存量老旧中间盒后端：按路径精准回退经典曲线
        location /legacy/ {
            proxy_pass https://legacy_vendor;
            proxy_ssl_pqc off;
        }
    }
}
```

### 5.2 Kubernetes Gateway API / Ingress 集成（`src/ingress/`）

- **默认开箱即用**：所有由 `Gateway` / `Ingress` 生成的 HTTPS Listener 与 `BackendTLSPolicy` 自动继承 `PqcMode::Preferred`。
- **策略覆盖扩展**（与 `docs/platform-policies.md` 风格保持一致）：
  - Gateway / Ingress 注解：`rgnix.io/ssl-pqc: "on" | "off" | "required"`、`rgnix.io/ssl-groups: "X25519MLKEM768:X25519:P-256"`。
  - 后端策略注解：`rgnix.io/proxy-ssl-pqc: "on" | "off" | "required"`、`rgnix.io/proxy-ssl-groups: "..."`。
- **CLI 参数**（`src/diagnostics.rs` / `src/main.rs`）：
  - `--require-pqc`（环境变量 `RGNIX_REQUIRE_PQC=1`）：强制校验运行时双引擎均支持 `X25519MLKEM768`，否则拒绝启动。

---

## 6. 构建、打包与容器发行保障

**这是保证“全栈稳定支持”而非“仅开发机可用”的最核心环节。** 当前所有构建流水线都停留在 OpenSSL 3.0.x：

- `Dockerfile`: `FROM rust:1.98-bookworm` + `FROM debian:bookworm-slim`（OpenSSL 3.0.x）
- `Dockerfile.release`: `FROM debian:bookworm-slim`（OpenSSL 3.0.x）
- `.github/workflows/ci.yml` (`artifact` job) 与 `.github/workflows/release.yml` (`native` job): `container: rust:1.98-bookworm`

### 6.1 容器镜像升级方案（推荐默认路线）

1. **`Dockerfile` 与 `Dockerfile.release` 升级基础镜像至 Debian 13 (`trixie`)**：
   - 构建阶段：`FROM rust:1.98-trixie AS build`
   - 运行阶段：`FROM debian:trixie-slim AS runtime`
   - **理由**：Debian 13 (`trixie`) 官方仓库内置 **OpenSSL 3.5 LTS**（支持周期至 2030 年），同时获得上游安全补丁维护，无需手写长期维护的自定义 C 编译脚本即可在 `amd64` 与 `arm64` 双架构开箱获得 OpenSSL 3.5+ 与 kTLS 支持。
   - **构建依赖**：启用 `aws-lc-rs` 时构建镜像需确保包含 `cmake`（当前 `Dockerfile` 已安装 `cmake`、`pkg-config`）以及 `clang` / `nasm`（可选，加速汇编优化；`aws-lc-rs` 支持 `prebuilt-nasm` 降低构建依赖）。

### 6.2 独立 Linux 二进制与宿主机运行时要求（已定案：仅动态链接，要求宿主机提供 OpenSSL ≥ 3.5）

经决策，**不再引入静态自编译 OpenSSL 或 `vendored` 打包链路**，全部构建产物保持动态链接系统 `libssl3`：

1. **宿主机最低运行要求**：裸机或自定义容器部署时，宿主机需提供 **OpenSSL ≥ 3.5 LTS**（例如 Debian 13 `trixie`、Ubuntu 25.04+、Fedora 42+、macOS Homebrew `openssl@3` ≥ 3.5 等），以自动获得发行版安全更新、更小的二进制体积及清晰的 SBOM 依赖关系。
2. **官方容器镜像（M3）**：统一基于 `rust:1.98-trixie` 与 `debian:trixie-slim` 构建发布，开箱自带 OpenSSL 3.5 LTS。
3. **防静默降级保障**：
   - 在生产集群中通过启动参数 `--require-pqc`（或环境变量 `RGNIX_REQUIRE_PQC=1`）强制校验宿主机 `libssl3` 必须具备 `X25519MLKEM768` 能力，否则进程立即拒绝启动。
   - 在未启用 `--require-pqc` 且配置为 `ssl_pqc on`（`Preferred`）的旧宿主机上，H3/QUIC 与所有 Rust 辅助客户端仍自动使用 `aws-lc-rs` PQC，H1/H2 OpenSSL 侧则剔除不受支持的组、打印显式 `WARN` 日志并上报能力降级状态（M4 接入 Prometheus Gauge）。

### 6.3 CI 与 Release 验收门禁

- `.github/workflows/ci.yml`：
  - `artifact` 任务切换至 `rust:1.98-trixie`（内置 OpenSSL 3.5 LTS），并在 `scripts/validate_artifact.sh` 中增加 `--require-pqc` 启动检查 + H1/H2/H3/上游四路 PQC 握手实测门禁。
- `.github/workflows/release.yml`：
  - `native` 构建容器升级至 `rust:1.98-trixie`，在发布最终容器与 tar.gz 前，必须通过 `image_smoke.py` 的 PQC 握手断言（确认镜像内运行 `rgnix --require-pqc` 成功且协商出 `X25519MLKEM768`）。

---

## 7. 可观测性与诊断设计

### 7.1 零开销获取协商密钥交换组

- **OpenSSL（H1/H2 下游、上游、Admission）**：
  OpenSSL 3.2+ 提供 `SSL_get0_group_name(s: *mut SSL) -> *const c_char`（直接返回常量静态字符串如 `"X25519MLKEM768"`、`"x25519"`，**O(1) 且零堆分配**）。为确保在 OpenSSL 3.0.x 宿主机上仍能正常编译链接（避免产生 `SSL_get0_group_name` 硬链接符号依赖），Unix 平台通过 `libc::dlsym(libc::RTLD_DEFAULT, c"SSL_get0_group_name")` 在 `OnceLock` 中一次性动态解析函数指针：OpenSSL ≥ 3.2/3.5 零开销返回协商组名，旧版本安全返回 `None`。
- **Rustls / QUIC（H3 下游）**：
  `src/proxy/hyper/h3.rs:144` 已将握手数据 downcast 为 `quinn::crypto::rustls::HandshakeData`，直接读取其公开字段 `hello.negotiated_key_exchange_group`（`rustls::NamedGroup`），映射为规范化 `&'static str`。

### 7.2 Prometheus 指标（`src/telemetry.rs`）

1. **`rgnix_tls_handshakes_total`**（CounterVec）：
   - 标签：
     - `direction`: `downstream` | `upstream` | `admission`
     - `protocol`: `h1` | `h2` | `h3`
     - `tls_version`: `1.3` | `1.2`
     - `kx_group`: 白名单归一（`X25519MLKEM768`、`SecP256r1MLKEM768`、`SecP384r1MLKEM1024`、`MLKEM768`、`MLKEM1024`、`X25519`、`secp256r1`、`secp384r1`、`other`）——严格封顶基数（≤ 9 个值），杜绝恶意或非常规客户端导致指标基数爆炸。
     - `pqc`: `true` | `false`
2. **`rgnix_tls_pqc_capable`**（IntGaugeVec）：
   - 标签：`engine`（`openssl` | `rustls`），值为 `1` 或 `0`，用于集群层面快速巡检是否存在误部署在旧 `libssl3` 环境的节点。

### 7.3 访问日志变量与诊断端点

- **访问日志变量**（`src/proxy/mod.rs` / `src/proxy/completion.rs`）：
  - 在 `ConnectionState` 上缓存轻量静态字段 `tls_protocol: Option<&'static str>`、`tls_cipher: Option<&'static str>`、`tls_group: Option<&'static str>`（仅 24 字节，零堆分配）。
  - 暴露 nginx 兼容变量：`$ssl_protocol`（如 `TLSv1.3`）、`$ssl_cipher`（如 `TLS_AES_256_GCM_SHA384`）、`$ssl_curve`（如 `X25519MLKEM768`）。
- **诊断端点 `/diagnostics`**（`src/diagnostics.rs`）：
  - 新增 `tls` 顶层字段，展示 OpenSSL 运行时版本、Rustls crypto provider 名称、检测到的 PQC 组列表，以及各 listener / backend 生效的 `tls_policy`。

---

## 8. 性能、兼容性与风险缓解

### 8.1 性能影响分析

| 阶段 | 开销特征 | 对 `rgnix` 性能的影响与优化 |
|---|---|---|
| **单次新建全握手（CPU）** | ML-KEM-768 密钥生成/封装/解封装约 ~20–50 µs（x86_64 AVX2 / ARM64 NEON 汇编加速，OpenSSL 3.5 与 AWS-LC 均内置 SIMD 优化），比 RSA-2048 签名快一个数量级。 | 仅发生在新建 TLS 连接首包；长连接 Keep-Alive、H2 多路复用、上游连接池与 TLS 1.3 Session Resumption 下增量开销接近 0%。 |
| **对称加解密与吞吐（数据面）** | 握手后仍使用 `AES-256-GCM` / `AES-128-GCM` / `ChaCha20-Poly1305`。 | **零影响**；Linux kTLS（`SSL_OP_ENABLE_KTLS`）与 `SocketSslStream` 16 KiB 合并写完全保留。 |
| **网络字节与 RTT** | `X25519MLKEM768` ClientHello key_share 增约 1184 B，ServerHello 增约 1088 B（ClientHello 总长 ~1.5–1.7 KB，跨 2 个 TCP 段）。 | 下游：浏览器与现代客户端单 RTT 完成；上游：通过 `*X25519MLKEM768:*X25519` 双 `key_share` 消除对经典上游的 HRR 额外 RTT；H3：保持紧凑 ECDSA 证书链避免触发抗放大 2-RTT。 |

### 8.2 兼容性与运维风控

1. **老旧客户端（不支持 PQC 或仅 TLS 1.2）**：在默认 `Preferred` 模式下无感回退至 `X25519` / `P-256` / `P-384`（TLS 1.3 或 TLS 1.2），无需客户端升级。
2. **存量缺陷中间盒 / 防火墙**：极少数老旧 DPI/硬件防火墙在遇到跨 2 个 TCP 分段的 ClientHello 时可能超时或发送 RST。
   - **缓解措施**：通过 `proxy_ssl_pqc off;` 支持按单个 `location` / `upstream` 精准降级，不影响全局其余流量。
3. **热重载秒级回滚**：修改 `ssl_pqc off;` 触发配置热重载，`prepared.rs::tls_key` 感知变更后原子重建 `SslAcceptor` 与 `QuicServerConfig`，新连接立即生效，存量连接平滑排空。
4. **构建链与编译时间**：引入 `aws-lc-rs` 首次冷编译会增加 ~15–30s C/汇编编译时间，CI 中已配置 `Swatinem/rust-cache@v2`，增量构建无明显感知；需确保构建镜像提供 `cmake` 与 C 编译器。

---

## 9. 测试与验收矩阵

### 9.1 单元测试与属性测试（`cargo test`）

1. **`tls_policy` 单元与属性测试**：
   - 别名解析、`Preferred` / `Required` / `Disabled` 默认展开、冲突配置拒绝（如 `Required` 混入 `X25519`、`Disabled` 混入 `X25519MLKEM768`）。
   - `prepared.rs::tls_key` 与 `Transport::pool_key` 敏感性测试：仅修改 `PqcMode` 或 `groups` 顺序必然改变哈希键。
2. **环回真实握手测试（OpenSSL & Rustls）**：
   - 下游 H1/H2（OpenSSL）：
     - `Preferred` + PQC 客户端 -> 断言 `SSL_get0_group_name == "X25519MLKEM768"`。
     - `Preferred` + 纯 `X25519` 客户端 -> 断言握手成功且组为 `X25519`。
     - `Required` + 纯 `X25519` 客户端 -> 断言握手失败。
     - `Disabled` + PQC 客户端 -> 断言协商为经典组（非 PQC）。
   - 下游 H3/QUIC（`quinn` + `rustls`）：同上 4 组断言，校验 `HandshakeData.negotiated_key_exchange_group`。
   - 上游回源（OpenSSL `connector`）：
     - 对 PQC 上游断言协商 `X25519MLKEM768`。
     - 对仅经典 `X25519` 上游断言 1-RTT 成功且不发生 HRR。
   - 辅助客户端回归：`reqwest`（自定义 CA + PKCS#8 mTLS 身份证书、OTLP、JWKS、主动健康检查）与 `kube` 客户端构造测试。

### 9.2 端到端协议与产物验收（`scripts/hyper_protocols.py` & `scripts/validate_artifact.sh`）

- 启动 `rgnix --require-pqc` 验证零降级门禁。
- 使用 `openssl s_client -tls1_3 -brief` 验证 H1/H2 与 Admission HTTPS 端口输出 `Negotiated TLS1.3 group: X25519MLKEM768`。
- 使用 `quinn` / 支持 H3+PQC 的测试客户端验证 UDP 端口 HTTP/3 协商 `X25519MLKEM768`。
- 验证 `/metrics` 中 `rgnix_tls_pqc_capable{engine="openssl"} == 1`、`rgnix_tls_pqc_capable{engine="rustls"} == 1` 及 `rgnix_tls_handshakes_total{kx_group="X25519MLKEM768",pqc="true"} >= 1`。
- 验证 `/diagnostics` 正确上报运行时加密库版本与各 listener/backend 的 PQC 策略。

### 9.3 性能回归基准

在 Linux（OrbStack/Ubuntu 或裸机）对比变更前后的基准：
- **长连接吞吐（H1/H2 HTTPS, keepalive）**：确认与当前持平（差异 < 1%，验证 kTLS 仍正常启用）。
- **短连接新建握手速率（CPS, TLS 1.3 `X25519MLKEM768` vs `X25519`）**：记录基线并验证开启 Session Resumption 后的吞吐恢复情况。
- **上游 HTTPS 代理延迟（P99）**：验证访问非 PQC 上游时双 `key_share` 相比单 `key_share` 消除 1 RTT HRR 延迟。

---

## 10. 分阶段实施路线图与 M1 + M2 落地清单

### 10.1 总体路线图

| 阶段 | 范围 | 核心交付 | 验证标准 |
|---|---|---|---|
| **M1 + M2（首批）** | Rust 侧加密统一 + `TlsPolicy` + OpenSSL 显式配置与启动自检 | 见下方 **10.2 详细改动清单**。 | `cargo test --features http3`、`cargo clippy --features http3 --all-targets -- -D warnings`、四模式 OpenSSL & H3 真实环回 PQC 握手测试全绿。 |
| **M3** | 构建、容器与 CI/Release 升级 | `Dockerfile` / `Dockerfile.release` 与 CI/Release 容器升级至 `trixie`（OpenSSL 3.5 LTS，统一动态链接）；`ci.yml` 与 `validate_artifact.sh` 加入 `--require-pqc` 与握手门禁。 | 多架构（`amd64`/`arm64`）镜像与二进制在 CI 通过 `image_smoke.py` + PQC 握手验收。 |
| **M4** | 可观测性与诊断 | 接入 `openssl_negotiated_group` + `HandshakeData` 采集；新增 Prometheus 指标、`$ssl_curve` 日志变量与 `/diagnostics` TLS 摘要。 | 指标、日志与诊断输出集成测试通过，确认零额外堆分配。 |
| **M5** | 基准对比与用户文档 | 完成与 nginx 的 TLS 1.3 PQC 性能对比报告；更新 `README`、`docs/compatibility.md`、`docs/metrics.md`、`docs/deployment.md`。 | 吞吐无回退，文档与配置示例完整准确。 |

### 10.2 M1 + M2 详细文件改动清单（实施蓝图）

| 模块/文件 | 所属阶段 | 具体改动内容 |
|---|---|---|
| `Cargo.toml` / `Cargo.lock` | M1 | `rustls` 改为必选并启用 `aws-lc-rs` + `prefer-post-quantum` + `tls12`；新增 `rustls-native-certs = "0.8"`；`quinn` 切换 `rustls-aws-lc-rs`；`reqwest` 切换 `rustls-tls-native-roots-no-provider`；`kube` 切换 `rustls-tls` + `aws-lc-rs`。 |
| `src/tls_policy.rs`（新增） & `src/lib.rs` | M1+M2 | 实现 `PqcMode`、`KxGroup`、`TlsPolicy`（解析/归一化/冲突与跨引擎校验/TLS 1.3 下限判定/OpenSSL server & client 双 `key_share` 格式化/`rustls_provider`）、`CryptoCapabilities::detect()`（启动自检与一次性降级 `WARN`）、`init_crypto_provider()`、`openssl_negotiated_group()`（`dlsym` 兼容 OpenSSL 3.0）。 |
| `src/proxy/hyper/h3_tls.rs` & `src/proxy/hyper/prepared.rs` | M1+M2 | `h3_tls::config(snapshot, listener)` 切换至 `listener.tls_policy.rustls_provider()`；利用 `prepared.rs::tls_key` 对 `Listener` 哈希实现热重载自动重建 `SslAcceptor` 与 `QuicServerConfig`。 |
| `src/proxy/hyper/tls.rs` & `src/runtime/http.rs` | M2 | 下游 `acceptor`、上游 `connector`（双 `key_share` 零 HRR）与 Admission HTTPS 统一调用 `tls_policy.apply_openssl(&mut builder, is_client, caps)`；保留 `SocketSslStream`、`SSL_OP_ENABLE_KTLS`、缓冲区复用与 16 KiB vectored write。 |
| `src/model.rs` & `src/upstream.rs` | M2 | `Listener` 与 `Transport` 新增 `tls_policy: TlsPolicy`（`#[serde(default)]`）；`Transport::pool_key()` 纳入 `tls_policy` 哈希；`Transport::client_builder()` 保证非默认 `tls_policy` 时通过 `use_preconfigured_tls` 与主数据面一致。 |
| `src/config/mod.rs` & `src/ingress/policy.rs` | M2 | Nginx 配置新增 `ssl_pqc`、`ssl_ecdh_curve`、`proxy_ssl_pqc`、`proxy_ssl_groups` 及同端口一致性和 `http3` 跨引擎组校验；Ingress/Gateway 注解新增 `rgnix.io/proxy-ssl-pqc`、`rgnix.io/proxy-ssl-groups`（以及 Listener 级策略扩展）。 |
| `src/main.rs` & `src/runtime.rs` | M1+M2 | `main()` 启动最早期调用 `init_crypto_provider()`；`runtime::Limits` 新增 `--require-pqc`（`env = "RGNIX_REQUIRE_PQC"`），`runtime::serve` 启动期执行 `CryptoCapabilities::detect().verify_require_pqc()`；在各 `reqwest`/`kube` 构建点（`runtime.rs`、`jwt.rs`、`otlp/config.rs`、`fleet.rs`、`script/artifact.rs`、`xdp/diagnostics.rs`、`ingress/`、`gateway/controller.rs`）确保幂等调用 `init_crypto_provider()`。 |
| 单测与环回握手测试 | M1+M2 | `src/tls_policy.rs`（策略/冲突/降级模拟）、`src/proxy/hyper/tls.rs`（OpenSSL 四模式环回握手 + 上游双 `key_share` 断言）、`src/proxy/hyper/h3_tls.rs`（Quinn H3 四模式环回握手断言）、`src/config/`（配置指令解析/冲突/热重载 `tls_key` 敏感性测试）。 |

---

## 11. Phase 2 演进规划：后量子证书签名（ML-DSA）

当 CA 生态（Let's Encrypt、内部 PKI / cert-manager）与浏览器/客户端逐步普及 **ML-DSA-44 / ML-DSA-65 / ML-DSA-87（NIST FIPS 204）** 证书时，`rgnix` 可基于本方案平滑演进：

1. **底层能力已就绪**：OpenSSL 3.5+ 与 `rustls 0.23.45` (`aws-lc-rs` 的 `SUPPORTED_SIG_ALGS`) 均已内置 `ML_DSA_44` / `ML_DSA_65` / `ML_DSA_87` 验签支持。
2. **需要补齐的 `rgnix` 内部环节**：
   - `src/certificates.rs`：验证 `X509::stack_from_pem`、`PKey::private_key_from_pem`、`leaf.public_key()?.public_eq(&key)` 在 ML-DSA 密钥对下的兼容性。
   - `src/proxy/hyper/h3_tls.rs`：确认 `certificate.key.private_key_to_pkcs8()` 导出的 ML-DSA PKCS#8 DER 能被 `aws-lc-rs` `KeyProvider::load_private_key` 正确加载。
   - **双证书（ECDSA + ML-DSA）动态路由**：扩展 `TlsHost` 支持同一域名挂载多张证书（经典 ECDSA + 后量子 ML-DSA），握手时依据客户端 `ClientHello` 的 `signature_algorithms` 扩展自动选择证书，实现向后兼容的平滑迁移。
   - **QUIC 首包体积适配**：ML-DSA-65 签名（~3.3 KB）+ 公钥（~1.95 KB）会使证书链大幅膨胀（单张证书即 ~5.5 KB），需在 HTTP/3 侧配合 QUIC Retry Token / Address Validation 或压缩证书（RFC 8879 `compress_certificate`）控制握手延迟。
