# 发行流程与签名

当前稳定版为 [v2.5.0](releases/v2.5.0.md)。可以[下载 Linux 安装包、`.debug.tar.gz` 调试符号归档、Helm Chart、双 AI Agent 插件包和校验文件](https://github.com/SamuelSupe/rgnix/releases/tag/v2.5.0)，也可以查看[该标签的发布工作流](https://github.com/SamuelSupe/rgnix/actions/workflows/release.yml?query=branch%3Av2.5.0+event%3Apush)。

`Release` 工作流会构建 Linux amd64 和 arm64 原生安装包、多平台容器镜像、OCI Helm Chart 以及可移植的 `rgnix-traffic-experiment-plugin.tar.gz` 与 `rgnix-waf-defense-plugin.tar.gz` AI Agent 插件包。

## 发布门禁与产物

1. 在原生 Linux amd64 和 arm64 运行器上，使用 Rust 1.100.1 / Debian 13（Trixie）容器构建，采用静态链接的纯 `rustls + aws-lc-rs` 单栈（零 OpenSSL 动态库依赖）并内嵌预编译 CO-RE XDP 矩阵（`RGNIX_XDP_REQUIRE_BUILTIN=1`）。发行二进制剥离符号表（`strip = "symbols"`），并同时通过 `[profile.profiling]` 发布独立的 `rgnix-VERSION-linux-<arch>.debug.tar.gz` 调试符号归档。
2. 两个平台均锁定依赖，以非特权用户执行格式检查、Clippy、单元测试和套接字、控制器、日志与迁移回归测试，确保文件权限故障测试覆盖非 root 运行场景。
3. 在 kind 中使用通过 SHA256 校验的 v1.6.1 CRD，对 amd64 二进制执行 Gateway API 的 Kubernetes、TLS 和 gRPC 行为测试。测试使用两个工作节点，先检查副本分布，再在配置发布和 Pod 替换期间验证大规模路由与混合负载。
4. 上述检查全部通过后，将原生二进制组装为 amd64/arm64 镜像。使用 BuildKit 生成软件物料清单（SBOM）和来源证明，通过 Sigstore OIDC 为发布的摘要签名，打包指向对应版本 GHCR 镜像的 Chart，并生成安装包的 SHA256 校验文件。
5. 发布镜像、OCI Chart 和 GitHub 发行产物。GitHub 产物证明覆盖二进制安装包、Chart 和校验文件。主版本号为零或带预发布后缀的版本均标为 GitHub 预发布版。

镜像发布到 `ghcr.io/samuelsupe/rgnix:VERSION`，OCI Chart 发布到 `oci://ghcr.io/samuelsupe/rgnix/charts/rgnix`。请在使用前确认所需版本已经发布。生成镜像 SBOM 不包含漏洞扫描，也无法证明镜像无漏洞。

## 准备版本

同步更新 Cargo.toml、Cargo.lock 中的 rgnix 包版本、Chart.yaml 的 version 和 appVersion、Chart 默认镜像标签及 README 下载说明。如实记录更新内容，附上对应源码版本的验证记录。Gateway 一致性认证和仓库内行为测试应分开说明。

先手动触发 `workflow_dispatch`。此步骤构建候选版本并上传产物，不推送镜像仓库标签，也不创建 GitHub 发行版。审核通过后，在同一提交上推送新标签 `vVERSION`。标签必须与 Cargo 和 Chart 元数据一致。工作流不会覆盖已有版本。仓库的 Actions 令牌需要包发布和产物证明权限。

```sh
gh workflow run release.yml --ref YOUR_BRANCH -f soak_seconds=600 -f scale_routes=200
gh run list --workflow release.yml
```

标签工作流成功后，检查两种架构的镜像及仓库访问策略。首次发布时，仓库所有者可能需要设置 GitHub 包的可见性。使用方应指定明确的版本或摘要，工作流不会更新 `latest` 标签。

## 校验与升级

```sh
sha256sum -c SHA256SUMS
gh attestation verify rgnix-VERSION-linux-amd64.tar.gz --repo SamuelSupe/rgnix
cosign verify ghcr.io/samuelsupe/rgnix@sha256:IMAGE_DIGEST \
  --certificate-identity https://github.com/SamuelSupe/rgnix/.github/workflows/release.yml@refs/tags/vVERSION \
  --certificate-oidc-issuer https://token.actions.githubusercontent.com
helm pull oci://ghcr.io/samuelsupe/rgnix/charts/rgnix --version VERSION
```

还应校验 Chart 压缩包的 SHA256 或产物证明。OCI Chart 通过经过身份验证的仓库连接发布，此流程不提供独立的 Helm 来源签名。

升级独立服务前，执行 `check`、迁移评估和请求对比，备份持久化历史、策略文件、证书及插件依赖。在 Kubernetes 中，检查 `helm diff` 或渲染出的清单，保持两个副本和 maxUnavailable=0，观察就绪状态、拒绝和错误指标及资源状态。Gateway 从控制器命名空间中的 ConfigMap 检查点恢复上次可用的插件。检查点绑定 Gateway、Route 和源 ConfigMap 的 UID。由于写入是异步的，崩溃后只能恢复已持久化的更新。恢复时始终重新校验当前权限、Secret 和端点。升级时请保留控制器的检查点 ConfigMap。变更监听器或工作线程需要重启。

建议启用 `reportReplicas` 并使用 [rgnix rgl wait / rgnix wait](publication.md) 确认全部副本收敛后再继续放量；开启 `shutdown.enabled` 启用排空标记与停机预算。升级步骤与目标环境验收清单见[升级至 2.0 指南](upgrade-2.0.md)与[生产验收](production-readiness.md)。

回滚时，使用上一版镜像和 Chart 及其对应的源配置。回滚应用时，切勿用旧版 Gateway CRD 覆盖集群中的新版 CRD。恢复较新二进制生成的持久化历史目录前，请先阅读对应版本的兼容性说明。
