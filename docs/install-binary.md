# 安装 Linux 二进制 { #linux-amd64-and-arm64-binaries }

v2.5.0 正式版为 Linux amd64 和 arm64 分别提供安装包。两个安装包都使用锁定的依赖，在对应架构的 Rust 1.100.1 / Debian 13（Trixie）构建环境中生成。

## 运行环境 { #runtime-requirements }

- 按机器架构选择 `amd64`（x86-64）或 `arm64`（AArch64）。发行包以 Debian 13 的 glibc 2.41 为基准，适用于满足动态库要求的 glibc Linux。macOS 和 Alpine/musl 需要其他构建。
- 安装提供 `libgcc_s.so.1` 的软件包，例如 Debian 的 `libgcc-s1`。使用系统信任库验证 HTTPS 上游时，安装并更新 `ca-certificates`。
- **零 OpenSSL 运行时依赖：** rgnix 统一使用静态链接的纯 `rustls + aws-lc-rs` TLS 与密码学单栈，不依赖 `libssl.so` 或 `libcrypto.so`。每个安装包中的 `ELF-INFO.txt` 列出了实际动态库和 glibc 符号版本。
- 发行二进制默认剥离符号表（`strip = "symbols"`）。如需为 `perf`、`bpftrace` 或崩溃回溯还原符号，可下载配套的 `rgnix-<version>-linux-<arch>.debug.tar.gz` 调试符号归档，或在本地使用 `cargo build --profile profiling` 构建。

## 下载、校验并启动 { #verify-and-run }

从同一个 [v2.5.0 发行页面](https://github.com/SamuelSupe/rgnix/releases/tag/v2.5.0) 下载安装包和 `SHA256SUMS`。以下命令只校验所选安装包。AArch64 请设置 `arch=arm64`。

```sh
arch=amd64
archive="rgnix-2.5.0-linux-$arch.tar.gz"
awk -v archive="$archive" '$2 == archive' SHA256SUMS | sha256sum --strict -c -
tar -xzf "$archive"
cd "rgnix-2.5.0-linux-$arch"

./rgnix --version
./rgnix check -c examples/nginx.conf
./rgnix serve -c examples/nginx.conf
```

在另一个终端执行 `curl --fail http://localhost:8080/health`，应返回 `ok`。静态首页可直接打开。测试 `/api/` 前，需要先启动示例中配置的 9001–9003 端口的上游服务。

可用 `sudo install -m 0755 rgnix /usr/local/bin/rgnix` 将命令装入系统路径。配置中的相对路径仍以主配置文件目录为基准，请一并保留所需的配置、脚本和静态文件。

安装包包含许可证、示例和 `docs/` 中的文档。校验 Chart、镜像和产物证明的方法见[发行流程](releases.md)，后台服务、容器和 Kubernetes 配置见[部署与运行](deployment.md)。
