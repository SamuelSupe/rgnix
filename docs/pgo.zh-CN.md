# 基于性能剖析的原生构建

`scripts/pgo.py` 可根据训练负载收集的执行计数构建原生二进制，默认 Cargo 和容器构建不变。剖析数据与源码、编译器、特性及发行构建参数绑定。构建优化版本时，脚本会拒绝使用输入不一致的剖析数据。

脚本只对最终的 `rgnix` 包插桩，包含实例化后的泛型 HTTP 代码。依赖仍按普通发行模式构建，无需重建整个依赖图，因此插桩范围不含全部程序，也不包含 Wasmtime 生成的插件机器码。

## 收集剖析数据

在目标 Linux 架构上操作，准备空的本地目录并安装 Rust、Cargo 和 Git。`llvm-profdata` 的 LLVM 主版本须与 rustc 一致。脚本优先使用已安装的 `llvm-tools` 组件，其次检查系统工具。可用 `--llvm-profdata` 指定可执行文件。

```sh
python3 scripts/pgo.py generate --work-dir /var/tmp/rgnix-pgo
```

插桩后的二进制位于 `/var/tmp/rgnix-pgo/rgnix-pgo-generate`。使用有代表性的配置和负载运行，然后优雅停止。计数写入 `/var/tmp/rgnix-pgo/profiles`。请勿通过 `LLVM_PROFILE_FILE` 改写输出目录。

例如，可用现有对比工具采集普通代理流量，无需安装 OpenResty。

```sh
python3 scripts/benchmark_compare.py \
  --rgnix /var/tmp/rgnix-pgo/rgnix-pgo-generate \
  --rgnix-transport hyper --engines rgnix --plain-proxy \
  --nginx /usr/sbin/nginx --openresty /usr/sbin/nginx \
  --cases proxy-1k proxy-16k --concurrency 16 128 \
  --workers 1 --origin-workers 2 --client-threads 2 \
  --server-cpus 10 --client-cpus 2,3 --origin-cpus 6,7 \
  --rounds 1 --warmup 2 --seconds 8 \
  --work-dir /var/tmp/rgnix-pgo-training \
  --output /var/tmp/rgnix-pgo-training.json
```

按机器实际情况调整 CPU 集合。如果目标负载使用 TLS、HTTP/2、RGL 和策略，训练也应覆盖这些场景。插桩程序的吞吐量仅用于训练，不能作为性能结论。

## 构建与对比

```sh
python3 scripts/pgo.py use --work-dir /var/tmp/rgnix-pgo
```

此命令合并计数并生成 `/var/tmp/rgnix-pgo/rgnix-pgo-use`，编译器诊断写入 `pgo-use.log`。`pgo.json` 记录源码、编译器、参数、剖析数据、二进制摘要和构建命令。`--target-dir` 可复用已有 Cargo 缓存，`--offline` 仅使用已缓存的依赖。两个阶段必须指定相同的 `--features`（默认 `jemalloc`）。不会添加主机专用的 CPU 指令参数。

验证优化后二进制的实际行为，再以相同配置和 CPU 集合与普通发行版本对比。每个并发度都应重复测试相同二进制，确认波动后再判断吞吐量变化能否归因于 PGO。保留所有测量窗口及错误。某个负载上的改进不能推及其他协议或部署场景。

Hyper 是唯一引擎，无需运行时选择参数。编译输入发生变化后请重新收集剖析数据。PGO 二进制和计数文件属于构建产物，不作为可移植发行版提交。
