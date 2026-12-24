# RGL v1 语言与宿主 ABI

RGL 另提供独立的 [`on_xdp()` 报文过滤入口](xdp.md)。它使用受限语法子集，经 Clang 编译为 eBPF，由管理员进程加载到 Linux 内核；下文描述的 HTTP/Wasm ABI 不适用于 XDP。XDP 策略不能通过租户 `rgnix_script` 挂载。

RGL 是面向路由的静态类型小语言，语法接近 Lua。源文件后缀 `.rgl`。词法分析和递归下降/Pratt 解析生成 AST；类型推导后由 `wasm-encoder` 生成真实 Wasm。Wasmtime 使用 Cranelift 在加载时编译机器码。请求路径上没有源码解析、AST 解释或模块编译。

编译模块按内容 SHA-256 在进程内复用；机器码缓存不跨进程持久化。Ingress 将上一有效源码和路由定义保存到控制器命名空间，重启后重新编译恢复。配置发布前校验 Wasm、导入白名单、内存、实例化和入口签名。`.wasm` 与 `.rgl` 使用相同隔离限制；不加载原生序列化代码缓存。最多缓存 128 个编译失败摘要，避免端点变化反复编译相同的坏插件。

## 语法与类型

```lua
-- 行注释；函数参数和返回类型从调用点推导
function allowed(header)
    return header ~= nil and str.starts_with(header, "Bearer ")
end

function on_request()
    local token = req.header("authorization")
    if not allowed(token) then
        return resp.reply(401, "missing bearer token")
    elseif req.method() == "POST" then
        req.set_header("x-method", "write")
    else
        req.set_header("x-method", "read")
    end
    local count = 0
    while count < 3 do
        count = count + 1
    end
    return route.pass()
end
```

支持普通顶层函数、`local NAME = EXPR`、赋值、`if/elseif/else/end`、`while/do/end`、函数调用和 `return`。作用域随函数/分支/循环块划分；允许局部变量遮蔽。源文件最多 256 KiB、65,536 个 token；块嵌套和函数调用深度最多 64，单个 if 最多 64 个分支。表达式 AST 和编译遍历的组合深度最多 128，平坦运算链同样受限。CLI 与热更新使用相同的 8 MiB 编译线程栈。入口及其可达函数会进行类型检查和编译。

| 类型/运算 | 语义 |
|---|---|
| 整数 | 有符号 i64；十进制；`+ - * / %` 与比较。加减乘按 Wasm 二进制补码回绕；整数除法朝零截断；除零和除法溢出 trap |
| 布尔 | `true/false`；`and/or/not`，短路求值；条件必须是布尔，不使用 Lua 的隐式真假转换 |
| 字符串 | UTF-8，单/双引号，`\n \r \t \\ \" \'` 转义；`..` 拼接；无自动数字转字符串 |
| 可空字符串 | 缺失请求/响应头、不可用的请求体文本或 JSON 字符串字段为 `nil`，可用 `== nil`、`~= nil` 检查；`local x = nil` 无法推导具体类型，拒绝；非空字符串变量可赋 nil |
| Action | `route.pass/proxy` 或 `resp.reply` 的结果，只用于请求阶段路由决策 |
| Void | 无返回值函数；`on_response` 必须无返回值 |

函数为单态：同一个函数的不同调用点必须具有相同参数类型。普通有返回值的函数要求每条路径返回同一类型；`on_request` 可隐式返回 pass。无浮点数、动态 table、数组、闭包、全局可变变量、模块系统、递归、协程、for/break 或 Lua 标准库。

## 请求阶段 API

路由匹配后调用 `on_request()`。以下 `string?` 表示可空字符串。

| API | 返回值/作用 |
|---|---|
| `req.method()` | 方法字符串 |
| `req.path()` | 已解码、规范化的请求路径，或本钩子暂存的新路径 |
| `req.query()` | 原始或修改后的 query，不带 `?` |
| `req.host()` | 请求 authority 的小写主机部分，不带端口 |
| `req.remote_addr()` | 可信代理策略解析的客户端 IP；默认不信任转发头 |
| `req.header(name)` | `string?`，名称大小写不敏感；可读本钩子已暂存的修改 |
| `req.body()` / `req.body_len()` | 请求体可见视图的 UTF-8 字符串（未开启或非 UTF-8 为 nil）/ 字节数 |
| `req.body_complete()` / `req.body_truncated()` | 视图已确认完整 / 可能省略尾部；关闭时均为 false |
| `req.body_contains(pattern)` | 对可见字节搜索，支持非 UTF-8 请求体；模式最多 8 KiB |
| `req.json_string(pointer)` | 完整 JSON 的字符串字段，缺失/非字符串/无效或截断 JSON 为 nil |
| `req.json_int(pointer, fallback)` | 完整 JSON 中可表示为 i64 的整数；缺失、非整数或无效/截断 JSON 返回 fallback，不自动转换字符串或浮点数 |
| `req.json_bool(pointer, fallback)` | 完整 JSON 布尔字段，否则返回布尔 fallback |
| `req.arg(name)` | 首个匹配的 query 参数，按 form 规则解码（含 `+`）；缺失为 nil，读取插件修改后的 query |
| `req.arg_or(name, default)` | 同 `req.arg(name)`，缺失时返回非空 `default` |
| `req.header_or(name, default)` | 同 `req.header(name)`，缺失时返回非空 `default` |
| `req.json_string_or(pointer, default)` | 同 `req.json_string(pointer)`，缺失/非字符串/截断时返回非空 `default` |
| `req.cookie(name)` | 首个同名 Cookie 的原始值，缺失为 nil；读取插件修改后的 Cookie 头 |
| `req.claim(name)` | JWT 认证后已验证的标量 claim，缺失为 nil；数值/布尔转字符串，对象/数组不暴露 |
| `config.get(key)` / `config.get_or(key, default)` | 读取 `RoutePolicy` 挂载的 `params.json` / `script.config` 标量参数（代码与参数分离，调参免重编译） |
| `config.int(key, fallback)` | 读取整型参数，缺失或非法时返回 `fallback` |
| `backend.healthy(backend)` | 查询声明后端是否存在健康且未满并发上限的节点（避免盲选已熔断后端） |
| `cohort.bucket(key, salt, buckets)` | 基于 SHA-256 的 `Full64` 确定性分桶，返回 `[0, buckets)` 整数 |
| `route.add_mirror(backend)` | 暂存附加异步镜像目标（单请求最多 4 个），可与 `route.pass()` / `route.proxy()` 叠加组合 |
| `exp.set_reason(reason)` | 写入低基数调度原因标签到 OTLP Trace 与 Access Log |
| `req.set_path(path)` | 已解码的绝对路径，最多 8 KiB，不带 query；字面 `%` 保留，转发和目录重定向时按路径编码；不重新匹配 location |
| `req.set_query(query)` | 原始 query，最多 8 KiB；调用者负责 query 转义，空字符串清空；未改写路径且 proxy_pass 不带 URI 时，保留原始路径字节，不重新规范化 |
| `req.set_header(name, value)` | 修改请求头，值最多 8 KiB，要求合法 HTTP 头 |
| `req.remove_header(name)` | 删除请求头 |
| `route.pass()` | Action 0，使用匹配路由原动作 |
| `route.proxy(backend)` | Action 1，选择允许的后端及其传输协议，名称最多 512 字节；保留原始 URI，除非显式改写 |
| `resp.reply(status, body)` | Action 2，直接响应；status 为 200..599，body 最多 64 KiB；默认 `text/plain; charset=utf-8` |

应先完成条件判断，再执行 `return route.pass()`、`return route.proxy("app")` 或 `return resp.reply(403, "denied")`。每次请求钩子最多调用一次决策 API；重复调用使整个钩子失败并返回 500，即使两次动作类型相同。ABI v1 的 0/1/2 只表示动作类别，不能区分两个 Proxy 或 Reply，因此不支持先计算多个候选 Action 再返回其中一个。不调用决策 API 时可以隐式 pass；调用后必须返回与之对应的动作。

独立模式可选配置中的 upstream 名。名称在所有 location 加载后绑定到 `proxy_pass` 使用的协议，不依赖声明顺序；仅通过 HTTPS 引用的 upstream 在脚本选择后仍使用 TLS，并验证证书及主机名。未被 `proxy_pass` 引用的 upstream 默认使用 HTTP。配置中存在插件时，同一 upstream 名同时被 HTTP 和 HTTPS 引用会导致加载失败，应为两种协议配置不同名称。Ingress 模式只能选择**当前 Ingress 声明**的 `Service:port`，例如 `app:http` 或 `app:80`，且只能在同命名空间。

插件不能修改 Connection、Transfer-Encoding、Content-Length、Upgrade、Trailer、TE、Keep-Alive、Proxy-Connection；它们属于传输协议状态。不能绕过配置任意创建网络后端。头部表示为字符串视图，重复同名头只暴露一个值，非文本值不暴露；传输仍由 Hyper 保留原始 HTTP 头语义。

## 响应阶段 API

可选 `on_response()` 在上游/静态/直接响应的响应头写出前调用，与请求阶段使用同一个请求独立的 Wasm 实例。不能在此阶段改变请求、选择后端或重新发响应。

| API | 返回值/作用 |
|---|---|
| `resp.status()` | 原响应状态整数 |
| `resp.header(name)` | `string?`，含配置 add_header 以及本钩子暂存的修改 |
| `resp.set_header(name, value)` | 修改响应头，限制同请求头 |
| `resp.remove_header(name)` | 删除响应头 |

请求体读取需显式开启 `rgnix_request_body full SIZE` 或 `prefix SIZE`，最多 256 KiB；默认关闭。预读发生在请求钩子前；响应钩子可读取同一视图，不继续读取客户端。截断只影响插件视图，完整请求体仍原样转发。不开放请求体修改和响应体读取/修改。详见[请求体路由、限制与 Ingress 注解](request-body.md)。协议解析失败或在路由/插件之前生成的错误响应不保证运行响应钩子。

字符串函数：`str.concat(a,b)`、`str.eq(a,b)`（允许 nil 比较）、`str.starts_with(a,b)`、`str.ends_with(a,b)`、`str.contains(a,b)`、`str.len(a)`（UTF-8 字节数）、`str.lower(a)`（ASCII 小写）、`str.trim(a)`、`str.int_to_str(n)`、`str.hash(a)`（SHA-256 前 8 字节的大端整数，清除符号位，跨进程稳定）、`str.regex_match(text, pattern)` 与 `str.regex_replace(text, pattern, replacement)`（使用有长度和编译大小上限的 Rust `regex`，并按输入长度扣减 fuel）。除了相等比较，nil 传给字符串操作会 trap，先做非空判断。hash 不是签名或身份验证；认证由 [JWT/外部认证策略](product-features.md#jwt外部认证及客户端证书)完成。

### 开发者工具链与 Rust Wasm SDK

v0.7.0 开始，Rust SDK 提供独立的 [Wasm ABI v2](../sdk/rust/README.md#wasm-abi-v2)，支持插件配置、阶段上下文和宿主遥测。RGL 继续编译到 `rgnix_v1`。

- **`rgnix test <plugin.rgl|plugin.wasm> -s <tests.json> [--json]`**：离线单元测试运行器，支持同时测试 `.rgl` 与标准 `.wasm` 插件。
- **`rgnix rgl inspect --k8s-namespace <ns> --route <name> | --manifest <yaml>`**：通过单通道 K8s API 或本地清单输出目标路由的机器可读契约（含 `weight: 0` 候选后端、Service 版本标签、能力护栏、`body_mode`、`max_experiment_ttl_secs`、RGL 内置函数表与实时 `RoutePolicy.status`）。
- **`rgnix rgl verify [route.rgl] [--contract <json>] [--params <json>] [--fuzz 100]`**：面向 Agent 的统一门禁校验，同时支持无脚本声明式 `params.json` 与 RGL 脚本（`--strict` 静态空安全 `RGL_NULLABLE_USE`、能力/受保护头/后端名检查 `RGL_CAPABILITY_FORBIDDEN`/`RGL_PROTECTED_HEADER`/`RGL_UNKNOWN_BACKEND`、TTL/预热校验、精确 `line:col` JSON 诊断、单测、100 组边界 Fuzz + Fuel 统计及语料决策 Diff）。
- **`rgnix rgl wait --k8s-namespace <ns> --route-policy <name> --expected-sha256 <sha>`**：直接通过 `RoutePolicy.status` 等待多副本收敛，遇策略拒绝或自动回滚立即快速失败。
- **`rgnix mcp`**：内置零依赖 stdio JSON-RPC 2.0 MCP Server，暴露 `rgnix_inspect_route`、`rgnix_verify_rgl`、`rgnix_wait_ready` 三个原子工具。
- **`rgnix fmt <file.rgl> [--check]`**：规范化 RGL 代码格式。
- **`rgnix lsp` + [VS Code 插件](../editors/vscode-rgl/)**：内置 JSON-RPC Language Server，提供实时编译诊断、内置 API 自动补全、悬停文档与格式化。
- **[官方 Rust Wasm SDK](../sdk/rust/README.md)**：`#![no_std]` `rgnix-sdk` crate，可用 Rust 编写并编译 v1 或 v2 插件。v1 的 `str.read(handle, ptr, cap)` 将字符串句柄指向的数据复制到插件的线性内存。

typed JSON getter 同样要求完整有效 JSON，截断前缀不能当成完整文档；query/cookie/hash 扫描按输入长度扣 fuel。示例见 [typed-body.rgl](../examples/typed-body.rgl)，可用 `rgnix simulate` 离线执行路由和插件。

## 隔离与原子提交

| 限制 | 默认值 |
|---|---|
| 每个钩子 Wasm fuel | 100,000；每次宿主调用额外扣 100 |
| 请求体访问 | 默认关闭；扫描/JSON 查询额外按每 32 字节每次遍历扣 1 fuel；JSON 临时预算和视图计入宿主额度 |
| Wasm 线性内存 | 8 MiB，最多 1 个 memory，禁止 table |
| Wasm 栈 | 256 KiB |
| 宿主数据 | 每请求累计 1 MiB，包含请求/响应元数据、句柄字符串和暂存修改 |
| 单字面量 / 拼接结果 / 直接响应体 | 64 KiB |
| Wasm 输入 | 2 MiB |
| Wasm 编译预算 | 最多 1,024 个类型/函数/全局值、64 个导入；每个签名最多 64 个参数、1 个结果；单函数代码最多 64 KiB、4,096 个局部变量，模块局部变量总量最多 16,384；最多 50,000 条指令、128 层控制结构 |
| 进程插件实例预算 | 默认 32；`--max-plugin-instances` 调整，超额请求返回 503 |

每个请求创建独立 Store 和实例；没有跨请求可变状态。`on_response` 重新给予 fuel，但共用该请求的宿主数据预算。宿主分配按累计量计费，重复覆盖同一个头不会绕过预算。实例化 start 函数也受 fuel/内存限制，start 的路由修改不会带入请求。

响应钩子只处理最终响应（包含 WebSocket 101），不会被 100/103 等临时响应提前消耗。声明 `on_response` 的脚本在最终响应头处理后释放实例和实例额度；只有 `on_request` 的脚本在该钩子完成后立即释放，无需等待上游。长时间流式传输继续受进程请求并发上限约束。插件调用和耗时指标只统计实际执行的钩子。配置的 server 级 return 在路由插件之前完成；需要插件处理的直接响应应放在 location 中。

宿主修改先暂存，只有整个钩子成功后提交。非法头、越界内存、nil 错用、超限、Wasm trap 或后端越权返回 500；失败钩子的部分修改不转发。流式请求已发送到上游后的外部副作用无法撤销，且系统从不自动重放该请求。响应钩子失败不能撤销先前已成功完成的请求钩子或上游工作。

配置编译或实例化失败时不发布候选快照。独立模式保留整个旧快照。Ingress 的插件语法更新失败时保留该 Ingress 的上一有效模块及路由定义（包含其已声明后端），但这些后端的 Service/端点、Ingress 删除、Class 选择和 TLS 变化仍实时生效；删除 ConfigMap 会禁用对应路由，删除 TLS Secret 会撤销该主机的新 TLS 握手。更新恢复有效后再发布新的路由定义。

## `rgnix_v1` ABI

使用 v1 ABI 的 Wasm 仅能导入 `rgnix_v1` 模块中上表的函数，加上编译器私用的 `literal`。没有 WASI，也没有文件、网络、时间或进程 API。引入其他模块、错误签名或额外 memory/table 会在加载阶段失败。

- 所有宿主函数的参数和返回值均为 Wasm `i64`；Void 返回 0。
- 必须导出 `on_request: () -> i64`，可导出 `on_response: () -> i64`；使用 `literal` import 时必须导出 `memory`。
- 字符串以不透明 `i64` 句柄传递；0 表示 nil，正数引用请求私有字符串，负数引用当前模块的只读常量。不要对句柄做整数运算或跨请求保存。
- `literal(pointer: i64, byte_length: i64) -> i64` 从 memory 拷贝 UTF-8 字节并返回字符串句柄；范围和预算在宿主检查。
- `constant(offset: i64, byte_length: i64) -> i64` 引用 `rgnix.constants` 中的只读 UTF-8 字节；范围和预算同样在宿主检查，不需要导出 memory。
- Bool 为 0/1；Int 为 i64；请求入口返回 0/1/2，必须与宿主暂存的 Pass/Proxy/Reply 决策一致。
- 编译产物包含 `rgnix.abi` 自定义段、内容 `1`；兼容性以版本化导入名和函数签名为准，不依赖该提示段。

可移植 `.wasm` 与 CPU 无关，启动加载时编译成本单独发生；不输出或加载 Wasmtime 的不安全反序列化原生缓存。[Wasmtime Module 文档](https://docs.wasmtime.dev/api/wasmtime/struct.Module.html)。

`serve`、`ingress` 和 `gateway` 使用 Wasmtime 内存资源池，容量为 `--max-plugin-instances` 加 3（两个模拟器实例和一个串行编译检查）。每次执行仍创建独立 Store 和实例，Wasmtime 在复用资源时重置内存、全局变量和内存大小；不复用请求数据或脚本状态。每实例仍限制 8 MiB 内存，Linux 每个已使用槽最多保留 64 KiB 可复用驻留内存，较大的内存在释放后回收。虚拟地址预留不等于实际 RSS。fuel、宿主数据预算和命名空间配额保持生效。

RGL 编译产物只导入实际调用的宿主函数，减少实例化时的状态；宿主通过固定类型的 `i64` 参数调用，避免每次调用创建参数数组。已有 `.wasm` 继续使用相同的 `rgnix_v1` ABI 和资源限制；要移除旧产物中的未使用导入，需重新运行 `rgnix compile`。直接挂载 `.rgl` 的配置在加载时使用当前编译器。


### 只读字符串常量

新编译的 RGL 将 UTF-8 字面量存入最多 8 MiB 的 `rgnix.constants` Wasm 自定义段。`rgnix_v1.constant(offset, length)` 返回该模块只读数据的不透明字符串句柄，不再为字面量创建可写线性内存。范围、UTF-8 边界、64 KiB 字面量上限、宿主预算和宿主调用 fuel 仍然检查。可变字符串属于单个请求，每请求仍创建独立 Store 和 instance。

该宿主调用由编译器内部生成，不占用源语言的普通函数名 `constant`。已有 `.wasm` 使用的 `rgnix_v1.literal` 与导出的线性内存继续受支持，每请求的全局变量/内存恢复及内存上限保持不变；导入 `literal` 的模块必须导出 `memory`。

使用新 import 的编译产物需要 v0.5.0 或更新的服务器，旧服务器会拒绝未知 import。混合版本部署应继续使用最旧在运行编译器生成的 `.wasm`，或先升级服务器再发布新产物。直接部署 RGL 源码时，由各服务器自行编译。
