# 配置参考

GhostScope 可以通过命令行参数、配置文件和环境变量进行配置。

## 配置优先级

配置遵循以下优先级顺序（从高到低）：
1. 命令行参数
2. 环境变量（RUST_LOG）
3. 配置文件（~/.ghostscope/config.toml 或 ./ghostscope.toml）
4. 默认值

> **注意**：GhostScope 通常需要以 sudo/root 身份运行以访问跟踪能力。当以 root 运行时，默认的 `$HOME` 指向 `/root`，因此用户目录下的 `~/.ghostscope/config.toml` 不会自动被读取。请使用 `ghostscope --config /home/<用户名>/.ghostscope/config.toml` 来显式指定个人配置文件。

## 命令行参数

### 目标选择

```bash
# 通过 PID 附加到运行中的进程
ghostscope -p <PID>
ghostscope --pid <PID>

# PID namespace 感知行为（Docker/WSL/容器）
# - 按你实际执行 `ghostscope -p` 命令的环境里看到的 PID 输入即可。
# - `-p` 的输入语义是“当前可见 PID”，不是“永远填写宿主机 PID”。
# - 更完整的容器场景解释见 docs/zh/container.md
# - 启动时的决策顺序：
#   1) 先检测 GhostScope 自身运行环境（container/host/unknown）
#   2) 解析 /proc/<pid>/status 的 NSpid 映射
#   3) 探测 helper 支持，若可用优先使用 bpf_get_ns_current_pid_tgid
#   4) helper 不可用时回退到 host PID 映射
# - 若该 PID 在当前命名空间不可见，GhostScope 会直接报错，
#   并要求你提供当前命名空间内真实存在的 PID。

# 指定目标可执行文件或库（支持路径解析）
ghostscope -t <PATH>
ghostscope --target <PATH>

# 相对路径的解析顺序：
# 1. 当前工作目录
# 2. ghostscope 可执行文件所在目录
# 3. 如果未找到则转换为绝对路径

# 两者可以一起使用：在一个运行中 PID 内追踪 -t 指定的模块。
# 这种形式下，函数/源码行/地址目标解析一律以 -t 为准，
# -p 负责把运行时事件和模块刷新限制到该进程。
ghostscope -t /usr/bin/myapp -p 1234

# 启动新进程
ghostscope /path/to/program
ghostscope /path/to/program arg1 arg2

# 当目标程序参数可能被误认为 GhostScope 选项时，使用 --args 分隔
ghostscope --script-file trace.gs --args /path/to/program --target-flag value
# --args 后的所有内容都会传递给目标程序
```

### 脚本执行

```bash
# 运行内联脚本
ghostscope -s 'trace main { print "Started"; }'
ghostscope --script 'trace main { print "Started"; }'

# 从文件运行脚本
ghostscope --script-file trace.gs

# 输出内嵌的脚本语言参考并退出
ghostscope --script-help

# 离线查看值读取失败、展示降级和采集限制的解释
ghostscope --value-diagnostics-help

# 选择脚本模式的事件 stdout 输出方式
ghostscope --script-output pretty   # 默认：格式化 stdout
ghostscope --script-output plain    # 仅保留 payload stdout
ghostscope --script-output jsonl    # 每个事件一行带版本号的 JSON

# 控制 stderr 上的交互式状态提示
ghostscope --status                 # 默认
ghostscope --no-status              # 隐藏 DWARF/脚本/attach 状态提示

# 控制 pretty 模式的时间戳格式
ghostscope --script-timestamp local # 默认
ghostscope --script-timestamp boot
ghostscope --script-timestamp none

# 脚本模式的输出流约定：
# - trace 事件始终走 stdout
# - DWARF 加载、脚本编译、attach 状态提示走 stderr
# - `--script-output` 只控制事件 stdout 的渲染
# - `--status` / `--no-status` 控制这些交互式 stderr 状态提示
# - 无论哪种模式，致命错误仍会输出到 stderr
# - pretty stdout 和交互式 stderr 状态的 ANSI 色彩可通过 config.toml 里的 [script].color 控制

# 以 TUI 模式启动（未提供脚本时的默认模式）
ghostscope --tui
```

### JSONL 脚本事件

自动化可使用 `--script-output jsonl` 或配置 `[script] output = "jsonl"`：

```bash
sudo ghostscope -p 1234 -s 'trace main { print "hello"; }' --script-output jsonl > events.jsonl
```

每个输出事件对应一行紧凑 JSON，行尾有换行符；内容里的换行、引号和控制字符会转义。
JSONL 不添加 ANSI 色彩，忽略 `--script-timestamp`。状态提示、日志、错误、丢失警告和
内部就绪标记都走 stderr。只有含输出内容的事件会输出，并沿用 Pretty/Plain 的事件限速；
`--script-output-events-per-sec 0` 可关闭限速。

版本化契约见 [script-event-v1.schema.json](../script-event-v1.schema.json)：

| 字段 | 含义 |
| --- | --- |
| `schema_version` | 整数版本号，当前为 `1` |
| `event` | 记录类型，当前为 `"trace"` |
| `timestamp_ns` | eBPF 原始单调时间戳，单位纳秒，不含系统休眠时间 |
| `trace_id`, `pid`, `tid` | trace ID 和事件 PID/TID；PID/TID 保留现有内核观测的宿主机视图 |
| `execution_status` | `0` 成功、`1` 部分失败、`2` 完全失败；缺失时为 `null` |
| `trace` | `target`、`target_display`、`binary_path`；元数据不可用时为 `null` |
| `value_diagnostics` | 静态显示/采集限制：`scope: "static"`、含表达式前缀的 `path`、`type_name`、稳定的 `reason` 和说明 `detail` |
| `items` | 按原始顺序排列的结构化内容，用 `kind` 区分类型 |

`items` 支持 `text`/`formatted_text`（`content`）、`variable`（`name`、`type_name`、
`formatted_value`）、`complex_variable`（`name`、`access_path`、`type_index`、
`formatted_value`）、`expr_error`（`expr`、`error_code`、`flags`、`failing_addr`）和
`backtrace`。变量值和格式化打印内容仍是显示字符串，不包含类型化对象树或原始采集字节。
`type_index` 仅在该编译 trace 内有效。静态诊断描述可能的显示限制，不能证明某个条件打印
已执行，也不能据此断言发生了运行时读失败。

表达式错误码为：`1` 空指针解引用、`2` 读错误、`3` 访问错误、`4` 截断、`5` 偏移不可用、
`6` 长度为零。消费者应保留未知数字错误码；`flags` 是原始位字段，`failing_addr: 0`
可能表示空地址或地址不可用。

Backtrace 保留 `requested_depth`、`physical_frame_count`、`raw`、`status`、
`status_code`、`error_code`、`error_reason` 和有序 `frames`。稳定的状态名依次为
`complete`、`truncated`、`dwarf_unavailable`、`unsupported_cfi`、`offsets_unavailable`、
`read_error`、`internal_error`、`invalid_frame`、`no_unwind_rows_for_pc`，对应代码 0–8。
无停止错误时 `error_reason` 为 `null`，已知错误为稳定标签，未知数字错误码对应 `"unknown"`。
达到深度/预算限制时可能是 `status: "truncated"` 且 `error_code: 0`，需要检查状态。

每帧包含物理 `index`、`inline`、`function`、`parameters`、`address`、`location`、
`module`、`raw_ip`、`cookie`、`flags`。不可用的可选字段为 `null`，参数列表可为空。
内联帧共享物理索引，因此 `frames` 数量可能大于 `physical_frame_count`。
时间戳和数字地址/cookie 需要使用能保留 64 位整数的解析器。

消费者应检查 `schema_version`，忽略未知字段和 item 类型，按稳定代码/标签判断状态，
避免解析函数名、模块/源码位置、格式化值和诊断详情等展示文本。
版本 1 可增加兼容字段或 item 类型；不兼容的字段、类型或含义变化需要新版本号。

### 调试信息

GhostScope 支持通过 `.gnu_debugaltlink`（GNU/dwz）或 `.debug_sup`（DWARF 5）
关联的 DWARF 补充文件。相对路径以选定的主调试文件为基准，包括独立的 `.debug`
文件；也会搜索 `[dwarf].debug_search_paths`。GNU 补充文件必须匹配链接中的
Build-ID；DWARF 5 补充文件必须具有正确的文件角色，并匹配链接中提供的 checksum。
`allow_loose_debug_match` 不会放宽这些检查。所需补充文件缺失或无效时，对应模块
加载失败。启动报告会在主调试来源之外列出补充文件路径。目前仅支持本地查找，
不包含通过 debuginfod 下载补充文件或 `.dwo`/`.dwp` 加载。

```bash
# 为目标模块指定显式调试文件（覆盖自动检测）
ghostscope -t /path/to/binary --debug-file /path/to/binary.debug
ghostscope -p 1234 --debug-file /path/to/binary.debug
#
# 绑定规则：
# - 搭配 -t 时，调试文件用于该目标二进制或共享库
# - 仅搭配 -p 时，调试文件用于 /proc/<pid>/exe（主可执行文件）
# - 同时搭配 -p 和 -t 时，调试文件用于 -t 指定的目标模块
# - CRC 不匹配和可用 Build-ID 不匹配会被拒绝，除非设置
#   --allow-loose-debug-match

# 自动检测按以下顺序搜索：
# 1. 二进制文件本身（.debug_info 节）
# 2. 通过 Build-ID 或 .gnu_debuglink 搜索本地独立调试文件
# 3. 启用 [dwarf.debuginfod] 时，通过 Build-ID 使用 debuginfod
#
# GhostScope 当前不会加载 .gnu_debugdata。默认 search_paths 包含
# /usr/lib/debug 和 /usr/local/lib/debug。

# 本地独立调试文件搜索路径（可在 config.toml 中配置）：
# 1. 绝对路径（如果 .gnu_debuglink 包含绝对路径 - 罕见）
# 2. 有 Build-ID 时，<search_path>/.build-id/xx/yyyy.debug
# 3. 用户配置的 search_paths + basename（GhostScope 兼容路径）
# 4. 二进制文件同目录 + basename
# 5. 二进制文件同目录的 .debug 子目录 + basename
# 6. <search_path>/<二进制绝对目录>/<basename>
#
# 注意：如果在 config.toml 中覆盖 search_paths，请保留仍然依赖的系统调试目录。
```

### 预生成分析缓存

```bash
# 不需要 root 或 eBPF capabilities。
ghostscope --prepare --target /path/to/binary

# prepare 和实际运行使用相同的显式 debug file 与缓存目录。
ghostscope --prepare -t /path/to/binary -d /path/to/binary.debug \
  --analysis-cache-dir /var/cache/ghostscope
ghostscope -p 1234 -t /path/to/binary -d /path/to/binary.debug \
  --script-file trace.gs --analysis-cache-dir /var/cache/ghostscope
```

Prepare 从 `.debug_info` 全扫描结果提取紧凑的名称到编译单元目录、地址范围和
源码文件头元数据。命中缓存时直接恢复这些目录，具体符号、类型和源码行仍按需解析。
启动统计和名称枚举直接使用缓存目录，不触发全量扫描。已有可用 `.debug_names`、
`.gdb_index` 或 GNU pubnames 的目标无需生成缓存。实际 tracing 时仍会解析 PID
namespace、模块加载地址、`dlopen` 变化、CFI 和 eBPF attach。

缓存绑定主 ELF、选中的 debug file 和 supplementary 文件的身份（含打开描述符的
元数据），以及缓存 schema 和 GhostScope 版本。复制或替换文件后可能需要重新 prepare。
只有 `--prepare` 创建或替换缓存内容。运行时命中后，会尝试更新文件时间戳用于近似 LRU，
按 60 秒间隔节流；只读文件系统或共享目录不允许更新时间戳时，仍可正常读取缓存。
Checksum 用于检测内容损坏。
若 prepare 与 tracing 使用不同用户，请显式指定相同的 `--analysis-cache-dir`。

`[dwarf.analysis_cache].max_size_mb` 默认 **1024 MiB（1 GiB）**，必须大于 0。
Prepare 在已识别的当前及旧版缓存之间执行预算限制，优先淘汰旧格式，再按最近使用
时间淘汰。降低配置值后，下次 prepare 即使复用已有条目，也会执行清理。普通 tracing
不扫描或清理目录。单条缓存超过预算时，prepare 报错且不会为它淘汰其他条目；
原有的单条 payload 512 MiB 安全上限仍然生效。

并发 prepare 通过目录锁协调，并在写入临时文件前预留容量；读取不获取目录锁。
清理会删除当前格式的遗留临时文件，以及超过 24 小时的旧格式临时文件；不会删除
未知文件、符号链接或未来格式的目录。预算统计受管理文件的逻辑大小，不包含无关文件
和文件系统元数据。共享同一个目录的 prepare 应使用相同预算。

`--prepare` 参数生成分析索引，与生成脚本专用 trace bundle 的 `ghostscope prepare ...`
子命令相互独立。设计细节见[分析缓存设计](../analysis-cache-design.md)。

CLI 启动报告和 TUI 加载摘要会显示 cache hit、miss 和 rejected 数量。miss 与
rejected 都不会导致启动失败：GhostScope 会解析原始 DWARF；rejected 还会显示
fallback 原因。

### 日志配置

```bash
# 启用文件日志（默认：./ghostscope.log）
ghostscope --log

# 禁用所有日志
ghostscope --no-log

# 除文件外还启用控制台 stderr 日志
ghostscope --log-console

# 禁用控制台 stderr 日志
ghostscope --no-log-console

# 设置日志级别
ghostscope --log-level debug  # 选项：error, warn, info, debug, trace

# 自定义日志文件路径
ghostscope --log-file /var/log/ghostscope.log
```

### 调试输出文件

```bash
# 保存 LLVM IR 文件（默认：debug 构建启用）
ghostscope --save-llvm-ir
ghostscope --no-save-llvm-ir

# 保存 eBPF 字节码文件（默认：debug 构建启用）
ghostscope --save-ebpf
ghostscope --no-save-ebpf

# 保存 AST 文件（默认：debug 构建启用）
ghostscope --save-ast
ghostscope --no-save-ast
```

### UI 布局

```bash
# 设置 TUI 布局模式
ghostscope --layout horizontal  # 面板横向排列（默认）
ghostscope --layout vertical    # 面板纵向排列

# 显示/隐藏源码面板（当没有源码环境时非常有用）
ghostscope --no-source-panel    # 隐藏源码面板；仅保留 eBPF 输出 + 命令交互
ghostscope --source-panel       # 显示源码面板
```

### 高级 eBPF 选项

```bash
# 强制使用 PerfEventArray 模式（仅用于测试）
# 警告：仅用于测试目的。即使在内核 >= 5.8 上也强制使用 PerfEventArray
ghostscope --force-perf-event-array

# 为本次运行显式启用 sleepable uprobe；会覆盖配置文件中的
# sleepable_uprobe=false。
ghostscope --sleepable-uprobe

# 独立 -t 默认启动 target-mode sysmon。-t 与 -p 同时使用时，
# GhostScope 会改用 -p 的 watched-PID 模块刷新路径。
# 警告：该选项会全局附加生命周期 tracepoint（exec/fork/exit），也可能
# 为运行时模块刷新附加 map-change tracepoint（mmap/mprotect/munmap/mremap）。
# 在进程频繁启动/退出或内存映射频繁变化的主机上可能带来一定性能开销。
# 可在配置中设置 enable_sysmon_for_target=false 关闭；该选项可为单次运行
# 重新开启。
ghostscope --enable-sysmon-for-target
```

### Sleepable Uprobe

sleepable uprobe 是 `[ebpf]` 下显式开启的配置项：它要求 Linux 6.0+，并且
探针命中时允许为用户态内存处理缺页，因此可能增加目标线程的探针延迟。默认仍是
普通、不可睡眠的 `uprobe` 路径。

```toml
[ebpf]
sleepable_uprobe = true
```

如只需单次开启，可使用 `--sleepable-uprobe`；即使配置文件中设置了
`sleepable_uprobe = false`，该参数也会启用它。若要继续使用普通 uprobe，请不传
该参数，并保留默认配置 `false`。

sleepable uprobe 必须使用 RingBuf 输出。不要将 `sleepable_uprobe = true`（或
`--sleepable-uprobe`）与 `force_perf_event_array = true`（或
`--force-perf-event-array`）同时使用：内核不允许 sleepable BPF 程序使用
`BPF_MAP_TYPE_PERF_EVENT_ARRAY`，GhostScope 会在 attach 前明确报告该配置冲突。

开启后，GhostScope 会生成 `uprobe.s` 程序。固定长度的用户态内存读取会使用
`bpf_copy_from_user_task()`，使相关页面能够被 fault-in；需要 NUL 终止和返回实际
长度语义的字符串读取仍使用 `bpf_probe_read_user_str()`。如果内核不支持
sleepable uprobe 模式所需的 helper，启动会给出明确错误，而不会静默回退到普通
uprobe。

sleepable 探针按线程隔离每次尚未结束的事件及其 backtrace 状态，tail-call 期间
也保持隔离。每个生成的探针预留 128 次并发调用的容量；默认事件大小下约占
4 MiB，另加 backtrace 状态和 map 管理开销。调用结束或中止时释放条目；容量
耗尽时丢弃新事件并增加丢事件计数，不会覆盖尚未完成的事件。

普通和 sleepable 探针的比较临时缓冲区都使用调用独占的 map 条目，避免较大的
`compare_cap` 或长字符串字面量耗尽 BPF 栈。使用比较的探针预留 128 个条目，
每个条目的大小为全部比较缓冲区对齐后的总和；返回或尾调用前释放条目。
分配失败时丢弃当前事件并增加丢失计数。

较深的 DWARF `bt` 通常使用 tail-call step program。GhostScope 会在启动时探测
sleepable tail-call 路径；如果内核不允许 sleepable 程序使用
`BPF_MAP_TYPE_PROG_ARRAY`，则会将该回溯编译为最多五帧的 inline 路径并打印警告。
这样 sleepable trace 仍可工作，而不会在 eBPF verifier 阶段失败。

只有在 fault-capable 读取的收益值得额外延迟和内核要求时才应开启；将
`sleepable_uprobe = false`（默认值）即可恢复普通 uprobe。

### BPFFS 维护

GhostScope 使用 bpffs，是因为有一部分运行时状态需要在用户态的 process 层、loader 以及 eBPF 程序之间共享。实际里像 `proc_module_offsets` 和 `allowed_pids` 这样的 map，会先 pin 到 bpffs，这样后续阶段就能按路径重新打开并复用同一个内核 map，而不是重复创建。GhostScope 又把这些 pin 放在按实例隔离的 `pid-starttime` 目录下，用来避免多个实例并发运行时互相冲突。

GhostScope 会把每个实例的 pinned map 放在 `/sys/fs/bpf/ghostscope/<pid-starttime>/` 下。

- 正常 tracing 启动时**不会**扫描并全局清理 `/sys/fs/bpf/ghostscope`。
- 正常退出时会自动清理当前实例目录。
- 如果看到残留目录，通常意味着进程发生了崩溃、`SIGKILL` 等异常退出。
- 全局清理通过显式的 `bpffs prune` 子命令执行。

```bash
# 只删除 stale 的 pid-starttime 目录
ghostscope bpffs prune

# 仅预览，不实际删除
ghostscope bpffs prune --dry-run

# 删除一个明确的实例目录
ghostscope bpffs prune --instance 1234-567890

# 删除所有 pid-starttime 目录，包括活实例
ghostscope bpffs prune --all --force

# 输出机器可读的结果
ghostscope bpffs prune --dry-run --json
```

行为说明：

- 默认 `prune` 只删除 stale 的 `pid-starttime` 目录。
- `--instance` 只处理一个明确的 `pid-starttime` 目录。
- `--all --force` 会删除所有 `pid-starttime` 目录，包括活实例。
- legacy 的纯数字目录会被忽略。

### 原生 DWARF 索引

当包含 DWARF 的 ELF 文件带有 `.debug_names`、`.gdb_index`，或完整的
`.debug_gnu_pubnames` / `.debug_gnu_pubtypes` 组合时，GhostScope 会使用原生
索引选择 CU，并按需调用 fast parser。优先级依次为 `.debug_names`、
`.gdb_index`、GNU pubnames 组合；否则执行原有的完整 DWARF 扫描。索引
不可用或覆盖不完整时，CLI/TUI 启动状态会显示回退原因。

### 完整命令参考

| 选项 | 简写 | 说明 | 默认值 |
|------|------|------|--------|
| `--pid <PID>` | `-p` | 要附加的进程 ID | 无 |
| `--target <PATH>` | `-t` | 目标可执行文件或库。与 `-p` 同时使用时，`-t` 限定 trace 目标解析，`-p` 只提供 PID 过滤。 | 无 |
| `--script <SCRIPT>` | `-s` | 要执行的内联脚本 | 无 |
| `--script-file <PATH>` | | 要执行的脚本文件 | 无 |
| `--script-help` | | 输出内嵌的脚本语言参考并退出 | 关 |
| `--value-diagnostics-help` | | 输出内嵌的值诊断指南并退出 | 关 |
| `--script-output <MODE>` | | 脚本事件 stdout 模式：pretty, plain, jsonl | pretty |
| `--backtrace-depth <N>` | | 每条 `bt`/`backtrace` 指令最多采集的 DWARF unwind 栈帧数（`1..=128`） | 128 |
| `--no-backtrace-runtime-modules` | | 禁止为 `bt`/`backtrace` 新映射模块加载 compact CFI；事件仍使用已有符号、模块偏移或裸地址输出 | 关 |
| `--backtrace-runtime-modules-max <N>` | | 最多尝试解析 CFI 的不同运行时模块数（`1..=1024`） | 32 |
| `--backtrace-runtime-module-timeout-ms <MS>` | | 单模块运行时 CFI 加载超时（`100..=600000`） | 5000 |
| `--dry-run` | | 编译脚本、解析 trace 目标，然后退出，不 attach uprobe。需要与真实运行相同的 eBPF 权限和内核能力。 | 关 |
| `--dry-run-details` | | 在 dry-run 输出中包含源码、inline 和变量诊断；需要同时使用 `--dry-run` | 关 |
| `--prepare` | | 将 `--target` 的调试数据解析到持久化分析缓存后退出；不需要 eBPF 权限 | 关 |
| `--analysis-cache-dir <DIR>` | | 覆盖 DWARF 解析缓存目录 | 用户缓存目录 |
| `--no-analysis-cache` | | 禁用持久化 DWARF 解析缓存 | 关 |
| `--status` | | 启用交互式 DWARF/脚本/attach stderr 状态提示 | 开 |
| `--no-status` | | 禁用交互式 DWARF/脚本/attach stderr 状态提示 | 关闭覆盖 |
| `--script-timestamp <FORMAT>` | | pretty 输出时间戳：local, boot, none | local |
| `--debug-file <PATH>` | `-d` | 目标模块的显式调试信息文件 | 自动检测 |
| `--debuginfod <MODE>` | | debuginfod 模式：off, on, ask | off |
| `--debuginfod-url <URL>` | | debuginfod 服务 URL，可重复传递 | 无 |
| `--debuginfod-cache-dir <DIR>` | | debuginfod 缓存目录 | debuginfod 兼容默认值 |
| `--debuginfod-timeout-secs <SECONDS>` | | debuginfod 请求超时；0 表示不设置超时 | 5 |
| `--debuginfod-max-size <BYTES>` | | debuginfod 最大响应大小；0 表示不设置上限 | 0 |
| `--tui` | | 以 TUI 模式启动 | 自动 |
| `--log` | | 启用文件日志 | Script: 关, TUI: 开 |
| `--no-log` | | 禁用所有日志 | - |
| `--log-console` | | 启用控制台 stderr 日志 | 关 |
| `--no-log-console` | | 禁用控制台 stderr 日志 | - |
| `--log-level <LEVEL>` | | 设置日志级别 | warn |
| `--log-file <PATH>` | | 日志文件路径 | ./ghostscope.log |
| `--save-llvm-ir` | | 保存 LLVM IR 文件 | Debug: 开, Release: 关 |
| `--no-save-llvm-ir` | | 不保存 LLVM IR | - |
| `--save-ebpf` | | 保存 eBPF 字节码 | Debug: 开, Release: 关 |
| `--no-save-ebpf` | | 不保存 eBPF | - |
| `--save-ast` | | 保存 AST 文件 | Debug: 开, Release: 关 |
| `--no-save-ast` | | 不保存 AST | - |
| `--layout <MODE>` | | TUI 布局模式 | horizontal |
| `--no-source-panel` | | 隐藏源码面板（两面板布局） | 关 |
| `--source-panel` | | 显示源码面板 | 开 |
| `--config <PATH>` | | 自定义配置文件 | 自动检测 |
| `--force-perf-event-array` | | 强制 PerfEventArray（测试） | 关 |
| `--sleepable-uprobe` | | 为本次运行启用 sleepable uprobe；覆盖配置中的 `false` | 关 |
| `--enable-sysmon-for-target` | | 当配置关闭 sysmon 时，重新为独立 `-t` 开启 target-mode sysmon。独立 `-t` 默认开启；`-t -p` 改用 `-p` 的 watched-PID 模块刷新路径。 | 关 |
| `[BINARY] [ARGS...]` | | 启动目标程序并传递位置参数 | 无 |
| `--args <PROGRAM> [ARGS...]` | | 分隔 GhostScope 选项和目标程序参数 | 无 |

子命令：

| 子命令 | 说明 |
|--------|------|
| `bpffs prune` | 显式检查或清理按实例分隔的 bpffs pin 目录 |


## 配置文件

GhostScope 按以下顺序查找配置文件：
1. 通过 `--config` 指定的路径
2. `~/.ghostscope/config.toml`（用户级）
3. `./ghostscope.toml`（项目级）

### 配置文件格式

```toml
# ~/.ghostscope/config.toml 或 ./ghostscope.toml

[general]
# 默认日志文件路径
log_file = "ghostscope.log"

# 未提供脚本时的默认 TUI 模式
default_tui_mode = true

# 启用/禁用文件日志
enable_logging = false

# 启用/禁用控制台 stderr 日志
enable_console_logging = false

# 日志级别：error, warn, info, debug, trace
log_level = "warn"

[script]
# 非 TUI 脚本模式的事件 stdout 渲染
# pretty: 时间戳 + TraceID/PID/TID 头信息 + 缩进 payload
# plain: 只输出 payload 行
# jsonl: 每个事件一行带版本号的 JSON（见 ../script-event-v1.schema.json）
output = "pretty"

# stderr 上的交互式 DWARF/脚本/attach 状态提示
status = true

# pretty 模式的时间戳格式：local, boot, none
timestamp = "local"

# pretty stdout 和交互式 stderr 状态的 ANSI 色彩模式：
# - auto: 仅在对应输出流是 TTY 时启用颜色
# - always: 即使被重定向也强制输出 ANSI 颜色
# - never: 完全禁用 ANSI 颜色
color = "auto"

[dwarf]
# 本地独立 DWARF 调试信息的全局搜索目录。
# GhostScope 使用这些目录进行 Build-ID 和 .gnu_debuglink 查找。
#
# 命令行 --debug-file/-d 会直接指定一个调试文件，并绕过该搜索列表用于
# 选中的目标模块。
#
# 搜索顺序（优先级从高到低）：
# 1. 绝对路径（如果 .gnu_debuglink 包含绝对路径 - 罕见）
# 2. 有 Build-ID 时，<search_path>/.build-id/xx/yyyy.debug
# 3. 用户配置的 search_paths + basename（GhostScope 兼容路径）
# 4. 二进制文件所在目录 + basename
# 5. 二进制文件所在目录的 .debug 子目录 + basename
# 6. <search_path>/<二进制绝对目录>/<basename>
#
# 对于每个用户配置的路径，仍会检查原有的两种平铺位置：
#   - <路径>/debug_文件名
#   - <路径>/.debug/debug_文件名
# 同时也会检查标准 GDB 目录布局：
#   - <路径>/.build-id/xx/yyyy.debug
#   - <路径>/<二进制绝对目录>/debug_文件名
#
# 特性：
# - 主目录展开："~/" 会被替换为你的主目录
# - 自动去除重复路径以避免冗余检查
# - 按顺序尝试路径，直到找到匹配的调试文件
#
# 注意：.gnu_debuglink 通常使用 basename（相对路径），但也支持绝对路径。
# 默认配置包含 /usr/lib/debug 和 /usr/local/lib/debug；如果替换 search_paths，
# 请保留仍然依赖的系统调试目录。
#
# 示例：
search_paths = [
    "/usr/lib/debug",           # 系统调试符号（用于已安装的软件包）
    "/usr/local/lib/debug",     # 本地调试符号
    "~/.local/lib/debug",       # 用户调试符号（~ 会展开为主目录）
    "/opt/debug-symbols"        # 自定义调试符号服务器
]

# 允许非严格的调试文件匹配（CRC/Build-ID）
# 默认：false（严格）。当设置为 true 时，即使 CRC 或 Build‑ID 不完全匹配，
# 也会继续使用该独立调试文件（会记录警告日志）。loose 模式接受的 debuglink
# 候选只要包含可用 .debug_info，仍会报告为 debuglink。仅建议在排障或环境不规范时短期启用。
allow_loose_debug_match = false

# 仅在 bt/backtrace 事件实际引用模块时后台按需加载 compact CFI；不会为这些
# 模块常驻完整调试索引，当前事件也不会等待 CFI 加载完成。
backtrace_runtime_modules = true

# 限制不同运行时模块的解析尝试数。达到上限后继续使用已有符号、模块偏移
# 或裸地址。
backtrace_runtime_modules_max = 32

# 单模块时间预算。超时会关闭本次会话后续的自动运行时 CFI 加载，
# tracing 和裸地址输出仍会继续。
backtrace_runtime_module_timeout_ms = 5000
[dwarf.analysis_cache]
# 读取由 --prepare 生成的 debug_info 全扫描索引。
# PID filter、ASLR/模块 ranges、CFI map 发布和 eBPF attach 状态会在每个
# tracing session 中重新解析。
enabled = true

# 未设置时使用 $XDG_CACHE_HOME/ghostscope/analysis 或
# ~/.cache/ghostscope/analysis。
# directory = "/home/user/.cache/ghostscope/analysis"

# 缓存总预算，单位 MiB，必须大于 0；1024 即 1 GiB。
# Prepare 按近似 LRU 淘汰旧条目，复用已有缓存时也会执行。
# 普通运行只更新命中时间戳（按 60 秒间隔节流），不扫描缓存目录。
max_size_mb = 1024

[dwarf.debuginfod]
# 可选的 debuginfod 调试信息回退。
# 模式参考 GDB：
#   - "off"：完全不使用 debuginfod，也不读取 debuginfod 相关环境变量
#   - "on"：嵌入式 DWARF 和本地独立调试文件都失败后，允许使用 debuginfod
#   - "ask"：每次 TUI 会话确认是否允许下载（CLI 模式禁用下载）
#
# 默认："off"（除非显式开启，否则不会联网）
enabled = "off"

# 服务器 URL。开启后如果此列表为空，GhostScope 会回退读取 DEBUGINFOD_URLS。
# 环境变量中是空白分隔；配置文件中使用 TOML 数组。
urls = [
    # "https://debuginfod.ubuntu.com",
    # "https://debuginfod.archlinux.org",
]

# 下载的 debuginfo/source 本地缓存目录。
# 未设置时使用：
#   1. DEBUGINFOD_CACHE_PATH
#   2. $XDG_CACHE_HOME/debuginfod_client
#   3. ~/.cache/debuginfod_client
# cache_dir = "~/.cache/debuginfod_client"

# 请求超时时间（秒）。优先级：
# 命令行 > 配置文件 > DEBUGINFOD_TIMEOUT > 内置默认 5 秒。
# 设置为 0 表示不设置请求超时。
timeout_secs = 5

# 最大响应大小（字节）。优先级：
# 命令行 > 配置文件 > DEBUGINFOD_MAXSIZE。设置为 0 表示不设置客户端大小上限。
max_size_bytes = 0

[value_adapters]
# 根值以下最多跟随多少条语义子值边；为了到达已适配字段而穿过的普通 Rust
# struct 也计算在内。它不影响没有语义采集字段的原生内联 DWARF 格式化。
# 有效范围：1 到 16。默认值：4。
max_nesting_depth = 4

# 每个嵌套序列节点最多采集多少个语义子元素。
# mem_dump_cap 可能让实际数量低于该值。
# 有效范围：1 到 16。默认值：4。
max_sequence_elements = 4

[files]
# 保存 LLVM IR 文件
[files.save_llvm_ir]
debug = true
release = false

# 保存 eBPF 字节码文件
[files.save_ebpf]
debug = true
release = false

# 保存 AST 文件
[files.save_ast]
debug = true
release = false

[ui]
# TUI 布局模式：Horizontal 或 Vertical（首字母大写）
layout = "Horizontal"

# 默认焦点面板：Source, EbpfInfo, 或 InteractiveCommand
default_focus = "InteractiveCommand"

# 是否显示源码面板（也可通过命令行 --source-panel/--no-source-panel，或在 UI 命令面板中使用 'ui source on/off' 控制）
show_source_panel = true

# 面板大小比例 [Source, EbpfInfo, InteractiveCommand]
# 必须是 3 个正整数
panel_ratios = [4, 3, 3]

# 当源码面板被隐藏时的两面板比例 [EbpfInfo, InteractiveCommand]
# 若未设置，则回退为 panel_ratios 的后两项（例如 4:3:3 -> 3:3，即 1:1）
# two_panel_ratios = [3, 3]

# eBPF 输出面板保留的最大跟踪消息数量
# 超过限制时，旧消息会自动丢弃
# 最小值：100
# 推荐值：
#   - 低频跟踪：1000-2000
#   - 中频跟踪：2000-5000（默认：2000）
#   - 高频跟踪：5000-10000
# 注意：较大的值会消耗更多内存
ebpf_max_messages = 2000

[ui.history]
# 启用命令历史
enabled = true

# 最大历史条目数
max_entries = 5000

[ebpf]
# RingBuf map 大小（字节，必须是 2 的幂）
# 控制从内核向用户空间传输跟踪事件的环形缓冲区大小
# 有效范围：4096 (4KB) 到 16777216 (16MB)
ringbuf_size = 262144  # 256KB（默认）

# 推荐值：
#   - 低频跟踪：131072 (128KB)
#   - 中频跟踪：262144 (256KB)
#   - 高频跟踪：524288 (512KB) 或 1048576 (1MB)

# PerfEventArray 每 CPU 页面数（用于旧内核 < 5.8）
# 每个 CPU 为 PerfEventArray 缓冲区分配的内存页数
# 每页通常为 4KB，所以 64 页 = 每 CPU 256KB
# 必须是 2 的幂。有效范围：8 到 1024 页
perf_page_count = 64  # 默认（每 CPU 256KB）

# 推荐值：
#   - 低频跟踪：32 页（每 CPU ~128KB）
#   - 中频跟踪：64 页（每 CPU ~256KB）
#   - 高频跟踪：128-256 页（每 CPU 512KB-1MB）

# ASLR 地址转换的 (pid, module) 偏移条目最大数量
# 存储每个进程中每个加载模块的运行时地址偏移
# 有效范围：64 到 65536
proc_module_offsets_max_entries = 4096  # 默认

# 扩展格式占位符（{:x}/{:s}）单个参数的内存转储上限（字节）。
# 超过该上限的请求会被截断。
mem_dump_cap = 256

# 内置比较（strncmp/starts_with/memcmp）的最大比较字节数。
# 实际比较长度为 min(max(len, 0), compare_cap)。
# 默认：64 字节。
compare_cap = 64

# 单条 trace 事件的最大大小（字节）。协议封装至少需要 48 字节，
# 每个脚本的指令还需要额外空间。
max_trace_event_size = 32768

# 推荐值：
#   - 简单打印：16384
#   - 通用场景：32768
#   - 大格式化输出：65536

# 每条 bt/backtrace 指令最多采集的 DWARF unwind 栈帧数。
# 可通过命令行 --backtrace-depth 临时覆盖。
# 有效范围：1 到 128。
backtrace_depth = 128

# bt/backtrace 使用的 compact DWARF unwind row 固定容量。
# 运行时模块刷新可以为新加载模块追加 rows，直到达到该容量。
# 有效范围：1024 到 1048576 rows。
backtrace_unwind_rows_max_entries = 65536

# 强制使用 PerfEventArray 而非 RingBuf（仅用于测试）
# 警告：这仅用于测试目的。设为 true 会强制使用 PerfEventArray
# 即使在支持 RingBuf 的内核上（>= 5.8）。PerfEventArray 相比 RingBuf
# 有性能开销，仅应用于兼容性测试。
force_perf_event_array = false  # 默认（根据内核版本自动检测）

# 显式开启 sleepable uprobe；要求 Linux 6.0+。
# 固定长度用户态内存读取使用 bpf_copy_from_user_task()。
# 需要 NUL 终止语义的字符串读取仍使用 bpf_probe_read_user_str()。
# 较深的 DWARF bt 在内核允许时使用 tail call；否则限制为五帧 inline 回溯并打印警告。
sleepable_uprobe = false  # 默认关闭

# 为独立 -t 目标启动 sysmon eBPF，
# 用于维护后续启动进程里的 ASLR 偏移，以及后续映射目标模块或其他
# backtrace 模块时的运行时模块刷新。
# -t 与 -p 同时使用时会改用 -p 的 watched-PID 模块刷新路径，
# 而不是 target-mode sysmon。
# 启用后会注册系统范围的生命周期 tracepoint，也可能注册 map-change
# tracepoint；进程频繁创建/退出或内存映射变化频繁的环境下可能带来性能开销。
enable_sysmon_for_target = true  # 默认开启
```

### Value Adapter 限制

`[value_adapters]` 控制源语言语义 adapter 的递归采集：

- `max_nesting_depth` 计算根值以下的语义子值边数；为了到达已适配字段而
  穿过的普通 Rust struct，以及进入激活 enum payload 的转换也计算在内。
  它不包含根本身，也不影响原生内联 DWARF 结构格式化的 32 层深度限制。
- `max_sequence_elements` 限制每个嵌套序列节点静态生成的语义子元素数量，
  以及嵌套 Hash 表中带重复 key/value sidecar 的已采集 bucket 数量。它是
  每个节点的宽度限制，不是递归深度。

两项默认值均为 `4`，有效范围均为 `1..=16`。集合的实际采集宽度还会受到
运行时序列长度或 Hash 表容量，以及参数 `ebpf.mem_dump_cap` 的限制。提高
任一配置都可能增加生成的 eBPF 程序大小、事件大小和探针开销。

### 配置示例

#### 开发配置

```toml
# 详细日志和调试输出的开发设置
[general]
log_level = "debug"
enable_logging = true
enable_console_logging = true

[files]
[files.save_llvm_ir]
debug = true
[files.save_ebpf]
debug = true
[files.save_ast]
debug = true
```

#### 生产配置

```toml
# 最小开销的生产设置
[general]
log_level = "error"
enable_logging = true
enable_console_logging = false
log_file = "/var/log/ghostscope.log"

[files]
[files.save_llvm_ir]
debug = false
release = false
[files.save_ebpf]
debug = false
release = false
```

#### UI 优化配置

```toml
# 为交互式调试优化
[ui]
layout = "Horizontal"
default_focus = "Source"
panel_ratios = [5, 2, 3]  # 更大的源代码面板

[ui.history]
enabled = true
max_entries = 10000
```

#### 高频跟踪配置

```toml
# 针对高频事件跟踪优化
[ebpf]
ringbuf_size = 1048576  # 1MB 缓冲区用于高事件率
mem_dump_cap = 4096     # 单参数转储上限更高
compare_cap = 64        # 内置比较最大比较字节数（strncmp/memcmp）
max_trace_event_size = 65536  # 大格式化输出需要更大的事件大小
backtrace_depth = 128   # 默认完整 DWARF 回溯上限
proc_module_offsets_max_entries = 8192  # 支持更多模块

[general]
log_level = "info"  # 降低日志开销
enable_console_logging = false
```

#### 低开销配置

```toml
# 生产环境最小资源占用
[ebpf]
ringbuf_size = 131072  # 128KB 最小缓冲区
mem_dump_cap = 512
compare_cap = 32       # 降低内置比较上限以减小开销
max_trace_event_size = 16384
backtrace_depth = 32
proc_module_offsets_max_entries = 1024  # 仅单进程
enable_sysmon_for_target = false        # 关闭独立 -t 生命周期跟踪

[general]
log_level = "error"
enable_logging = false

[files]
[files.save_llvm_ir]
debug = false
release = false
[files.save_ebpf]
debug = false
release = false
```

## 环境变量

### RUST_LOG

设置 `RUST_LOG` 后，它会控制最终 tracing 过滤器。如果未设置 `RUST_LOG`，
GhostScope 会使用生效后的 `--log-level`/配置文件 `log_level`。`RUST_LOG`
不会自己启用 logging。脚本模式需要传入 `--log` 或设置
`[general].enable_logging = true`；TUI 模式默认启用文件日志。

```bash
# 脚本模式：启用 logging，并通过环境变量设置过滤器
export RUST_LOG=debug
ghostscope -p 1234 --script-file trace.gs --log

# 模块特定的日志
export RUST_LOG=ghostscope=debug,ghostscope_compiler=trace
ghostscope -p 1234 --script-file trace.gs --log
```

过滤器选择规则：设置了 `RUST_LOG` 时使用 `RUST_LOG`；否则使用生效后的
`log_level`。对于非默认命令行级别，`--log-level` 会覆盖配置文件。`warn`
同时也是内置 fallback 级别；如果需要明确用 `warn` 覆盖其他配置值，请在
配置文件中设置。

### LLVM_SYS_*_PREFIX

GhostScope 需要 LLVM 22.1.x。如果未自动找到，请指定其安装路径：

```bash
export LLVM_SYS_221_PREFIX=/usr/lib/llvm-22
```

## 默认行为

### 日志默认值

- **TUI 模式**：启用文件日志，禁用控制台日志
- **脚本模式**：默认禁用所有日志
- **日志级别**：未指定时为 `warn`
- **日志文件**：当前目录中的 `./ghostscope.log`

控制台日志使用有界队列，避免 stderr 管道阻塞拖住追踪或退出。队列满时允许
丢弃控制台日志块，输出恢复后会报告丢弃数量；文件日志独立写入。脚本运行时
警告也通过有界、可取消的方式输出，退出时只会在有限时间内等待剩余警告写出。

### 启动加载报告

启动阶段，GhostScope 可以在 trace attach 前报告 DWARF 的加载情况。在交互式
终端中，如果启用了 CLI status 输出且没有启用 console stderr 日志，CLI 脚本
模式会输出最终加载报告，包括目标摘要、调试信息来源计数（`embedded`、
`explicit`、`debuglink`、`debuginfod`、`missing`），以及每个模块的函数、变量、
类型数量。TUI 加载界面的进度和完成视图也会展示相同的来源分类。

`missing` 表示该模块已被映射并加载，但 GhostScope 没有找到可用的 DWARF。
这也包括 `.gnu_debuglink` 文件与二进制匹配、但不包含 `.debug_info` 的情况。
如果需要查看完整路径和更细的解析步骤，使用
`--log --log-level debug --log-file <path>` 查看日志。启用 logging 后，也可以用
`RUST_LOG=debug` 代替 `--log-level debug`。

### 调试输出默认值

- **Debug 构建**：保存 LLVM IR、eBPF 字节码和 AST 文件
- **Release 构建**：不保存任何调试文件

### UI 默认值

- **布局**：Horizontal（面板横向排列）
- **面板比例**：4:3:3（Source:EbpfInfo:Command）
- **默认焦点**：InteractiveCommand 面板
- **eBPF 最大消息数**：2000 条消息
- **历史记录**：启用，5000 条条目限制

## 文件输出命名

调试文件使用以下命名约定保存：
```
gs_{pid}_{exec}_{func}_{index}.{ext}
```

其中：
- `pid`：进程 ID
- `exec`：可执行文件名
- `func`：函数名
- `index`：多个追踪的唯一索引
- `ext`：文件扩展名（`.ll` 表示 LLVM IR，`.ebpf` 表示字节码，`.ast` 表示 AST）

示例：`gs_1234_myapp_main_0.ll`

## 验证

GhostScope 在启动时验证配置：

1. **PID 验证**：检查指定的 PID 是否存在（通过 Linux 上的 `/proc/<PID>`）
2. **文件验证**：验证目标、脚本和调试文件是否存在
3. **目标路径解析**：将相对路径转换为绝对路径
4. **面板比例**：确保所有 3 个值都是正（非零）整数
5. **日志级别**：验证是否为允许的值（error, warn, info, debug, trace）
6. **布局模式**：验证是否为允许的值（Horizontal, Vertical - 首字母大写）
7. **UI 配置**：
   - **ebpf_max_messages**：必须至少为 100
8. **Value Adapter 配置**：
   - **max_nesting_depth**：必须在 1-16 范围内
   - **max_sequence_elements**：必须在 1-16 范围内
9. **eBPF 配置**：
   - **ringbuf_size**：必须是 2 的幂，范围 4096-16777216 字节
   - **perf_page_count**：必须是 2 的幂，范围 8-1024 页
   - **proc_module_offsets_max_entries**：必须在 64-65536 范围内
   - **backtrace_depth**：必须在 1-128 栈帧范围内
   - **backtrace_unwind_rows_max_entries**：必须在 1024-1048576 rows 范围内
   - **max_trace_event_size**：必须至少为 48 字节；具体脚本可能需要更多空间。
   - **mem_dump_cap**、**compare_cap** 和 **max_trace_event_size** 是运行时上限；`max_trace_event_size` 可能会根据实际事件传输方式被 clamp。

无效配置将产生清晰的错误消息和修复建议。

### 常见验证错误

- **"Process with PID X is not running"**：未找到目标进程。使用 `ps -p <PID>` 验证。
- **"Target file does not exist"**：未找到指定的目标路径。检查文件路径。
- **"Script file does not exist"**：未找到指定的脚本文件。
- **"Invalid log level"**：使用以下之一：error, warn, info, debug, trace。
- **"ringbuf_size must be a power of 2"**：使用 2 的幂值，如 131072、262144、524288 等。
- **"ringbuf_size X is out of reasonable range"**：必须在 4KB 到 16MB 之间。
- **"perf_page_count must be a power of 2"**：使用 32、64、128、256 等 2 的幂值。
- **"perf_page_count X is out of reasonable range"**：必须在 8 到 1024 页之间。
- **"proc_module_offsets_max_entries X is out of reasonable range"**：必须在 64 到 65536 之间。
- **"ebpf_max_messages X is too small"**：必须至少为 100。在配置文件中增加该值。

## 最佳实践

1. **使用配置文件**：将常用设置存储在 `~/.ghostscope/config.toml` 中
2. **环境特定配置**：为开发和生产保留单独的配置
3. **日志轮转**：为长时间运行的会话配置外部日志轮转
4. **调试输出**：在生产环境中禁用调试文件保存以提高性能
5. **面板布局**：宽屏使用水平布局，窄屏使用垂直布局
6. **eBPF 调优**：
   - 从默认 `ringbuf_size`（256KB）开始，如果事件丢失则增加
   - 使用大缓冲区时监控内核内存使用情况
   - 单进程调试时使用较小的 `proc_module_offsets_max_entries`
   - 高频跟踪场景下增加缓冲区大小

## 预编译 trace 命令

`ghostscope prepare -t TARGET --script-file SCRIPT -o BUNDLE` 无需 BPF 权限即可编译。
`ghostscope run-bundle BUNDLE -p PID` 使用保存的编译配置，跳过 DWARF 解析和 LLVM 编译。
`ghostscope run-bundle BUNDLE -t TARGET` 可以先附加探针，等待目标启动，并在进程重启后
继续追踪；两种模式复用同一份 bundle。可重复使用 `prepare --module PATH` 添加模块，
再用 `run-bundle --module-path MODULE=PATH` 逐个覆盖部署路径。目标模式追踪所有
准备好的模块；`-p` 将全部探针限制到指定进程。
运行要求和当前限制见[预编译 trace bundle](prepared-traces.md)。
