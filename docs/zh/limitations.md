# GhostScope 的限制

值输出中的失败和降级提示，以及下一步排查建议，见[值诊断](value-diagnostics.md)。

本文档描述支持范围之外的条件，以及会显式降级的场景。在支持范围内仍然必须成立的保证，统一定义在[设计保证与可信性模型](design-contract.md)中。

## 硬性限制

### 1. 权限需求
eBPF 底层机制要求提升的权限以访问内核追踪基础设施，需要 root 权限或 CAP_BPF/CAP_SYS_ADMIN 能力。

### 2. 不要与 GDB 同时使用
uprobe 和 GDB 都会在目标进程中安装基于断点的探测机制，同时使用可能导致冲突和不可预测的行为。

### 3. 只读访问，不可修改程序行为
GhostScope 的脚本和编译器能力面只用于观测，不提供主动修改应用可见状态、变量值或控制流的操作。但这不代表目标完全不受影响：uprobe 会安装 trap 点，每次命中都会让目标线程同步承担 uprobe 和 eBPF 执行。

### 4. 平台与架构支持
官方发布包支持 **Linux x86_64 (AMD64) 和 AArch64 (ARM64)**。ARM64 支持 DWARF `bt`/`backtrace` 和主可执行文件的静态 TLS。两种架构均运行完整标准 e2e；共享库/动态 TLS 仍不支持。trace setup 要求目标为与运行时架构一致的 64 位小端 ELF，拒绝跨架构 tracing。

## 软性限制

### 1. 语言支持
目前以 **C 语言** 为主要目标，对 C 的端到端支持最完善。内联 C
结构体、数组、联合体、枚举、typedef 和限定类型会根据 DWARF 递归格式化。
除非 DSL 或读取计划显式跟随指针，否则指针成员只显示地址；GhostScope
不会自动遍历任意 C 指针图或链式数据结构。内联递归格式化的最大深度为
32。

**Rust** 已针对常见标准库类型提供定向语义支持。这些适配器根据具体目标
的 DWARF 选择，而不是假设一个稳定的 Rust ABI。投影包装器、有界序列和
Hash 表条目中的嵌套 adapter 会在配置的递归深度、集合宽度和共享字节预算
内组合；B-Tree 的 key/value adapter 尚不会递归组合。当前类型列表、
格式化行为和嵌套边界见
[Rust 值展示](scripting.md#rust-值展示)。

**C++** 成员访问要求 DWARF 能确定唯一的子对象路径和静态偏移。
同名成员可写成 `p->Left::id` 来指定基类。暂不支持虚基类偏移，也不能在探针中调用方法或重载运算符。
[libstdc++ 值展示](scripting.md#libstdc-值展示)要求可验证的 64 位布局。
[只读操作](scripting.md#c-只读操作)通过已验证的字段读取 libstdc++ 对象，字符串要求新版 ABI。
[libc++ 支持](scripting.md#libc-值展示)覆盖 `std::__1` 中默认小端布局的字符串、字符串视图、向量、数组和 span。两种标准库都不支持 `vector<bool>`、按键查找或锁定弱指针。嵌套展示共享采集预算。
其他线程同时修改对象时，多次读取的数据可能不一致。
限定名称按完整路径查找，不展开 `using`、实例化模板或执行隐式类型转换。
引用要求能从 DWARF 恢复 64 位对象地址。GCC 的跨过程优化可能将对象拆成
标量，只留下 `DW_OP_GNU_parameter_ref`。这种情况下无法恢复 `this` 或
引用地址。对[脚本示例](scripting.md#c-名称对象和引用)使用 GCC 13.3 时，
`-g -O2` 可复现该限制，`-g -O2 -fno-ipa-sra` 可以生成探针。

对于解释型语言（Lua、Python、Ruby 等），目前只能追踪解释器本身（因为解释器通常用编译型语言实现）。追踪脚本代码在技术上可行，但需要大量开发时间，JIT 语言支持计划就更远了。

### 2. 通过 `bpf_probe_read_user` 读取用户内存
在传统的非 sleepable probe 路径里，`bpf_probe_read_user` 这类 helper 仍然不能处理用户态缺页，因此当目标虚拟地址对应的页面尚未驻留，或访问时会触发 fault，读取就可能失败。

但这已经不是 eBPF 的绝对硬限制。将 `[ebpf].sleepable_uprobe` 设为 `true` 后，GhostScope 会生成可睡眠的 `uprobe.s` 程序；固定长度的用户态内存读取会使用 `bpf_copy_from_user_task()`，从而支持可处理缺页的读取。该选项默认关闭，并要求 Linux 6.0+，因为处理缺页可能增加被跟踪线程的延迟。需要 NUL 终止语义的字符串读取仍使用 `bpf_probe_read_user_str()`，所以 sleepable 模式并不保证每一种用户态内存访问都能 fault-in 页面。

**参考**：
- https://lists.iovisor.org/g/iovisor-dev/topic/accessing_user_memory_and/21386221
- https://docs.kernel.org/bpf/libbpf/program_types.html
- https://man7.org/linux/man-pages/man7/bpf-helpers.7.html

### 3. 性能影响
每次 uprobe 命中都会同步执行 trap 处理和生成的 eBPF 程序。即使单事件工作量有界，把探针放在热点路径上仍可能显著影响目标进程。GhostScope 不保证原始时序完全不变，也不承诺固定的总体开销；应当有针对性地设置探针，并把命中频率纳入性能预算。

### 4. 事件丢失（背压）
GhostScope 优先使用 RingBuf，并在需要时回退到 PerfEventArray。事件产生速度超过可用容量时，两种传输都可能拒绝输出。生成的程序会按 trace 增加输出失败计数，CLI 和 TUI 会定期报告区间增量和累计丢失量。

这保证的是丢失可见，而不是事件流无损。计数只覆盖 eBPF 输出 helper 的失败，不能说明具体丢失了哪些事件，也不能证明该计量点之外没有丢失。任何非零丢失报告都表示对应观测区间不完整；同时应避免在高频路径上放置数量过多或负载过大的探针。

### 5. DWARF 支持范围
主要测试和验证了 DWARF 5 格式。理论上支持 DWARF 2-5，但其他版本可能存在兼容性问题。部分 DWARF 表达式指令暂不支持转换为 eBPF（纯实现还没有支持的原因），遇到时会给出明确的错误提示。

GhostScope 能识别 `DW_OP_form_tls_address`，但运行时 TLS 地址解析目前支持 x86_64 和 AArch64 可执行文件里的 static TLS。GhostScope 会在探针触发时解析当前线程的 TLS 基址，因此在这个已支持的可执行文件场景下，同一个 trace 在不同 pthread 上会读取各自线程的 TLS 实例。同一个 DWARF 操作也会用于 dynamic/shared-library TLS；这类场景需要 DTV/module TLS lookup，目前尚未建模，所以 GhostScope 会拒绝共享对象里的 TLS，而不是猜测地址。

GhostScope 默认严格检查独立调试文件所有可用的 `.gnu_debuglink` CRC 和可比较 Build ID。启用 `--allow-loose-debug-match` 后，可以在 warning 提示下使用不匹配的调试文件，但这会削弱源码语义所依赖的证据保证。显式指定的调试文件如果既没有可用 CRC，也没有可比较的 Build ID，同样会在 warning 后继续使用，但此时文件身份属于用户提供的信任假设，而不是经过验证的匹配。

### 6. 栈回溯覆盖范围
`bt` 只使用 DWARF CFI。GhostScope 不会回退到内核 stack helper 或 frame pointer walking；当 CFI 不可用、无法转换为 compact eBPF fast path，或读取用户栈内存失败时，会输出明确的停止状态。只要进程模块映射可用，跨模块栈帧就能通过 raw IP 匹配模块偏移。对于事件实际引用的新映射模块，GhostScope 只在后台逐个加载 compact CFI，不会构建或常驻这些模块的完整调试/源码索引；相关工作受 `backtrace_runtime_modules_max`、`backtrace_runtime_module_timeout_ms` 和 `backtrace_unwind_rows_max_entries` 限制，当前事件会继续使用已有符号、模块偏移或裸地址输出。如果某个 trace 事件早于 map-change 刷新抵达用户态，它仍可能先停在新加载模块，后续事件才能看到已追加的 rows。深栈 DWARF unwind 已经通过 eBPF tail-call step program 分段执行，因此默认 `backtrace_depth = 128` 不会触发 LLVM 分支距离和 verifier 程序大小限制；`status=truncated` 表示达到配置深度或 tail-call unwind 预算后仍未自然停止。

运行模式也会影响 `bt` 的覆盖面。`-p <pid>` 是进程级视图，GhostScope 会从该 PID 的 `/proc/<pid>/maps` 加载已映射模块，因此跨模块 unwind 和符号化通常最完整。独立 `-t <path>` 是目标文件级、多进程 trace 视图，主要保证目标模块内的探针和变量；调用栈跨出目标模块后属于 best-effort，依赖运行时模块映射、`proc_module_offsets` 维护结果以及相关模块是否有可用 compact DWARF CFI。若既需要限定 trace 目标模块，又需要更完整的单进程 backtrace，优先使用 `-t <path> -p <pid>`。

### 7. 高度优化代码的支持
编译器优化（-O2、-O3）会导致变量被优化掉或生成复杂的 DWARF 表达式。GhostScope 会尽力解析，包括内联函数的支持，但部分变量可能无法访问（显示为 OptimizedOut），这是因为编译器优化掉了。

字节对齐的 `DW_OP_piece` 值可以从通用寄存器、用户内存、计算得到的
stack value 和隐式字节中重建。所有片段必须完整覆盖已知的类型大小，不能
有缺口或重叠。整值输出受 `ebpf.mem_dump_cap` 限制；标量表达式支持最多
八字节的值。内存片段读取失败时，整值输出会报告读取错误；标量重建会将
整个值置零，不会把剩余片段当作有效值。
支持从字节对齐的片段或标量聚合值中投影字段和常量数组索引。缺失字段显示
`<unavailable: optimized out>`，不影响其他字段访问；缺失的 padding 不会作为
字段值展示。标量运算要求所需字节全部可用。

对于 C++ `std::string_view` 和 Rust `&str` 等分片字符串，如果适配器能识别
指针和长度，且两个字段各自占用一个完整可用的 8 字节片段，GhostScope
就能打印该值、比较字符串和查询长度。满足相同条件的 Rust 切片还可查询长度和按下标读取。采集上限作用于字符串内容。单个字段跨多个片段时仍不支持。
其他分片语义捕获、SIMD/FP
寄存器、`DW_OP_bit_piece`、值形式聚合的位字段提取和对没有目标内存存储的
值取地址也暂不支持。

### 8. 动态加载库（dlopen）
GhostScope 启动时会扫描进程的 `/proc/PID/maps` 获取已加载的动态库信息；在 `-p <pid>` 和启用 sysmon 的独立 `-t <path>` 下，也会通过运行时 map-change 监控刷新模块映射。对 `bt`/`backtrace` 来说，后续事件只会按需请求实际触达的 `dlopen` 模块的 compact CFI，而不是预先索引所有新映射或常驻其完整 DWARF；该行为受运行时模块数量/时间限制、`backtrace_unwind_rows_max_entries` 以及上文提到的 map-change 竞态限制。可设置 `backtrace_runtime_modules = false` 或传入 `--no-backtrace-runtime-modules`，关闭自动 CFI 加载并保留模块偏移/裸地址降级输出。

`-p <pid>` 有一个启动边界：trace setup 会先快照该 PID 当前的
`/proc/<pid>/maps`，再解析函数名目标。如果 GhostScope 紧贴进程启动，而
动态加载器还没有把某个共享库映射进来，脚本又要 trace 这个库里的函数，
setup 可能在运行时 map-change 监控有机会刷新之前失败。这主要影响“启动后
立刻 attach”的流程；attach 到已运行的进程、等目标库出现在
`/proc/<pid>/maps` 后再启动 GhostScope，或对已知库目标使用
`-t <path> -p <pid>`，都可以避开这个竞态。

这条运行时刷新链路不会自动新增 trace probe，也不会让脚本编译/附加时尚未知的库立即支持 print 或全局变量目标。这些目标仍依赖 trace setup 阶段能够看到对应目标模块和调试信息。

### 9. -t 模式下的全局变量支持

- **可执行目标**：当 `-t` 指向可执行文件（`-t /path/to/app`）时，会以该二进制作为主模块，默认支持全局变量。
- **共享库目标（已有进程）**：若 GhostScope 启动时，目标库已经被现有进程加载，例如追踪一个已运行但早先加载好 `libfoo.so` 的进程，能够直接解析全局变量。
- **共享库目标（新启动或后续映射的进程）**：独立 `-t` 默认启动 sysmon，因此能为后续启动的进程，以及后续通过 `dlopen` 映射目标库的进程解析全局变量。该功能会带来额外的系统负载，进程频繁启动/退出或内存映射变化频繁的环境下开销会更明显；可在配置文件中设置 `enable_sysmon_for_target = false` 关闭。
- **限定 PID 的目标模式（`-t ... -p ...`）**：`-t` 决定函数/源码行/地址目标解析使用哪个模块，`-p` 提供具体进程映射、PID 过滤和 watched-PID 模块刷新；不会使用 target-mode lifecycle sysmon。

提示：`-p <pid>` 模式下仍会自动计算并下发模块偏移，全局变量始终可用。

`-t` 下的全局变量依赖 `proc_module_offsets`，也就是按 `(pid, module)` 维护的运行时地址偏移。独立 `-t` 会面向多个 PID 维护目标模块偏移，因此适合观察目标模块里的全局变量；但它不是完整进程视图，`bt` 跨出目标模块后的 unwind/符号化能力不等同于 `-p`。需要单个进程的完整模块上下文时，使用 `-p <pid>`；需要把 trace 目标限定到某个模块并保留该进程上下文时，使用 `-t <path> -p <pid>`。

### 10. 容器 / WSL 场景下 `-p <pid>` 模式的软限制

- 容器 / WSL 场景、PID namespace 术语、场景矩阵，以及当前实现限制的完整说明，见 [容器环境](container.md)。
- 参考 [PID namespaces 手册](https://www.man7.org/linux/man-pages/man7/pid_namespaces.7.html)、[WSL issue #12408](https://github.com/microsoft/WSL/issues/12408) 和 [WSL issue #12115](https://github.com/microsoft/WSL/issues/12115)。

### 11. 观测一致性

一个 trace 事件不是整个进程的原子快照。寄存器值和当前线程栈帧对应 uprobe 命中时刻，但 GhostScope 依次读取多个字段期间，其他线程仍可能修改共享内存。因此，同一个事件中的多个值可能来自一个很短的观测区间，而不是经过全局同步的同一瞬间。

ARM64 CI 使用原生 ARM64 内核，覆盖基本参数/全局变量、PC/SP、O0/O2、
PIE/非 PIE、PID/路径附加、perf-event-array，以及 host 到私有容器的跟踪。
ARM64 job 运行完整 e2e，包括带 PAC 签名返回地址的 backtrace、多线程 TLS 和 Rust 编译器版本矩阵。具体命令和范围见 [开发文档](../development.md#arm64-ci-coverage)。
