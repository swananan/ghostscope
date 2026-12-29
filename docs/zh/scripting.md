# GhostScope 脚本语言参考

GhostScope 使用专门的领域特定语言来定义追踪点和操作。脚本可以在 TUI 中使用 `trace` 命令时编写，或从脚本文件加载。

## 目录
1. [基础语法](#基础语法)
2. [追踪语句](#追踪语句)
3. [源语言支持现状](#源语言支持现状)
4. [变量](#变量)
5. [打印语句](#打印语句)
6. [条件语句](#条件语句)
7. [表达式](#表达式)
8. [内置函数](#内置函数)
9. [特殊变量](#特殊变量)
10. [栈回溯语句](#栈回溯语句)
11. [示例](#示例)
12. [限制](#限制)
13. [运行时表达式失败（ExprError）](#运行时表达式失败exprerror)

## 基础语法

### 注释

```ghostscope
// 单行注释

/*
   多行
   注释
*/
```

### 语句类型

GhostScope 支持以下语句类型：
- `trace` - 定义追踪点及其操作
- `print` - 输出格式化文本
- `backtrace` / `bt` - 输出基于 DWARF unwind 的栈回溯
- `if`/`else` - 条件执行
- `let` - 变量声明
- 表达式语句

## 追踪语句

`trace` 语句是定义追踪点的顶层结构。它只在脚本文件中使用，不在追踪块内部使用。

在真正 attach uprobe 之前，可以先验证脚本并查看解析结果：

```bash
ghostscope -p 1234 --script-file trace.gs --dry-run
ghostscope -p 1234 --script-file trace.gs --dry-run --dry-run-details
```

`--dry-run` 会解析 DWARF、编译脚本、解析 PC 和 uprobe 文件偏移，然后直接退出，不 attach。它仍会执行与真实运行相同的启动权限和内核能力检查；如果当前系统要求，请使用 `sudo` 或等价 eBPF 权限。`--dry-run-details` 会追加源码位置、inline 分类、脚本用到的变量、当前 PC 可见变量，以及 optimized-out/不可用变量诊断。

### 语法

```ghostscope
trace <模式> {
    // 命中追踪点时执行的语句
}
```

### 追踪模式

#### 函数名
```ghostscope
trace main {
    print "Main 函数被调用";
}

trace calculate_something {
    print "正在计算...";
}
```

C++ 可以直接指定重载，例如 `trace demo::Api::probe(int) const &`。参数类型、模板实参和成员函数限定符都要与反混淆后的符号匹配。匹配失败时可查看候选签名。省略参数列表时可能选中多个重载。运算符、复杂声明和带哈希的 Rust 符号请加引号。超出解析范围的签名应照抄反混淆后的完整拼写，例如 `trace "demo::Api::operator()(int) const"`。

#### 源代码行
```ghostscope
// 追踪特定文件和行号
trace sample.c:42 {
    print "到达第 42 行";
}

// 支持各种路径格式
trace /home/user/project/src/utils.c:100 {
    print "工具函数";
}
```

#### 函数名前缀

在标识符末尾加一个 `*` 可以追踪具有相同前缀的函数。例如，在挂载前预览
`./app` 中所有以 `get_` 开头的函数：

```bash
ghostscope -t ./app --dry-run --dry-run-details --script 'trace get_* { print $pid; }'
```

模块选择规则与精确函数名相同。引号中的函数名按字面匹配。暂不支持在开头或
中间使用星号，也不支持正则表达式。

GhostScope 在设置探针时搜索调试信息和已定义的 ELF 文本符号，跳过未定义的导入符号。
对于 C++ 函数，`ping*` 可以匹配不同命名空间中的同名函数。如果链接符号能确认
完整的限定名，`wanted*` 也能匹配 `wanted::ping()`。

匹配结果按函数名、模块路径和地址排序。同一个模式中，同一模块里指向同一地址的别名只生成一个探针。
每个模式须匹配 1 到 64 个不同的模块地址，超限时可缩小前缀范围或指定模块。
每个探针都在自己的作用域中解析变量。

#### 指定模块中的函数

使用 `模块:函数` 选中某个可执行文件或共享库内的函数：

```ghostscope
trace libfoo.so:handle_request {
    print "foo request={}", request_id;
}
trace /opt/app/libbar.so:"ns::Handler::run(int, double)" {
    print "bar request={}", request_id;
}
```

模块支持完整路径或唯一的路径后缀，与模块限定地址使用相同规则。模块不存在或
后缀有歧义时直接报错。函数不存在时不会回退到其他模块。使用双引号时只包住函数名。Rust/C++ 的 `::` 名称保持原有含义。
带引号的函数名中，每个双引号写两次。例如，TUI 会把 C++ 字面量运算符
`operator""_ticks` 保存为 `"operator""""_ticks"`。
函数名前缀也支持模块限定，例如 `trace libfoo.so:get_* { print $pid; }`。

普通 `-t` 会话中，模块必须匹配指定目标，同时使用 `-p` 时也一样。要在一个脚本
中分别追踪多个已加载模块，使用不带 `-t` 的 `-p` 模式。
`prepare -t ... --module ...` 则允许选择任一显式准备的模块。
局部变量和全局变量使用各探针所选模块的上下文。

#### 地址
```ghostscope
// 按模块相对虚拟地址（DWARF/符号表 PC）追踪
trace 0x401234 {
    print "命中地址";
}

// 指定模块 + 地址（支持全路径或唯一后缀匹配）
trace libc.so.6:0x1234 {
    print "命中 libc 地址";
}
```

说明：
- 当 `-t` 和 `-p` 同时出现时，所有 trace pattern（函数、源码行、裸地址、模块限定地址）都在 `-t` 目标内解析。`-p` 只把运行时事件限制到该进程。
- `0xADDR` 的默认模块取决于启动模式：`-t <binary>` 使用 `<binary>`；`-p <pid>` 使用主可执行文件。如果 `-t` 和 `-p` 同时出现，目标解析以 `-t` 为准，`-p` 只把运行时事件限制到该 PID。
- `模块后缀:0xADDR` 可通过“全路径”或“唯一后缀”选中模块；若后缀不唯一，会提示候选项。在 `-t -p` 会话中，该模块必须匹配 `-t` 目标。
- 地址 trace 目标始终使用该模块的 DWARF/符号表虚拟地址。不要填写原始 ELF 文件偏移，也不要填写 `/proc/<pid>/maps` 中 ASLR 后的运行时地址；GhostScope 会在内部把虚拟地址转换为 uprobe 需要的文件偏移。

## 源语言支持现状

GhostScope 的脚本语法本身与源语言无关，但实际效果取决于被追踪程序的 DWARF 信息能否较直接地映射回运行时内存。目前支持程度并不均衡：

| 源语言 | 支持程度 | 当前现状 |
| --- | --- | --- |
| C | 最好 | 这是当前的主要优化目标。局部变量、全局变量、x86_64 可执行文件中的 static 线程局部变量、指针、数组、结构体、枚举和 C 字符串这类 C 风格布局，与现有 DWARF 读取和脚本运算最匹配。 |
| C++ | 部分支持 | 支持按签名选择重载、非虚基类、限定名称、作用域枚举、引用、`this` 和 `nullptr` 比较。[C++ 标准库只读操作](#c-只读操作)要求 DWARF 能验证对象布局。 |
| Rust | 定向支持 | 支持[只读表达式](#rust-只读表达式)和[嵌套值展示](#rust-值展示)。 |

实践建议：
- 需要较高成功率的复杂 DWARF 表达式时，优先选择 C 目标。
- GhostScope 能识别 `DW_OP_form_tls_address`，这个操作既会用于 static TLS，也会用于 dynamic TLS。运行时地址解析目前支持 x86_64 和 AArch64 可执行文件 static TLS；dynamic/shared-library TLS 尚未建模。
- C++ 智能指针、字符串和容器的支持范围见 [libstdc++ 值展示](#libstdc-值展示)和 [libc++ 值展示](#libc-值展示)。
- Rust 支持根据每个目标类型的源语言、类型身份和经过验证的 DWARF 布局
  决定。从 `DW_AT_producer` 解析出的 rustc 版本只作为提示性元数据；
  它本身不能证明任何私有布局。
- 若名字解析有歧义，优先退回到按源码行号或地址下探。

### Rust 只读表达式

探针可以按字符串、容器长度和枚举分支筛选事件。下面的例子假设 `items` 是由带 `id` 字段的记录组成的 `Vec`，`user` 的类型是 `Option<User>`。

```ghostscope
trace handle_request {
    if request.method == "POST" && request.path.starts_with("/api/") {
        if !request.items.is_empty() { print request.items[0].id; }
        if request.user.is_some() { print request.user.unwrap().name; }
    }
}
```

| 经 DWARF 验证的类型 | 可用操作 |
| --- | --- |
| `String`、`&str`、`&mut str`、`Box<str>` | `len()`、`is_empty()`、`as_ptr()`、`==`、`!=`、`starts_with(prefix)` |
| `Vec<T>`、切片 | `len()`、`is_empty()`、`[i]`。能验证容量字段的向量还支持 `capacity()`。 |
| `VecDeque<T>`（显式长度布局） | `len()`、`is_empty()`、`capacity()`、`[i]`、`front()`、`back()`，按逻辑顺序访问 |
| `HashMap`、`HashSet`、`BTreeMap`、`BTreeSet` | `len()`、`is_empty()` |
| `Option<T>`、`Result<T,E>` | `is_some()`、`is_none()` 或 `is_ok()`、`is_err()`。用 `unwrap()` 读取 Some 或 Ok，用 `unwrap_err()` 读取 Err。 |
| `Rc<T>`、`Arc<T>` | `strong_count()`、`weak_count()`，有固定大小的值可用 `*owner` 读取 |

这些操作只读内存，不调用目标代码，也不会消费所有权或引发目标 panic。队列首尾操作直接返回元素。空队列取首尾、下标越界或读取未激活的分支会报告访问错误，可用 `&&` 短路保护。零大小元素可计数，不可下标读取。对 `Ok(())` 这样的已激活分支调用 `unwrap()` 可以打印出 `()`。

当 DWARF 能识别 Rust 借用时，`&T` 和 `&mut T` 也支持上述操作。例如，`values` 为 `&Vec<i32>` 时，`values[1]` 会检查向量的长度，`optional.unwrap()` 返回的借用也适用。裸指针和原生数组仍沿用原有下标规则。

字符串相等比较和前缀匹配都接受脚本字符串变量和字面量。字符串长度按字节计算，比较保留内嵌 NUL。比较受 `ebpf.compare_cap` 限制，超限不会只比较截断前缀。字符串不支持整数下标。容器展示被截断时，仍可显式访问逻辑长度内的元素。旧版仅记录头尾位置的 `VecDeque` 仍只支持展示。

### Rust 值展示

值不可用、读取失败、展示降级和采集限制的提示见[值诊断](value-diagnostics.md)，也可用 `ghostscope --value-diagnostics-help` 离线查看。CLI 默认会输出静态展示提示；TUI 可用 `info trace <id>` 再次查看。

Rust 值支持不会给 DSL 增加 Rust 专用语法。DSL 解析表达式后，DWARF 层
可以为根类型选择一个有界的语义读取计划。如果具体类型的身份或布局未通过
验证，GhostScope 会保留原生 DWARF 展示，而不会猜测 Rust ABI。

GhostScope 自身使用 Rust 1.98 构建，但这不会限制被追踪目标使用的 rustc
版本。CI 会使用[兼容性矩阵](../../e2e-tests/rust-compat-toolchains.txt)中的
版本构建有代表性的目标二进制。该矩阵记录的是已审计的 DWARF 布局，而不是
版本 gate：覆盖范围取决于具体 adapter，并非每个类型族都在每个列出的版本
上验证过；不匹配的旧布局会退回原生 DWARF 展示。

目前支持以下类型族：

- UTF-8 字符串：`&str`、`&mut str`、`String` 和 `Box<str>`；
- C 兼容字节串：`CString`，以及布局验证通过的 `&CStr` 和 `Box<CStr>`；
- 平台原生字节串：`OsString`、`PathBuf`，以及布局验证通过的 `&Path`；
- 序列：`Vec<T>`、`&[T]`、`&mut [T]` 和 `VecDeque<T>`；
- 透明包装和状态包装：`NonZero*`、`Cell<T>` 和 `RefCell<T>`；
- 借用守卫：`Ref<T>` 和 `RefMut<T>`；
- 引用计数：`Rc<T>` 和 `Arc<T>`；
- 集合：`HashMap`、`HashSet`、`BTreeMap` 和 `BTreeSet`；
- 枚举：无字段、unit、tuple 和 struct variant，包括递归语义 payload，
  以及 `Option<String>`、`Option<NonZero*>` 等 niche 优化类型在 DWARF
  中使用的默认分支；
- tuple 和 tuple struct 投影，例如 `value.0`。

`Rc<str>` 和 `Arc<str>` 会显示目标地址以及对外可见的 strong/weak 计数。
GhostScope 不会通过这些所有者读取动态大小字符串的内容。

rustc 会把 sized `Box<T>` 作为普通的 `T` 指针写入 DWARF，不保留 `Box`
类型标识。GhostScope 无法安全地区分该指针与引用或裸指针，因此直接打印根值
时会保留原生指针展示。显式解引用后，可以检查被所有权指针指向的值，并应用
pointee 的语义展示：

```ghostscope
trace handle_request {
    print "text={} request={}", *boxed_text, *boxed_request;
}
```

标量、字符串、struct 以及其他已识别的 pointee 类型都支持这种写法。
unsized `Box<str>` 和布局验证通过的 `Box<CStr>` 会保留明确的包装元数据，
因此可以直接打印。

Rust C 字符串展示时不包含结尾 NUL；非 UTF-8 内容与平台原生字节串一样使用
`\xNN` 转义。兼容性矩阵中的所有版本都会验证 `CString`；`&CStr` 和
`Box<CStr>` 从 Rust 1.81 起使用语义展示，因为这些版本的目标 DWARF
显式提供 data pointer 和 length 元数据。更老的布局保留原生 DWARF 展示。

Rust enum 的格式化依据目标程序的 DWARF，而不是 rustc ABI 表。对于带
payload 的 enum，GhostScope 解析 `DW_TAG_variant_part`，跟随其
`DW_AT_discr` 成员，并处理精确判别值、判别值范围和默认分支，随后递归
格式化当前激活的内联 payload。无字段 enum 使用
`DW_TAG_enumeration_type` 和 `DW_AT_enum_class`。DSL 可读取经验证的 `Option` 和 `Result` 分支，尚不支持通用 Rust 模式匹配。当激活 payload 包含可识别
的语义值时，GhostScope 会递归采集它；未激活的 payload 分支不会被读取。
因此 `Option<String>` 和 `Result<Request, String>` 可以保留原有 tuple 或
struct variant 格式，同时展示 payload 的语义值。

语义值沿用现有格式占位符：

```ghostscope
trace do_stuff {
    print "text={} ascii={:s} bytes={:x}", text, text, text;
    print "items={}", values;
}
```

- `{}` 使用选中的语义展示。
- 当语义值支持无长度的 `{:s}` 或 `{:x}` 时，格式化器使用逻辑采集结果，
  不会暴露内部协议元数据。
- `{:s.16}`、`{:x.*}` 和 `{:s.n$}` 等带长度形式仍保留通用的显式内存
  读取语义。
- `ebpf.mem_dump_cap` 限制每个间接参数，默认值为 256 字节。若语义值的
  逻辑长度超过已采集的前缀，输出会根据已知原因标记 `<truncated: byte limit>`、
  `<truncated: element limit>`，或更宽泛的 `<truncated: capture limit>`。

例如，当 `mem_dump_cap = 3` 时，内容为 `"hello from rust"` 的 `&str`
会显示为：

```text
"hel" <truncated: byte limit>
```

如果目标 DWARF 暴露了已知成员，也可以显式读取：

```ghostscope
trace do_stuff {
    print "manual={:s.*}", text.length, text.data_ptr;
    print "manual_hex={:x.*}", text.length, text.data_ptr;
}
```

这种显式写法依赖目标的物理成员路径；语义形式会先验证并隐藏这些路径。

#### 嵌套 Rust 值

内联 DWARF 结构格式化会递归执行，最大深度为 32。外层适配器采集 Rust
值后，其中的内联值也遵循这一规则：

```text
Outer { inner: Pair }     内联 Pair 使用递归 DWARF 格式化
Vec<Pair>                 Vec 采集元素，Pair 按结构格式化
Rc<Pair>                  Rc 投影 Pair 和计数，Pair 内联格式化
Cell<(i32, u16)>          Cell 投影并格式化内联 tuple 值
```

语义适配器也会穿过普通 Rust struct、激活的 enum payload、投影包装器和
有界序列递归组合：

```text
Request { name: String }  Request 保留 DWARF 布局，name 采集字符串字节
Vec<Request>              每个 Request 元素都会适配其中已识别的字段
Rc<Vec<i32>>              显示 Rc 摘要并采集内部 Vec 元素
Cell<String>              显示 Cell 包装并采集 String 字节
*Box<String>              显式解引用后采集 String 字节
*Box<Request>             显式解引用后适配 Request 字段
Vec<String>               每个已采集元素使用 String 适配器
Vec<CString>              每个已采集元素都会排除结尾 NUL
Vec<Vec<i32>>             每个已采集元素使用 Vec 适配器
HashMap<String, Vec<i32>> 已采集的 key/value 使用各自的适配器
HashSet<String>           已采集的值使用 String 适配器
Option<String>            只有 Some 会采集其 String payload
Result<Request, String>   只采集当前激活的 Ok 或 Err payload
```

对于普通 Rust struct，GhostScope 从目标 DWARF 推导所有成员偏移和字段类型
标识，保留 struct 原生的名称和布局，只为已识别字段添加语义子采集。如果
struct 中没有可识别的语义后代，它仍使用原有的原生 DWARF 路径。该组合能力
只对 Rust 编译单元启用；C 和 C++ 聚合类型的行为不变。

递归语义采集从根值向下最多跟随
`value_adapters.max_nesting_depth` 条语义子值边，并检测当前路径中重复的
DWARF 类型标识。为了到达已适配字段而穿过一个普通 Rust struct 也算一条边。
从 enum 进入其 payload 同样算一条边。每个语义序列最多为
`value_adapters.max_sequence_elements` 个元素预留子采集槽。嵌套 Hash 表也使用
该配置限制带 key/value sidecar 的 bucket 数；由于 Hash 表是稀疏的，有界
bucket 前缀中实际占用的条目可能更少。两项默认值均为 `4`；前者控制递归
深度，后者控制每个集合节点的宽度。根值和所有子值共享该参数的
`mem_dump_cap`；降低这个上限可能减少采集的元素或 bucket 数，或回退到仍然
有效的根值展示。每个子值都有独立的读取错误和截断状态。配置细节见
[Value Adapter 限制](configuration.md#value-adapter-限制)。

Hash 表条目遍历会对 key/value 递归应用已识别的适配器，未识别字段仍使用
原生 DWARF 格式。B-Tree 条目遍历仍按 key/value 的 DWARF 类型格式化字节；
已知的嵌套字段仍可在 DSL 中显式访问。

## 变量

### 脚本变量

**脚本变量为“不可变变量”（immutable）**：同一追踪块内，变量名只能绑定一次；不可重复声明，也没有赋值语句（不支持 `x = ...`）。

使用 `let` 关键字声明脚本变量：

```ghostscope
let count = 0;
let threshold = 100;
let message = "hello";
let result = a + b;
```

#### 脚本变量的类型与能力

| 类型 | 字面量/示例 | 描述 | 运算/比较支持 |
| --- | --- | --- | --- |
| 整数（int，内部统一为 i64） | `123`, `-42` | 有符号 64 位整数 | 支持 `+`、`-`、`*`、`/`、`%`，以及位运算 `&`、`|`、`^`、`~`、`<<`、`>>`；可与 DWARF 整数类标量进行算术与比较 |
| 布尔（bool） | `true`、`false` 字面量，或由比较产生（如 `a < b`） | 由字面量/比较/逻辑表达式得到的布尔值 | 支持逻辑与/或（仅脚本内）；与 DWARF 整数类比较时按 0/1 参与比较与算术 |
| 字符串（string） | `"hello"` | UTF-8 字符串字面量 | 支持与 DWARF C 字符串做等值（==、!=）；不支持大小关系比较 |
| 别名（DWARF 表达式别名） | `let a = global.arr;`、`let p = &buf[0];` | 给任意 DWARF 表达式（变量、成员访问、数组、指针解引用或取地址）起一个脚本名，便于复用复杂类型/路径。 | 与底层 DWARF 类型具备相同的“复杂访问”能力：成员访问（`a.field`）、字面量或表达式下标（`a[0]`、`a[i + 1]`）、取地址（`&a`），并可用于 `memcmp/strncmp/starts_with` 以及 `{:x.N}`/`{:s.N}`/`{:p}`。当 GhostScope 能确定指针指向类型时，指针算术会按指向类型大小缩放。 |

说明：
1. 目前脚本层不直接暴露结构体/数组/指针类型；对于这些聚合类型，请通过 DWARF 变量访问（成员访问、解引用、字面量或表达式下标）先得到标量再参与运算。例外是“别名”变量：它可以绑定到任意 DWARF 表达式，并作为可复用的“基表达式”用于成员/下标访问、取地址与内存格式化。

示例：

```ghostscope
// 将复杂的 DWARF 访问起别名并复用
let a = global_var.arr;   // arr 为 DWARF 数组/聚合
print "ptr={:p}", &a;     // 对别名取地址
print a[1];               // 在别名上做整数字面量下标访问
print a[i + 1];           // 在别名上做表达式下标访问

// 传统的取地址别名依然可用
let p = &conn.buf[0];
print "h={:x.16}", p;
```
2. eBPF 不支持浮点运算，故当前脚本变量不支持浮点字面量与浮点运算
3. 一元负号（`-`）已支持并可嵌套：例如 `-1`、`-(-1)` 均合法；解析等价于 `0 - x` 的语义。
4. 布尔传输层使用 0/1 表示，展示层统一渲染为 `true/false`。

#### 变量作用域与遮蔽

- 块级作用域：每个 `{ ... }` 形成新作用域；`if` 的 then/else 为独立子作用域。变量只在其声明作用域及其嵌套子作用域内可见；离开作用域后不可见。
- 禁止脚本变量之间的遮蔽：内层作用域不得使用外层脚本变量的同名标识符重新绑定（即使两者在不同作用域）。
- 友好错误：
  - 赋值：`Assignment is not supported: variables are immutable. Use 'let a = ...' to bind once.`
  - 同域重声明：`Redeclaration in the same scope is not allowed: 'x'`
  - 内层遮蔽：`Shadowing is not allowed for immutable variables: 'x'`
  - 跨域引用：`Use of variable 'y' outside of its scope`

### DWARF 变量

DWARF 变量其实就是被跟踪的程序里面定义的**局部变量、参数和全局变量**，这类变量都是根据 DWARF 信息获取，所以在这里被统称为 DWARF 变量。

#### DWARF 变量类型

下表列出了按照 DWARF 类型定义，GhostScope 识别与显示/访问支持的主要类型：

| DWARF 类型 | 示例（来源语言） | 映射/显示 | 访问/运算支持 |
| --- | --- | --- | --- |
| 有符号/无符号整数（1/2/4/8 字节） | `int`, `long`, `unsigned int`, `size_t` | I8/I16/I32/I64 或 U8/U16/U32/U64 | 可打印；可与“脚本变量”的整数/布尔进行算术与比较（统一宽度与符号后） |
| 布尔 | `bool` | Bool（true/false） | 可打印；可与“脚本变量”的布尔/整数比较 |
| 浮点 | `float`, `double` | 可打印 | eBPF 不支持浮点运算；GhostScope 脚本不支持浮点字面量与浮点运算 |
| 字符 | `char`, `unsigned char` | 1 字节整数/字符 | 作为 1 字节整数打印；数组/指针见下 |
| C 字符串 | `char*`, `const char*`, `char[]` | CString（以字符串显示） | 可打印为字符串；可与“脚本变量”的字符串做等值（==、!=） |
| 指针 | `T*`, `void*`, 函数指针 | Pointer/NullPointer（地址显示） | 支持 `*` 解引用、`==`/`!=` 比较；对局部/参数/全局启用“自动解引用” |
| 数组 | `T[n]` | Array | 支持一维和多维数组的字面量/表达式下标读取，包括链式成员访问和部分维度索引 |
| 结构体/类 | `struct Foo`/`class Bar` | Struct | 支持 `.` 成员访问；不直接参与算术/比较（访问到标量成员后即可参与） |
| 联合体 | `union U` | Union | 同上，支持成员访问后再进行标量运算 |
| 枚举 | `enum E` | Enum（按底层整型） | 打印为枚举名；在运算/比较时按底层整数处理 |
| 位域 | `int flags:3` | Bitfield → 整数视图 | 抽取为整数；可与“脚本变量”的整数/布尔混用比较与算术 |
| 类型别名/限定 | `typedef`/`const`/`volatile` | Typedef/QualifiedType | 按底层类型处理（行为与底层类型一致） |
| 优化移除 | 变量被优化掉 | OptimizedOut | 当前追踪位置没有可恢复值；打印为 `<unavailable: optimized out>`；运算/比较按失败语义处理 |
| 未知 | 不支持或未知 | Unknown | 打印为 `<UNKNOWN_TYPE_N_BYTES>` |

#### GhostScope 支持对复杂的 DWARF 变量访问：

```ghostscope
// 简单变量
print x;

// 成员访问（结构体字段）
print person.name;
print config.settings.timeout;

// Rust tuple 与 tuple struct 成员
print GLOBAL_TUPLE.0;
print GLOBAL_PAIR.1;

// 数组访问（支持字面量和表达式下标）
print arr[0];
print arr[1];
print arr[i + 1];

// 指针解引用
print *ptr;
print *(ptr);

// 取地址
print &variable;

// 复杂链式访问
print obj.field.subfield;
print obj.field.items[i + 1];
```

提示：
- `ptr.field` 保留自动解引用行为。对原生指针，`ptr->field` 解引用一次。在 C++ 中，`->` 还支持已验证布局的 `unique_ptr`、`shared_ptr` 和 `optional`。打印指针本身仍显示地址，打印 `*ptr` 才显示所指对象。
- 在 C++ 中，派生类的同名成员会隐藏基类成员。可用 `obj.Base::field`、`ptr->Base::field` 或 `ptr->ns::Base::field` 选择非虚基类。如果两个基类都有 `id`，可写 `print "{} {}", p->Left::id, p->Right::id;`。无法唯一确定子对象时编译失败。暂不支持虚基类偏移或用户自定义的 `operator->`。位域可以读取，但不能单独取地址。
- 数组访问：已支持数组索引，如顶层 `arr[index]`、“链尾”`a.b.c[index]`，以及数组元素后继续取成员的 `arr[index].field` 或 `a.b[index].c`，其中 `index` 可以是整数字面量，也可以是 `i + 1` 这类整数表达式。`&arr[i]`、`&a.b.c[i]` 这类取地址形式可以按指针打印，也可以用于内存格式化（`{:x.N}`/`{:s.N}`）或作为 `memcmp` 参数。多维数组支持混合常量/表达式下标（`matrix[i][2]`、`cube[i][j][k]`）、成员访问（`obj.cells[i][j].field`）和取地址（`&matrix[i][j]`）。部分索引（`matrix[i]`）可打印整行，行指针按行大小计算步长。布局必须连续、按行优先、下界为零，且内层维度大小已知；暂不支持运行时内层维度、显式 DWARF stride 和列优先布局。原生数组和裸指针下标不做越界检查。[C++ 序列操作](#c-只读操作)按逻辑长度检查下标。

#### C++ 名称、对象和引用

以下脚本用于[测试程序](../../e2e-tests/tests/fixtures/cpp_complex_program/main.cpp)的 `Worker::handle` 方法。第一行依次读取局部变量 99、全局变量 42 和命名空间变量 64，第二行读取静态成员 7 和类常量 19。

```ghostscope
trace main.cpp:112 {
    print "{} {} {}", shared_value, ::shared_value, ns1::shared_value;
    print "{} {}", ns1::Foo::s_val, ns1::Worker::limit;
    if this != nullptr && this->state == ns1::State::Ready {
        print "{} {} {}", ref.x, number, ptr->y;
        print &ref == original;
    }
}
```

- 在 C++ 探针位置，`::g` 从全局作用域开始查找，`ns::g` 和 `ns::Foo::s_val` 也按完整路径查找。范围限于探针所在模块。路径不匹配时不会改查末段名字或其他模块。
- 用 `this->field` 或 `this.field` 显式访问成员。静态方法没有 `this`。**兼容性变化**：C++ 探针按最内层函数的 DWARF 对象参数选择接收者。内层接收者不可用或无法确认时，访问失败。原先依赖外层 `this` 回退的脚本应将探针移到外层方法中没有内联调用的位置。
- `T&` 和已绑定的 `T&&` 读取被引用的对象，`&ref` 取得对象地址。例子中的 `ptr` 是 `Point*&`，可用 `ptr->y` 访问对象。
- `ns::State::Ready` 只提供值，不能取地址。直接比较作用域枚举时，双方必须属于同一枚举类型。空指针常量 `nullptr` 仅支持与指针做 `==` 和 `!=` 比较，已有的同名脚本变量优先。

#### libstdc++ 值展示

同一个 C++ 测试程序还可以运行以下脚本。

```ghostscope
trace ns1::Foo::bar(int) {
    print ns1::Box<ns1::Box<int>>::count;
    print "{} {}", ns1::short_text, ns1::bytes;
    print ns1::ids;
    let i = 1;
    if ns1::ids[i] == -20 {
        print "{} {}", ns1::rows[i].y, &ns1::ids[i];
    }
}
```

- 静态成员的值是 37。值路径中，模板实例后面要紧跟 `::`，只能访问目标程序已有的实例。
- 字符串输出为 `"tiny" "a\0\xff"`。按字节长度读取新版 ABI 的 `std::string` 和 `std::string_view`，保留内嵌的零字节。短字符串和堆字符串使用同一套读取逻辑。
- 向量输出为 `[10, -20, 30]`。最后一行打印 42 和第二个元素的地址。采集上限可以截断展示内容。下标按运行时长度检查，仍可读取未展示的有效元素。
- 下标越界或向量指针关系异常时报告访问错误。DWARF 不足以验证布局时，普通打印可回退到原始字段，下标访问会被拒绝。使用 Clang 时可尝试加上 `-g -fstandalone-debug` 重新编译。详见[值诊断](value-diagnostics.md)。

#### libc++ 值展示

对于使用 `std::__1` 的 64 位 libc++ 目标，GhostScope 支持展示 `string`、`string_view`、`vector<T>`、`array<T, N>` 和固定或动态长度的 `span<T>`。这些类型支持与 libstdc++ 对应类型相同的[只读操作](#c-只读操作)。例如，当 `names` 是 `vector<string>` 时，可以用 `!names.empty() && names[0].starts_with("GET ")` 筛选事件。如果编译器将 `array` 或 `span` 参数拆分到多个寄存器，打印时会显示其原始字段。对于拆分存储的 `string_view`，如果指针或长度被优化掉，打印时会保留可读字段，并将缺失的字段标记为不可用。

GhostScope 通过 DWARF 核对实际字段和模板实参。对于默认的 24 字节小端 `string`，会先验证长短字符串标志位和两种存储布局。长度包括内嵌 NUL。如果 Clang 省略了标准库类型定义，可尝试使用 `-g -fstandalone-debug`。暂不支持其他字符串布局、宽字符串或 `vector<bool>`。

#### C++ 只读操作

GhostScope 用 DWARF 确认接收者的类型和布局，通过读取内存求值，不调用目标进程中的代码。对 C++20 测试程序运行下面的脚本，会输出 `"/find" 3` 和用户 ID `42`。

```ghostscope
trace api::Server::handle(const std::shared_ptr<api::Request>&) {
    if request != nullptr && request->method == "POST" {
        print "{} {}", request->url, request->headers.size();
        if request->user.has_value() {
            print request->user->id;
        }
    }
}
```

| 已验证的 libstdc++ 类型 | 支持的表达式 |
| --- | --- |
| `unique_ptr`、`shared_ptr` | `get()`、`*p`、`p->field`、`== nullptr`、`!= nullptr`。共享指针还支持 `use_count()`。 |
| `weak_ptr`、`reference_wrapper` | `weak.use_count()`、`weak.expired()`、`ref.get().field`。弱指针不能锁定或解引用。 |
| `optional`、`variant` | `opt.has_value()`、`opt.value()`、`*opt`、`opt->field`、`v.index()`。打印时选择当前生效的分支。 |
| `pair`、`tuple` | `p.first`、`p.second`、`t.0`、`t.1` |
| `string`、`string_view`、`vector`、`array`、`span`、`deque` | `size()`、`empty()`、`front()`、`back()`、`[i]`。连续存储还支持 `data()`，向量支持 `capacity()`，字符串支持 `length()`。 |
| `map`、`set`、`list`、`unordered_map`、`unordered_set` | 有界展示、`size()`、`empty()`。哈希容器的展示顺序不固定。 |

字符串和字符串视图还支持 `s.starts_with(prefix)`。相等比较和前缀匹配都接受脚本字符串变量和字面量。字符串的 `==` 和 `!=` 先比较长度，再逐字节比较，保留内嵌的零字节。任一侧可以是字面量。字面量不能超过 `ebpf.compare_cap`。两个运行时字符串等长且超过限制时，条件求值和直接打印比较结果都会报告 `ExprError`。出错的打印参数显示 `<address compute failed>`，其余参数保留各自的结果。

对 `optional<vector<T>>`，`opt->size()` 和 `(*opt).size()` 执行相同的检查。无值的 `variant` 调用 `index()` 返回 `size_t(-1)`。`array<T, 0>` 的 `data()` 返回空指针，零长度的 span 保留传入的指针。

打印 `std::variant` 的当前值时，最多支持 32 个候选类型。GhostScope 会按顺序将 DWARF 中的模板参数与 libstdc++ 的存储布局逐项核对。类型列表缺失或布局不符时，GhostScope 会跳过当前值的解码。`index()` 只需验证索引字段。

空指针解引用、读取空的可选值、下标越界、对空序列取首尾元素都会报告访问错误。可用 `&&` 先检查前置条件。可以对有效元素取地址，不能对计算出的长度或指针结果取地址。

`vector<string>`、`map<string, int>`、`vector<shared_ptr<Request>>` 和 `optional<vector<User>>` 等嵌套展示共享采集字节预算。智能指针展示其存储的指针。定长数组、固定长度的 span、双端队列和节点容器最多展示 8 个元素，采集预算可能进一步缩短输出。查找树中下一个元素时最多跟随 8 次链接，超限或链接无效时停止读取。采集不会锁定容器或延长对象生命周期。

#### 显式类型转换

使用 `cast(expr, "TYPE")` 可以强制 GhostScope 将表达式解释成另一种类型。这个能力最适合用于地址、`void*`，或者当前 DWARF 类型不够精确但用户明确知道内存真实布局的场景。

```ghostscope
trace handle_request {
    let req = cast(ctx, "struct request *");
    print req.id;
    print req.headers[0];
}
```

`cast` 的类型字符串会按 DWARF 类型名解析。应把 DWARF 的 `DW_AT_name` 当作最真实的类型名称来源：`struct`、`union`、`enum`、`class` 这类 C 风格前缀只是为了方便书写和表达 tag hint，通常不是 DWARF 里保存的名字。例如 C 里的 `struct request`，在 DWARF 的结构体 DIE 上通常叫 `request`；`typedef` 则通常以 typedef 自己的名字出现。

`int`、`unsigned int`、`bool`、`float`、`double` 这类普通基础类型在 DWARF 里通常也会以 base type DIE 的形式存在。GhostScope 也接受常见 builtin 写法作为便利入口，标量 cast 在宽度、符号和布尔归一化这类场景仍然有用。不过 `cast` 的主要价值是用户自定义且带布局信息的类型：结构体、类、联合体、枚举、typedef、指针和数组。只有这些类型才能让 GhostScope 依据 DWARF 的成员偏移和元素布局，从内存中读出有意义的字段。

类型解析按模块作用域进行。这里的“模块”指运行时加载的 ELF object：主可执行文件或共享库；不是源码文件、包名、namespace 或 Rust crate。C++ 限定名称和模板类型（如 `cast(addr, "demo::Box<demo::Box<int>> const*")`）要求当前模块有唯一定义。普通名称会先查当前 trace 命中的模块，再回退到其他带 DWARF 信息的已加载模块。

不同模块可能定义同名类型，例如主可执行文件和某个共享库都定义了 `struct request`。这种碰撞场景下，当前 trace 模块里的类型优先。如果该类型只存在于另一个已加载模块，GhostScope 可能解析到那个 fallback 结果；如果多个 fallback 模块同时命中，`cast` 会报告歧义，而不是随意选择一个。目前还没有显式 `module=` 或模块限定的 cast 语法；后续版本可能会加入，用于跨模块消歧。

### 特殊变量

特殊变量以 `$` 开头，提供运行时信息访问。

当前已支持：

- `$pid` — 当前进程 ID（tgid）。若配置了目标 PID namespace 上下文且内核支持 `bpf_get_ns_current_pid_tgid`，则按目标 PID namespace 视角取值；否则回退到 host / 初始 PID namespace 视角。
- `$tid` — 当前线程 ID（tid）。若配置了目标 PID namespace 上下文且内核支持 `bpf_get_ns_current_pid_tgid`，则按目标 PID namespace 视角取值；否则回退到 host / 初始 PID namespace 视角。
- `$host_pid` — 当前进程在 host / 初始 PID namespace 视角下的进程 ID（tgid），来自 `bpf_get_current_pid_tgid() >> 32`。
- `$input_pid` — `ghostscope -p <PID>` 中输入的原始 PID，也就是当前执行 `ghostscope -p` 环境里可见的 PID。仅在 `-p` 模式下可用。
- `$timestamp` — 单调时间戳（纳秒），来自 `bpf_ktime_get_ns`。

以上均作为整数参与比较与计算。

示例

```ghostscope
trace sample.c:42 {
    if $host_pid == 12345 { print "match"; }
    print "PID:{} HOST:{} INPUT:{} TID:{} TS:{}", $pid, $host_pid, $input_pid, $tid, $timestamp;
}
```

提示：目前仅支持 `$pid`、`$tid`、`$host_pid`、`$input_pid`、`$timestamp`。后续可能按需加入“寄存器相关”的特殊变量。
在容器 PID namespace 场景下，`$pid/$tid` 与 `$host_pid/$input_pid` 不一定相同：

- `$pid/$tid` 优先表达目标 PID namespace 视角
- `$host_pid` 固定表达 host / 初始 PID namespace 视角
- `$input_pid` 固定表达 `-p` 输入语义

若内核不支持 `bpf_get_ns_current_pid_tgid`（helper id 120），`$pid/$tid` 可能回退为宿主机 namespace 值。

### 变量查找顺序

当脚本中遇到变量时，GhostScope 按以下顺序查找：
1. 脚本定义的变量（使用 `let` 声明的）
2. 被追踪程序的局部变量和参数
3. 被追踪程序的全局变量

**注意**：脚本变量可能会遮蔽程序变量，命名时需要特别注意。

## 打印语句

`print` 语句在追踪期间输出信息。

### 基本形式

```ghostscope
// 打印字符串字面量
print "Hello, World";

// 打印变量
print count;

// 打印复杂表达式
print person.name;
print arr[0];
print *ptr;
```

### 格式化打印

使用贴近 Rust 的占位符：

```ghostscope
// 带参数的格式字符串
print "值: {}", value;
print "X: {}, Y: {}", x, y;
print "姓名: {}, 年龄: {}", person.name, person.age;
```

扩展占位符与动态长度

```ghostscope
// 十六进制 / 指针 / ASCII 字符串
print "A={:x} B={:X}", a, b;     // 十六进制字节视图
print "p={:p}", ptr;             // 指针地址 0x...
print "s={:s}", cstr;            // ASCII 字节视图；char*/char[N] 的 `{}` 仍打印带引号 C 字符串

// 指针/数组的内存转储
print "h={:x.16}", buf;          // 从 buf 读 16 字节按十六进制打印
print "ascii={:s.32}", name;      // 读 32 字节按 ASCII 打印（char* 遇到首个 NUL 停止）

// 动态长度（Rust 风格星号）：长度实参在值之前
print "buf={:x.*}", len, buf;    // 依次是 len、buf 两个实参

// 动态长度（捕获变量）：不消耗额外参数
let n = tail_len;                 // 脚本变量
print "tail={:s.n$}", p;          // 长度来自变量 n
```

动态长度（`.*` 和 `.name$`）必须是整数。字符串、指针和聚合类型不能作为长度；编译错误会指出对应的占位符和长度参数或变量。

说明
- `{}` 默认；`{:x}`/`{:X}` 将已经捕获到的参数 payload 按十六进制字节渲染；`{:p}` 渲染地址；`{:s}` 渲染 ASCII 字节。
- 长度后缀会把 `{:x}`/`{:s}` 变成内存转储语义。`{:x}` 格式化参数已经捕获到的值；`{:x.4}` 会把参数当成可寻址的内存来源，并从该地址/来源读取 4 字节。
- 长度后缀：
  - `.{N}`：静态长度（读取 N 字节）。`N` 支持十进制、十六进制（`0x..`）、八进制（`0o..`）和二进制（`0b..`）。
  - `.*`：动态长度，占位符会消费两个实参（先长度、后值）
  - `.name$`：捕获脚本变量 `name` 作为长度，不额外消费实参
- 读取方式会受类型影响。对于 `{:x}`，DWARF/脚本类型决定捕获值的大小，以及这个值如何被 materialize。对于 `{:x.N}`/`{:s.N}`，指针使用指针值作为读取地址，数组/聚合使用基地址，可取地址的 DWARF 标量变量使用自己的存储地址。纯脚本整数不是地址，除非显式 cast 成指针类型，否则会被拒绝。
- 内核侧会为内存转储形式做有界读取；用户态负责十六进制/ASCII 渲染。`{:s}` 的 ASCII 渲染遇到首个 NUL 字节即停止；不可打印字节显示为 `\xNN`。
- 内存转储的单参数上限由配置项 `ebpf.mem_dump_cap` 控制（默认 256 字节）。若请求长度超过该上限，将被截断；若超过事件负载上限，输出也可能被截断并以 `…` 表示。
- 扩展占位符会保留运行时读取失败的提示，例如空指针或进程偏移缺失。`<MISSING_ARG>` 表示格式化实参缺失。详见[值诊断](value-diagnostics.md)。

示例：

```ghostscope
trace foo.c:42 {
    // int a = 10;
    print "value-hex={:x}", a;     // a 这个 int 值的十六进制字节视图，如 0a 00 00 00
    print "mem-hex={:x.4}", a;     // 从 a 的 DWARF 存储地址读取 4 字节
    print "bad={:x.4}", 10;        // 会被拒绝：脚本整数字面量不是地址
    print "forced={:x.4}", cast(10, "u8 *"); // 强制从地址 0xa 读 4 字节
}
```

**注意**：格式字符串遵循 Rust 风格，不支持 `%d`/`%s`（C 风格）。

## 条件语句

GhostScope 使用 Rust 风格的条件语句语法：

```ghostscope
// 简单 if
if x > 100 {
    print "值很大";
}

// If-else
if result == 0 {
    print "成功";
} else {
    print "失败";
}

// 嵌套 if-else
if x > 100 {
    print "大";
} else if x > 50 {
    print "中";
} else {
    print "小";
}
```

提示：条件表达式在运行时若读取 DWARF 变量失败，不会被静默当作 false；将发送一条结构化的 `ExprError` 并按“软中止”语义处理分支。详见下文“运行时表达式失败（ExprError）”。

### 比较运算符

- `==` - 等于
- `!=` - 不等于
- `<` - 小于
- `<=` - 小于等于
- `>` - 大于
- `>=` - 大于等于

## 表达式

### 算术运算

```ghostscope
let sum = a + b;       // 加法
let diff = a - b;      // 减法
let product = a * b;   // 乘法（不用于指针）
let quotient = a / b;  // 除法
let remainder = a % 4; // 取模

// 整数字面量
let x = 123;           // 十进制
let h = 0x1f;          // 十六进制（31）
let o = 0o755;         // 八进制（493）
let b = 0b1010;        // 二进制（10）
let neg = -0x10;       // 一元负号作用于字面量（解析为 0 - 16）
```

### 位运算

```ghostscope
let masked = flags & 0x4;
let combined = flags | 0x10;
let flipped = flags ^ 0xff;
let inverse = ~flags;
let high = value >> 8;
let scaled = value << 2;
```

位运算要求操作数为整数或布尔。动态移位计数会按操作数位宽做掩码，
避免运行时出现未定义的移位。

### 表达式优先级

1. 括号 `()`
2. 成员访问 `.`，数组访问 `[]`
3. 指针解引用 `*`，取地址 `&`，一元负号 `-`，逻辑非 `!`，按位取反 `~`
4. 乘法 `*`，除法 `/`，取模 `%`
5. 加法 `+`，减法 `-`
6. 移位 `<<`、`>>`
7. 大小比较 `<`, `<=`, `>`, `>=`
8. 等值比较 `==`, `!=`
9. 按位与 `&`
10. 按位异或 `^`
11. 按位或 `|`
12. 逻辑与 `&&`
13. 逻辑或 `||`

### 逻辑运算符

- `!`（逻辑非）、`&&`（逻辑与）、`||`（逻辑或）
- 操作数按“非零为真”处理
- 逻辑非：`!expr` 在 `expr` 为 0/false 时为 true，否则为 false
- `||`、`&&` 均采用短路求值：
  - `||`：左侧为真则不再计算右侧
  - `&&`：左侧为假则不再计算右侧

示例

```ghostscope
trace main {
    if a > 10 && b == 0 {
        print "AND";
    } else if a < 100 || p == 0 {
        print "OR";
    }

    // 一元逻辑非：对产生布尔的表达式取反
    print "NOT1:{}", !starts_with(activity, "main");
    print "NOT2:{}", !strncmp(record, "HTTP", 4);
}
```

### 指针算术（按 C 语义）

受控地支持 C 风格的指针算术：

- 允许：`ptr + int`、`int + ptr`、`ptr - int`。
- 步长缩放：按指针目标类型的元素大小缩放偏移量（C 语义）。例如 `int* p`，`p + 2` 前进 `2 * sizeof(int)` 个字节。
- 在 `print` 中的行为：当用于 `print` 参数时，`p ± n` 会在计算出的地址按被指向的 DWARF 类型读取并展示内容。比如在 `int* numbers` 上 `print numbers + 1;` 会显示第二个整型。
- `void*`/未知类型：若无法获得类型信息，则按 1 字节缩放。
- 不支持：函数指针的算术；指针与指针的算术（`p + q`、`p - q`）。指针的有序比较（`<`、`<=`、`>`、`>=`）会被编译期拒绝；使用 `==`/`!=`。

示例：

```ghostscope
trace calculate_average {
    print numbers;       // 依据上下文打印地址或首元素
    print numbers + 1;   // 打印第二个 int（按照 sizeof(int) 缩放）
}

trace log_activity {
    print activity + 1;  // 对于 const char* activity，打印下一个字符
}
```

### 脚本变量与 DWARF 变量的跨类型运算

#### 整数算术与位运算
（`+`、`-`、`*`、`/`、`%`、`&`、`|`、`^`、`~`、`<<`、`>>`）

- 支持：脚本变量（整数/布尔） 与 DWARF 变量中的“整数类标量”混用。
  - 整数类标量包括：BaseType（有符/无符 1/2/4/8 字节）、Enum（按底层整型）、Bitfield（位域抽取为整数）、`char/unsigned char`（1 字节整数）。
- 布尔参与算术时等价于 `0/1`。
- 不支持：聚合（struct/union/array）、指针、浮点（运行时）。

示例（算术）

```ghostscope
// DWARF 整数与脚本整数相加
trace foo.c:42 {
    print "sum:{}", s.counter + 5;
}

// 枚举/位域（当作整数）参与运算/比较
trace foo.c:43 {
    print "active:{}", a.active == 1;
}

// 布尔作 0/1 参与算术
trace foo.c:60 {
    let ok = true;
    print "S:{}", ok + 41; // 42
}
```

#### 指针算术

GhostScope 以受控且安全的方式支持 C 风格的指针算术：

- 允许：ptr + int、int + ptr、ptr - int。
- 步长缩放：整数偏移按指针目标类型的元素大小缩放（C 语义）。例如，对于 int* p，p + 2 会前进 2 * sizeof(int) 个字节。
- 在 print 中的类型化读取：当用于 print 时，p ± n 会在计算出的地址上，按指向的 DWARF 类型读取并渲染该值。例如，print numbers + 1;
  可显示 int* numbers 的第二个 int。
- void*/未知类型：如果指向的类型为 void 或不可获取，则缩放退化为 1 字节。
- 不支持：函数指针上的指针算术；指针—指针算术（p + q、p - q）。指针的有序比较（<、<=、>、>=）会被拒绝；请使用 ==/!=。

示例：

```ghostscope
trace calculate_average {
    // numbers 类型是 int*
    print numbers;       // 根据上下文打印地址或第一个元素
    print numbers + 1;   // 打印第二个 int（按 sizeof(int) 缩放）
}

trace log_activity {
    print activity + 1;  // 对于 const char* activity，打印下一个字符
}
```

#### 比较（==、!=、<、<=、>、>=）

- 支持：脚本变量（整数/布尔） 与上述 DWARF 整数类标量。
- 整数比较（`==`、`!=`、`<`、`<=`、`>`、`>=`）
  - 脚本整数始终是有符号 `i64`；布尔按 `0`/`1` 参与比较。
  - 显式类型转换使用 `cast(expr, "TYPE")`，详见上文“显式类型转换”。不支持 C/Rust 原生写法，例如 `(uint32_t)x` 或 `x as u32`。
  - 对于 DWARF 整数类标量，六种比较都遵循 C 的整数提升和通常算术转换规则。例如，`cast(-1, "int") == cast(-1, "unsigned int")` 的结果为真，因为两侧都转换为 `unsigned int`。
  - `char`、`unsigned char`、`short`、`unsigned short` 等窄整数会先提升。按当前支持的 C 目标模型，`int8_t(-5) < uint8_t(250)` 会按有符号 `int` 比较，结果为真。
  - 对有符号/无符号混合比较，GhostScope 会选择转换后的比较宽度和符号。例如 `int32_t(-1) > uint32_t(4000000000)` 按 `uint32_t` 比较；`uint32_t(4000000000) > -10000000000` 则把脚本侧视为有符号 `i64` 参与比较。
  - 如果转换后选择无符号比较，左右两侧会先转换到该无符号宽度，再应用无符号比较谓词。因此 `INT32_MIN < uint32_t(4000000000)` 会保持 C 语义。
- 指针比较：仅支持等值/不等（DWARF 指针 == DWARF 指针、DWARF 指针 == 0）。
  - 注意：指针的有序比较（`<`、`<=`、`>`、`>=`）不被支持，会在编译期直接报错并给出提示。若需比较地址是否相等，请使用 `==/!=`。若需对地址做偏移，请在“取地址”语境下使用 `&expr + <非负常量>`；若要比较值，请先选择标量字段（如 `obj.field`）。
- C 字符串等值：DWARF 变量（`char*` 或 `char[]`） 与 脚本变量（字符串字面量）可做 `==/!=` 等值比较（通过有界读取再比较）。（可以参考下面一小节）
- 不支持：字符串大小关系比较、聚合整体比较、浮点与 DWARF 值混用比较。

示例（比较）

```ghostscope
// 跨有符号/无符号的等值比较
if count == size { print "EQ"; }

// 有序比较按 C integer promotions / usual arithmetic conversions
let t = 1024;
if size > t { print ">1K"; }

// 脚本整数是有符号 i64；当前还不支持显式 cast
if u32_count > -10000000000 { print "script-signed-i64"; }

// 指针等值比较（不支持大小关系）
trace foo.c:50 {
    print "isNull:{}", p == 0;       // 指针与 NULL
}
```

注意：当 DWARF 变量运行时读取失败的呈现与分支行为，参见下文“运行时表达式失败（ExprError）”。

### C 字符串等值比较（char*/char[]）

GhostScope 支持将脚本字符串字面量与 DWARF 侧的 C 字符串进行等值比较：

- 支持的 DWARF 形式：`const char*` / `char*` 指针，以及固定长度 `char[N]`。
- 支持的运算符：`==` 与 `!=`。
- 比较语义（严格 `\0`）：设脚本字面量长度为 `L`。
  - 对 `char*`：使用有界的 `bpf_probe_read_user_str` 读取至多 `L+1` 字节。若 helper 返回值恰为 `L+1`，且读取到的第 `L` 个字节为 `\0`，且前 `L` 个字节逐字节等于字面量，则判等。
  - 对 `char[N]`：使用有界的 `bpf_probe_read_user` 读取 `min(N, L+1)` 字节。要求 `L+1 <= N`，且缓冲区第 `L` 个字节为 `\0`，且前 `L` 个字节逐字节等于字面量，才判等。
  - 任何读取失败（无效地址/权限等）一律按“不相等”处理。

```ghostscope
// C 字符串等值：DWARF char*/char[] 与脚本字符串字面量
trace foo.c:60 {
    print "greet-ok:{}", gm == "Hello, Global!"; // gm: const char* 或 char[]
}
```

## 内置函数

### `strncmp(a, b, n)`
  - 在前 `n` 个字节范围内判断 `a` 与 `b` 是否相等（不要求出现终止符 `\0`）。
  - 至少一侧（`a` 或 `b`）必须是“字符串”：字符串字面量，或脚本字符串变量（如 `let s = "AB";`）。
  - 另一侧可以是：DWARF 指针/数组、DWARF 别名，或字符串（字面量/脚本字符串变量）。
  - 两侧均为字符串时编译期直接折叠；仅一侧为字符串时，运行时从“非字符串一侧”读取并比较（失败会产生 ExprError）。
  - 比较长度由 `n` 指定，`n` 必须是非负整数字面量；实际比较长度取 `min(n, compare_cap, 字符串长度, 内存可读长度)`。`compare_cap` 默认 64 字节，可在配置中调整。
  - 运行时读取失败的呈现与分支行为，参见下文“运行时表达式失败（ExprError）”。

示例：`strncmp`

```ghostscope
// 函数参数（const char* activity）
trace log_activity {
    print "eq5:{}", strncmp(activity, "main_", 5);
}

// 全局/只读字符串或定长数组
trace globals_program.c:32 {
    print "lm_libw:{}", strncmp(lm, "LIB_", 4);    // lm: const char*
}

// 通用指针（读取失败 → false）
trace process_record {
    print "rec_http:{}", strncmp(record, "HTTP", 4); // record: struct* -> false
}
```
### `starts_with(a, b)`
  - 判断是否“以 b 为前缀”，等价于 `strncmp(a, b, len(b))`。
  - 至少一侧为字符串（字面量或脚本字符串变量）；另一侧可以为地址表达式（DWARF 指针/数组或别名）或字符串。
  - 两侧均为字符串时编译期折叠；仅一侧为字符串时，运行时从另一侧读取 `len(b)` 个字节进行比较（失败会产生 ExprError）。

示例：`starts_with`

```ghostscope
// 前缀匹配（等价于 strncmp(expr, lit, len(lit)))
trace log_activity {
    print "is_main:{}", starts_with(activity, "main");
}

trace globals_program.c:32 {
    print "gm_hello:{}", starts_with(gm, "Hello"); // gm: const char*
}
```

### `memcmp(expr_a, expr_b, len)`
  - 布尔语义：若 `expr_a` 与 `expr_b` 所指内存的前 `len` 个字节完全一致，返回 `true`，否则 `false`。
  - 指针来源：`expr_a`/`expr_b` 可为 DWARF“指针或数组”表达式（元素类型不限）、取址表达式（如 `&expr`、`&arr[0]`）。若需与字符串字面量比较，请使用 `strncmp`/`starts_with`。
  - 不支持将“裸整型地址”作为指针实参。若要比对原始字节，请使用下文 `hex("...")`。
    - 若任一参数为 `hex("...")`，可省略第三个 `len` 参数；解析器会用 `hex` 的字节数作为长度。若两侧都是 `hex(...)`，两者字节数需一致。
    - 当 `memcmp(expr, hex(...), len_literal)` 使用字面量长度时，解析器会检查 `len_literal` 不得超过字节串长度，且不能为负，否则报错。
  - `len` 支持脚本整数表达式，且整数字面量支持十进制、十六进制（`0x..`）、八进制（`0o..`）与二进制（`0b..`）。运行时会将负值钳为 0；但解析器会拒绝“字面量负长度”。
  - 不涉及 NUL 终止；按原始字节比较（单位为字节）。
  - 若 `len == 0`，结果为 `true`，且不会执行任何用户内存读取（快速路径）。
  - 运行时读取 DWARF 变量失败的呈现与分支行为，参见下文“运行时表达式失败（ExprError）”。

示例：`memcmp`

```ghostscope
// 两个指针之间的原始内存等值比较
trace globals_program.c:32 {
    // 完全相等
    if memcmp(&lib_pattern[0], &lib_pattern[0], 16) { print "EQ"; } else { print "NE"; }
    // 偏移后产生差异
    if memcmp(&lib_pattern[0], &lib_pattern[1], 16) { print "EQ2"; } else { print "NE2"; }
    // len=0 → true（不发生任何用户态读取）
    if memcmp(&lib_pattern[0], &lib_pattern[1], 0) { print "Z0"; }
    // 动态长度来自脚本变量
    let n = 10;
    if memcmp(&lib_pattern[0], &lib_pattern[0], n) { print "DYN_EQ"; }
}
```

### `hex("<HEX BYTES>")`

- 语法：`hex("<HEX BYTES>")`
  - `<HEX BYTES>` 仅允许十六进制字符（`0-9a-fA-F`）与空格分隔（不支持 Tab 等其他分隔符）；去掉空格后十六进制字符数量必须为偶数。
  - 解析期校验：若出现非十六进制字符（除空格外）或为奇数字节，直接报错并给出明确原因。配合 `memcmp(expr, hex(...), len_literal)` 且长度为字面量时，还会检查 `len_literal` 不能超过字节串长度，且不能为负。
- 语义：按书写顺序逐字节解析（每两个十六进制字符组成一个字节），不涉及大小端；不支持在字符串中写 `0x` 前缀。
- 使用范围：作为 `memcmp` 的参数，用于和原始字节序列比较（如文件头、魔数）。
- 示例：

```ghostscope
trace foo {
    // 比较前 2 字节是否为 ASCII "PO"
    if memcmp(buf, hex("50 4F"), 2) { print "HDR"; }

    // 比较 4 字节 0xDE 0xAD 0xBE 0xEF
    if memcmp(ptr, hex("DE AD BE EF"), 4) { print "MAGIC"; }
}
```

## 栈回溯语句

`backtrace;` 和 `bt;` 会在探针触发点输出源码感知的调用栈。unwinder 直接使用 DWARF CFI；没有 `unwind=` 参数，也不暴露 helper/fp 之类的后端选择。

```ghostscope
trace test_function {
    print "before";
    bt;
    print "after";
}
```

紧凑语法为 `bt [full|raw] [noinline];`。`backtrace` 仍是 `bt` 的别名。

- `bt;` 输出源码感知的符号化栈帧。默认隐藏 Rust 编译器消歧信息，避免 legacy `::h...` 后缀和 v0 crate hash 干扰普通回溯阅读。
- `bt full;` 在相同的符号化栈帧中保留这些 Rust 消歧信息。`full` 只改变符号展示：不会采集更多栈帧或变量，不会改变 unwind，也不会增加 raw IP/cookie 元数据。
- `bt raw;` 跳过源码符号化，输出 module cookie、模块内偏移和运行时 IP。`raw` 与 `full` 互斥。
- 默认输出 inline 调用链；追加 `noinline` 可隐藏 inline 伪栈帧。显式的 `inline` 参数仍然可用。

Backtrace 深度是全局配置，不再写在脚本里。使用命令行 `--backtrace-depth <N>`，或在配置文件 `[ebpf]` 中设置 `backtrace_depth = N`。合法范围是 `1..=128`，默认值是 `128`。
在 `--script-output pretty` 下，如果 `[script] color` 启用了 ANSI 输出，backtrace payload 会带颜色。`--script-output plain` 始终输出不带 ANSI 的原始 payload 文本。

示例：

```ghostscope
trace test_function {
    bt;
    bt full noinline;
    bt raw;
}
```

典型输出：

```text
backtrace: complete, 4 frames (max 128)
  #0 test_function(int argc, char** argv) at sample_program.c:8:5 [sample_program+0x1189]
  #1 caller(int value) at sample_program.c:42:9 [sample_program+0x1234]
  #2 main(int argc, char** argv) at sample_program.c:88:12 [sample_program+0x13a0]
  #3 <unknown function> at ?? [libc.so.6+0x2a1ca]
```

对于 Rust 栈帧，简洁输出与 full 输出的区别仅在编译器生成的消歧信息：

```text
bt:       my_crate::worker
bt full:  my_crate::worker::h05af221e174051e9     # legacy mangling
bt full:  my_crate[a0b1c2d3]::worker              # v0 mangling
```

具体消歧值由编译器生成，可能随构建发生变化。需要区分来自不同 crate 实例、但源码路径相同的符号时再使用 `full`。

`bt raw;` 使用相同的 header，但会输出面向排障的机器字段：

```text
backtrace: truncated, 2 frames (max 2)
  #0 0x1189 [sample_program+0x1189] raw=0x55... cookie=0x...
  #1 0x1234 [sample_program+0x1234] raw=0x55... cookie=0x...
```

`status=complete` 表示 DWARF unwind 在达到配置的深度上限前自然结束。`status=truncated` 表示 GhostScope 达到了配置的深度上限，或先达到了 eBPF tail-call unwind 预算。其他状态会说明 unwind 停止的原因，例如当前 PC 没有可用的 unwind row、CFI 不支持、模块偏移不可用、读取用户栈内存失败，或下一帧地址/CFA 不合法。可用时，`stopped:` 会附带稳定的原因标签和数字 code。

只要进程模块映射和对应模块的 compact DWARF CFI 可用，`bt` 可以跨模块 unwind。在 `-p` 和启用 sysmon 的独立 `-t` 下，运行时模块刷新可以为后续通过 `dlopen` 加载的库补充 backtrace 元数据；它不会为 setup 阶段尚未知的目标自动新增 trace probe。具体覆盖边界见[使用限制](limitations.md#6-栈回溯覆盖范围)。

## 示例

本节集中展示常见的用法示例。

### 基础函数追踪与进程信息

```ghostscope
trace main {
    print "程序启动";
    print "PID:{} TID:{} TS:{}", $pid, $tid, $timestamp;
}
```

### 条件追踪

```ghostscope
trace malloc {
    if size > 1_048_576 {  // 1 MB
        print "大内存分配: {} 字节", size;
    }
}
```

### DWARF 自动解引用与成员访问

```ghostscope
trace process_user {
    // 结构体字段
    print "用户:{}", user.name;
    print "状态:{}", user.status;

    // 自动解引用指针（安全前提下，无需手写 * 与 ->）
    print "好友:{}", user.friend_ref.name;
}
```

### 数组访问与取址（&）

```ghostscope
trace foo.c:42 {
    // 顶层下标与链尾下标，支持字面量和表达式
    print "arr0:{}", arr[0];
    print "name0:{}", person.names[0];
    print "next:{}", person.names[i + 1];

    // 取地址后参与内置比较/内存转储
    print "p(&buf[0])={:p}", &buf[0];
    print "p(&buf[i])={:p}", &buf[i];
}
```

### C 字符串比较（char*/char[]）

```ghostscope
// 参数 activity: const char*
trace log_activity {
    print "前缀:{}", starts_with(activity, "main");
    print "等值:{}", strncmp(activity, "main_", 5);
}

// 全局/只读字符串
trace globals_program.c:32 {
    print "lm_libw:{}", strncmp(lm, "LIB_", 4);    // lm: const char*
}
```

### 原始内存比较（memcmp）与 hex 字节串

```ghostscope
trace globals_program.c:32 {
    // 指针对比（完全相等/有偏移）
    if memcmp(&lib_pattern[0], &lib_pattern[0], 16) { print "EQ"; } else { print "NE"; }
    if memcmp(&lib_pattern[0], &lib_pattern[1], 16) { print "EQ2"; } else { print "NE2"; }

    // len=0 → true（不发生任何用户态读取）
    if memcmp(&lib_pattern[0], &lib_pattern[1], 0) { print "Z0"; }

    // 动态长度来自脚本变量
    let n = 10;
    if memcmp(&lib_pattern[0], &lib_pattern[0], n) { print "DYN_EQ"; }
}

// 与字节模式（hex）匹配
trace foo {
    if memcmp(buf, hex("50 4F"), 2) { print "HDR"; }          // 前 2 字节为 "PO"
    if memcmp(ptr, hex("DE AD BE EF"), 4) { print "MAGIC"; }  // 魔数
}
```

### else-if 链与 ExprError 软中止

```ghostscope
// G_STATE.lib 某些时刻为 NULL，读取失败会触发 ExprError
trace globals_program.c:32 {
    if memcmp(G_STATE.lib, hex("00"), 1) { print "A"; }
    else if memcmp(gm, hex("48"), 1) { print "B"; }
    else { print "C"; }
}
// 预期：出现 ExprError 警告行，并打印 B；A/C 不出现（软中止抑制 THEN/ELSE）
```

### 结构体 Pretty Print 与指针解引用

```ghostscope
// 以 complex_types_program 为例
trace complex_types_program.c:25 {
    print s.name;   // char[16] → 字符串
    print s;        // pretty-print 结构体
    print *ls;      // 解引用指针并 pretty-print
}
```

### 动态长度格式化与内存转储

```ghostscope
trace foo {
    let n = 32;
    print "h={:x.*}", n, buf;       // 以十六进制打印 n 字节
    print "ascii={:s.n$}", name;    // 捕获变量 n 为长度，不额外消耗实参
}
```

## 限制

1. **无循环**：出于安全考虑，不支持循环（`for`、`while`）
2. **无函数定义**：不能定义自定义函数
3. **只读**：不能修改被追踪程序的状态
4. **字符串操作有限**：支持 C 字符串等值（==/!=）与内置函数 `strncmp`/`starts_with`；不支持字符串连接或一般性字符串处理
5. **整数运算限定**：支持整数算术与位运算；不支持浮点运算
6. **无动态内存**：不能分配内存
7. **源语言支持与具体类型和 DWARF 布局有关**：详见
   [源语言支持现状](#源语言支持现状)

## 最佳实践

1. **保持简单**：追踪操作应该轻量以减少开销
2. **尽早过滤**：使用条件减少追踪频率
3. **有意义的输出**：在打印语句中包含上下文
4. **避免复杂逻辑**：保持追踪逻辑直观简单
5. **渐进测试**：从简单追踪开始，逐步增加复杂性

## 注意事项

- 变量声明（`let`）创建脚本局部变量，而非程序变量
- 所有变量都是动态类型
- 字符串字面量必须使用双引号
- 大多数语句需要分号
- 追踪模式匹配支持文件模糊匹配（参见[命令参考](input-commands.md)）

## 运行时表达式失败（ExprError）

当 `if/else if` 条件或内置函数（如 `memcmp`、`strncmp`、`starts_with`）在运行时读取 DWARF 变量失败时，GhostScope 不会静默将条件当作 false，而是发送一条结构化的“表达式错误（ExprError）”指令到用户态并按“软中止”语义处理：

- 软中止：
  - 对出错的 `if`：跳过 then/else；`else if` 链继续评估；若后续某个条件为真则执行该分支。
  - 对 `print`：不终止，行内展示变量读取错误；若 `print` 参数是 `memcmp/strncmp` 且失败，会附加一条 `ExprError` 警告。

### ExprError 的字段

- `expr`：表达式的可读文本（UTF‑8 安全截断）。
- `code`：错误码，对齐 `VariableStatus` 语义：
  - 1 = NullDeref（空指针解引用）
  - 2 = ReadError（读失败，含 probe_read_user 等）
  - 3 = AccessError（权限/访问错误）
  - 4 = Truncated（长度被截断）
  - 5 = OffsetsUnavailable（缺少 ASLR 偏移等运行时信息）
  - 6 = ZeroLength（请求长度为 0）
- `flags`：位掩码，提供额外上下文（不同内置函数有各自语义）：
  - `memcmp`：
    - `0x01` → first-arg read-fail（arg0）
    - `0x02` → second-arg read-fail（arg1）
    - `0x04` → len-clamped（长度被 compare_cap 裁剪）
    - `0x08` → len=0（有效长度为 0）
  - `strncmp/starts_with`：
    - `0x01` → read-fail（目标读取失败）
    - `0x04`、`0x08` 预留用于长度裁剪与长度为 0
- `failing_addr`：失败涉及的指针地址（若可用，否则为 0）。

控制台模式下的示例输出：

```
ExprError: memcmp(buf, hex("504f"), 2) (read error at 0x0000000100000000, flags: first-arg read-fail,len-clamped)
```

当失败地址为 0 时，会显示为 `at NULL`：

```
ExprError: memcmp(G_STATE.lib, hex("00"), 1) (read error at NULL, flags: first-arg read-fail)
```
