# GhostScope 的 C++ 表达式支持方案

A1–A3 和 B 到 G 阶段的首版实现已覆盖下表中的主要用例。本文同时记录设计目标和实现边界。已支持的语法以[脚本文档](scripting.md)为准。

B 阶段在 [DWARF 名称查找](../../ghostscope-dwarf/src/objfile/cpp.rs)中验证声明路径，在[探针绑定](../../ghostscope-dwarf/src/analyzer/cpp.rs)中处理接收者、引用和常量。[比较规则](../../ghostscope-compiler/src/sema/cpp.rs)保留枚举身份，校验空指针比较。只支持 DWARF 能证明的 64 位引用存储。路径在 AST 中保留规范化的根名称，限定字段另由 `MemberSelector` 保存。以下架构章节同时描述目标设计和后续工作。

C 阶段用[共享的名称和签名解析器](../../ghostscope-dwarf/src/type_syntax/cpp.rs)规范化限定名称、模板实参和 cv/ref 拼写。函数查找用短名召回候选，沿声明链取链接名，逐一验证反混淆签名。复杂的带引号签名要求精确拼写。值路径中只在紧跟 `::` 的作用域段接收模板实参。模板类型转换要求在探针模块中找到唯一定义。

D 阶段由 [C++ 适配器](../../ghostscope-dwarf/src/language/cpp/value.rs)核对完整类型名、模板参数和字段布局。libstdc++ 的新版 ABI 字符串和字符串视图复用 `IndirectBytes`。向量展示的 `PointerRange` 与元素访问的 `SequenceOp::Index` 共享[运行时范围检查](../../ghostscope-compiler/src/ebpf/pointer_range.rs)，沿用现有字节串和序列事件格式。当前支持 64 位布局，未实现 libc++ 和位压缩的 `vector<bool>`。

E0 和 E 阶段通过[布局描述](../../ghostscope-dwarf/src/language/cpp/object.rs)共享类型身份、成员投影和操作所需的偏移。[语义绑定](../../ghostscope-compiler/src/sema/cpp.rs)根据接收者和操作生成带类型的读取步骤。取值前检查非空指针或可选值的存在标志。元组序号和定长序列的长度来自模板参数 DIE，避免依赖 GCC 与 Clang 的数字后缀。变体按判别值选择分支，嵌套读取仅跟随生效分支。

F 阶段为无参数的只读操作保留显式调用标记。绑定时只允许已验证类型支持的操作，区分可取地址的对象和计算结果。[字符串比较](../../ghostscope-compiler/src/ebpf/expression/objects.rs)先比较完整长度，再使用受限的字节读取。字面量、字符串对象和视图都保留内嵌零字节。

G 阶段将[节点、迭代器和块表](../../ghostscope-dwarf/src/language/cpp/containers.rs)转换为通用的有界遍历计划。[采集代码](../../ghostscope-compiler/src/ebpf/codegen/format/traversal.rs)复用序列事件，直接在当前节点采集嵌套对象。节点和分块容器的展示最多展开八项，每次中序后继查找最多八步。检查哨兵、重复节点、块表边界和读取状态。深度、元素个数和总字节预算共同限制嵌套采集。读取不持有目标锁，其他线程仍可能在两次读取之间修改对象。

当前实现用 `sema::Access` 将变量访问拆成静态前缀和从第一个需要动态求值的下标或对象操作开始的步骤。即使下标是常量，向量也需要读取当前指针范围。纯静态路径直接生成 `VariableReadPlan`，动态路径先生成 `BoundAccess`，再由 LLVM 后端计算运行时地址。类型转换和部分指针算术仍使用原有生成路径。完整表达式类型检查、全节点源码范围和独立绑定缓存尚未迁移。

## 目标和第一条验收脚本

用户在 C++ 源码中找到一个感兴趣的表达式，应该能把它复制到探针里，读取同一个对象、同一个子对象或同一个静态变量。对缺失的信息，GhostScope 应指出哪一步无法确定。沿用[设计约定](design-contract.md)中的只读、模块身份、语义证据、失败可见性和资源上限。

第一条验收脚本直接取自[现有 C++ 测试程序](../../e2e-tests/tests/fixtures/cpp_complex_program/main.cpp)的第 90 行。在该源码行挂探针，避免把函数入口参数恢复的问题混进成员查找测试。

```ghostscope
trace main.cpp:90 {
    print "left={} right={}", d->LeftBase::conflict, d->RightBase::conflict;
    if d->RightBase::conflict == 555 {
        print "same={}", &d->LeftBase::conflict == &(*d).LeftBase::conflict;
        print "distinct={}", &d->LeftBase::conflict != &d->RightBase::conflict;
    }
}
```

预期读到 `left=444 right=555`，条件成立，左侧字段的两种写法取得相同地址，左右字段的地址不同。单独编译 `d.conflict` 和 `d->conflict` 都应失败，诊断列出两条可用路径。即使两个字段类型和值完全相同，也必须保留歧义。

这里需要同时解决三个问题。用户如何写出目标，编译器如何证明选对了对象，运行时如何读取并展示它。前两个问题优先，标准库适配器可以独立交付。

下面的示例组合了重载选择、对象访问和标准库展示。假设 `handle` 是实例方法，`request` 是引用参数，`state` 是作用域枚举，`name` 是字符串。

```ghostscope
trace "shop::Worker::handle(shop::Request const&)" {
    if this->active && request.state == shop::State::Ready {
        print "worker={} name={} total={}", this->id, request.name, shop::Worker::total;
    }
}
```

## A1 之前的实现与改动原因

| 位置 | 改动前的能力和缺口 | 设计决定 |
| --- | --- | --- |
| [脚本语法](../../ghostscope-compiler/src/script/grammar.pest)与 [AST](../../ghostscope-compiler/src/script/ast.rs) | `trace` 已支持限定名、带引号的签名和模块选择。值表达式仍有多套成员和下标规则，`ChainAccess(Vec<String>)` 无法保留每一步的操作符 | 统一后缀表达式，保留操作符、限定路径和源码范围 |
| [静态路径](../../ghostscope-compiler/src/ebpf/dwarf_bridge.rs)与[动态地址](../../ghostscope-compiler/src/ebpf/expression/dwarf_access.rs) | 编译期路径和动态下标分别处理，生成 LLVM 时仍在判断表达式含义 | 生成 LLVM 前按探针 PC 完成绑定和类型检查，两个执行路径消费同一份投影 |
| [类型摘要](../../ghostscope-dwarf/src/parser/detailed_parser.rs)与[类型身份](../../ghostscope-dwarf/src/objfile/type_context.rs) | 摘要把非虚基类字段合并进成员列表，删除被隐藏的成员，保留重名供报错。类型身份还会独立遍历基类 | 以 DWARF 中的继承边和成员声明为依据，一次查找同时返回路径、类型和布局 |
| [语言分派](../../ghostscope-dwarf/src/language/mod.rs)与[适配器](../../ghostscope-dwarf/src/language/adapter.rs) | 已有 `SourceLanguage::Cpp`、`ResolvedType` 和通用读计划，语义展示主要由 Rust 使用 | 增加 C++ 语言模块，复用通用计划和诊断，隔离标准库私有布局 |

本地用 GCC 13.3 和 Clang 18.1 编译上述程序（`-std=c++17 -g -O0`）。两份 DWARF 都有两条 `DW_TAG_inheritance` 边，左、右基类偏移分别为 0 和 4。另一个包含静态成员、const 方法、`const T&` 和 `T&&` 的小样例在这两个编译器的 `-O0` 和 `-O2` 下都能看到引用类型、`DW_AT_object_pointer` 和声明关联。两者记录链接名的位置有差异。这些观察用于设计测试，偏移和属性出现的位置均不写死。

## 架构

保留 Pest、现有 DWARF 索引和 LLVM 后端。在脚本解析和 LLVM 之间增加一个独立于 LLVM 的语义阶段。一次解析脚本，每个实际探针位置分别绑定。一个 `trace` 可能匹配多个重载、多个内联实例或多条指令，各自的变量可见性和位置可以不同。

```text
ghostscope-compiler/script
  Script AST + Span
    ├─ TraceSelector ──> 已有目标解析 ──> (module, PC, inline context)*
    └─ Expr
         ↓ 每个位置
ghostscope-compiler/sema                     ghostscope-dwarf
  脚本作用域、别名、表达式类型  <──────────> analyzer / PcContext / 名称与类型查询
  绑定后的表达式与访问步骤      <──────────> language/cpp / 基类、引用、限定名
  按用途选择读取或采集计划      <──────────> VariableReadPlan / ValueReadPlan
         ↓
ghostscope-compiler/ebpf
  通用地址运算、值提取、受限读取、错误传播 ──> 现有协议和展示层
```

**依赖方向。** 先用现有 crate 内的模块划界。`sema` 依赖脚本 AST 和 DWARF 查询接口，不依赖 `EbpfContext` 或 Inkwell。`ghostscope-dwarf` 接收结构化名称和投影请求，不持有脚本 AST，不处理脚本局部变量，也不会生成 LLVM。C++ 规则集中在 `language/cpp/{lookup,access,value}`，底层 `objfile` 提供声明、类型和位置事实。继续用现有语言枚举静态分派。初期不需要引入 Clang、编译数据库、目标源码或通用插件框架。

### 1. 语法和目标选择

先把重叠的 `chain_access`、`member_access`、`array_access` 归并到一套规则。以下为语法示意，保留现有字面量、内建函数及二元运算优先级。

```text
path      = ["::"] ident {"::" ident}
primary   = path | special | literal | builtin | "(" expr ")"
postfix   = primary { "." (path_without_root | tuple_index)
                    | "->" path_without_root | "[" expr "]" }
unary     = ("*" | "&" | "-" | "!" | "~") unary | postfix
```

- AST 用嵌套的 `Name(Path)`、`Member { base, op, path }`、`Index`、`Unary` 表达访问，每个节点带 `Span`。Rust 的 `.0` 单独保留。路径包含是否从全局开始和各段名称。禁止把 `Base::field` 塞进单个字段字符串。
- `print`、格式参数、`if`、`let`、取地址和内建函数参数走同一表达式入口。保留原有脚本变量与 DWARF 别名的求值时机。验证 `*p.x`、`(*p).x`、`p->a[i+1].x`、`a-b`、`a < b`、`a >> b` 和 `a.0`。
- 目标选择独立于值表达式。支持 `trace lib.so:"ns::Foo::bar(int) const"`，也允许直接写 `trace ns::Foo::bar(int) const`。目标、`cast(x, "ns::T*")` 中的类型串可单独解析模板、嵌套 `>>`、指针、引用和限定符。普通值表达式只在限定路径中识别模板作用域，避免把比较误判成模板。复杂的运算符名保留带引号形式。
- 复用[符号索引匹配](../../ghostscope-dwarf/src/core/symbol_names.rs)召回候选。精确签名再校验作用域、参数类型、成员函数 cv/ref 限定符和模板实参。只接受有证据的等价拼写。仅给出短名则沿用现有多目标选择行为。显式签名匹配失败时列出可用签名，禁止放宽成同名的另一个重载。签名选择不做实参转换、重载决议或模板实例化。

### 2. 每个 PC 的绑定与类型检查

建议以下概念作为两个 crate 的接口边界，名称可在实现时调整。

| 数据 | 所有者 | 必须保留的信息 |
| --- | --- | --- |
| `BoundExpr` | compiler/sema | 源码范围、结果类型、可取地址性、脚本值或对象访问、运算及子表达式 |
| `BoundAccess` | compiler/sema | 根的 `VariableReadPlan` 或已绑定的计算值、顺序投影、动态下标表达式 ID、最终类型 |
| `Projection` | dwarf | 输入和输出的 `ResolvedType`、声明和继承边身份、物理操作及必要的布局证据 |
| `ValueReadPlan` | dwarf | 对最终值进行有界采集和展示的可选方案，仅在用途需要时生成 |

以[现有的类型投影](../../ghostscope-dwarf/src/analyzer/type_context.rs)为基础，让一个源代码操作可以返回多个物理步骤。下标表达式归编译器，DWARF 只负责元素类型、步长和可验证的边界。保留 `VariableReadPlan` 对寄存器、常量、分片、地址和不可用位置的区别。能静态折叠的前缀合入现有读计划，剩余步骤交给通用后端，已折叠的步骤不得重复执行。

例如 `d->RightBase::conflict` 在上述样例的绑定过程如下。

```text
d                                  VariableReadPlan, AmbiguousDerived*
  Dereference                      AmbiguousDerived
  Base(RightBase, edge_id, +4)     RightBase
  Field(conflict, member_id, +0)   int
```

打印时读最后一个 `int`，取地址时只求最后的地址，条件比较按同一类型的宽度和符号运算。寄存器中的结构体可提取字段，但没有可证明的内存地址时拒绝取地址。位域可读且不可取地址。动态下标按原求值顺序只算一次，保留 `&&` 和 `||` 短路。可缓存绑定结果，不能借此提前读取内存或跨探针复用运行时值。

### 3. C++ 名称、对象和引用

**名称绑定。** 沿用[现有 PC 查找](../../ghostscope-dwarf/src/analyzer/plan_pc.rs)的词法遮蔽规则。普通名字保持脚本作用域、可见局部变量及参数、原有全局查找的优先级。第一版要求通过 `this->field` 或已有的 `this.field` 显式指定对象，避免现有读取全局变量的脚本突然改读成员。以后增加隐式成员查找时单独确认兼容策略。仅在确定没有声明时才能继续下一层，已找到但被优化掉的声明保留不可用状态。

按作用域所属的 DWARF 语言决定接收者和名称查找规则，按每一步类型的 `TypeOrigin` 决定成员投影和展示。不要给整个进程设置单一语言。缺少来源时保留可证明的通用布局访问，拒绝需要 C++ 身份的操作。把 `nullptr` 作为 C++ 上下文中的空指针常量，首版只支持指针相等与不等比较，已有同名脚本绑定优先。

`::g`、`ns::g`、`ns::Foo::s_val` 使用选定模块内的精确路径。首版把多段根名称视为完整路径，暂不模拟 `using` 和相对命名空间搜索。索引命中后沿 `DW_AT_specification` 和 `DW_AT_abstract_origin` 关联声明与定义，验证所属作用域，按声明身份去重。静态成员走全局位置或常量读取，不对对象加偏移。显式限定查找禁止回退到末段或其他模块。作用域枚举常量如 `ns::State::Ready` 由枚举类型及枚举项绑定，只提供值。比较先校验枚举身份。

**对象与引用。** `p.field` 保持 GhostScope 已有的安全自动解引用行为。`p->field` 对指向记录类型的原生指针解引用一次。对已验证的 `unique_ptr`、`shared_ptr` 或 `optional`，`->` 先检查指针或存在标志，再访问字段或只读操作。`T**`、普通对象和需要执行用户自定义 `operator->` 的类型会报错。`this` 在 C++ 方法中由当前作用域的对象参数及其来源链识别，保留指针语义，不能假定固定寄存器。静态方法没有接收者。

[当前实现](../../ghostscope-dwarf/src/analyzer/plan_pc.rs)以最内层 C++ 函数的对象参数为准。接收者缺失或不可用时显式报错，避免误读外层对象。其他语言保留原有名字查找逻辑。见[兼容性测试](../../ghostscope-dwarf/src/analyzer/tests.rs)和[迁移说明](scripting.md#c-名称对象和引用)。

在 DWARF 类型层区分 `T&`、`T&&`、`T*` 与 cv 限定。保留声明类型和表达式所指对象类型。引用的物理位置经过验证后才生成引用解包步骤，禁止按名称猜测或无条件多读一次。对 `T& r`，`print r` 读取对象，`r.x` 访问对象成员，`&r` 取对象地址。对 `T*& r`，`r->x` 先取得被引用的指针再解引用。支持读取已绑定的右值引用，不涉及移动或构造。

### 4. 继承、类型身份和布局

按需从精确的 `TypeId` 获取直接成员及直接基类。每条边保存继承 DIE、目标类型、是否虚继承和偏移描述。保留协议中的 `TypeInfo` 作为传输及常规展示摘要，新的 C++ 查找使用原始类型关系。不要让摘要摊平后的字段顺序决定选中了哪个子对象。

1. 无限定访问先查直接声明。当前层存在同名声明时停止向基类搜索，即使当前声明无法读取。
2. 有限定访问先在当前对象的继承关系内定位指定子对象，再从该类型开始查找。允许唯一的短基类名和完整限定名。非基类、同名多路径或证据不完整均报错。
3. 每条非虚路径独立遍历，循环检测只对当前路径生效。同一个基类类型经不同路径出现，有可能对应两个子对象。多个候选必须列出路径，禁止按类型、字段偏移或遍历先后消歧。
4. 最终成员类型、位域信息和偏移来自同一次选择。加法、范围和步长都要校验。虚基类、动态布局或不完整的分支只要可能影响结果，就明确报不支持，不能跳过后宣布其余候选唯一。后续再评估受限动态偏移计划。

类型关系缓存以完整类型身份和模块生命周期为边界，按需展开，限制递归深度、访问边数及候选数。绑定缓存还需包含 PC、内联上下文和脚本作用域。用仓库已有的 [C++ 模板及深命名空间语料](../../scripts/dwarf-perf/corpus/README.md)比较冷启动、首次绑定、重复查询和峰值内存。

### 5. 标准库和只读边界

区分两个常被混在一起的需求。`print v` 是有界展示，`v[i].id` 是能参与条件和取地址的元素访问。前者使用 [ValueCapturePlan](../../ghostscope-dwarf/src/semantics/value.rs)，后者需要独立的类型与访问计划。展示适配器不能直接改变表达式的静态类型。打印截断的元素个数也不是容器的逻辑长度。

- 先覆盖经过样例验证的 libstdc++ 布局。优先做 `std::string_view` 和 `std::string` 的字节展示，复用 `IndirectBytes`。检查短字符串、堆字符串、内嵌 NUL、非 UTF-8、空值与截断。按逻辑长度采集，按字节转义。不同 ABI 和 libc++ 分别识别和验证。
- 再做 `std::vector<T>`。对起始、末尾和容量末尾三个指针的布局，增加通用的受检长度计算，不能把末尾指针直接交给要求元素数的 `IndirectSequence`。验证空容器、地址顺序、差值、元素步长整除和采集上限。无法证明元素布局以及 `vector<bool>` 等特殊表示时拒绝该适配器。
- 布局识别须结合类型来源、完整类型名、模板参数和实际成员布局。编译器版本只帮助选择候选。沿用 `NotApplicable / Applied / Rejected`。识别失败时普通打印可回退到原生布局并保留原因；只有通过验证的容器才能提供语义下标。运行时越界、无效元数据或读取失败产生明确状态。既有原生数组和指针下标行为单独保留。
- 只在有可验证的容器访问计划后开放 `v[i]`。`v.size()` 等写法限定为经过验证的只读内建操作。普通方法、构造函数、重载运算符、用户自定义转换和任意目标函数的执行均超出范围。跟踪一次方法调用与在探针里主动调用该方法有明确区别。

语言规则在编译期结束。后端只看到通用操作、类型和错误处理。默认不把继承图、AST 或标准库私有字段写入协议。若新展示需要新增序列化形态，单独评审协议、缓存和 [prepared bundle](../prepared-traces.md) 兼容性。

## 实施顺序和验收

| 阶段 | 可独立评审的改动 | 通过条件 |
| --- | --- | --- |
| A1 固定现有行为 | 给脚本解析、绑定结果和诊断补回归，覆盖 C、Rust 和现有 C++ | 记录现有指针点号、Rust 元组、数组、别名、短路、位域和不可用状态 |
| A2 统一访问表示 | 迁移到单一后缀 AST，再引入不依赖 LLVM 的 `BoundAccess`。先迁移原有字段和下标，依次接入打印、条件、别名、取地址和内建函数 | 对相同输入比较旧、新计划的声明、类型、位置和可用性。完成迁移后删除旧路径解析，禁止新路径失败时重新猜测 |
| A3 首个 C++ 功能 | 接入 `->`、`.Base::field` 和 `->Base::field`，按继承路径投影 | [C++ 端到端测试](../../e2e-tests/tests/cpp_script_execution.rs)读出 444 和 555，区分地址，未限定访问仍然拒绝。增加隐藏、重复基类、虚基类和动态下标组合的反例 |
| B 名称和引用 | 先交付 `::g`、`ns::Foo::s_val`、作用域枚举和指针空值字面量 `nullptr`，再交付 `T&`、`T&&` 与显式 `this`。接收者兼容性变化独立评审 | 现有静态成员读出 7，同名局部和其他模块不能干扰。引用参数与原对象地址相同。静态方法和不可用的内层接收者给出明确诊断。用既有脚本标识符回归新字面量冲突 |
| C 目标和类型语法 | 为函数签名和类型串提供共享的限定类型表示，接入脚本、CLI 和 TUI，并用于值路径里的模板作用域 | `Foo::bar(int)` 不命中 `bar(double)`。覆盖 const 重载、嵌套模板、模块分隔符及不完整的调试信息。保留带引号入口 |
| D 标准库 | 字符串展示、向量展示、向量访问依次交付。可在 B 的类型身份稳定后与 C 分开推进 | 验证正确值、假冒同名类型、未支持布局、错误状态、截断和运行时开销。CLI、TUI 与离线 bundle 语义一致 |
| E0、E 对象绑定 | 智能指针、引用包装器、可选值、元组和变体 | 验证失效弱指针、空值、匿名联合体、重复类型的元组元素和错误的取地址操作 |
| F 只读操作 | 绑定无参数观察操作、字符串比较、序列长度和首尾访问 | 在 `api::Server::handle` 中按请求方法筛选，读取头部个数和可选用户 ID |
| G1–G3 容器 | 数组、视图、双端队列、链表、有序和无序容器，复用嵌套采集 | 验证跨块下标、树的中序输出、哈希节点、空序列、嵌套字符串及截断 |

### 生成代码抽查

对 [C++ 样例](../../e2e-tests/tests/fixtures/cpp_complex_program/main.cpp) 使用 GCC 13、`-std=c++17 -g -O0` 和 x86_64 默认配置。每行用独立的 `trace ns1::Foo::bar(int) { print 表达式; }` 生成 bundle。统计 ELF 的 `uprobe.multi` 段大小除以 8，以及反汇编中调用 `bpf_probe_read_user` 的位置数量，包含公共事件处理代码。

| 表达式 | BPF 指令槽 | 用户态读取调用点 |
| --- | ---: | ---: |
| `ns1::shared_value` | 305 | 1 |
| `ns1::short_text` | 399 | 3 |
| `ns1::ids` | 490 | 4 |
| `&ns1::ids[1]` | 396 | 3 |
| `ns1::ids[1]` | 423 | 4 |
| `ns1::rows[1].y` | 424 | 4 |

向量取地址读取三个指针，取值再读取元素或成员。表中是一次构建的静态计数。短路、空容器和失败路径会改变实际执行次数。

### 验证方法

1. 解析单测覆盖每个操作符的结合顺序、错误位置和冲突。合成 DWARF 测试精确控制缺失属性、声明链循环、无位置、重复路径和分片。绑定测试直接断言每一步身份和布局，不依赖 LLVM 文本。
2. 真实样例用 GCC、Clang 分别覆盖 `-O0`、`-O2`，抽样 DWARF 4 和 5。用 C++ 源程序计算的字段值与地址关系作对照。优化导致某个变量不可用时，按具体样例断言原因，不能把任意失败算作通过。
3. 实现阶段按项目常规执行格式化、Clippy、相关单测和标准 e2e。增加混合语言、多模块和同一脚本多 PC 回归。用实际加载和事件结果确认 verifier 接受、短路不触发多余读取、错误不伪装成零。容器拓扑不在这次设计的变更范围内。
4. 性能验证对照改动前后的 DWARF 解析时间、绑定开销、峰值内存、生成的 BPF 指令数、每次命中的内存读取次数和事件大小。对固定偏移的两条基类路径，运行时不应遍历类型图；取地址不应读取最终字段内容。
