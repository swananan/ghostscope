# GhostScope C++ 兼容性报告

2026-12-19 至 20 日在 Ubuntu 24.04、Linux 7.0.0-28-generic、x86-64 上实测。

## 扩展矩阵

初始矩阵通过后，增加 8 项复合表达式检查，重新编译 40 个目标程序。
用初次修复版 `f26755b8` 和本次修复版对比同一批新二进制。
**本次修复后，40 个构建的 2,760 项实测全部通过。**
已逐项核对编译命令、探针脚本和期望值。初始矩阵的结果单独列在下文。

| 扩展矩阵每轮 40 个构建 × 69 项 | 初次修复版 | 本次修复版 |
|---|---:|---:|
| 完整值一致 | 2,480 | 2,760 |
| 输出正常但值错误 | 280 | 0 |
| 缺失、重复或意外输出 | 0 | 0 |
| 69 项全部通过的构建 | 0 | 40 |

使用同一个 `vector<unsigned long long>` 元素，初次修复版能正确计算
`wide[1] > 99`，但插入一次加零运算就会改变比较结果。下表列出每个构建
都能复现的 7 项错值。第 8 项 `(small[1] + 0) < 0` 是有符号负数对照。

| 表达式 | 初次修复版输出 | C++ 实际值 |
|---|---:|---:|
| `(wide[1] + 0) > 99` | false | true |
| `(wide[1] / 1) > 99` | false | true |
| `(wide[1] + 0) >> 63` | -1 | 1 |
| `(wide[1] + 0) / 3` | -1 | 6148914691236517204 |
| `wide[1] / 1` | -3 | 18446744073709551613 |
| `(wide[1] >> 0) > 99` | false | true |
| `(wide[1] | 0) >> 63` | -1 | 1 |

初次修复只为直接访问的元素推断类型。外层表达式无法得知中间结果的符号，
打印计算结果时又把 LLVM 整数默认当作有符号数。现在
[表达式计划](../../ghostscope-compiler/src/ebpf/expression_plan.rs)
在运算和打印时使用相同的整数转换规则。移位沿用提升后的左操作数类型，
比较结果仍是布尔值。

## 初始矩阵

基线为 `55aa01ca`，与合入主分支的 `580012ec` 文件树相同。
初始三轮使用同一批目标二进制。第一轮修复保留容器元素的
无符号类型，第二轮修复让 GhostScope 能读取分片的 `std::string_view`。

初次修复后，40 个构建的 2,440 项实测全部通过。基线的 200 项静默错值
来自同一个类型推断错误。另有 32 项缺失，原因是探针编译时拒绝了分片参数。

| 每轮 40 个构建 × 61 项 | 基线 | 仅修复无符号运算 | 两项修复后 |
|---|---:|---:|---:|
| 完整值一致 | 2,208 | 2,408 | 2,440 |
| 输出正常但值错误 | 200 | 0 | 0 |
| 探针编译明确拒绝 | 32 | 32 | 0 |
| 61 项全部通过的构建 | 0 | 8 | 40 |

| 两项修复后每个组合的通过项数 | O0 | O1 | O2 | O3 | Os |
|---|---:|---:|---:|---:|---:|
| GCC 12.4, DWARF 4 / 5 | 61 / 61 | 61 / 61 | 61 / 61 | 61 / 61 | 61 / 61 |
| GCC 13.3, DWARF 4 / 5 | 61 / 61 | 61 / 61 | 61 / 61 | 61 / 61 | 61 / 61 |
| Clang 17.0.6, DWARF 4 / 5 | 61 / 61 | 61 / 61 | 61 / 61 | 61 / 61 | 61 / 61 |
| Clang 18.1.8, DWARF 4 / 5 | 61 / 61 | 61 / 61 | 61 / 61 | 61 / 61 | 61 / 61 |

上表斜线两侧依次为 DWARF 4 和 5 的通过项数，每项满分 61。
自建程序通过 2,360 / 2,360 项，LLVM 通过 80 / 80 项。
所有目标均成功编译和运行。对比三份 JSON，已逐项确认编译命令、探针脚本和
期望值一致。初始矩阵复测时每个标识只出现一次，完整输出与目标程序给出的值相同。

## 发现一　容器元素的值正确，计算结果错误

基线的 40 个构建全部复现。以 `std::vector<unsigned long long>` 中的
`18446744073709551613ULL` 为例，直接打印该元素的 40 次结果都正确。
下面五个表达式在每个构建上都给出了错误结果，且没有诊断。

| 表达式 | C++ 实际值 | 基线输出 |
|---|---:|---:|
| `wide[1] > 99` | `true` | `false` |
| `wide.back() > 99` | `true` | `false` |
| `99 < wide[1]` | `true` | `false` |
| `wide[1] / 3` | 6148914691236517204 | -1 |
| `wide[1] >> 63` | 1 | -1 |

将每个失败缩减到一条 `print` 后仍能复现。最小数据只需要一个元素。
[回归测试](../../e2e-tests/tests/cpp_script_execution.rs)中的
`test_cpp_unsigned_container_expressions` 使用这个单元素向量，逐行断言
下标、动态下标、首尾访问、两种比较方向以及有符号负数对照。

[静态读取计划](../../ghostscope-compiler/src/ebpf/dwarf_bridge.rs)对动态访问返回
`None`。此前整数运算用它推断类型，导致无符号信息丢失，最高位被当成符号位。
该例的位模式被解释为 `-3`，因此比较、除法和右移都会出错。
[修复](../../ghostscope-compiler/src/ebpf/expression/runtime_address.rs)改用
`query_dwarf_for_access_type` 取得绑定后的结果类型，无需提前计算运行时地址。

## 发现二　优化后的按值 string_view 参数无法展示

LLVM 项目使用本机源码版本 `6abf4f376efe9a708587e8f35d30ab850545d92f`。
探针位于原始 `llvm/lib/Demangle/Demangle.cpp` 的
`llvm::nonMicrosoftDemangle` 入口。测试驱动调用真实解码函数，两项分别挂载，
防止其中一项编译失败使另一项也没有输出。

- `std::string &Result` 初始内容为 `"demo::process(int)"`，40 个构建全部匹配。
- `std::string_view MangledName` 内容为 `"_ZN4demo7processEi"`。
  修复前在 8 个 O0 构建中可显示，在 32 个优化构建中编译探针时明确报错。

```text
split variable 'MangledName' requires an address-backed semantic value capture
```

`llvm-dwarfdump --name=MangledName` 在所有优化构建中都显示了 `DW_OP_piece`。
例如 GCC 13 和 Clang 18 的 O2、DWARF 5 构建在入口把长度和指针分别放入
RDI、RSI。GhostScope 的[复合位置分支](../../ghostscope-compiler/src/ebpf/codegen/args.rs)
可以拼合原始字节，但语义读取计划需要可寻址的对象，因此拒绝了这次展示。
其余探针成功时，进程可能返回 0，所以矩阵将缺失的值计为失败。

[修复后的字段匹配](../../ghostscope-compiler/src/ebpf/codegen/value_capture/layout.rs)
使用适配器确认的字段偏移，分别找到指针和长度所在的完整 8 字节片段。
[读取逻辑](../../ghostscope-compiler/src/ebpf/codegen/format/indirect.rs)
复用原有的字符串采集和错误处理，采集上限只限制字符串内容。
字段不可用或跨片段时会明确拒绝。该改动只覆盖整值展示。
新增的 `test_cpp_split_string_views` 先确认三个参数确实使用分片，
再逐行核对内嵌 NUL 和 0xff 的字符串、空视图及按 3 字节截断的长字符串。

以下独立程序去除了 LLVM 依赖。在四种编译器和两种 DWARF 版本上分别用
`-O0` 和 `-O2` 编译，再用 `ghostscope prepare` 检查探针。
修复前 8 个 O0 均成功，8 个 O2 均失败。修复后 16 个全部成功。
这些离线检查不计入实时矩阵。

```cpp
#include <string_view>
extern "C" __attribute__((noinline)) void probe(std::string_view view) {
    asm volatile("" : : "r"(view.data()), "r"(view.size()) : "memory");
}
int main() { probe("abc"); }
```

```sh
g++ -std=c++20 -g -O2 -gdwarf-5 view.cpp -o view
llvm-dwarfdump --name=view ./view
target/debug/ghostscope prepare -t ./view --script 'trace probe { print view; }' -o view.bundle
```

## 范围与限制

- 4 种编译器 × O0、O1、O2、O3、Os × DWARF 4、5。用 `readelf` 核对了
  所有目标的调试信息版本。编译采用 C++20，Clang 未额外启用 standalone debug。
- GCC 12.4 和 Clang 17.0.6 使用 libstdc++ 12 头文件并静态链接 libstdc++。
  GCC 13.3 和 Clang 18.1.8 使用 libstdc++ 13 头文件并动态链接 libstdc++。
  这两种链接方式随工具链变化，未作为独立维度交叉测试。
- 初始矩阵每个构建包含 59 项自建程序检查、2 项 LLVM 参数检查。
  扩展矩阵增加了 8 项复合表达式检查。检查了空字符串、
  15/16 字节 SSO 边界、内嵌 NUL、空视图、空容器、向量、排序映射、
  optional、variant 重复类型、unique/shared/weak 指针、空别名与引用计数、
  对象引用、`optional<vector<string>>` 和 `vector<optional<int>>`。
- 256 字节采集上限下，67 项整数向量应显示前 64 项，尾元素仍应可以独立读取。
  10 项映射应按键排序展示前 4 项。两者分别校验完整前缀与截断原因。
- 目标在探针触发前用 C++ 直接计算期望值，等待挂载后只触发一次。
  [运行方法](README.md)和生成的 JSON 可用于同一工具链上的独立复测。
  测试只覆盖该 LLVM 组件与所列输入，未测试 libc++、旧 ABI、并发修改或其他架构。

## 验证记录

- 扩展矩阵任务 `3247576081cd` 返回 0。当前版本的自建程序通过 2,680 项，
  LLVM 通过 80 项。脚本拒绝把旧结果当作构建清单，捕获异常始终判为失败。
- Rust `&str` 分片参数专项任务 `f4553677b054` 通过，包含内嵌 NUL 的整值展示。
- 基线任务 `7b9263b0c531` 和仅修复无符号运算的任务 `d61354cbb568` 均因
  有未通过的检查返回 101。两项修复后的兼容性任务 `06d45c903d24` 返回 0。
- 无符号回归用例在基线失败，在修复后通过。分片字符串专项任务
  `c206b5afc78f` 通过。另用上述四种编译器分别生成 DWARF 4 和 5 的
  [回归程序](../../e2e-tests/tests/fixtures/cpp_complex_program/split_views.cpp)，
  8 个组合均确认三个参数使用 `DW_OP_piece`，均通过离线探针编译。
- `cargo test --all-features` 通过 1,167 项，包含编译器单元测试 212 项。
  另有 3 项依赖 dwz 的测试按默认设置忽略。矩阵脚本测试 8 项、
  格式检查与 Clippy 均通过。
- 本次修复通过了无符号复合表达式专项任务 `c1c481aa61b7` 和 O3 指针成员
  专项任务 `1736f5f99d38`。将 CI 失败日志按事件重放时，8 次空指针和
  16 次非空指针均符合预期。篡改其中一条除法结果后，校验按预期失败。
- 初始矩阵对应的标准 host → host e2e 任务 `c13e97955827` 返回 0，
  共 466 项通过，包含 30 项 C++ 脚本测试。
- 扩展矩阵对应的主机完整测试任务 `990e99146771` 通过 468 项。随后容器 CI
  报告单个探针触发了内核验证器的 100 万条指令处理上限。将 11 项断言
  分配到两个独立探针后，C++ 专项测试在主机、主机到私有容器、同一私有容器
  三个场景均通过。
