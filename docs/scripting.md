# GhostScope Script Language Reference

GhostScope uses a domain‑specific language to define trace points and actions. You can write scripts inline in the TUI with the `trace` command or load them from a script file.

## Table of Contents
1. [Basic Syntax](#basic-syntax)
2. [Trace Statements](#trace-statements)
3. [Source Language Support](#source-language-support)
4. [Variables](#variables)
5. [Print Statement](#print-statement)
6. [Conditional Statements](#conditional-statements)
7. [Expressions](#expressions)
8. [Built-in Functions](#built-in-functions)
9. [Special Variables](#special-variables)
10. [Stack Backtrace](#stack-backtrace)
11. [Examples](#examples)
12. [Limitations](#limitations)
13. [Runtime Expression Failures (ExprError)](#runtime-expression-failures-exprerror)

## Basic Syntax

### Comments

```ghostscope
// Single line comment

/*
   Multi-line
   comment
*/
```

### Statement Types

GhostScope supports the following statements:
- `trace` — define trace points and their actions
- `print` — output formatted text
- `backtrace` / `bt` — print a DWARF-unwound stack backtrace
- `if` / `else` — conditional execution
- `let` — script variable declaration
- Expression statements

## Trace Statements

The `trace` statement is the top‑level construct used only at the script file level (not nested inside other trace blocks).

Before attaching uprobes, you can validate a script and inspect the resolved
targets:

```bash
ghostscope -p 1234 --script-file trace.gs --dry-run
ghostscope -p 1234 --script-file trace.gs --dry-run --dry-run-details
```

`--dry-run` parses DWARF, compiles the script, resolves PCs and uprobe file
offsets, then exits without attaching. It still performs the same startup
privilege and kernel capability checks as a real run, so use `sudo` or
equivalent eBPF privileges when your system requires them. `--dry-run-details`
adds source locations, inline classification, script-used variables, visible
variables, and optimized-out/unavailable variable diagnostics.

### Syntax

```ghostscope
trace <pattern> {
    // statements executed when the trace point fires
}
```

### Trace Patterns

#### Function Name
```ghostscope
trace main {
    print "Main called";
}

trace calculate_something {
    print "Calculating...";
}

// Qualified C++ or Rust names
trace rust_global_program::math::do_stuff {
    print "Qualified function called";
}

// Select a C++ overload. The quoted form "ns1::Foo::bar(int)" also works.
trace ns1::Foo::bar(int) {
    print "C++ method called";
}
```

Use `::` for scopes. An explicit signature such as `demo::Api::probe(int) const &`
must match the demangled parameter types, template arguments and method
qualifiers. If it fails, check the suggested signatures. A bare function
name can select several overloads. Quote operator names, complex declarators
and Rust symbol hashes. For syntax outside the C++ parser, copy the exact
demangled spelling, for example `trace "demo::Api::operator()(int) const"`.

#### Function name prefixes

Use a literal identifier followed by one `*` to trace functions with a common
prefix. For example, preview all `get_` functions in a binary before attaching.

```bash
ghostscope -t ./app --dry-run --dry-run-details --script 'trace get_* { print $pid; }'
```

To narrow the search to a loaded library, use `trace libfoo.so:get_* { print $pid; }`.
The same module selection rules apply as for exact function names. Quoted names
are literal. Leading or embedded stars and regular expressions are unsupported.

GhostScope searches debug information and defined ELF text symbols at setup
time. For C++ functions, `ping*` matches the short name across namespaces.
A prefix such as `wanted*` also matches `wanted::ping()` when the linkage name
confirms the qualified spelling. Undefined imports do not add probe sites.

Matches are ordered by function name, module path and address. Aliases
at the same address in one module produce a single probe per pattern. Each
pattern must resolve to 1–64 distinct addresses. If the limit is exceeded,
narrow the prefix or specify a module. Each probe uses its own variable scope.

#### Function in a Specific Module

Use `module:function` to select a function in one executable or shared library:

```ghostscope
trace libfoo.so:handle_request {
    print "foo request={}", request_id;
}
trace /opt/app/libbar.so:"ns::Handler::run(int, double)" {
    print "bar request={}", request_id;
}
```

The module is a full path or a unique path suffix, using the same rules as
module-qualified addresses. Unknown or ambiguous modules fail before function
lookup. A missing function never falls back to another module. If you use
quotes, put them around only the function name. Rust
and C++ `::` names keep their existing meaning. A trailing `*` on an unquoted
identifier matches a function name prefix. Inside a quoted function name,
double each embedded quote. For example, the TUI saves the C++ literal
operator `operator""_ticks` as `"operator""""_ticks"`.

In ordinary `-t` sessions, the module must match the selected target, including
when `-p` is also present. Use `-p` without `-t` to select functions from different
loaded modules in one script. With `prepare -t ... --module ...`, selectors can
refer to any explicitly prepared module. Local variables and globals resolve in
the module selected for each probe.

#### Source Line
```ghostscope
// Trace a specific file and line
trace sample.c:42 {
    print "Hit line 42";
}

// Supports various path formats
trace /home/user/project/src/utils.c:100 {
    print "Utility function";
}
```

#### Address
```ghostscope
// Module-relative virtual address (DWARF/symbol PC)
trace 0x401234 {
    print "Hit address";
}

// Module suffix + address (full path or unique suffix)
trace libc.so.6:0x1234 {
    print "Hit libc address";
}
```

Notes:
- When `-t` and `-p` are both present, all trace patterns (function, source line, bare address, and module-qualified address) are resolved inside the `-t` target. `-p` only limits runtime events to that process.
- For `0xADDR`, the default module depends on startup mode: `-t <binary>` uses `<binary>`; `-p <pid>` uses the main executable. If `-t` and `-p` are both present, `-t` wins and `-p` only limits runtime events to that PID.
- `module_suffix:0xADDR` allows selecting a module by full path or unique suffix; ambiguous suffixes will list candidates. In `-t -p` sessions, the module must match the `-t` target.
- Address trace targets always use the module's DWARF/symbol virtual address. Do not pass a raw ELF file offset or a runtime ASLR-adjusted address from `/proc/<pid>/maps`; GhostScope converts the virtual address to the uprobe file offset internally.

## Source Language Support

GhostScope's script syntax is source-language agnostic, but real-world support depends on how directly the traced program's DWARF maps back to runtime memory. Today the support level is uneven:

| Source language | Support level | What to expect |
| --- | --- | --- |
| C | Best | This is the primary target. Plain locals, globals, x86_64 executable static thread-local variables, pointers, arrays, structs, enums, and C strings map most directly to the current DWARF readers and script operators. |
| C++ | Partial | Select overloads by signature and use qualified names, non-virtual bases, scoped enums, references, `this` and `nullptr` comparisons. [Read-only standard library operations](#read-only-c-operations) require a verified DWARF layout. |
| Rust | Targeted | See [read-only expressions](#read-only-rust-expressions) and [value presentation](#rust-value-presentation). |

Practical guidance:
- Prefer C targets when you need the highest success rate for complex DWARF expressions.
- GhostScope recognizes `DW_OP_form_tls_address`, which is used for both static and dynamic TLS. Runtime address resolution currently supports executable static TLS on x86_64 and AArch64; dynamic/shared-library TLS is not modeled yet.
- For C++ smart pointers, strings and containers, see [libstdc++ values](#libstdc-values) and [libc++ values](#libc-values).
- Rust support is determined from each target type's language, identity, and
  validated DWARF layout. A rustc release parsed from `DW_AT_producer` is only
  advisory metadata; it never establishes a private layout by itself.
- If name lookup is ambiguous, fall back to line- or address-based trace
  patterns.

### Read-only Rust expressions

Filter events by string contents, collection size or enum branch. Here
`items` is a vector of records with an `id` field and `user` is an `Option<User>`.

```ghostscope
trace handle_request {
    if request.method == "POST" && request.path.starts_with("/api/") {
        if !request.items.is_empty() { print request.items[0].id; }
        if request.user.is_some() { print request.user.unwrap().name; }
    }
}
```

| DWARF-verified type | Supported expressions |
| --- | --- |
| `String`, `&str`, `&mut str`, `Box<str>` | `len()`, `is_empty()`, `as_ptr()`, `==`, `!=`, `starts_with(prefix)` |
| `Vec<T>`, slices | `len()`, `is_empty()`, `[i]`. Vectors with verified capacity metadata also support `capacity()`. |
| `VecDeque<T>` with explicit length | `len()`, `is_empty()`, `capacity()`, `[i]`, `front()`, `back()` in logical order |
| `HashMap`, `HashSet`, `BTreeMap`, `BTreeSet` | `len()`, `is_empty()` |
| `Option<T>`, `Result<T,E>` | `is_some()`, `is_none()` or `is_ok()`, `is_err()`. Use `unwrap()` for Some or Ok and `unwrap_err()` for Err. |
| `Rc<T>`, `Arc<T>` | `strong_count()`, `weak_count()` and `*owner` for sized values |

These expressions read memory without executing target code, moving values
or triggering a panic. Queue access returns the element directly. Reading the
front or back of an empty queue, an out-of-bounds element or an inactive
payload reports an access error. Guard reads with short-circuit `&&`.
Zero-sized elements can be counted but cannot be indexed. An active unit
payload such as `Ok(())` prints as `()` when unwrapped.

When DWARF identifies a Rust borrow, the same operations work through
`&T` and `&mut T`. For example, `values[1]` on a borrowed vector checks
the vector's length, including after `optional.unwrap()` returns a borrow.
Native array and raw pointer indexing rules are unchanged.

String equality and prefix tests accept script string variables as well as
literals. Strings use byte lengths and preserve embedded NULs. Comparisons respect
`ebpf.compare_cap` and never infer equality from a truncated prefix. Integer
indexing of Rust strings is unsupported. Display limits do not restrict
indexing within the logical length. Older head/tail queue layouts remain
display-only.

### Rust Value Presentation

For unavailable values, read failures, display fallbacks, and capture limits, see [value diagnostics](value-diagnostics.md), also available offline with `ghostscope --value-diagnostics-help`. CLI prints static display notes by default; TUI retains them in `info trace <id>`.

Rust value support does not add Rust-specific syntax to the DSL. After the DSL
resolves an expression, the DWARF layer may select a bounded semantic read plan
for its root type. If the concrete type identity or layout does not validate,
GhostScope keeps the native DWARF presentation instead of guessing an ABI.

GhostScope's own Rust 1.98 build toolchain does not constrain the rustc used to
build a traced target. CI compiles representative target binaries with the
releases in the [compatibility matrix](../e2e-tests/rust-compat-toolchains.txt).
That matrix records audited DWARF layouts rather than version gates: coverage is
adapter-specific, so not every value family is validated on every listed
release, and unmatched older layouts fall back to native DWARF presentation.

Rust `char` values emitted as four-byte `DW_ATE_UTF` scalars use Rust-style
single-quoted formatting, including Unicode output and debug escapes such as
`'中'` and `'\n'`.

The currently supported value families are:

- UTF-8 strings: `&str`, `&mut str`, `String`, and `Box<str>`;
- C-compatible byte strings: `CString` and supported `&CStr` and `Box<CStr>`
  layouts;
- platform byte strings: `OsString`, `PathBuf`, and supported `&Path` layouts;
- sequences: `Vec<T>`, `&[T]`, `&mut [T]`, and `VecDeque<T>`;
- transparent and state wrappers: `NonZero*`, `Cell<T>`, and `RefCell<T>`;
- borrow guards: `Ref<T>` and `RefMut<T>`;
- reference counting: `Rc<T>` and `Arc<T>`;
- collections: `HashMap`, `HashSet`, `BTreeMap`, and `BTreeSet`;
- enums: fieldless, unit, tuple, and struct variants, including recursive
  semantic payloads and DWARF default branches used by niche-optimized types
  such as `Option<String>` and `Option<NonZero*>`; and
- tuple and tuple-struct projections such as `value.0`.

`Rc<str>` and `Arc<str>` are displayed as their target address plus public
strong and weak counts. GhostScope does not read the dynamically sized string
contents through these owners.

rustc emits a sized `Box<T>` as an ordinary pointer to `T` in DWARF, without
retaining the `Box` identity. GhostScope cannot safely distinguish that pointer
from a reference or raw pointer, so printing the root keeps the native pointer
presentation. Dereference it explicitly to inspect the owned value and apply
the pointee's semantic presentation:

```ghostscope
trace handle_request {
    print "text={} request={}", *boxed_text, *boxed_request;
}
```

This supports scalar, string, struct, and other recognized pointee types.
Unsized `Box<str>` and supported `Box<CStr>` layouts retain explicit wrapper
metadata and can be printed directly.

Rust C strings are rendered without their trailing NUL. Non-UTF-8 content uses
the same `\xNN` escaping as platform byte strings. `CString` is validated
across every release in the compatibility matrix; `&CStr` and `Box<CStr>` use
semantic presentation from Rust 1.81 onward, where their target DWARF exposes
explicit data-pointer and length metadata. Older layouts retain native DWARF
presentation.

Rust enum formatting follows the target DWARF rather than a rustc ABI table.
For payload enums, GhostScope reads `DW_TAG_variant_part`, follows its
`DW_AT_discr` member, and handles exact values, discriminant ranges, and default
branches before recursively formatting the active inline payload. Fieldless
enums use `DW_TAG_enumeration_type` and `DW_AT_enum_class`. The DSL supports checked access to `Option` and `Result` payloads. General Rust pattern matching remains unsupported.
When an active payload contains a recognized semantic value, GhostScope
captures it recursively; inactive payload branches are not read. This supports
values such as `Option<String>` and `Result<Request, String>` while preserving
the enum's native tuple or struct-variant formatting.

Semantic values use the existing format placeholders:

```ghostscope
trace do_stuff {
    print "text={} ascii={:s} bytes={:x}", text, text, text;
    print "items={}", values;
}
```

- `{}` uses the selected semantic presentation.
- When a semantic value supports no-length `{:s}` or `{:x}`, the formatter uses
  its logical captured payload rather than exposing internal protocol metadata.
- Length forms such as `{:s.16}`, `{:x.*}`, and `{:s.n$}` retain their generic
  explicit memory-read behavior.
- `ebpf.mem_dump_cap` bounds each indirect argument and defaults to 256 bytes.
  A semantic value whose logical length exceeds the captured prefix is marked
  `<truncated: byte limit>`, `<truncated: element limit>`, or the more general
  `<truncated: capture limit>`, depending on the available evidence.

For example, with `mem_dump_cap = 3`, an `&str` containing
`"hello from rust"` is rendered as:

```text
"hel" <truncated: byte limit>
```

The value can also be read explicitly when its target DWARF exposes known
members:

```ghostscope
trace do_stuff {
    print "manual={:s.*}", text.length, text.data_ptr;
    print "manual_hex={:x.*}", text.length, text.data_ptr;
}
```

This explicit form depends on the target's physical member paths. The semantic
form validates and hides those paths.

#### Nested Rust Values

Inline DWARF structure formatting is recursive, with a maximum depth of 32.
This also applies to inline Rust values after an outer adapter captures them:

```text
Outer { inner: Pair }     inline Pair uses recursive DWARF formatting
Vec<Pair>                 Vec captures elements; Pair formats structurally
Rc<Pair>                  Rc projects Pair and counters; Pair formats inline
Cell<(i32, u16)>          Cell projects and formats the inline tuple value
```

Semantic adapters also compose recursively through ordinary Rust structs,
active enum payloads, projected wrappers, and bounded sequences:

```text
Request { name: String }  Request keeps DWARF layout; name captures string bytes
Vec<Request>              each Request element adapts its recognized fields
Rc<Vec<i32>>              Rc summary plus captured Vec elements
Cell<String>              Cell wrapper plus captured String bytes
*Box<String>              explicit dereference captures String bytes
*Box<Request>             explicit dereference adapts Request fields
Vec<String>               each captured element uses the String adapter
Vec<CString>              each captured element omits its trailing NUL
Vec<Vec<i32>>             each captured element uses the Vec adapter
HashMap<String, Vec<i32>> captured keys and values use their adapters
HashSet<String>           captured values use the String adapter
Option<String>            only Some captures its String payload
Result<Request, String>   only the active Ok or Err payload is captured
```

For an ordinary Rust struct, GhostScope derives every member offset and field
identity from target DWARF, preserves the struct's native name and layout, and
adds semantic child captures only for recognized fields. A struct with no
recognized semantic descendants stays on the existing native DWARF path. This
composition is gated to Rust compilation units; C and C++ aggregates keep their
existing behavior.

Recursive semantic capture follows at most
`value_adapters.max_nesting_depth` semantic child edges below the root value and
detects repeated DWARF type identities on the active path. Traversing an
ordinary Rust struct to reach an adapted field counts as one edge. Transitioning
into an active enum payload also counts as one edge. Each semantic sequence
reserves child captures for at most
`value_adapters.max_sequence_elements` elements. Nested hash tables use the
same setting to bound the number of captured buckets with key/value sidecars;
because a hash table is sparse, the bounded bucket prefix can contain fewer
occupied entries. Both limits default to `4`; the former controls recursion
depth while the latter controls each collection node's width. The root and
every child share the argument's `mem_dump_cap`; reducing that cap can reduce
the captured element or bucket count, or fall back to the valid root
presentation. Every child carries an independent read-error or truncation
status. See
[Value Adapter Limits](configuration.md#value-adapter-limits).

Hash-table entry traversal recursively applies recognized adapters to keys and
values while retaining native DWARF formatting for unrecognized fields. B-Tree
entry traversal still formats key and value bytes using their DWARF types;
known nested fields remain accessible explicitly through the DSL.

## Variables

### Script Variables

**Script variables are immutable.** Within a single trace block, a name can be bound only once; redeclaration is a compile error, and there is no assignment statement (`x = ...` is not supported).

Declare with `let`:

```ghostscope
let count = 0;
let threshold = 100;
let message = "hello";
let result = a + b;
```

#### Types and capabilities

| Type | Literal/Example | Description | Ops/Comparisons |
| --- | --- | --- | --- |
| Integer (i64) | `123`, `-42` | 64‑bit signed integer | `+`, `-`, `*`, `/`, `%`, bitwise `&`, `|`, `^`, `~`, `<<`, `>>`; mixes with DWARF integer‑like scalars |
| Boolean (bool) | `true`, `false`, or from comparison `a < b` | From literals/comparisons/logical ops | logical AND/OR; when mixing with DWARF integers, treated as 0/1 |
| String | `"hello"` | UTF‑8 string literal | Equality `==`, `!=` with DWARF C strings; no ordering |
| Alias (DWARF expr alias) | `let a = global.arr;`, `let p = &buf[0];` | A named alias to any DWARF expression (variable, member, array, pointer deref, or address‑of). Lets you give short names to complex types/paths and reuse them. | Supports the same complex access as the underlying DWARF type: member access (`a.field`), literal or expression index (`a[0]`, `a[i + 1]`), address‑of (`&a`), and use in `memcmp/strncmp/starts_with` and `{:x.N}`/`{:s.N}`/`{:p}`. Pointer arithmetic is scaled by the pointed-to type when GhostScope knows the pointee layout. |

Notes:
1. Script variables do not expose structs/arrays/pointers. Access those through DWARF variables (member access, deref, literal or expression index) to obtain scalars first. The exception is an alias variable, which can bind to any DWARF expression and be used as a reusable base for member/index access, address‑of, and memory formatting.

Examples:

```ghostscope
// Alias a complex DWARF path and reuse it
let a = global_var.arr;   // arr is DWARF array/aggregate
print "ptr={:p}", &a;     // take address of alias
print a[1];               // integer-literal index on alias
print a[i + 1];           // expression index on alias

// Address-of aliases still work
let p = &conn.buf[0];
print "h={:x.16}", p;
```
2. Floats are not supported in scripts or runtime.
3. Unary minus `-` is supported and can nest (e.g., `-1`, `-(-1)`), parsed as `0 - expr`.
4. Transport encodes booleans as 0/1; renderers display `true/false`.

#### Scoping & Shadowing

- Block scope: every `{ ... }` creates a new lexical scope; `if`’s then/else are independent sub‑scopes. A variable is visible only within its declaring scope and nested sub‑scopes; it is not visible after the scope ends.
- No shadowing between script variables: inner scopes cannot re‑bind a name that exists in an outer scope (even though they are different scopes).
- Friendly errors:
  - Assignment: `Assignment is not supported: variables are immutable. Use 'let a = ...' to bind once.`
  - Same‑scope redeclaration: `Redeclaration in the same scope is not allowed: 'x'`
  - Shadowing: `Shadowing is not allowed for immutable variables: 'x'`
  - Out‑of‑scope use: `Use of variable 'y' outside of its scope`

### DWARF Variables

DWARF variables include locals, parameters, and globals from the traced program.

#### DWARF Types

| DWARF Type | Example (source language) | Mapping/Display | Access/Operations |
| --- | --- | --- | --- |
| Signed/Unsigned Integers (1/2/4/8 bytes) | `int`, `long`, `unsigned int`, `size_t` | I8/I16/I32/I64 or U8/U16/U32/U64 | Printable; mixes with script integers/bools for arithmetic and comparisons (after width/sign normalization) |
| Boolean | `bool` | Bool (`true`/`false`) | Printable; comparable with script booleans/integers |
| Float | `float`, `double` | Printable | eBPF has no FP; scripts don’t support float literals/ops |
| Char | `char`, `unsigned char` | 1‑byte int/char | Printed as 1‑byte integer; arrays/pointers see below |
| C string | `char*`, `const char*`, `char[]` | CString (rendered as string) | Printable; equality `==`, `!=` with script strings |
| Pointer | `T*`, `void*`, function pointer | Pointer/NullPointer (address) | Supports `*` deref and `==`/`!=`; auto‑deref for locals/params/globals when safe |
| Array | `T[N]` | Array | Literal and expression index reads for one- and multi-dimensional arrays, including chained member access and partial indexing |
| Struct/Class | `struct Foo`, `class Bar` | Struct | Use `.` member access; operate on scalar members only |
| Union | `union U` | Union | Show one member view; access members then treat as scalar |
| Enum | `enum E` | Enum (via base int) | Printed as `Type::Variant`; arithmetic/compare uses base integer |
| Bitfield | `int flags:3` | Bitfield → integer view | Extracted integer; mixes with script ints/bools |
| Typedef/Qualified | `typedef`, `const`, `volatile` | Typedef/QualifiedType | Treated as underlying type |
| Optimized‑out | variable optimized away | OptimizedOut | No recoverable value at this location; renders `<unavailable: optimized out>`; operations follow failure semantics |
| Unknown | unsupported/unknown | Unknown | Renders `<UNKNOWN_TYPE_N_BYTES>` |

#### Supported Complex Access

```ghostscope
// Simple variable
print x;

// Member access (struct fields)
print person.name;
print config.settings.timeout;

// Rust tuple and tuple-struct fields
print GLOBAL_TUPLE.0;
print GLOBAL_PAIR.1;

// Array access (literal and expression indices)
print arr[0];
print arr[1];
print arr[i + 1];

// Pointer dereference
print *ptr;
print *(ptr);

// Address‑of
print &variable;

// Chained access
print obj.field.subfield;
print obj.field.items[i + 1];
```

Tips:
- `ptr.field` still auto-dereferences pointers when safe. For a native pointer, `ptr->field` dereferences it once. C++ also supports `->` on verified `unique_ptr`, `shared_ptr` and `optional` objects. Printing a pointer shows its address. Use `*ptr` to print its pointee.
- In C++, a direct member hides inherited members of the same name. Select a non-virtual base with `obj.Base::field`, `ptr->Base::field` or `ptr->ns::Base::field`. If two bases declare `id`, use `print "{} {}", p->Left::id, p->Right::id;`. Ambiguous subobjects fail compilation. Virtual base offsets and user-defined `operator->` implementations are unsupported. Bitfields can be read but have no separate address.
- Array access: supported for arrays such as `arr[index]`, chain-tail `a.b.c[index]`, and array elements followed by member access such as `arr[index].field` or `a.b[index].c`, where `index` can be an integer literal or an integer expression such as `i + 1`. Address-of forms like `&arr[i]` and `&a.b.c[i]` can be printed as pointers, used as memory-format inputs (`{:x.N}`/`{:s.N}`), or passed to `memcmp`. Multi-dimensional arrays support mixed literal/expression indices (`matrix[i][2]`, `cube[i][j][k]`), member access (`obj.cells[i][j].field`), and address-of (`&matrix[i][j]`). Partial indexing (`matrix[i]`) prints a row; pointers to rows use the row size as their stride. Layout must be contiguous and row-major with zero-based bounds and known inner extents. Runtime-sized inner dimensions, explicit DWARF strides, and column-major layouts are unsupported. Native array and raw pointer indices are unchecked. The [C++ sequence operations](#read-only-c-operations) check indices against the logical length.

#### C++ names, objects and references

This example probes `Worker::handle` in the [C++ fixture](../e2e-tests/tests/fixtures/cpp_complex_program/main.cpp). The first print reads the local (99), global (42) and namespace variable (64). The next reads a static member (7) and a class constant (19).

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

- In a C++ scope, `::g`, `ns::g` and `ns::Foo::s_val` select exact paths in the probed module. A failed lookup never falls back to a leaf name or another module.
- Access fields explicitly with `this->field` or `this.field`. Static methods have no receiver. **Compatibility change** — C++ probes use the innermost function's DWARF object parameter. If that parameter is missing or unavailable, access fails. Scripts that relied on the previous fallback to an outer `this` should probe the outer method outside the inlined call.
- Reading `T&` or a bound `T&&` reads the object. `&ref` yields its address. Here `ptr` has type `Point*&`, so `ptr->y` selects the pointed-to object's member.
- Scoped enumerators such as `ns::State::Ready` have no address. Direct comparisons require the same scoped enum type on both sides. Use `nullptr` only in `==` or `!=` comparisons with a pointer. A script variable named `nullptr` takes precedence.

#### libstdc++ values

Try this with the same C++ fixture.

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

- The static member is 37. Only already instantiated template scopes followed by `::` are accepted in value paths.
- The strings print as `"tiny" "a\0\xff"`. GhostScope reads `std::string` (new ABI) and `std::string_view` by byte length, including embedded zeros. Short and heap strings use the same read plan.
- The vector prints as `[10, -20, 30]`. The last line prints 42 and the second element's address. The capture limit can truncate a display. Indexing uses the live length, so a valid index remains usable past the displayed prefix.
- Out-of-range indices and inconsistent vector pointers produce an access error. If DWARF cannot prove the layout, ordinary printing can fall back to raw fields, and indexing is rejected. With Clang, try rebuilding with `-g -fstandalone-debug`. See [value diagnostics](value-diagnostics.md).

#### libc++ values

For 64-bit libc++ targets using `std::__1`, GhostScope can display and query
`string`, `string_view`, `vector<T>`, `array<T, N>` and fixed or dynamic
`span<T>`. These types support the same [read-only operations](#read-only-c-operations)
as their libstdc++ counterparts. For example, with a `vector<string>` named
`names`, a probe can check `!names.empty() && names[0].starts_with("GET ")`.

GhostScope checks the actual fields and template arguments in DWARF.
For the default little-endian 24-byte `string` layout it validates the
short/long tag and both storage layouts before reading any string. Embedded
NULs count toward the length. If Clang omitted library type definitions,
try `-g -fstandalone-debug`. Alternate string layouts, wide strings and
`vector<bool>` are unsupported. If the compiler splits an array or span
argument across registers, printing it shows its raw fields. For a split
`string_view` with an optimized-out pointer or length, printing shows the
remaining fields and marks the missing field as unavailable.

#### Read-only C++ operations

GhostScope uses DWARF to recognize the receiver and reads the target's memory. It never calls code in the target. For example, the C++20 test program prints `"/find" 3` and user ID `42` for this probe.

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

| Verified libstdc++ type | Supported expressions |
| --- | --- |
| `unique_ptr`, `shared_ptr` | `get()`, `*p`, `p->field`, `== nullptr`, `!= nullptr`. Shared ownership also exposes `use_count()`. |
| `weak_ptr`, `reference_wrapper` | `weak.use_count()`, `weak.expired()`, `ref.get().field`. A weak pointer cannot be locked or dereferenced. |
| `optional`, `variant` | `opt.has_value()`, `opt.value()`, `*opt`, `opt->field`, `v.index()`. Printing selects the active payload. |
| `pair`, `tuple` | `p.first`, `p.second`, `t.0`, `t.1` |
| `string`, `string_view`, `vector`, `array`, `span`, `deque` | `size()`, `empty()`, `front()`, `back()`, `[i]`. Contiguous storage also supports `data()`, vectors support `capacity()` and strings support `length()`. |
| `map`, `set`, `list`, `unordered_map`, `unordered_set` | Bounded display, `size()`, `empty()`. Hash iteration order is unspecified. |

String `==` and `!=` compare lengths and then bytes, including embedded zeros. Either side may be a literal. Literals must fit `ebpf.compare_cap`. If equal runtime lengths exceed that limit, conditions and printed comparisons report `ExprError`. The affected print argument shows `<address compute failed>` and other arguments retain their own results.

For an engaged `optional<vector<T>>`, `opt->size()` performs the same checks as `(*opt).size()`. A valueless variant returns `size_t(-1)` from `index()`. For `array<T, 0>`, `data()` is null. A zero-length span preserves its supplied pointer.

Strings and string views also support `s.starts_with(prefix)`. Equality and
prefix tests accept script string variables as well as literals.

Printing a `std::variant` payload supports up to 32 alternatives. GhostScope checks the ordered template arguments in DWARF against the libstdc++ storage layout. If the type list is missing or the layout disagrees, GhostScope skips payload decoding. `index()` only requires a verified discriminator.

A null dereference, missing optional payload, invalid index or empty `front()`/`back()` reports an access error. Test the precondition first with `&&`. You can take the address of a live element. A computed size or pointer result has no address.

Nested displays such as `vector<string>`, `map<string, int>`, `vector<shared_ptr<Request>>` and `optional<vector<User>>` share a byte budget with their children. Smart pointers display the stored pointer. Fixed-size arrays, fixed-extent spans, deques and node containers display at most eight elements, possibly fewer under the capture limits. Each tree successor search can follow up to eight links. Depth exhaustion or an invalid link stops the read. Capture does not lock the container or extend object lifetimes.

#### Explicit Casts

Use `cast(expr, "TYPE")` to force GhostScope to interpret an expression as a different type. This is most useful when a value is an address, `void*`, or otherwise lacks the precise DWARF type you want to inspect.

```ghostscope
trace handle_request {
    let req = cast(ctx, "struct request *");
    print req.id;
    print req.headers[0];
}
```

Cast type names are resolved from DWARF type names. Treat the DWARF `DW_AT_name` value as the source of truth: C-style prefixes such as `struct`, `union`, `enum`, and `class` are accepted as convenience hints, but they are not usually part of the stored DWARF name. For example, a C `struct request` normally appears in DWARF as a structure DIE named `request`, while a typedef appears under the typedef name.

Base types such as `int`, `unsigned int`, `bool`, `float`, and `double` also commonly exist in DWARF as base-type DIEs. GhostScope accepts common builtin spellings for convenience, and scalar casts can still be useful for width, signedness, and boolean normalization. The main value of `cast`, however, is user-defined and layout-bearing types: structs, classes, unions, enums, typedefs, pointers, and arrays. Those types let GhostScope use DWARF member offsets and element layout to read meaningful fields from memory.

Type lookup is scoped by module. A module is the runtime-loaded ELF object that owns the trace point: the main executable or a shared library, not a source file, package, namespace, or Rust crate. Qualified C++ names and template types such as `cast(addr, "demo::Box<demo::Box<int>> const*")` require a unique definition in the current module. For plain names, lookup first checks that module, then falls back to other loaded modules that have DWARF information.

Name collisions are possible when different modules define the same type name, for example a main executable and a shared library both defining `struct request`. In that case, the type in the current trace module wins. If the type exists in exactly one other loaded module, GhostScope may resolve that fallback match; if multiple fallback modules match, `cast` reports an ambiguity instead of picking one arbitrarily. There is no explicit `module=` or module-qualified cast syntax yet; future versions may add it for cross-module disambiguation.

## Special Variables

Start with `$` and expose runtime info:

- `$pid` — current process ID (tgid). If a target PID namespace context is configured and the kernel supports `bpf_get_ns_current_pid_tgid`, this uses the target PID namespace view; otherwise it falls back to the host / initial PID namespace view.
- `$tid` — current thread ID (tid). If a target PID namespace context is configured and the kernel supports `bpf_get_ns_current_pid_tgid`, this uses the target PID namespace view; otherwise it falls back to the host / initial PID namespace view.
- `$host_pid` — current process ID (tgid) in the host / initial PID namespace view, from `bpf_get_current_pid_tgid() >> 32`.
- `$input_pid` — the original PID passed to `ghostscope -p <PID>`, meaning the PID visible where `ghostscope -p` was invoked. Only available in `-p` mode.
- `$timestamp` — monotonic timestamp (ns), from `bpf_ktime_get_ns`.

All behave as integers for comparisons/arithmetic.

Example:

```ghostscope
trace sample.c:42 {
    if $host_pid == 12345 { print "match"; }
    print "PID:{} HOST:{} INPUT:{} TID:{} TS:{}", $pid, $host_pid, $input_pid, $tid, $timestamp;
}
```

Note: Currently only `$pid`, `$tid`, `$host_pid`, `$input_pid`, and `$timestamp` are supported. Register-related specials may be added later if needed.
In container PID-namespace environments, `$pid/$tid` and `$host_pid/$input_pid` may differ:

- `$pid/$tid` prefer the target PID-namespace view
- `$host_pid` is always the host / initial PID-namespace view
- `$input_pid` is always the original `-p` input value

If `bpf_get_ns_current_pid_tgid` (helper id 120) is unavailable, `$pid/$tid` may fall back to host-namespace values.

### Variable Lookup Order

1. Script variables declared with `let`
2. Locals/params resolved from DWARF
3. Program globals

Note: script variables can shadow program variables; choose names carefully.

## Print Statement

### Basic Forms

```ghostscope
// String literal
print "Hello, World";

// Variable
print count;

// Complex expressions
print person.name;
print arr[0];
print *ptr;
```

### Formatted Printing

Rust‑like placeholders:

```ghostscope
print "Value: {}", value;
print "X: {}, Y: {}", x, y;
print "Name: {}, Age: {}", person.name, person.age;
```

Extended specifiers and dynamic length:

```ghostscope
// Hex / pointer / ASCII bytes
print "A={:x} B={:X}", a, b;
print "p={:p}", ptr;
print "s={:s}", cstr;            // for char*/char[N], `{}` prints quoted C string

// Memory dump from pointer/array
print "h={:x.16}", buf;          // read 16B as hex
print "ascii={:s.32}", name;      // read 32B as ASCII (char* stops at first NUL)

// Dynamic length (star): length argument comes before value
print "buf={:x.*}", len, buf;

// Dynamic length via capture
let n = tail_len;
print "tail={:s.n$}", p;
```

Notes:
- `{}` default; `{:x}`/`{:X}` render the captured value payload as hex bytes; `{:p}` renders an address; `{:s}` renders ASCII bytes.
- Dynamic lengths (`.*` and `.name$`) must be integers. String, pointer, and aggregate lengths are rejected during compilation; diagnostics identify the placeholder and length argument or variable.
- Length suffixes change `{:x}`/`{:s}` into memory-dump forms. `{:x}` formats the value already captured for the argument; `{:x.4}` treats the argument as an addressable memory source and reads 4 bytes from that address/source.
- Length suffixes:
  - `.{N}`: static length (decimal/`0x..`/`0o..`/`0b..`).
  - `.*`: dynamic (consumes two args: len then value).
  - `.name$`: capture script variable `name` as length; does not consume an extra value arg.
- Reads are type-sensitive. For `{:x}`, the DWARF/script type controls the captured value size and how the value is materialized. For `{:x.N}`/`{:s.N}`, pointers use the pointer value as the read address, arrays/aggregates use their base address, and addressable scalar DWARF variables use their storage address. A pure script integer is not addressable and will be rejected unless you explicitly cast it to a pointer type.
- Kernel performs bounded reads for memory-dump forms; user space renders hex/ASCII. For `{:s}` ASCII, rendering stops at first NUL; non‑printables show as `\xNN`.
- Per‑argument read cap is controlled by `ebpf.mem_dump_cap` (default 256 bytes). Requests beyond cap are truncated; if event payload is exceeded, output may also truncate with `…`.
- Extended specifiers preserve runtime read-failure messages (such as null dereference or unavailable offsets). `<MISSING_ARG>` means a formatting argument is missing. See [value diagnostics](value-diagnostics.md).

Example:

```ghostscope
trace foo.c:42 {
    // int a = 10;
    print "value-hex={:x}", a;     // hex view of the captured int value, e.g. 0a 00 00 00
    print "mem-hex={:x.4}", a;     // read 4 bytes from a's DWARF storage address
    print "bad={:x.4}", 10;        // rejected: script integer literal is not an address
    print "forced={:x.4}", cast(10, "u8 *"); // tries to read 4 bytes at address 0xa
}
```

**Note**: Format strings use Rust‑style placeholders, not `%d`/`%s`.

## Conditional Statements

Rust‑like if-else conditions:

```ghostscope
// Simple if
if x > 100 {
    print "Large";
}

// If-else
if result == 0 {
    print "Success";
} else {
    print "Failed";
}

// Nested if-else
if x > 100 {
    print "Large";
} else if x > 50 {
    print "Medium";
} else {
    print "Small";
}
```

Note: When a conditional depends on DWARF‑backed reads and a read fails at runtime, GhostScope does not silently treat the condition as false. It emits a structured ExprError and applies soft‑abort semantics for that condition. See “Runtime Expression Failures (ExprError)”.

## Expressions

### Arithmetic

```ghostscope
let sum = a + b;
let diff = a - b;
let product = a * b;
let quotient = a / b;
let remainder = a % 4;

// Integer literals
let x = 123;           // decimal
let h = 0x1f;          // hex (31)
let o = 0o755;         // octal (493)
let b = 0b1010;        // binary (10)
let neg = -0x10;       // unary minus is parsed as 0 - 16
```

### Bitwise Operators

```ghostscope
let masked = flags & 0x4;
let combined = flags | 0x10;
let flipped = flags ^ 0xff;
let inverse = ~flags;
let high = value >> 8;
let scaled = value << 2;
```

Bitwise operators require integer/boolean operands. Variable shift counts are
masked to the operand width to avoid undefined runtime shifts.

### Precedence

1. Parentheses `()`
2. Member access `.`, Array access `[]`
3. Pointer deref `*`, Address‑of `&`, Unary minus `-`, Logical NOT `!`, Bitwise NOT `~`
4. Multiplication `*`, Division `/`, Modulo `%`
5. Addition `+`, Subtraction `-`
6. Shifts `<<`, `>>`
7. Comparisons `<`, `<=`, `>`, `>=`
8. Equality `==`, `!=`
9. Bitwise AND `&`
10. Bitwise XOR `^`
11. Bitwise OR `|`
12. Logical AND `&&`
13. Logical OR `||`

### Logical Operators

- `!` (logical NOT), `&&` (logical AND), `||` (logical OR)
- Non‑zero is true
- `||`/`&&` short-circuit

Examples:

```ghostscope
trace main {
    if a > 10 && b == 0 {
        print "AND";
    } else if a < 100 || p == 0 {
        print "OR";
    }

    print "NOT1:{}", !starts_with(activity, "main");
    print "NOT2:{}", !strncmp(record, "HTTP", 4);
}
```

### Unary Minus

Semantics: negate an expression; recursive nesting is supported. Parsing is treated as `0 - expr`.

```ghostscope
trace foo.c:42 {
    let a = -1;
    let b = -(-1);
    print a;
    print "X:{}", b;
}
```

### Cross‑type Operations with DWARF Values

#### Integer arithmetic and bitwise operations
(`+`, `-`, `*`, `/`, `%`, `&`, `|`, `^`, `~`, `<<`, `>>`)

- Supported: script int/bool with DWARF integer‑like scalars
  - BaseType (signed/unsigned 1/2/4/8 bytes), Enum (as underlying), Bitfield (extracted integer), char/unsigned char (1 byte)
- Booleans participate as `0/1` when used arithmetically.
- Not supported: aggregates (struct/union/array), pointers, floats

Examples (Arithmetic)

```ghostscope
// DWARF integer with script integer
trace foo.c:42 {
    print "sum:{}", s.counter + 5;
}

// Enum/bitfield (as integer)
trace foo.c:43 {
    print "active:{}", a.active == 1;
}

// Boolean participates as 0/1
trace foo.c:60 {
    let ok = true;
    print "S:{}", ok + 41; // 42
}
```

#### Pointer Arithmetic

GhostScope supports C-style pointer arithmetic in a restricted, safe form:

- Allowed: `ptr + int`, `int + ptr`, `ptr - int`.
- Scaling: the integer offset is scaled by the element size of the pointer target type (C semantics). For example, for `int* p`, `p + 2` advances by `2 * sizeof(int)`.
- Typed read in print: when used in `print`, `p ± n` reads and renders the value at the computed address using the pointed-to DWARF type. This enables, e.g., `print numbers + 1;` to show the second `int` in an `int* numbers` argument.
- Unknown/void*: if the pointed-to type is `void` or unavailable, scaling falls back to 1 byte.
- Not supported: pointer arithmetic on function pointers; pointer–pointer arithmetic (`p + q`, `p - q`). Ordered comparisons on pointers (`<`, `<=`, `>`, `>=`) are rejected; use `==`/`!=`.

Examples:

```ghostscope
trace calculate_average {
    print numbers;       // prints address or first element depending on context
    print numbers + 1;   // prints the second int (scaled by sizeof(int))
}

trace log_activity {
    print activity + 1;  // for const char* activity, prints the next character
}
```
#### Comparisons (==, !=, <, <=, >, >=)

- Supported: script int/bool with DWARF integer‑like scalars.
- Integer comparisons (`==`, `!=`, `<`, `<=`, `>`, `>=`)
  - Script integer values are signed `i64`. Booleans participate as `0` or `1`.
  - Use `cast(expr, "TYPE")` for explicit conversions. C and Rust syntax such as `(uint32_t)x` and `x as u32` is unsupported.
  - For DWARF-backed integer-like scalars, all six comparisons use C integer promotions and the usual arithmetic conversions. For example, `cast(-1, "int") == cast(-1, "unsigned int")` is true because both operands convert to `unsigned int`.
  - Narrow integer types such as `char`, `unsigned char`, `short`, and `unsigned short` are promoted before comparison. On the current supported C target model, that means `int8_t(-5) < uint8_t(250)` compares as signed `int` and evaluates true.
  - For mixed signed/unsigned values, GhostScope chooses the converted comparison width and signedness. For example, `int32_t(-1) > uint32_t(4000000000)` compares as `uint32_t`, while `uint32_t(4000000000) > -10000000000` compares against the script value as signed `i64`.
  - When the converted type is unsigned, both operands are converted to that width before applying the unsigned predicate. This preserves C behavior for cases such as `INT32_MIN < uint32_t(4000000000)`.
- Pointers: equality/inequality only (pointer==pointer, pointer==0)
- CString equality: DWARF `char*` or `char[N]` vs script string literal via bounded read
- Not supported: relational string comparisons; aggregates; floats

Examples (Comparisons)

```ghostscope
// Safe equality across signed/unsigned
if count == size { print "EQ"; }

// Ordered compares follow C integer promotions/usual arithmetic conversions
let t = 1024;
if size > t { print ">1K"; }

// Script integers are signed i64; casts are not supported yet
if u32_count > -10000000000 { print "script-signed-i64"; }

// Pointer equality (no ordering)
trace foo.c:50 {
    print "isNull:{}", p == 0;       // pointer vs NULL
}
```

Error semantics: If a DWARF read fails (null deref/read error/offsets unavailable), comparisons return false and arithmetic returns 0; event status carries the error code. See “Runtime Expression Failures (ExprError)” below for details.

### CString Equality (char*/char[])

GhostScope supports equality/inequality between a script string literal and a DWARF‑side C string:

- Supported forms: `const char*` / `char*` and fixed‑size `char[N]`.
- Operators: `==` and `!=`.
- Semantics (strict NUL): let the literal length be `L`.
  - For `char*`: perform a bounded `bpf_probe_read_user_str` of up to `L+1` bytes. Equality requires the helper to return exactly `L+1`, the byte at index `L` to be `\0`, and the first `L` bytes to match the literal.
  - For `char[N]`: perform a bounded `bpf_probe_read_user` of `min(N, L+1)` bytes. Equality requires `L+1 <= N`, the byte at index `L` to be `\0`, and the first `L` bytes to match the literal.
  - Any read failure (invalid address, permission, etc.) evaluates to `false`.

```ghostscope
trace foo.c:60 {
    print "greet-ok:{}", gm == "Hello, Global!"; // gm: const char* or char[]
}
```

## Built-in Functions

### `strncmp(a, b, n)`
  - Check equality within the first `n` bytes (no NUL required).
  - At least one side (`a` or `b`) must be a string: string literal or a script string variable (e.g., `let s = "AB";`).
  - The other side can be: DWARF pointer/array, DWARF alias, or another string.
  - If both sides are strings, the result folds at compile time. If exactly one side is a string, runtime reads the other side and compares (read failures produce ExprError).
  - `n` must be a non‑negative integer literal; effective length is `min(n, compare_cap, string length, readable bytes)` (compare_cap defaults to 64).

Examples: `strncmp`

```ghostscope
// Function parameter (const char* activity)
trace log_activity {
    print "eq5:{}", strncmp(activity, "main_", 5);
}

// Global/rodata C strings or fixed arrays
trace globals_program.c:32 {
    print "lm_libw:{}", strncmp(lm, "LIB_", 4);    // lm: const char*
}

// Generic pointer (read failure → false)
trace process_record {
    print "rec_http:{}", strncmp(record, "HTTP", 4); // record: struct* -> false
}
```

### `starts_with(a, b)`
  - Check if `a` starts with `b`, equivalent to `strncmp(a, b, len(b))`.
  - At least one side must be a string (literal or script string variable); the other side can be an address expression (DWARF pointer/array or alias) or a string.
  - If both sides are strings, the result folds at compile time; if exactly one side is a string, runtime reads `len(b)` bytes from the other side and compares (read failures produce ExprError).

Examples: `starts_with`

```ghostscope
// Prefix match (equivalent to strncmp(expr, lit, len(lit)))
trace log_activity {
    print "is_main:{}", starts_with(activity, "main");
}

trace globals_program.c:32 {
    print "gm_hello:{}", starts_with(gm, "Hello"); // gm: const char*
}
```

### `memcmp(expr_a, expr_b, len)`
  - Boolean semantics: returns `true` if the first `len` bytes at `expr_a` and `expr_b` are identical.
  - Pointer sources: `expr_a`/`expr_b` may be DWARF pointer or array (any element type), or address‑of forms (e.g., `&expr`, `&arr[0]`). For literal string comparisons, use `strncmp`/`starts_with`.
  - Bare integer addresses as pointer arguments are not supported. To match raw bytes, use `hex("...")`.
    - If either operand is `hex("...")`, `len` may be omitted; the parser infers `len` from the hex size. If both sides are `hex(...)`, sizes must match.
    - With a literal `len` and `hex(...)`, negative lengths and lengths greater than the hex size are rejected at parse time.
  - `len` accepts script integer expressions (decimal, `0x..`, `0o..`, `0b..`). At runtime, negative values are clamped to 0; literal negatives are rejected by the parser.
  - No NUL semantics; raw byte comparison (length in bytes).
  - If `len == 0`, result is `true` (no user‑memory reads).
  - Any DWARF read failure on either side evaluates to `false` (see ExprError).

Verifier friendliness and performance:
- Compiles to branch‑light byte comparisons (e.g., XOR/OR accumulation) to avoid verifier state explosion.
- Avoid packing many large string checks into a single hot probe; consider splitting trace points or attaching at less‑hot sites.

Examples: `memcmp`

```ghostscope
// Raw memory equality between two pointers
trace globals_program.c:32 {
    // Equal bytes
    if memcmp(&lib_pattern[0], &lib_pattern[0], 16) { print "EQ"; } else { print "NE"; }
    // Different due to offset
    if memcmp(&lib_pattern[0], &lib_pattern[1], 16) { print "EQ2"; } else { print "NE2"; }
    // len=0 → true (no user-memory reads)
    if memcmp(&lib_pattern[0], &lib_pattern[1], 0) { print "Z0"; }
    // Dynamic length from script variable
    let n = 10;
    if memcmp(&lib_pattern[0], &lib_pattern[0], n) { print "DYN_EQ"; }
}
```

### Hex Literal Helper (`hex`)

- Syntax: `hex("<HEX BYTES>")`
  - Only hex digits (`0-9a-fA-F`) and spaces; after removing spaces, there must be an even number of digits. Tabs and other separators are not allowed.
  - Parse‑time validation: rejects any non‑hex character and odd digit count; with `memcmp(expr, hex(...), len_literal)`, literal `len` must be non‑negative and must not exceed the hex size.
- Semantics: parses two hex digits per byte left‑to‑right; no endianness involved; no `0x` inside the string.
- Scope: as an argument to `memcmp` to compare memory against raw bytes (headers, magic constants, etc.).
- Examples:

```ghostscope
trace foo {
    if memcmp(buf, hex("50 4F"), 2) { print "HDR"; }
    if memcmp(ptr, hex("DE AD BE EF"), 4) { print "MAGIC"; }
}
```

## Stack Backtrace

`backtrace;` and `bt;` emit a source-aware stack backtrace at the probe point. The unwinder uses DWARF CFI directly; there is no `unwind=` option and no helper/fp fallback mode to select.

```ghostscope
trace test_function {
    print "before";
    bt;
    print "after";
}
```

The compact syntax is `bt [full|raw] [noinline];`. `backtrace` remains an alias for `bt`.

- `bt;` prints source-aware, symbolized frames. Rust compiler disambiguators are hidden by default, so legacy `::h...` suffixes and v0 crate hashes do not clutter normal backtraces.
- `bt full;` keeps those Rust disambiguators in otherwise identical symbolized frames. `full` changes symbol presentation only: it does not collect more frames or variables, change unwinding, or add raw IP/cookie metadata.
- `bt raw;` skips source symbolization and prints the module cookie, module offset, and runtime IP. `raw` and `full` are mutually exclusive.
- Inline call-chain rendering is enabled by default. Append `noinline` to suppress inline pseudo-frames. The explicit `inline` option remains accepted.

Backtrace depth is configured globally, not in the script. Use `--backtrace-depth <N>` or `[ebpf] backtrace_depth = N` in the config file. Valid range is `1..=128`; the default is `128`.
In `--script-output pretty`, backtrace payload lines are colorized when `[script] color` enables ANSI output. `--script-output plain` always emits the raw payload text without ANSI color.

Examples:

```ghostscope
trace test_function {
    bt;
    bt full noinline;
    bt raw;
}
```

Typical output:

```text
backtrace: complete, 4 frames (max 128)
  #0 test_function(int argc, char** argv) at sample_program.c:8:5 [sample_program+0x1189]
  #1 caller(int value) at sample_program.c:42:9 [sample_program+0x1234]
  #2 main(int argc, char** argv) at sample_program.c:88:12 [sample_program+0x13a0]
  #3 <unknown function> at ?? [libc.so.6+0x2a1ca]
```

For Rust frames, concise and full symbol display differ only in compiler-generated disambiguators:

```text
bt:       my_crate::worker
bt full:  my_crate::worker::h05af221e174051e9     # legacy mangling
bt full:  my_crate[a0b1c2d3]::worker              # v0 mangling
```

The exact disambiguator is compiler-generated and may change between builds. Use `full` when distinguishing otherwise identical paths from different crate instances matters.

`bt raw;` keeps the same header but prints machine-facing fields for diagnosis:

```text
backtrace: truncated, 2 frames (max 2)
  #0 0x1189 [sample_program+0x1189] raw=0x55... cookie=0x...
  #1 0x1234 [sample_program+0x1234] raw=0x55... cookie=0x...
```

`status=complete` means DWARF unwinding reached a natural stop before the configured depth cap. `status=truncated` means GhostScope hit the configured depth cap or the eBPF tail-call unwind budget before a natural stop. Other statuses explain where unwinding stopped, for example no unwind rows for the current PC, unsupported CFI, unavailable module offsets, a failed user-memory read, or an invalid next frame. When available, `stopped:` includes a stable reason label and numeric code.

`bt` can cross module boundaries when process module mappings and compact DWARF CFI are available for those modules. In `-p` and standalone `-t` runs with sysmon enabled, runtime module refresh can add backtrace metadata for libraries loaded later through `dlopen`; it does not create new trace probes for targets that were unknown during setup. See [Limitations](limitations.md#6-stack-backtrace-coverage) for the exact coverage rules.

## Examples

This section highlights common patterns.

### Basic Function Trace & Process Info

```ghostscope
trace main {
    print "Program start";
    print "PID:{} TID:{} TS:{}", $pid, $tid, $timestamp;
}
```

### Conditional Trace

```ghostscope
trace malloc {
    if size > 1_048_576 {  // 1 MB
        print "Large allocation: {} bytes", size;
    }
}
```

### DWARF Auto‑Deref & Member Access

```ghostscope
trace process_user {
    print "user:{}", user.name;
    print "status:{}", user.status;

    // auto‑deref pointer to struct when safe
    print "friend:{}", user.friend_ref.name;
}
```

### Array Access & Address‑Of

```ghostscope
trace foo.c:42 {
    print "arr0:{}", arr[0];
    print "name0:{}", person.names[0];
    print "next:{}", person.names[i + 1];

    // address‑of used in builtins or dumps
    print "p(&buf[0])={:p}", &buf[0];
    print "p(&buf[i])={:p}", &buf[i];
}
```

### CString Comparisons (char*/char[])

```ghostscope
trace log_activity {
    print "prefix:{}", starts_with(activity, "main");
    print "eq:{}", strncmp(activity, "main_", 5);
}

trace globals_program.c:32 {
    print "lm_libw:{}", strncmp(lm, "LIB_", 4);
}
```

### Raw Memory Compare (memcmp) & hex Byte Strings

```ghostscope
trace globals_program.c:32 {
    if memcmp(&lib_pattern[0], &lib_pattern[0], 16) { print "EQ"; } else { print "NE"; }
    if memcmp(&lib_pattern[0], &lib_pattern[1], 16) { print "EQ2"; } else { print "NE2"; }
    if memcmp(&lib_pattern[0], &lib_pattern[1], 0) { print "Z0"; }
    let n = 10;
    if memcmp(&lib_pattern[0], &lib_pattern[0], n) { print "DYN_EQ"; }
}

trace foo {
    if memcmp(buf, hex("50 4F"), 2) { print "HDR"; }
    if memcmp(ptr, hex("DE AD BE EF"), 4) { print "MAGIC"; }
}
```

### else‑if Chains & ExprError Soft‑Abort

```ghostscope
// G_STATE.lib can be NULL at times; read failure triggers ExprError
trace globals_program.c:32 {
    if memcmp(G_STATE.lib, hex("00"), 1) { print "A"; }
    else if memcmp(gm, hex("48"), 1) { print "B"; }
    else { print "C"; }
}
// Expect: an ExprError line and "B" printed; A/C suppressed by soft‑abort
```

### Struct Pretty Print & Pointer Deref

```ghostscope
// Example adapted from complex_types_program
trace complex_types_program.c:25 {
    print s.name;   // char[16] -> string
    print s;        // pretty‑print struct
    print *ls;      // deref pointer then pretty‑print
}
```

### Dynamic Length Formatting & Dumps

```ghostscope
trace foo {
    let n = 32;
    print "h={:x.*}", n, buf;
    print "ascii={:s.n$}", name;
}
```

## Limitations

1. No loops (`for`, `while`)
2. No user‑defined functions
3. Read‑only (no mutation of target program state)
4. Limited string operations (CString equality and built‑ins only)
5. Integer-only arithmetic/bitwise operators; floating-point arithmetic is not supported
6. No dynamic memory allocation in eBPF
7. Source-language coverage remains type- and DWARF-layout-specific; see
   [Source Language Support](#source-language-support)

## Best Practices

1. Keep it simple to minimize overhead
2. Filter early with conditions
3. Include context in print outputs
4. Avoid complicated logic in probes
5. Build up incrementally

## Notes

- `let` declares script‑local variables, not program variables
- All variables are dynamically typed in script space
- String literals must use double quotes
- Most statements require semicolons
- Trace pattern matching supports fuzzy file suffix (see Command Reference)

## Runtime Expression Failures (ExprError)

When an `if/else if` condition or a builtin (`memcmp`, `strncmp`, `starts_with`) depends on DWARF‑backed runtime reads and a read fails, GhostScope does not silently treat the condition as `false`. Instead, it sends a structured warning (ExprError) to user space and applies soft‑abort semantics:

- Soft‑abort:
  - For a failing `if`: skip the current then/else. An `else if` chain continues; if a later condition succeeds, its branch runs. The final `else` behaves normally unless a previous condition in the chain already succeeded.
  - For `print`: do not abort the line; per‑variable statuses render inline. If a builtin fails inside `print`, an additional ExprError is emitted.

### ExprError Fields

- `expr`: human‑readable expression text (UTF‑8 safe truncation)
- `code`: aligned with `VariableStatus` semantics:
  - 1 = NullDeref
  - 2 = ReadError (includes probe_read_user failures)
  - 3 = AccessError
  - 4 = Truncated
  - 5 = OffsetsUnavailable (missing ASLR offsets)
  - 6 = ZeroLength (requested length is 0)
- `flags`: bitmask (builtin‑specific meanings)
  - `memcmp`:
    - `0x01` → first‑arg read‑fail
    - `0x02` → second‑arg read‑fail
    - `0x04` → len‑clamped (compare length truncated to cap)
    - `0x08` → len=0
  - `strncmp/starts_with`:
    - `0x01` → read‑fail
    - `0x04`, `0x08` reserved (length clamped/zero)
- `failing_addr`: the pointer address involved (or 0 if unknown). When zero, renderers show `at NULL`.

Console example:

```
ExprError: memcmp(buf, hex("504f"), 2) (read error at 0x0000000100000000, flags: first-arg read-fail,len-clamped)
```

When the failing address is zero:

```
ExprError: memcmp(G_STATE.lib, hex("00"), 1) (read error at NULL, flags: first-arg read-fail)
```
