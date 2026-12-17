<div align="center">
  <img src="https://raw.githubusercontent.com/swananan/ghostscope/main/assets/logo.png" alt="GhostScope Logo" width="200"/>
  <h1 style="margin-top: 0.2em;">GhostScope</h1>
  <h3>⚡ Next-generation eBPF userspace runtime tracer</h3>
  <p>
    <strong>Printf debugging evolved</strong> — Real-time tracing without stop-the-world inspection.
  </p>

  <p>
    <img src="https://img.shields.io/badge/version-0.1.8-blue.svg" alt="Version"/>
    <img src="https://img.shields.io/badge/license-GPL--3.0--only%20OR%20MIT-green.svg" alt="License: GPL-3.0-only OR MIT"/>
    <img src="https://img.shields.io/badge/Linux-4.4+-orange.svg" alt="Linux 4.4+"/>
    <img src="https://img.shields.io/badge/Rust-1.98.0-red.svg" alt="Rust 1.98.0"/>
  </p>

  <p>
    <a href="README-zh.md"><strong>中文文档</strong></a>
  </p>
</div>

<br />

## Overview

GhostScope is a **source-aware userspace tracer** for live Linux processes. With DWARF debug info, it lets you attach at function, source-line, or instruction granularity, print the values that matter, and emit source-aware call stacks without debugger-controlled suspension of the target.

C has the strongest end-to-end coverage. For C++ targets, GhostScope can select overloads, follow references and inspect [libstdc++ objects](docs/scripting.md#read-only-c-operations) without calling target code. For Rust targets, GhostScope provides targeted support for common values and demangles application, standard-library, and inline backtrace frames. See [Source Language Support](docs/scripting.md#source-language-support) and [Limitations](docs/limitations.md#1-language-support) for the exact boundaries.

> *"The most effective debugging tool is still careful thought, coupled with judiciously placed print statements."* — Brian Kernighan

### When To Use GhostScope

- You are diagnosing a production service that must stay online: GDB-style stop-the-world debugging would cause too much disruption, and you prefer an eBPF-based workflow with stronger safety boundaries and lower overhead than traditional kernel-module instrumentation.
- You need source-line probes that can read real locals, parameters, globals, and complex data, not just function entry arguments.
- You want DWARF-unwound stack backtraces from the same live probe that prints the relevant state.
- You need to explain how execution reached a specific source line, function, request, or code path without stop-the-world inspection.
- You want a low-friction path from "I wish I had one more printf here" to a repeatable CLI trace script.

### When Not To Use GhostScope

- Use GDB when you want an interactive debugging experience with breakpoints, single-stepping, memory writes, or coredump debugging.
- Use `perf probe` when you want a quick one-off probe at a function, source line, or local variable inside the perf ecosystem.
- Use bpftrace or SystemTap when you want broad kernel + userspace event aggregation in one script.
- Preparing source-level variable traces requires matching DWARF debug info. An existing [prepared bundle](docs/prepared-traces.md) can run without the debug files.

### GhostScope vs perf, GDB, bpftrace, and SystemTap

For the full, centrally maintained comparison, see the [Tool Comparison](docs/comparison.md).
You can also refer to the [FAQ](docs/faq.md).

### AI Runtime Analysis Skill

GhostScope supports two modes: an interactive TUI mode, and a CLI mode built around `--script` and `--script-file`. The latter is the more AI-optimized workflow for automation and agent-driven runtime analysis.

Install the shared skill for Codex or Claude Code:

```bash
curl -fsSL https://raw.githubusercontent.com/swananan/ghostscope/main/scripts/skills/install_ghostscope_runtime_analysis_skill.sh | bash -s -- --copy
```

If you already have the repository checked out locally, `./scripts/skills/install_ghostscope_runtime_analysis_skill.sh --copy` works too.

Use `--codex`, `--claude`, or `--all` when you want to force a target. Restart Codex or Claude Code after installation.

When the agent shares your workspace, it can often discover the source checkout path and DWARF/debug-symbol status on its own. If it cannot determine them reliably, it should ask before generating a source-backed trace. Two useful prompt patterns are: ask for the values you want to see, then ask for the call stack that explains how execution reached that point.

Context the agent can discover locally in this example:

- Source checkout: `/mnt/500g/code/openresty/openresty-1.27.1.1/build/nginx-1.27.1`
- Target binary: `/usr/local/openresty/nginx/sbin/nginx`
- Debug info: embedded DWARF is available

#### Prompt 1: Inspect live values

```text
$ghostscope-runtime-analysis trace the running nginx worker and show the raw request body bytes
```

Generated command:

```bash
WORKER_PID=$(pgrep -n -f 'nginx: worker process')
sudo ghostscope -p "$WORKER_PID" --script-file /tmp/ghostscope-nginx-body-discard.gs --script-output plain
```

Generated script:

```ghostscope
trace /mnt/500g/code/openresty/openresty-1.27.1.1/build/nginx-1.27.1/src/http/ngx_http_request_body.c:671 {
    if size > 0 {
        let req_line_len = r.request_line.len;
        let body_len = size;

        print "src=discard-preread pid={} req={:p} line={:s.req_line_len$} body_len={} body={:x.body_len$}",
            $pid, r, r.request_line.data, body_len, r.header_in.pos;
    }
}
```

Demo:

![Prompt 1 CLI demo](assets/demo-prompt1.gif)

#### Prompt 2: Add call context

```text
$ghostscope-runtime-analysis trace the running nginx worker and show which request reached ngx_http_process_request, plus the source-aware call stack
```

Generated command:

```bash
WORKER_PID=$(pgrep -n -f 'nginx: worker process')
sudo ghostscope -p "$WORKER_PID" --script-file /tmp/ghostscope-nginx-request-stack.gs --script-output pretty
```

Generated script:

```ghostscope
trace ngx_http_process_request {
    let method_len = r.method_name.len;
    let uri_len = r.uri.len;
    let line_len = r.request_line.len;

    print "nginx pid={} method={:s.method_len$} uri={:s.uri_len$} line={:s.line_len$}",
        $pid, r.method_name.data, r.uri.data, r.request_line.data;

    bt full;
}
```

Here `print` answers "what request state reached this probe?", while `bt full` answers "how did nginx get here?" using DWARF-unwound, source-aware stack frames.

Demo:

![Prompt 2 CLI demo](assets/demo-prompt2.gif)

For best results, make sure the relevant source tree is available, the modules you care about carry DWARF debug information, and GhostScope has the privileges needed to load eBPF programs. When that information is not discoverable locally, the skill should ask for it before generating a source-backed trace. Re-run the same installer after pulling updates; the installed skill is versioned and refreshes automatically when the version changes.

### The Printf That Should Have Been

GhostScope turns compiled binaries into observable systems. In the TUI, that experience unfolds progressively: first find the function or source line you care about, then inspect the variables visible at that point, enter Script Mode from that location, and finally watch values and call stacks update while the target keeps running. It feels less like a generic dashboard and more like source-guided runtime printf debugging with execution context.

The demo below follows exactly that path on a DWARF-enabled nginx worker: locate the code path, drop a trace at the right line, add a small script, and immediately see conditional logic, source-oriented variable access, call-stack context, and live output from the running process.

<br />

<div align="center">
  <img src="https://raw.githubusercontent.com/swananan/ghostscope/main/assets/demo.gif" alt="GhostScope Demo" width="100%"/>
  <p><sub><i>Real-time tracing of a running nginx worker process</i></sub></p>
</div>

### How It Works

Imagine navigating a vast, uncharted forest of binary data — memory addresses, register values, stack frames — all meaningless numbers without context. **DWARF debug information is our map**: it tells us that stack address `RSP-0x18` stores local variable `count`, heap address `0x5621a8c0` is a `user` object with string pointer `user.name` at offset `+0x20`; it tracks where each variable lives throughout program execution — parameter `x` is in register `RDI` now but will move to stack offset `RSP-0x10` later.

With this map in hand, GhostScope leverages **eBPF and uprobe** technology to safely extract binary data from instruction points in your running program. The combination is powerful: DWARF reveals the meaning of bytes in the process's virtual address space, while eBPF retrieves the requested data. The result is source-aware variable values and call stacks without debugger-controlled suspension or intentional application-state changes. Each uprobe hit still adds synchronous trap and eBPF work, so tracing is not timing-transparent.

### Prepare Once, Reuse Trace Bundles

**Prepared trace bundles separate source analysis and compilation from runtime tracing.** `prepare` uses DWARF and LLVM to save the probe programs and event-decoding context in a reusable bundle. `run-bundle` then validates the target and attaches those programs **without parsing DWARF or invoking LLVM**. Separate debug files and source files are no longer needed at runtime.

```bash
ghostscope prepare -t /path/to/app --script-file trace.gs -o trace.gsb
sudo ghostscope run-bundle trace.gsb -p <PID>
```

You can prepare a diagnostic script alongside a build and reuse its bundle across PIDs running the same unchanged target binary. `prepare` needs no BPF privileges; `run-bundle` needs the usual tracing privileges and a compatible kernel.

Bundles can include multiple executable and shared-library modules: add each extra module with `prepare --module PATH`. Use `run-bundle -p PID` for one process, or `run-bundle -t PATH` to attach before processes start. Container PID namespaces are bound at runtime. Backtraces use saved module CFI and source-display metadata. See [Prepared Trace Bundles](docs/prepared-traces.md) for target identity and compatibility requirements.

## ✨ Highlights

<div align="center">
  <table>
    <tr>
      <td align="center" width="25%">
        <img src="https://raw.githubusercontent.com/swananan/ghostscope/main/assets/icons/performance.svg" width="60" alt="Performance"/>
        <br />
        <strong>Targeted Overhead</strong>
        <br />
        <sub>Per-hit uprobe + bounded eBPF work</sub>
      </td>
      <td align="center" width="25%">
        <img src="https://raw.githubusercontent.com/swananan/ghostscope/main/assets/icons/realtime.svg" width="60" alt="Real-time"/>
        <br />
        <strong>Real-Time Tracing</strong>
        <br />
        <sub>Live trace streaming</sub>
      </td>
      <td align="center" width="25%">
        <img src="https://raw.githubusercontent.com/swananan/ghostscope/main/assets/icons/dwarf.svg" width="60" alt="DWARF"/>
        <br />
        <strong>DWARF-Aware</strong>
        <br />
        <sub>PC-specific source semantics</sub>
      </td>
      <td align="center" width="25%">
        <img src="https://raw.githubusercontent.com/swananan/ghostscope/main/assets/icons/rust.svg" width="60" alt="Rust"/>
        <br />
        <strong>Rust-Aware Tracing</strong>
        <br />
        <sub>Targeted values & demangled frames</sub>
      </td>
    </tr>
  </table>
</div>

## ⚠️ Reliability and Development Status

> **GhostScope is currently in early development** and under active iteration. Within the supported envelope, a known inability to recover or attribute data should be reported explicitly rather than rendered as a plausible value.
>
> Implementation defects may still violate that contract. Use GhostScope's collected data as an **auxiliary reference** for troubleshooting, and cross-validate with other debugging tools before making critical decisions.
>
> The normative guarantees, assumptions, and failure semantics are documented in [Design Guarantees and Trust Model](docs/design-contract.md).

See [Limitations](docs/limitations.md) for unsupported and explicitly degraded scenarios.

## 📚 Documentation

<table>
<tr>
<td width="33%" valign="top">

### 🎯 Getting Started

- [**Installation Guide**](docs/install.md)
  System requirements and setup

- [**Quick Tutorial**](docs/tutorial.md)
  Learn the basics in 10 minutes

- [**Tool Comparison**](docs/comparison.md)
  Choose between GhostScope, perf, GDB, bpftrace, and SystemTap

- [**FAQ**](docs/faq.md)
  Common questions answered

- [**Limitations**](docs/limitations.md)
  Known limitations and constraints

- [**Value Diagnostics**](docs/value-diagnostics.md)
  Understand unavailable values, read failures, display fallbacks, and capture limits;
  read offline with `ghostscope --value-diagnostics-help`

</td>
<td width="33%" valign="top">

### ⚙️ Configuration

- [**Configuration Reference**](docs/configuration.md)
  All configuration options

- [**TUI Reference**](docs/tui-reference.md)
  Complete keyboard shortcuts and panel navigation
  

- [**Command Reference**](docs/input-commands.md)
  All available commands for Input Mode

- [**Script Language**](docs/scripting.md)
  Write trace scripts; read offline with `ghostscope --script-help`

</td>
<td width="33%" valign="top">

### 👨‍💻 Development

- [**Architecture Overview**](docs/architecture.md)
  System design and internals

- [**Design Guarantees and Trust Model**](docs/design-contract.md)
  Supported operating envelope, invariants, and failure semantics

- [**Development Guide**](docs/development.md)
  Build and extend GhostScope

- [**Contributing Guide**](docs/contributing.md)
  Join the community

- [**Roadmap**](docs/roadmap.md)
  Planned features and milestones

</td>
</tr>
</table>

## 🤝 Contributing

We welcome contributions! Whether it's bug reports, feature requests, documentation improvements, or code contributions, we appreciate your help in making GhostScope better.

Please see our [Contributing Guide](docs/contributing.md) for:
- Code of Conduct
- Development workflow
- Coding standards
- How to submit pull requests

## 📜 License

GhostScope is dual-licensed under the [GNU General Public License, version 3 only](LICENSE-GPL)
or the [MIT License](LICENSE-MIT), at your option (`GPL-3.0-only OR MIT`).

Third-party components retain their respective licenses. GPL-compatible declarations
for loading eBPF programs into the Linux kernel are retained; see [LICENSE](LICENSE).

## 🙏 Acknowledgements

Built with amazing open source projects:

- [**Aya**](https://aya-rs.dev/) - eBPF library for Rust (using its loader functionality)
- [**LLVM**](https://llvm.org/) - Compiler infrastructure
- [**Inkwell**](https://github.com/TheDan64/inkwell) - Safe LLVM bindings for Rust
- [**Gimli**](https://github.com/gimli-rs/gimli) - DWARF parser
- [**Ratatui**](https://ratatui.rs/) - Terminal UI framework
- [**Tokio**](https://tokio.rs/) - Async runtime
- [**Pest**](https://github.com/pest-parser/pest) - PEG parser generator

Inspired by and learned from:

- [**GDB**](https://www.gnu.org/software/gdb/) - DWARF parsing optimizations
- [**bpftrace**](https://github.com/iovisor/bpftrace) - eBPF tracing techniques
- [**cgdb**](https://cgdb.github.io/) - TUI design and user experience

Special thanks to these excellent resources that taught us a lot:

**Blog Posts:**
- [**The Wonderland of Dynamic Tracing**](https://blog.openresty.com/en/dynamic-tracing-part-1/)
- [**Unwinding the Stack the Hard Way**](https://lesenechal.fr/en/linux/unwinding-the-stack-the-hard-way)

**Books:**
- [**Crafting Interpreters**](https://craftinginterpreters.com/)
