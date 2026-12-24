//! GhostScope script processing module
//!
//! This module handles GS script parsing, AST generation, and compilation
//! into eBPF uprobe configurations.

pub mod ast;
mod backtrace;
pub use backtrace::{BacktraceConfig, ModuleRows, UnwindRows};
pub mod compiler;
pub mod format_validator;
pub mod parser;

// Re-export main types for convenience
pub use ast::*;
pub use compiler::*;
pub use format_validator::*;
pub use parser::*;
